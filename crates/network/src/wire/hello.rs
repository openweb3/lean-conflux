// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_table::{NodeEndpoint, NodeEntry, NodeId},
    DisconnectReason, Error, IpFilter, ProtocolInfo,
};
use diem_crypto::{bls::BLS_PUBLIC_KEY_LENGTH, ValidCryptoMaterial};
use diem_types::validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey};
use log::{debug, trace};
use rlp::{Rlp, RlpStream};
use std::{collections::HashSet, convert::TryFrom, net::IpAddr};

/// A HELLO packet can be ~16MB; cap advertised protocols so peers cannot pack
/// millions of entries.
pub const MAX_PEER_PROTOCOLS_IN_HELLO: usize = 64;

#[derive(Debug)]
pub enum HelloValidationError {
    /// Reject with a `PACKET_DISCONNECT(reason)` packet before closing.
    Disconnect(DisconnectReason),
    /// Malformed RLP or payload; close immediately without a disconnect packet.
    Protocol(Error),
}

impl From<rlp::DecoderError> for HelloValidationError {
    fn from(err: rlp::DecoderError) -> Self {
        HelloValidationError::Protocol(Error::from(err))
    }
}

impl From<Error> for HelloValidationError {
    fn from(err: Error) -> Self { HelloValidationError::Protocol(err) }
}

#[derive(Clone, Debug)]
pub struct HelloMessage {
    pub network_id: u64,
    pub protocols: Vec<ProtocolInfo>,
    pub public_endpoint: NodeEndpoint,
    pub pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
}

impl HelloMessage {
    /// Encode into the Conflux HELLO RLP payload (4 items with PoS keys, or 3
    /// items without).
    pub fn encode(&self) -> Vec<u8> {
        let item_count = if self.pos_public_key.is_some() { 4 } else { 3 };
        let mut rlp = RlpStream::new_list(item_count);
        rlp.append(&self.network_id);
        rlp.append_list(&self.protocols);
        self.public_endpoint.to_rlp_list(&mut rlp);
        if let Some((ref bls_pk, ref vrf_pk)) = self.pos_public_key {
            let mut key_bytes = bls_pk.to_bytes().to_vec();
            key_bytes.extend_from_slice(&vrf_pk.to_bytes());
            rlp.append(&key_bytes);
        }
        rlp.out().to_vec()
    }

    fn ensure_exact_list_len(
        rlp: &Rlp, expected: usize,
    ) -> Result<(), rlp::DecoderError> {
        if !rlp.is_list() {
            return Err(rlp::DecoderError::RlpExpectedToBeList);
        }
        let info = rlp.payload_info()?;
        let mut count = 0usize;
        let mut consumed = 0usize;
        for item in rlp.iter().take(expected + 1) {
            count += 1;
            consumed += item.as_raw().len();
        }
        if count != expected || consumed != info.value_len {
            return Err(rlp::DecoderError::RlpInvalidLength);
        }
        Ok(())
    }

    /// Decode and validate network id, protocol list cap/uniqueness, endpoint
    /// RLP, and optional PoS keys.
    pub fn decode(
        raw: &[u8], expected_network_id: u64,
    ) -> Result<Self, HelloValidationError> {
        let rlp = Rlp::new(raw);
        if !rlp.is_list() {
            return Err(rlp::DecoderError::RlpExpectedToBeList.into());
        }
        let outer_info = rlp.payload_info()?;
        if outer_info.header_len.checked_add(outer_info.value_len)
            != Some(raw.len())
        {
            return Err(rlp::DecoderError::RlpInvalidLength.into());
        }

        let remote_network_id: u64 = rlp.val_at(0)?;
        if remote_network_id != expected_network_id {
            debug!(
                "failed to read hello, network id mismatch, self = {}, remote = {}",
                expected_network_id, remote_network_id
            );
            return Err(HelloValidationError::Disconnect(
                DisconnectReason::Custom("network id mismatch".into()),
            ));
        }

        let caps_rlp = rlp.at(1)?;
        if !caps_rlp.is_list() {
            return Err(rlp::DecoderError::RlpExpectedToBeList.into());
        }
        let caps_info = caps_rlp.payload_info()?;
        let mut peer_caps_count = 0usize;
        let mut caps_consumed = 0usize;
        for item in caps_rlp.iter().take(MAX_PEER_PROTOCOLS_IN_HELLO + 1) {
            peer_caps_count += 1;
            caps_consumed += item.as_raw().len();
        }
        if peer_caps_count > MAX_PEER_PROTOCOLS_IN_HELLO {
            debug!(
                "Too many protocols in hello: {}, remote = {}",
                peer_caps_count, remote_network_id
            );
            return Err(HelloValidationError::Disconnect(
                DisconnectReason::Custom(
                    "Invalid protocol list: too many protocols.".into(),
                ),
            ));
        }
        if caps_consumed != caps_info.value_len {
            return Err(rlp::DecoderError::RlpInvalidLength.into());
        }

        let protocols: Vec<ProtocolInfo> = rlp.list_at(1)?;
        let mut seen_protocols = HashSet::with_capacity(protocols.len());
        for cap in &protocols {
            if !seen_protocols.insert(cap.protocol) {
                debug!(
                    "Invalid protocol list from hello. Duplication: {:?}, remote = {}",
                    cap.protocol, remote_network_id
                );
                return Err(HelloValidationError::Disconnect(
                    DisconnectReason::Custom(
                        "Invalid protocol list: duplication.".into(),
                    ),
                ));
            }
        }

        let endpoint_rlp = rlp.at(2)?;
        Self::ensure_exact_list_len(&endpoint_rlp, 3)?;
        let public_endpoint = NodeEndpoint::from_rlp(&endpoint_rlp)?;

        let mut outer_count = 0usize;
        let mut outer_consumed = 0usize;
        for item in rlp.iter().take(5) {
            outer_count += 1;
            outer_consumed += item.as_raw().len();
        }
        if outer_consumed != outer_info.value_len {
            return Err(rlp::DecoderError::RlpInvalidLength.into());
        }

        let pos_public_key = match outer_count {
            3 => None,
            4 => {
                let key_item = rlp.at(3)?;
                if !key_item.is_data() {
                    return Err(rlp::DecoderError::RlpExpectedToBeData.into());
                }
                let pos_public_key_bytes = key_item.data()?;
                if pos_public_key_bytes.len() < BLS_PUBLIC_KEY_LENGTH
                    || pos_public_key_bytes.len() > BLS_PUBLIC_KEY_LENGTH + 256
                {
                    return Err(HelloValidationError::Protocol(Error::Msg(
                        "pos public key bytes has invalid length!".into(),
                    )));
                }
                trace!("pos_public_key_bytes: {:?}", pos_public_key_bytes);
                let bls_pub_key = ConsensusPublicKey::try_from(
                    &pos_public_key_bytes[..BLS_PUBLIC_KEY_LENGTH],
                )
                .map_err(|e| {
                    HelloValidationError::Protocol(Error::Decoder(format!(
                        "{:?}",
                        e
                    )))
                })?;
                let vrf_pub_key = ConsensusVRFPublicKey::try_from(
                    &pos_public_key_bytes[BLS_PUBLIC_KEY_LENGTH..],
                )
                .map_err(|e| {
                    HelloValidationError::Protocol(Error::Decoder(format!(
                        "{:?}",
                        e
                    )))
                })?;

                Some((bls_pub_key, vrf_pub_key))
            }
            length => {
                return Err(HelloValidationError::Protocol(Error::Decoder(
                    format!("Hello has incorrect rlp length: {:?}", length),
                )));
            }
        };

        Ok(HelloMessage {
            network_id: remote_network_id,
            protocols,
            public_endpoint,
            pos_public_key,
        })
    }

    /// Retain only peer protocols supported by our minimum protocol versions.
    pub fn intersect_protocols(
        &self, local_min_versions: &[ProtocolInfo],
    ) -> Result<Vec<ProtocolInfo>, DisconnectReason> {
        let mut common: Vec<ProtocolInfo> = self
            .protocols
            .iter()
            .filter(|c| {
                local_min_versions.iter().any(|hc| {
                    hc.protocol == c.protocol && hc.version <= c.version
                })
            })
            .cloned()
            .collect();

        if common.is_empty() {
            return Err(DisconnectReason::UselessPeer);
        }
        common.shrink_to_fit();
        Ok(common)
    }

    /// Overwrite the advertised IP with the actual TCP peer IP (anti-DDoS),
    /// then validate endpoint and IP filter rules.
    pub fn validate_endpoint(
        &self, remote_ip: IpAddr, remote_id: NodeId, own_id: &NodeId,
        ip_filter: &IpFilter,
    ) -> Result<NodeEntry, DisconnectReason> {
        let mut endpoint = self.public_endpoint.clone();
        endpoint.address.set_ip(remote_ip);

        if !endpoint.is_valid() {
            return Err(DisconnectReason::WrongEndpointInfo);
        }
        if !(endpoint.is_allowed(ip_filter) && remote_id != *own_id) {
            return Err(DisconnectReason::IpLimited);
        }

        Ok(NodeEntry {
            id: remote_id,
            endpoint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::ProtocolVersion;
    use diem_crypto::{PrivateKey, Uniform};
    use diem_types::validator_config::{
        ConsensusPrivateKey, ConsensusVRFPrivateKey,
    };
    use rand_08::{rngs::StdRng, SeedableRng};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn sample_endpoint(port: u16) -> NodeEndpoint {
        NodeEndpoint {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), port),
            udp_port: port,
        }
    }

    fn sample_pos_keys() -> (ConsensusPublicKey, ConsensusVRFPublicKey) {
        let mut rng = StdRng::seed_from_u64(42);
        let bls = ConsensusPrivateKey::generate(&mut rng);
        let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
        (bls.public_key(), vrf.public_key())
    }

    #[test]
    fn roundtrip_4_item_and_3_item_hello() {
        let pos_keys = sample_pos_keys();
        let msg = HelloMessage {
            network_id: 1029,
            protocols: vec![
                ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(2),
                },
                ProtocolInfo {
                    protocol: *b"hsb",
                    version: ProtocolVersion(1),
                },
            ],
            public_endpoint: sample_endpoint(32323),
            pos_public_key: Some(pos_keys.clone()),
        };

        let encoded = msg.encode();
        let decoded = HelloMessage::decode(&encoded, 1029).unwrap();
        assert_eq!(decoded.network_id, 1029);
        assert_eq!(decoded.protocols, msg.protocols);
        assert_eq!(decoded.public_endpoint, msg.public_endpoint);
        assert_eq!(decoded.pos_public_key.as_ref().unwrap().0.to_bytes(), pos_keys.0.to_bytes());
        assert_eq!(decoded.pos_public_key.as_ref().unwrap().1.to_bytes(), pos_keys.1.to_bytes());

        let msg_no_pos = HelloMessage {
            pos_public_key: None,
            ..msg
        };
        let encoded = msg_no_pos.encode();
        let decoded = HelloMessage::decode(&encoded, 1029).unwrap();
        assert!(decoded.pos_public_key.is_none());
    }

    #[test]
    fn reject_network_id_mismatch() {
        let msg = HelloMessage {
            network_id: 1,
            protocols: vec![ProtocolInfo {
                protocol: *b"cfx",
                version: ProtocolVersion(1),
            }],
            public_endpoint: sample_endpoint(32323),
            pos_public_key: None,
        };
        let err = HelloMessage::decode(&msg.encode(), 1029).unwrap_err();
        assert!(matches!(
            err,
            HelloValidationError::Disconnect(DisconnectReason::Custom(s))
                if s == "network id mismatch"
        ));
    }

    #[test]
    fn protocol_count_cap_and_duplicates() {
        let make_caps = |count: usize| -> Vec<ProtocolInfo> {
            (0..count)
                .map(|i| ProtocolInfo {
                    protocol: [b'a', (i / 26) as u8 + b'a', (i % 26) as u8 + b'a'],
                    version: ProtocolVersion(1),
                })
                .collect()
        };

        let ok_msg = HelloMessage {
            network_id: 1029,
            protocols: make_caps(MAX_PEER_PROTOCOLS_IN_HELLO),
            public_endpoint: sample_endpoint(32323),
            pos_public_key: None,
        };
        assert!(HelloMessage::decode(&ok_msg.encode(), 1029).is_ok());

        let too_many = HelloMessage {
            network_id: 1029,
            protocols: make_caps(MAX_PEER_PROTOCOLS_IN_HELLO + 1),
            public_endpoint: sample_endpoint(32323),
            pos_public_key: None,
        };
        assert!(matches!(
            HelloMessage::decode(&too_many.encode(), 1029),
            Err(HelloValidationError::Disconnect(DisconnectReason::Custom(_)))
        ));

        let dup = HelloMessage {
            network_id: 1029,
            protocols: vec![
                ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                },
                ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(2),
                },
            ],
            public_endpoint: sample_endpoint(32323),
            pos_public_key: None,
        };
        assert!(matches!(
            HelloMessage::decode(&dup.encode(), 1029),
            Err(HelloValidationError::Disconnect(DisconnectReason::Custom(_)))
        ));
    }

    #[test]
    fn intersect_and_validate_endpoint_override() {
        let msg = HelloMessage {
            network_id: 1029,
            protocols: vec![
                ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(2),
                },
                ProtocolInfo {
                    protocol: *b"clp",
                    version: ProtocolVersion(1),
                },
            ],
            public_endpoint: sample_endpoint(32323),
            pos_public_key: None,
        };

        let common = msg
            .intersect_protocols(&[ProtocolInfo {
                protocol: *b"cfx",
                version: ProtocolVersion(2),
            }])
            .unwrap();
        assert_eq!(common.len(), 1);
        assert_eq!(common[0].protocol, *b"cfx");

        let err = msg
            .intersect_protocols(&[ProtocolInfo {
                protocol: *b"cfx",
                version: ProtocolVersion(3),
            }])
            .unwrap_err();
        assert_eq!(err, DisconnectReason::UselessPeer);

        let socket_ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let self_id = NodeId::from_low_u64_be(1);
        let remote_id = NodeId::from_low_u64_be(2);
        let entry = msg
            .validate_endpoint(socket_ip, remote_id, &self_id, &IpFilter::default())
            .unwrap();
        assert_eq!(entry.endpoint.address.ip(), socket_ip);

        // Self-connection rejected with IpLimited.
        let err = msg
            .validate_endpoint(socket_ip, self_id, &self_id, &IpFilter::default())
            .unwrap_err();
        assert_eq!(err, DisconnectReason::IpLimited);
    }

    #[test]
    fn reject_hello_with_extra_rlp_items() {
        let mut s = RlpStream::new_list(5);
        s.append(&1029u64);
        s.begin_list(0);
        sample_endpoint(32323).to_rlp_list(&mut s);
        s.append(&vec![0u8; BLS_PUBLIC_KEY_LENGTH]);
        s.append(&42u64);

        let raw = s.out();
        let err = HelloMessage::decode(&raw, 1029).unwrap_err();
        assert!(matches!(
            err,
            HelloValidationError::Protocol(Error::Decoder(_))
        ));
    }

    #[test]
    fn reject_hello_with_list_pos_public_key() {
        let mut s = RlpStream::new_list(4);
        s.append(&1029u64);
        s.begin_list(0);
        sample_endpoint(32323).to_rlp_list(&mut s);
        s.begin_list(1);
        s.append(&vec![0u8; BLS_PUBLIC_KEY_LENGTH]);

        let raw = s.out();
        let err = HelloMessage::decode(&raw, 1029).unwrap_err();
        assert!(matches!(
            err,
            HelloValidationError::Protocol(Error::Decoder(_))
        ));
    }

    #[test]
    fn reject_hello_with_truncated_fourth_item_or_trailing_bytes() {
        let mut valid3 = RlpStream::new_list(3);
        valid3.append(&1029u64);
        valid3.begin_list(0);
        sample_endpoint(32323).to_rlp_list(&mut valid3);
        let valid3_raw = valid3.out().to_vec();
        assert!(HelloMessage::decode(&valid3_raw, 1029).is_ok());

        // Trailing byte outside the outer RLP list must fail.
        let mut trailing = valid3_raw.clone();
        trailing.push(0x01);
        assert!(HelloMessage::decode(&trailing, 1029).is_err());

        // 3 valid items + truncated 4th item inside the list payload must fail
        // instead of silently decoding as a 3-item HELLO.
        let mut inner = RlpStream::new();
        inner.append(&1029u64);
        inner.begin_list(0);
        sample_endpoint(32323).to_rlp_list(&mut inner);
        let mut payload = inner.out().to_vec();
        // RLP prefix claiming a 10-byte string, followed by only 2 bytes.
        payload.extend_from_slice(&[0x8a, 0xaa, 0xbb]);
        let mut wrapped = vec![0xc0u8 + payload.len() as u8];
        wrapped.extend_from_slice(&payload);
        assert!(HelloMessage::decode(&wrapped, 1029).is_err());
    }

    #[test]
    fn reject_hello_capability_and_endpoint_with_extra_fields() {
        // 3-field capability must be rejected.
        let mut cap3 = RlpStream::new_list(3);
        cap3.append(&1029u64);
        cap3.begin_list(1);
        cap3.begin_list(3);
        cap3.append(&&b"cfx"[..]);
        cap3.append(&1u8);
        cap3.append(&99u8);
        sample_endpoint(32323).to_rlp_list(&mut cap3);
        assert!(HelloMessage::decode(&cap3.out(), 1029).is_err());

        // 4-field endpoint must be rejected by HELLO even though discovery
        // parses 4-field node entries with NodeEndpoint::from_rlp.
        let mut ep4 = RlpStream::new_list(3);
        ep4.append(&1029u64);
        ep4.begin_list(0);
        ep4.begin_list(4);
        ep4.append(&&[127u8, 0, 0, 1][..]);
        ep4.append(&32323u16);
        ep4.append(&32323u16);
        ep4.append(&42u8);
        assert!(HelloMessage::decode(&ep4.out(), 1029).is_err());

        // Trailing garbage inside capability list payload must be rejected.
        let mut cap_inner = RlpStream::new();
        cap_inner.append(&&b"cfx"[..]);
        cap_inner.append(&1u8);
        let mut cap_payload = cap_inner.out().to_vec();
        cap_payload.extend_from_slice(&[0x85, 0xaa]);
        let mut bad_cap = RlpStream::new_list(3);
        bad_cap.append(&1029u64);
        bad_cap.begin_list(1);
        let mut cap_raw = vec![0xc0u8 + cap_payload.len() as u8];
        cap_raw.extend_from_slice(&cap_payload);
        bad_cap.append_raw(&cap_raw, 1);
        sample_endpoint(32323).to_rlp_list(&mut bad_cap);
        assert!(HelloMessage::decode(&bad_cap.out(), 1029).is_err());

        // Trailing garbage inside endpoint list payload must be rejected.
        let mut ep_inner = RlpStream::new();
        ep_inner.append(&&[127u8, 0, 0, 1][..]);
        ep_inner.append(&32323u16);
        ep_inner.append(&32323u16);
        let mut ep_payload = ep_inner.out().to_vec();
        ep_payload.extend_from_slice(&[0x85, 0xaa]);
        let mut bad_ep = RlpStream::new_list(3);
        bad_ep.append(&1029u64);
        bad_ep.begin_list(0);
        let mut ep_raw = vec![0xc0u8 + ep_payload.len() as u8];
        ep_raw.extend_from_slice(&ep_payload);
        bad_ep.append_raw(&ep_raw, 1);
        assert!(HelloMessage::decode(&bad_ep.out(), 1029).is_err());
    }
}
