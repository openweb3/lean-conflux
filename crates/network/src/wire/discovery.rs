// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    hash::keccak,
    node_table::{NodeEndpoint, NodeEntry, NodeId},
    Error,
};
use cfx_types::{H256, H520};
use cfxkey::{recover, sign, Secret};
use log::{debug, warn};
use rlp::{Encodable, Rlp, RlpStream};
use rlp_derive::{RlpDecodable, RlpEncodable};

pub const DISCOVER_PROTOCOL_VERSION: u32 = 1;
pub const UDP_PROTOCOL_DISCOVERY: u8 = 1;
pub const MAX_DATAGRAM_SIZE: usize = 1280;
pub const NEIGHBORS_CHUNK_SIZE: usize = (MAX_DATAGRAM_SIZE - (1 + 109)) / 91;
pub const MAX_NEIGHBORS_CHUNKS: usize = 32;

pub const PACKET_PING: u8 = 1;
pub const PACKET_PONG: u8 = 2;
pub const PACKET_FIND_NODE: u8 = 3;
pub const PACKET_NEIGHBOURS: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryPacket {
    Ping {
        version: u32,
        from: NodeEndpoint,
        to: NodeEndpoint,
        expire_timestamp: u64,
    },
    Pong {
        to: NodeEndpoint,
        echo_hash: H256,
        expire_timestamp: u64,
    },
    FindNode {
        tag_key: Option<String>,
        tag_value: Option<String>,
        expire_timestamp: u64,
    },
    Neighbours {
        neighbors: Vec<NodeEntry>,
        num_chunks: usize,
        chunk_index: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDiscoveryPacket {
    pub sender_id: NodeId,
    pub packet_hash: H256,
    pub packet: DiscoveryPacket,
}

#[derive(RlpEncodable, RlpDecodable)]
struct WireFindNode {
    tag_key: Option<String>,
    tag_value: Option<String>,
    expire_timestamp: u64,
}

#[derive(RlpEncodable, RlpDecodable)]
struct WireNeighboursChunk {
    neighbors: Vec<NodeEntry>,
    num_chunks: usize,
    chunk_index: usize,
}

pub fn chunk_neighbors(mut neighbors: Vec<NodeEntry>) -> Vec<DiscoveryPacket> {
    let max_entries = NEIGHBORS_CHUNK_SIZE * MAX_NEIGHBORS_CHUNKS;
    if neighbors.len() > max_entries {
        neighbors.truncate(max_entries);
    }
    let chunks = neighbors.chunks(NEIGHBORS_CHUNK_SIZE);
    let num_chunks = chunks.len();
    chunks
        .enumerate()
        .map(|(chunk_index, chunk)| DiscoveryPacket::Neighbours {
            neighbors: chunk.to_vec(),
            num_chunks,
            chunk_index,
        })
        .collect()
}

/// Encode and sign a UDP discovery packet, prepending `UDP_PROTOCOL_DISCOVERY`.
///
/// Layout: `[1B proto=1 || 32B keccak(sig||body) || 65B sig(keccak(body)) || 1B packet_id || rlp]`.
pub fn encode_discovery_packet(
    packet: &DiscoveryPacket, secret: &Secret,
) -> Result<(Vec<u8>, H256), Error> {
    let (packet_id, body) = match packet {
        DiscoveryPacket::Ping {
            version,
            from,
            to,
            expire_timestamp,
        } => {
            let mut rlp = RlpStream::new_list(4);
            rlp.append(version);
            from.to_rlp_list(&mut rlp);
            to.to_rlp_list(&mut rlp);
            rlp.append(expire_timestamp);
            (PACKET_PING, rlp.out().to_vec())
        }
        DiscoveryPacket::Pong {
            to,
            echo_hash,
            expire_timestamp,
        } => {
            let mut rlp = RlpStream::new_list(3);
            to.to_rlp_list(&mut rlp);
            rlp.append(echo_hash);
            rlp.append(expire_timestamp);
            (PACKET_PONG, rlp.out().to_vec())
        }
        DiscoveryPacket::FindNode {
            tag_key,
            tag_value,
            expire_timestamp,
        } => {
            let msg = WireFindNode {
                tag_key: tag_key.clone(),
                tag_value: tag_value.clone(),
                expire_timestamp: *expire_timestamp,
            };
            (PACKET_FIND_NODE, msg.rlp_bytes().to_vec())
        }
        DiscoveryPacket::Neighbours {
            neighbors,
            num_chunks,
            chunk_index,
        } => {
            let mut rlp = RlpStream::new_list(3);
            rlp.append_list(neighbors.as_slice());
            rlp.append(num_chunks);
            rlp.append(chunk_index);
            (PACKET_NEIGHBOURS, rlp.out().to_vec())
        }
    };

    let total_len = 1 + 32 + 65 + 1 + body.len();
    if total_len > MAX_DATAGRAM_SIZE {
        return Err(Error::OversizedPacket);
    }

    let mut out = Vec::with_capacity(total_len);
    out.push(UDP_PROTOCOL_DISCOVERY);
    out.resize(1 + 32 + 65, 0);
    out.push(packet_id);
    out.extend_from_slice(&body);

    let hash = keccak(&out[(1 + 32 + 65)..]);
    let signature = match sign(secret, &hash) {
        Ok(s) => s,
        Err(e) => {
            warn!("Error signing UDP packet");
            return Err(Error::from(e));
        }
    };
    out[(1 + 32)..(1 + 32 + 65)].copy_from_slice(&signature[..]);
    let packet_hash = keccak(&out[(1 + 32)..]);
    out[1..=32].copy_from_slice(packet_hash.as_bytes());
    Ok((out, packet_hash))
}

/// Decode and verify a full UDP datagram (including the leading
/// `UDP_PROTOCOL_DISCOVERY` byte).
///
/// Returns `Ok(None)` for unknown packet IDs (matching legacy discovery
/// behavior) and `Err(Error::BadProtocol)` for invalid/corrupted frames.
pub fn decode_discovery_packet(
    datagram: &[u8],
) -> Result<Option<DecodedDiscoveryPacket>, Error> {
    if datagram.len() > MAX_DATAGRAM_SIZE {
        return Err(Error::OversizedPacket);
    }
    if datagram.is_empty() || datagram[0] != UDP_PROTOCOL_DISCOVERY {
        return Err(Error::BadProtocol);
    }

    let packet = &datagram[1..];
    if packet.len() < 32 + 65 + 4 + 1 {
        return Err(Error::BadProtocol);
    }

    let packet_hash = keccak(&packet[32..]);
    if packet_hash.as_bytes() != &packet[0..32] {
        return Err(Error::BadProtocol);
    }

    let signed = &packet[(32 + 65)..];
    let packet_id = signed[0];
    let rlp = Rlp::new(&signed[1..]);
    let decoded = match packet_id {
        PACKET_PING => {
            if rlp.item_count()? != 4 {
                return Err(Error::BadProtocol);
            }
            let version: u32 = rlp.val_at(0)?;
            if version != DISCOVER_PROTOCOL_VERSION {
                debug!("Unsupported discovery protocol version: {}", version);
                return Err(Error::BadProtocol);
            }
            let from = NodeEndpoint::from_rlp(&rlp.at(1)?)?;
            let to = NodeEndpoint::from_rlp(&rlp.at(2)?)?;
            let expire_timestamp: u64 = rlp.val_at(3)?;
            DiscoveryPacket::Ping {
                version,
                from,
                to,
                expire_timestamp,
            }
        }
        PACKET_PONG => {
            if rlp.item_count()? != 3 {
                return Err(Error::BadProtocol);
            }
            let to = NodeEndpoint::from_rlp(&rlp.at(0)?)?;
            let echo_hash: H256 = rlp.val_at(1)?;
            let expire_timestamp: u64 = rlp.val_at(2)?;
            DiscoveryPacket::Pong {
                to,
                echo_hash,
                expire_timestamp,
            }
        }
        PACKET_FIND_NODE => {
            let msg: WireFindNode = rlp.as_val()?;
            DiscoveryPacket::FindNode {
                tag_key: msg.tag_key,
                tag_value: msg.tag_value,
                expire_timestamp: msg.expire_timestamp,
            }
        }
        PACKET_NEIGHBOURS => {
            let msg: WireNeighboursChunk = rlp.as_val()?;
            DiscoveryPacket::Neighbours {
                neighbors: msg.neighbors,
                num_chunks: msg.num_chunks,
                chunk_index: msg.chunk_index,
            }
        }
        _ => {
            debug!("Unknown UDP packet: {}", packet_id);
            return Ok(None);
        }
    };

    // Recover sender identity only after packet ID and RLP payload validation
    // so malformed/unknown packets never pay for secp256k1 recovery.
    let signature = H520::from_slice(&packet[32..(32 + 65)]);
    let sender_id = recover(&signature.into(), &keccak(signed))?;

    Ok(Some(DecodedDiscoveryPacket {
        sender_id,
        packet_hash,
        packet: decoded,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keylib::{Generator, Random};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn ep(port: u16) -> NodeEndpoint {
        NodeEndpoint {
            address: SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                port,
            ),
            udp_port: port,
        }
    }

    #[test]
    fn roundtrip_all_discovery_packets() {
        let keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();

        let packets = vec![
            DiscoveryPacket::Ping {
                version: DISCOVER_PROTOCOL_VERSION,
                from: ep(32323),
                to: ep(32324),
                expire_timestamp: 9_999_999,
            },
            DiscoveryPacket::Pong {
                to: ep(32324),
                echo_hash: H256::from_low_u64_be(0xdead_beef),
                expire_timestamp: 9_999_999,
            },
            DiscoveryPacket::FindNode {
                tag_key: None,
                tag_value: None,
                expire_timestamp: 9_999_999,
            },
            DiscoveryPacket::FindNode {
                tag_key: Some("node_type".into()),
                tag_value: Some("archive".into()),
                expire_timestamp: 9_999_999,
            },
            DiscoveryPacket::Neighbours {
                neighbors: vec![NodeEntry {
                    id: *peer_keys.public(),
                    endpoint: ep(32325),
                }],
                num_chunks: 1,
                chunk_index: 0,
            },
        ];

        for pkt in packets {
            let (raw, hash) = encode_discovery_packet(&pkt, keys.secret()).unwrap();
            assert_eq!(raw[0], UDP_PROTOCOL_DISCOVERY);
            assert_eq!(&raw[1..=32], hash.as_bytes());
            let decoded = decode_discovery_packet(&raw).unwrap().unwrap();
            assert_eq!(decoded.sender_id, *keys.public());
            assert_eq!(decoded.packet_hash, hash);
            assert_eq!(decoded.packet, pkt);
        }
    }

    #[test]
    fn chunk_neighbors_splits_large_lists() {
        let count = NEIGHBORS_CHUNK_SIZE * 2 + 1;
        let nodes: Vec<NodeEntry> = (0..count)
            .map(|i| NodeEntry {
                id: NodeId::from_low_u64_be(i as u64 + 1),
                endpoint: ep(30000 + i as u16),
            })
            .collect();
        let chunks = chunk_neighbors(nodes);
        assert_eq!(chunks.len(), 3);
        for (idx, chunk) in chunks.iter().enumerate() {
            match chunk {
                DiscoveryPacket::Neighbours {
                    num_chunks,
                    chunk_index,
                    neighbors,
                } => {
                    assert_eq!(*num_chunks, 3);
                    assert_eq!(*chunk_index, idx);
                    assert!(!neighbors.is_empty());
                }
                _ => panic!("expected Neighbours"),
            }
        }
    }

    #[test]
    fn reject_corrupted_and_truncated_datagrams() {
        let keys = Random.generate().unwrap();
        let pkt = DiscoveryPacket::FindNode {
            tag_key: None,
            tag_value: None,
            expire_timestamp: 123,
        };
        let (mut raw, _) = encode_discovery_packet(&pkt, keys.secret()).unwrap();

        // Wrong protocol prefix.
        let mut wrong_proto = raw.clone();
        wrong_proto[0] = 2;
        assert!(matches!(
            decode_discovery_packet(&wrong_proto),
            Err(Error::BadProtocol)
        ));

        // Corrupted payload hash.
        raw[10] ^= 0xff;
        assert!(matches!(
            decode_discovery_packet(&raw),
            Err(Error::BadProtocol)
        ));

        // Truncated datagram.
        assert!(matches!(
            decode_discovery_packet(&[UDP_PROTOCOL_DISCOVERY; 10]),
            Err(Error::BadProtocol)
        ));
    }

    #[test]
    fn full_ipv6_neighbors_chunk_fits_max_datagram() {
        use std::net::Ipv6Addr;

        let keys = Random.generate().unwrap();
        let addr: SocketAddr =
            SocketAddr::new(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()), 32323);
        let neighbors: Vec<NodeEntry> = (0..NEIGHBORS_CHUNK_SIZE)
            .map(|i| NodeEntry {
                id: NodeId::from_low_u64_be(i as u64 + 1),
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: 32324,
                },
            })
            .collect();
        let pkt = DiscoveryPacket::Neighbours {
            neighbors,
            num_chunks: 1,
            chunk_index: 0,
        };
        let (raw, _) = encode_discovery_packet(&pkt, keys.secret()).unwrap();
        assert!(
            raw.len() <= MAX_DATAGRAM_SIZE,
            "encoded IPv6 chunk len {} exceeds MAX_DATAGRAM_SIZE {}",
            raw.len(),
            MAX_DATAGRAM_SIZE
        );
        let decoded = decode_discovery_packet(&raw).unwrap().unwrap();
        assert_eq!(decoded.packet, pkt);
    }

    #[test]
    fn chunk_neighbors_caps_to_max_chunks() {
        let count = NEIGHBORS_CHUNK_SIZE * MAX_NEIGHBORS_CHUNKS + 5;
        let nodes: Vec<NodeEntry> = (0..count)
            .map(|i| NodeEntry {
                id: NodeId::from_low_u64_be(i as u64 + 1),
                endpoint: ep(30000 + (i % 1000) as u16),
            })
            .collect();
        let chunks = chunk_neighbors(nodes);
        assert_eq!(chunks.len(), MAX_NEIGHBORS_CHUNKS);
        for (idx, chunk) in chunks.iter().enumerate() {
            match chunk {
                DiscoveryPacket::Neighbours {
                    num_chunks,
                    chunk_index,
                    ..
                } => {
                    assert_eq!(*num_chunks, MAX_NEIGHBORS_CHUNKS);
                    assert_eq!(*chunk_index, idx);
                }
                _ => panic!("expected Neighbours"),
            }
        }
    }

    #[test]
    fn rejects_ping_and_pong_with_extra_rlp_items() {
        let keys = Random.generate().unwrap();
        let sign_raw = |packet_id: u8, payload: Vec<u8>| {
            let mut signed = Vec::with_capacity(1 + payload.len());
            signed.push(packet_id);
            signed.extend_from_slice(&payload);
            let sig = sign(keys.secret(), &keccak(&signed)).unwrap();
            let mut body = Vec::with_capacity(65 + signed.len());
            body.extend_from_slice(&sig[..]);
            body.extend_from_slice(&signed);
            let hash = keccak(&body);
            let mut out = Vec::with_capacity(1 + 32 + body.len());
            out.push(UDP_PROTOCOL_DISCOVERY);
            out.extend_from_slice(hash.as_bytes());
            out.extend_from_slice(&body);
            out
        };

        let mut ping_rlp = RlpStream::new_list(5);
        ping_rlp.append(&DISCOVER_PROTOCOL_VERSION);
        ep(32323).to_rlp_list(&mut ping_rlp);
        ep(32324).to_rlp_list(&mut ping_rlp);
        ping_rlp.append(&9_999_999u64);
        ping_rlp.append(&1u64);
        assert!(matches!(
            decode_discovery_packet(&sign_raw(PACKET_PING, ping_rlp.out().to_vec())),
            Err(Error::BadProtocol)
        ));

        let mut pong_rlp = RlpStream::new_list(4);
        ep(32324).to_rlp_list(&mut pong_rlp);
        pong_rlp.append(&H256::zero());
        pong_rlp.append(&9_999_999u64);
        pong_rlp.append(&1u64);
        assert!(matches!(
            decode_discovery_packet(&sign_raw(PACKET_PONG, pong_rlp.out().to_vec())),
            Err(Error::BadProtocol)
        ));
    }

    #[test]
    fn rejects_ping_with_unsupported_version() {
        let keys = Random.generate().unwrap();
        for bad_version in [0u32, DISCOVER_PROTOCOL_VERSION + 1] {
            let ping = DiscoveryPacket::Ping {
                version: bad_version,
                from: ep(32323),
                to: ep(32324),
                expire_timestamp: 9_999_999,
            };
            let (raw, _) = encode_discovery_packet(&ping, keys.secret()).unwrap();
            assert!(matches!(
                decode_discovery_packet(&raw),
                Err(Error::BadProtocol)
            ));
        }
    }

    #[test]
    fn encode_discovery_packet_rejects_oversized_datagrams() {
        let keys = Random.generate().unwrap();
        let oversized_find_node = DiscoveryPacket::FindNode {
            tag_key: Some("k".repeat(MAX_DATAGRAM_SIZE)),
            tag_value: Some("v".to_string()),
            expire_timestamp: 9_999_999,
        };
        assert!(matches!(
            encode_discovery_packet(&oversized_find_node, keys.secret()),
            Err(Error::OversizedPacket)
        ));

        let neighbors: Vec<NodeEntry> = (0..(NEIGHBORS_CHUNK_SIZE * 2))
            .map(|i| NodeEntry {
                id: NodeId::from_low_u64_be(i as u64 + 1),
                endpoint: ep(32323),
            })
            .collect();
        let unchunked_neighbors = DiscoveryPacket::Neighbours {
            neighbors,
            num_chunks: 1,
            chunk_index: 0,
        };
        assert!(matches!(
            encode_discovery_packet(&unchunked_neighbors, keys.secret()),
            Err(Error::OversizedPacket)
        ));
    }

    #[test]
    fn decode_discovery_packet_rejects_oversized_datagrams_before_hashing() {
        let keys = Random.generate().unwrap();
        let ping = DiscoveryPacket::Ping {
            version: DISCOVER_PROTOCOL_VERSION,
            from: ep(32323),
            to: ep(32324),
            expire_timestamp: 9_999_999,
        };
        let (mut raw, _) = encode_discovery_packet(&ping, keys.secret()).unwrap();
        raw.resize(MAX_DATAGRAM_SIZE + 1, 0u8);
        assert!(matches!(
            decode_discovery_packet(&raw),
            Err(Error::OversizedPacket)
        ));
    }
}
