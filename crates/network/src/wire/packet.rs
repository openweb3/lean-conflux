// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{DisconnectReason, Error, ProtocolId, PROTOCOL_ID_SIZE};
use bytes::Bytes;
use cfx_util_macros::bail;
use log::debug;
use std::fmt;

/// Packet id for Hello packet.
pub const PACKET_HELLO: u8 = 0x80;
/// Packet id for Disconnect packet.
pub const PACKET_DISCONNECT: u8 = 0x01;
/// Packet id for subprotocol user packet.
pub const PACKET_USER: u8 = 0x10;
/// Default packet header version.
pub const PACKET_HEADER_VERSION: u8 = 0;
/// Header version where extensions are introduced.
pub const HEADER_VERSION_WITH_EXTENSION: u8 = 0;
/// Maximum number of chained trailer extensions permitted per packet.
pub const MAX_PACKET_EXTENSIONS: usize = 16;
/// Maximum encoded payload length allowed for a `PACKET_DISCONNECT` body
/// (1-byte reason code + up to 1023 UTF-8 bytes for `DisconnectReason::Custom`).
pub const MAX_DISCONNECT_PAYLOAD_LEN: usize = 1024;
/// Maximum UTF-8 byte length allowed for `DisconnectReason::Custom`.
pub const MAX_DISCONNECT_CUSTOM_MSG_LEN: usize = MAX_DISCONNECT_PAYLOAD_LEN - 1;

/// Wire-compatible Conflux session packet using trailer-based framing:
/// `[data || extensions || protocol_3B? || header_byte || packet_id]`.
#[derive(Eq, PartialEq)]
pub struct SessionPacket {
    pub id: u8,
    pub protocol: Option<ProtocolId>,
    pub data: Bytes,
    pub header_version: u8,
}

impl SessionPacket {
    pub fn assemble(
        id: u8, header_version: u8, protocol: Option<ProtocolId>,
        mut data: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        if header_version > HEADER_VERSION_WITH_EXTENSION {
            debug!("unsupported header_version {}", header_version);
            return Err(Error::BadProtocol);
        }
        if (id == PACKET_USER) != protocol.is_some() {
            return Err(Error::BadProtocol);
        }
        let mut protocol_flag = 0;
        if let Some(protocol) = protocol {
            data.extend_from_slice(&protocol);
            protocol_flag = 1;
        }

        let header_byte = (header_version << 1) + protocol_flag;
        data.push(header_byte);
        data.push(id);

        Ok(data)
    }

    pub fn parse(mut data: Bytes) -> Result<Self, Error> {
        if data.is_empty() {
            debug!("failed to parse session packet, packet id missed");
            return Err(Error::BadProtocol);
        }

        let packet_id = data.split_off(data.len() - 1)[0];

        if data.is_empty() {
            debug!("failed to parse session packet, protocol flag missed");
            return Err(Error::BadProtocol);
        }

        let header_byte = data.split_off(data.len() - 1)[0];
        if header_byte & 0xe0 != 0 {
            debug!("unsupported reserved header bits: 0x{:02x}", header_byte);
            return Err(Error::BadProtocol);
        }
        let protocol_flag = header_byte & 1;
        let header_version = (header_byte & 0x0f) >> 1;
        if header_version > HEADER_VERSION_WITH_EXTENSION {
            debug!("unsupported header_version {}", header_version);
            return Err(Error::BadProtocol);
        }
        let has_extension = header_byte & 0x10 != 0;

        if protocol_flag == 0 {
            if packet_id == PACKET_USER {
                debug!("failed to parse session packet, no protocol for user packet");
                return Err(Error::BadProtocol);
            }

            return Ok(SessionPacket {
                id: packet_id,
                header_version,
                protocol: None,
                data: Self::strip_extensions(data, has_extension)?,
            });
        }

        if packet_id != PACKET_USER {
            debug!("failed to parse session packet, invalid packet id");
            return Err(Error::BadProtocol);
        }

        if data.len() < PROTOCOL_ID_SIZE {
            debug!("failed to parse session packet, protocol missed");
            return Err(Error::BadProtocol);
        }

        let protocol_bytes = data.split_off(data.len() - PROTOCOL_ID_SIZE);
        let mut protocol = ProtocolId::default();
        protocol.copy_from_slice(&protocol_bytes);

        Ok(SessionPacket {
            id: packet_id,
            protocol: Some(protocol),
            header_version,
            data: Self::strip_extensions(data, has_extension)?,
        })
    }

    /// Validate and strip trailer extensions without retaining their contents.
    pub fn strip_extensions(
        mut data: Bytes, mut has_extension: bool,
    ) -> Result<Bytes, Error> {
        let mut count = 0usize;
        while has_extension {
            if count >= MAX_PACKET_EXTENSIONS {
                debug!(
                    "failed to parse session packet, too many extensions (max {})",
                    MAX_PACKET_EXTENSIONS
                );
                bail!(Error::BadProtocol);
            }
            let Some((&extension_byte, rest)) = data.split_last() else {
                debug!(
                    "failed to parse session packet, extension data exhausted"
                );
                bail!(Error::BadProtocol);
            };
            let extension_len = (extension_byte >> 1) as usize;
            has_extension = (extension_byte & 1) != 0;
            let Some(len) = rest.len().checked_sub(extension_len) else {
                debug!("failed to parse session packet, not enough bytes for extension.");
                bail!(Error::BadProtocol);
            };
            data.truncate(len);
            count += 1;
        }

        Ok(data)
    }

    pub fn encode_disconnect(
        reason: &DisconnectReason, header_version: u8,
    ) -> Vec<u8> {
        let bounded = match reason {
            DisconnectReason::Custom(msg)
                if msg.len() > MAX_DISCONNECT_CUSTOM_MSG_LEN =>
            {
                let mut end = MAX_DISCONNECT_CUSTOM_MSG_LEN;
                while !msg.is_char_boundary(end) {
                    end -= 1;
                }
                std::borrow::Cow::Owned(DisconnectReason::Custom(
                    msg[..end].to_owned(),
                ))
            }
            _ => std::borrow::Cow::Borrowed(reason),
        };
        let payload = rlp::encode(&*bounded).to_vec();
        let version = header_version.min(HEADER_VERSION_WITH_EXTENSION);
        Self::assemble(PACKET_DISCONNECT, version, None, payload)
            .expect("validated header version")
    }

    pub fn decode_disconnect(data: &[u8]) -> Result<DisconnectReason, Error> {
        if data.len() > MAX_DISCONNECT_PAYLOAD_LEN {
            bail!(Error::BadProtocol);
        }
        let rlp = rlp::Rlp::new(data);
        Ok(rlp.as_val()?)
    }
}

impl fmt::Debug for SessionPacket {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "SessionPacket {{ id: {}, protocol: {:?}, data_len: {} }}",
            self.id,
            self.protocol,
            self.data.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assemble_and_parse_roundtrip() {
        let hello =
            SessionPacket::assemble(PACKET_HELLO, PACKET_HEADER_VERSION, None, vec![1, 3])
                .unwrap();
        assert_eq!(hello, vec![1, 3, 0, PACKET_HELLO]);
        let parsed = SessionPacket::parse(Bytes::from(hello)).unwrap();
        assert_eq!(parsed.id, PACKET_HELLO);
        assert_eq!(parsed.protocol, None);
        assert_eq!(parsed.header_version, 0);
        assert_eq!(parsed.data, Bytes::from_static(&[1, 3]));

        let user = SessionPacket::assemble(
            PACKET_USER,
            PACKET_HEADER_VERSION,
            Some(*b"cfx"),
            vec![2, 4, 6],
        )
        .unwrap();
        assert_eq!(user, vec![2, 4, 6, b'c', b'f', b'x', 1, PACKET_USER]);
        let parsed = SessionPacket::parse(Bytes::from(user)).unwrap();
        assert_eq!(parsed.id, PACKET_USER);
        assert_eq!(parsed.protocol, Some(*b"cfx"));
        assert_eq!(parsed.data, Bytes::from_static(&[2, 4, 6]));

        let reason = DisconnectReason::Custom("bye".into());
        let disc = SessionPacket::encode_disconnect(&reason, PACKET_HEADER_VERSION);
        let parsed = SessionPacket::parse(Bytes::from(disc)).unwrap();
        assert_eq!(parsed.id, PACKET_DISCONNECT);
        assert_eq!(SessionPacket::decode_disconnect(&parsed.data).unwrap(), reason);
    }

    #[test]
    fn parse_with_extensions() {
        // 1 extension of length 2 (has_next = 0) -> meta byte = (2 << 1) | 0 = 4
        let one_ext = vec![1, 2, 0xaa, 0xbb, 4, 0x10, PACKET_HELLO];
        let parsed = SessionPacket::parse(Bytes::from(one_ext)).unwrap();
        assert_eq!(parsed.data, Bytes::from_static(&[1, 2]));

        // 2 extensions:
        // ext1: [0x11] -> meta = (1 << 1) | 0 = 2
        // ext2: [0x22, 0x33] -> meta = (2 << 1) | 1 = 5
        let two_ext = vec![9, 0x11, 2, 0x22, 0x33, 5, b'h', b's', b'b', 0x11, PACKET_USER];
        let parsed = SessionPacket::parse(Bytes::from(two_ext)).unwrap();
        assert_eq!(parsed.protocol, Some(*b"hsb"));
        assert_eq!(parsed.data, Bytes::from_static(&[9]));

        // Truncated extension data must fail.
        let truncated = vec![0xaa, (2 << 1), 0x10, PACKET_HELLO];
        assert!(matches!(
            SessionPacket::parse(Bytes::from(truncated)),
            Err(Error::BadProtocol)
        ));

        // Exhausted extension header must fail.
        let exhausted = vec![0x10, PACKET_HELLO];
        assert!(matches!(
            SessionPacket::parse(Bytes::from(exhausted)),
            Err(Error::BadProtocol)
        ));
    }

    #[test]
    fn reject_invalid_headers_and_flags() {
        assert!(matches!(
            SessionPacket::parse(Bytes::new()),
            Err(Error::BadProtocol)
        ));
        assert!(matches!(
            SessionPacket::parse(Bytes::from_static(&[PACKET_HELLO])),
            Err(Error::BadProtocol)
        ));
        // header_version = 1 (> 0)
        assert!(matches!(
            SessionPacket::parse(Bytes::from_static(&[0x02, PACKET_HELLO])),
            Err(Error::BadProtocol)
        ));
        // USER without protocol flag
        assert!(matches!(
            SessionPacket::parse(Bytes::from_static(&[0x00, PACKET_USER])),
            Err(Error::BadProtocol)
        ));
        // Non-USER with protocol flag
        assert!(matches!(
            SessionPacket::parse(Bytes::from_static(&[b'c', b'f', b'x', 0x01, PACKET_HELLO])),
            Err(Error::BadProtocol)
        ));
        // USER with short protocol id
        assert!(matches!(
            SessionPacket::parse(Bytes::from_static(&[b'c', b'f', 0x01, PACKET_USER])),
            Err(Error::BadProtocol)
        ));
    }

    #[test]
    fn enforce_max_packet_extensions() {
        let build_with_extensions = |count: usize| {
            let mut raw = vec![0xAAu8, 0xBBu8];
            for i in 0..count {
                // 0-byte extension payload; low bit indicates whether another follows.
                raw.push(if i == 0 { 0x00 } else { 0x01 });
            }
            raw.push(0x10); // header_version = 0, has_extension = true
            raw.push(PACKET_HELLO);
            raw
        };

        let ok = SessionPacket::parse(Bytes::from(build_with_extensions(
            MAX_PACKET_EXTENSIONS,
        )))
        .unwrap();
        assert_eq!(&ok.data[..], &[0xAAu8, 0xBBu8]);

        let err = SessionPacket::parse(Bytes::from(build_with_extensions(
            MAX_PACKET_EXTENSIONS + 1,
        )))
        .unwrap_err();
        assert!(matches!(err, Error::BadProtocol));
    }

    #[test]
    fn rejects_reserved_header_bits() {
        for bit in [0x20u8, 0x40, 0x80, 0xe0] {
            assert!(
                matches!(
                    SessionPacket::parse(Bytes::from(vec![bit, PACKET_HELLO])),
                    Err(Error::BadProtocol)
                ),
                "expected reserved bit 0x{:02x} to be rejected",
                bit
            );
        }
    }

    #[test]
    fn rejects_oversized_disconnect_payload() {
        let oversized = vec![0x41u8; 2048];
        assert!(matches!(
            SessionPacket::decode_disconnect(&oversized),
            Err(Error::BadProtocol)
        ));
    }

    #[test]
    fn encode_disconnect_truncates_utf8_custom_message_within_limit() {
        let long_msg = "你".repeat(400); // 1200 UTF-8 bytes
        assert!(long_msg.len() > MAX_DISCONNECT_CUSTOM_MSG_LEN);
        let disc = SessionPacket::encode_disconnect(
            &DisconnectReason::Custom(long_msg.clone()),
            PACKET_HEADER_VERSION,
        );
        let parsed = SessionPacket::parse(Bytes::from(disc)).unwrap();
        assert_eq!(parsed.id, PACKET_DISCONNECT);
        assert!(parsed.data.len() <= MAX_DISCONNECT_PAYLOAD_LEN);
        let decoded = SessionPacket::decode_disconnect(&parsed.data).unwrap();
        match decoded {
            DisconnectReason::Custom(msg) => {
                assert!(msg.len() <= MAX_DISCONNECT_CUSTOM_MSG_LEN);
                assert_eq!(msg.len() % 3, 0);
                assert!(long_msg.starts_with(&msg));
            }
            other => panic!("unexpected disconnect reason: {:?}", other),
        }

        // Exact ASCII boundary: 1-byte code + 1023-byte message = 1024 bytes
        // because DisconnectReason::rlp_append uses append_raw (no prefix).
        let ascii_long = "a".repeat(1200);
        let disc = SessionPacket::encode_disconnect(
            &DisconnectReason::Custom(ascii_long),
            PACKET_HEADER_VERSION,
        );
        let parsed = SessionPacket::parse(Bytes::from(disc)).unwrap();
        assert_eq!(parsed.data.len(), MAX_DISCONNECT_PAYLOAD_LEN);
        match SessionPacket::decode_disconnect(&parsed.data).unwrap() {
            DisconnectReason::Custom(msg) => {
                assert_eq!(msg.len(), MAX_DISCONNECT_CUSTOM_MSG_LEN);
            }
            other => panic!("unexpected disconnect reason: {:?}", other),
        }
    }

    #[test]
    fn assemble_rejects_unsupported_header_version() {
        for version in [1u8, 127, 128, 200, u8::MAX] {
            assert!(matches!(
                SessionPacket::assemble(PACKET_HELLO, version, None, vec![]),
                Err(Error::BadProtocol)
            ));
        }
        // encode_disconnect clamps unsupported header versions rather than panicking.
        let disc = SessionPacket::encode_disconnect(
            &DisconnectReason::DisconnectRequested,
            200,
        );
        let parsed = SessionPacket::parse(Bytes::from(disc)).unwrap();
        assert_eq!(parsed.header_version, HEADER_VERSION_WITH_EXTENSION);
    }

    #[test]
    fn assemble_rejects_mismatched_packet_id_and_protocol() {
        assert!(matches!(
            SessionPacket::assemble(PACKET_USER, 0, None, vec![1, 2, 3]),
            Err(Error::BadProtocol)
        ));
        assert!(matches!(
            SessionPacket::assemble(
                PACKET_HELLO,
                0,
                Some(*b"cfx"),
                vec![1, 2, 3],
            ),
            Err(Error::BadProtocol)
        ));
    }
}
