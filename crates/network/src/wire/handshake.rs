// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    keylib::{crypto::ecies, Secret},
    node_table::NodeId,
    wire::frame::{read_frame, write_frame, ConfluxFrameCodec},
    Error,
};
use bytes::BytesMut;
use cfx_types::{Public, H256};
use log::{debug, trace};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub(crate) fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

pub const AUTH_PACKET_SIZE: usize = 209;
pub const ACK_OF_AUTH_PACKET_SIZE: usize = 177;
pub const ACK_OF_ACK_PACKET_SIZE: usize = 145;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    Outbound { remote_id: NodeId },
    Inbound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeStep {
    SendAndContinue(Vec<u8>),
    SendAndComplete { frame: Vec<u8>, remote_id: NodeId },
    Complete { remote_id: NodeId },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeState {
    ReadingAuth,
    #[cfg(test)]
    ReadingBypassAck,
    ReadingAckOfAuth,
    ReadingAckOfAck,
    Done,
}

/// Sans-IO state machine for Conflux's 3-way ECIES authentication handshake.
///
/// Uses `cfx_crypto::crypto::ecies` (raw X-coordinate ECDH), which is required
/// for wire compatibility with live Conflux nodes. After completion, the TCP
/// stream remains plaintext.
pub struct HandshakeMachine {
    state: HandshakeState,
    remote_id: NodeId,
    nonce: H256,
    local_public: Public,
    local_secret: Secret,
    bypass_crypto: bool,
}

impl HandshakeMachine {
    /// Construct a handshake state machine that always enforces full 3-way
    /// ECIES authentication.
    pub fn try_new(
        role: HandshakeRole, local_public: Public, local_secret: Secret,
    ) -> Result<(Self, Option<Vec<u8>>), Error> {
        let nonce = H256::random();
        match role {
            HandshakeRole::Outbound { remote_id } => {
                let auth = Self::build_auth(&remote_id, &local_public, &nonce)?;
                let machine = Self {
                    state: HandshakeState::ReadingAckOfAuth,
                    remote_id,
                    nonce,
                    local_public,
                    local_secret,
                    bypass_crypto: false,
                };
                Ok((machine, Some(auth)))
            }
            HandshakeRole::Inbound => Ok((
                Self {
                    state: HandshakeState::ReadingAuth,
                    remote_id: NodeId::default(),
                    nonce,
                    local_public,
                    local_secret,
                    bypass_crypto: false,
                },
                None,
            )),
        }
    }

    /// Construct an inbound handshake state machine that only allows raw
    /// public-key bypass when `test_mode` is enabled and both the accepted
    /// socket's local address (`TcpStream::local_addr()`) and peer address are
    /// strictly loopback.
    pub(crate) fn try_new_inbound_with_test_mode(
        local_public: Public, local_secret: Secret, test_mode: bool,
        local_addr: SocketAddr, peer_addr: SocketAddr,
    ) -> Result<(Self, Option<Vec<u8>>), Error> {
        let bypass_crypto = test_mode
            && is_loopback_ip(local_addr.ip())
            && is_loopback_ip(peer_addr.ip());
        if !bypass_crypto && test_mode {
            debug!(
                "Disabling test_mode crypto bypass for non-loopback peer/local (local={}, peer={})",
                local_addr, peer_addr
            );
        }
        Ok((
            Self {
                state: HandshakeState::ReadingAuth,
                remote_id: NodeId::default(),
                nonce: H256::random(),
                local_public,
                local_secret,
                bypass_crypto,
            },
            None,
        ))
    }

    #[cfg(test)]
    fn try_new_outbound_bypass_for_test(
        remote_id: NodeId, local_public: Public, local_secret: Secret,
    ) -> (Self, Option<Vec<u8>>) {
        let machine = Self {
            state: HandshakeState::ReadingBypassAck,
            remote_id,
            nonce: H256::random(),
            local_public,
            local_secret,
            bypass_crypto: true,
        };
        (machine, Some(local_public.as_bytes().to_vec()))
    }

    pub fn on_frame(&mut self, data: &[u8]) -> Result<HandshakeStep, Error> {
        match self.state {
            HandshakeState::ReadingAuth => {
                if data.len() == Public::len_bytes() && self.bypass_crypto {
                    self.remote_id.assign_from_slice(data);
                    self.state = HandshakeState::Done;
                    return Ok(HandshakeStep::SendAndComplete {
                        frame: self.local_public.as_bytes().to_vec(),
                        remote_id: self.remote_id,
                    });
                }
                if data.len() != AUTH_PACKET_SIZE {
                    debug!(
                        "failed to read auth, wrong packet size {}, expected = {}",
                        data.len(),
                        AUTH_PACKET_SIZE
                    );
                    return Err(Error::BadProtocol);
                }
                let auth = ecies::decrypt(&self.local_secret, &[], data)?;
                if auth.len() != NodeId::len_bytes() + H256::len_bytes() {
                    return Err(Error::BadProtocol);
                }
                let (remote_public, remote_nonce) =
                    auth.split_at(NodeId::len_bytes());
                self.remote_id.assign_from_slice(remote_public);

                let mut ack =
                    Vec::with_capacity(remote_nonce.len() + H256::len_bytes());
                ack.extend_from_slice(remote_nonce);
                ack.extend_from_slice(self.nonce.as_bytes());
                let encrypted = ecies::encrypt(&self.remote_id, &[], &ack)?;
                self.state = HandshakeState::ReadingAckOfAck;
                trace!("built ACK_OF_AUTH for {:?}", self.remote_id);
                Ok(HandshakeStep::SendAndContinue(encrypted))
            }
            #[cfg(test)]
            HandshakeState::ReadingBypassAck => {
                if data.len() != Public::len_bytes()
                    || data != self.remote_id.as_bytes()
                {
                    debug!("failed to read bypass ack, remote id mismatch");
                    return Err(Error::BadProtocol);
                }
                self.state = HandshakeState::Done;
                Ok(HandshakeStep::Complete {
                    remote_id: self.remote_id,
                })
            }
            HandshakeState::ReadingAckOfAuth => {
                if data.len() != ACK_OF_AUTH_PACKET_SIZE {
                    debug!(
                        "failed to read ack of auth, wrong packet size {}, expected = {}",
                        data.len(),
                        ACK_OF_AUTH_PACKET_SIZE
                    );
                    return Err(Error::BadProtocol);
                }
                let ack = ecies::decrypt(&self.local_secret, &[], data)?;
                if ack.len() != H256::len_bytes() * 2 {
                    return Err(Error::BadProtocol);
                }
                let (self_nonce, remote_nonce) = ack.split_at(H256::len_bytes());
                if self_nonce != self.nonce.as_bytes() {
                    debug!("failed to read ack of auth, nonce mismatch");
                    return Err(Error::BadProtocol);
                }
                let encrypted =
                    ecies::encrypt(&self.remote_id, &[], remote_nonce)?;
                self.state = HandshakeState::Done;
                Ok(HandshakeStep::SendAndComplete {
                    frame: encrypted,
                    remote_id: self.remote_id,
                })
            }
            HandshakeState::ReadingAckOfAck => {
                if data.len() != ACK_OF_ACK_PACKET_SIZE {
                    debug!(
                        "failed to read ack of ack, wrong packet size {}, expected = {}",
                        data.len(),
                        ACK_OF_ACK_PACKET_SIZE
                    );
                    return Err(Error::BadProtocol);
                }
                let nonce = ecies::decrypt(&self.local_secret, &[], data)?;
                if nonce.len() != H256::len_bytes()
                    || nonce.as_slice() != self.nonce.as_bytes()
                {
                    debug!("failed to read ack of ack, nonce mismatch");
                    return Err(Error::BadProtocol);
                }
                self.state = HandshakeState::Done;
                Ok(HandshakeStep::Complete {
                    remote_id: self.remote_id,
                })
            }
            HandshakeState::Done => Err(Error::BadProtocol),
        }
    }

    fn build_auth(
        remote_id: &NodeId, local_public: &Public, nonce: &H256,
    ) -> Result<Vec<u8>, Error> {
        let mut data =
            Vec::with_capacity(Public::len_bytes() + H256::len_bytes());
        data.extend_from_slice(local_public.as_bytes());
        data.extend_from_slice(nonce.as_bytes());
        Ok(ecies::encrypt(remote_id, &[], &data)?)
    }
}

/// Execute the full 3-way ECIES handshake over an async framed stream.
pub async fn run_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, read_buf: &mut BytesMut, codec: &ConfluxFrameCodec,
    role: HandshakeRole, local_public: NodeId, local_secret: &Secret,
) -> Result<NodeId, Error> {
    let (machine, initial_frame) =
        HandshakeMachine::try_new(role, local_public, local_secret.clone())?;
    run_handshake_machine(stream, read_buf, codec, machine, initial_frame).await
}

/// Execute an inbound handshake, allowing raw public-key bypass only when
/// `test_mode` is enabled and both the accepted socket's `local_addr` and
/// `peer_addr` are loopback addresses.
pub(crate) async fn run_handshake_inbound_with_test_mode<
    S: AsyncRead + AsyncWrite + Unpin,
>(
    stream: &mut S, read_buf: &mut BytesMut, codec: &ConfluxFrameCodec,
    local_public: NodeId, local_secret: &Secret, test_mode: bool,
    local_addr: SocketAddr, peer_addr: SocketAddr,
) -> Result<NodeId, Error> {
    let (machine, initial_frame) =
        HandshakeMachine::try_new_inbound_with_test_mode(
            local_public,
            local_secret.clone(),
            test_mode,
            local_addr,
            peer_addr,
        )?;
    run_handshake_machine(stream, read_buf, codec, machine, initial_frame).await
}

async fn run_handshake_machine<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, read_buf: &mut BytesMut, codec: &ConfluxFrameCodec,
    mut machine: HandshakeMachine, initial_frame: Option<Vec<u8>>,
) -> Result<NodeId, Error> {
    if let Some(frame) = initial_frame {
        write_frame(stream, codec, frame).await?;
        stream.flush().await.map_err(Error::Io)?;
    }

    loop {
        let Some(frame) = read_frame(stream, read_buf, codec).await? else {
            return Err(Error::Auth);
        };
        match machine.on_frame(&frame)? {
            HandshakeStep::SendAndContinue(reply) => {
                write_frame(stream, codec, reply).await?;
                stream.flush().await.map_err(Error::Io)?;
            }
            HandshakeStep::SendAndComplete { frame, remote_id } => {
                write_frame(stream, codec, frame).await?;
                stream.flush().await.map_err(Error::Io)?;
                return Ok(remote_id);
            }
            HandshakeStep::Complete { remote_id } => {
                return Ok(remote_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keylib::{Generator, Random};

    async fn run_outbound_bypass_for_test<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S, read_buf: &mut BytesMut, codec: &ConfluxFrameCodec,
        remote_id: NodeId, local_public: NodeId, local_secret: &Secret,
    ) -> Result<NodeId, Error> {
        let (machine, initial_frame) =
            HandshakeMachine::try_new_outbound_bypass_for_test(
                remote_id,
                local_public,
                local_secret.clone(),
            );
        run_handshake_machine(stream, read_buf, codec, machine, initial_frame)
            .await
    }

    #[tokio::test]
    async fn full_three_way_ecies_handshake() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();
        let codec = ConfluxFrameCodec::default();
        let (mut a, mut b) = tokio::io::duplex(2048);

        let a_pub = *a_keys.public();
        let a_sec = a_keys.secret().clone();
        let b_pub = *b_keys.public();
        let b_sec = b_keys.secret().clone();

        let outbound = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            run_handshake(
                &mut a,
                &mut buf,
                &codec,
                HandshakeRole::Outbound { remote_id: b_pub },
                a_pub,
                &a_sec,
            )
            .await
        });

        let mut b_buf = BytesMut::new();
        let remote_a = run_handshake(
            &mut b,
            &mut b_buf,
            &codec,
            HandshakeRole::Inbound,
            b_pub,
            &b_sec,
        )
        .await
        .unwrap();

        let remote_b = outbound.await.unwrap().unwrap();
        assert_eq!(remote_a, a_pub);
        assert_eq!(remote_b, b_pub);
    }

    #[test]
    fn reject_wrong_packet_sizes_and_tampered_nonce() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();

        let (mut out_m, init) = HandshakeMachine::try_new(
            HandshakeRole::Outbound {
                remote_id: *b_keys.public(),
            },
            *a_keys.public(),
            a_keys.secret().clone(),
        )
        .unwrap();
        let (mut in_m, _) = HandshakeMachine::try_new(
            HandshakeRole::Inbound,
            *b_keys.public(),
            b_keys.secret().clone(),
        )
        .unwrap();

        // Wrong AUTH size rejected.
        assert!(matches!(in_m.on_frame(&[0u8; 10]), Err(Error::BadProtocol)));

        let auth = init.unwrap();
        assert_eq!(auth.len(), AUTH_PACKET_SIZE);

        // Tampered ACK_OF_AUTH nonce rejected.
        let mut fake_ack = vec![0u8; 64];
        fake_ack[0] = 0x55;
        let fake_ack_enc = ecies::encrypt(a_keys.public(), &[], &fake_ack).unwrap();
        assert_eq!(fake_ack_enc.len(), ACK_OF_AUTH_PACKET_SIZE);
        assert!(matches!(
            out_m.on_frame(&fake_ack_enc),
            Err(Error::BadProtocol)
        ));

        // Wrong ACK_OF_ACK size rejected after valid AUTH.
        let step = in_m.on_frame(&auth).unwrap();
        assert!(matches!(step, HandshakeStep::SendAndContinue(f) if f.len() == ACK_OF_AUTH_PACKET_SIZE));
        assert!(matches!(in_m.on_frame(&[0u8; 10]), Err(Error::BadProtocol)));
    }

    #[tokio::test]
    async fn bypass_cryptography_inbound_mode_allows_loopback_only() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();
        let codec = ConfluxFrameCodec::default();
        let loopback: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let v6_mapped_loopback: SocketAddr =
            "[::ffff:127.0.0.1]:32323".parse().unwrap();
        let v6_loopback: SocketAddr = "[::1]:32323".parse().unwrap();
        let wildcard: SocketAddr = "0.0.0.0:32323".parse().unwrap();
        let remote_lan: SocketAddr = "192.168.1.5:32323".parse().unwrap();

        // Loopback local + loopback peer allowed in test_mode.
        for (local_addr, peer_addr) in [
            (loopback, loopback),
            (v6_loopback, v6_loopback),
            (v6_mapped_loopback, v6_mapped_loopback),
        ] {
            let (mut a, mut b) = tokio::io::duplex(2048);
            let a_pub = *a_keys.public();
            let b_pub = *b_keys.public();
            let b_sec = b_keys.secret().clone();
            let client = tokio::spawn(async move {
                write_frame(&mut a, &codec, a_pub.as_bytes().to_vec())
                    .await
                    .unwrap();
                let mut buf = BytesMut::new();
                read_frame(&mut a, &mut buf, &codec).await.unwrap().unwrap()
            });
            let mut b_buf = BytesMut::new();
            let seen_a = run_handshake_inbound_with_test_mode(
                &mut b,
                &mut b_buf,
                &codec,
                b_pub,
                &b_sec,
                true,
                local_addr,
                peer_addr,
            )
            .await
            .unwrap();
            let seen_b = client.await.unwrap();
            assert_eq!(seen_a, a_pub);
            assert_eq!(&seen_b[..], b_pub.as_bytes());
        }

        // Non-loopback bind (0.0.0.0) or non-loopback peer must reject raw pubkey
        // even when test_mode is true.
        for (local_addr, peer_addr) in
            [(wildcard, loopback), (loopback, remote_lan)]
        {
            let (mut a, mut b) = tokio::io::duplex(2048);
            let a_pub = *a_keys.public();
            let b_pub = *b_keys.public();
            let b_sec = b_keys.secret().clone();
            let client = tokio::spawn(async move {
                write_frame(&mut a, &codec, a_pub.as_bytes().to_vec())
                    .await
                    .unwrap();
            });
            let mut b_buf = BytesMut::new();
            let err = run_handshake_inbound_with_test_mode(
                &mut b,
                &mut b_buf,
                &codec,
                b_pub,
                &b_sec,
                true,
                local_addr,
                peer_addr,
            )
            .await
            .unwrap_err();
            client.await.unwrap();
            assert!(matches!(err, Error::BadProtocol));
        }

        // Non-loopback bind still accepts full ECIES auth when test_mode is true.
        let (mut a, mut b) = tokio::io::duplex(2048);
        let a_pub = *a_keys.public();
        let a_sec = a_keys.secret().clone();
        let b_pub = *b_keys.public();
        let b_sec = b_keys.secret().clone();
        let outbound = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            run_handshake(
                &mut a,
                &mut buf,
                &codec,
                HandshakeRole::Outbound { remote_id: b_pub },
                a_pub,
                &a_sec,
            )
            .await
        });
        let mut b_buf = BytesMut::new();
        let remote_a = run_handshake_inbound_with_test_mode(
            &mut b,
            &mut b_buf,
            &codec,
            b_pub,
            &b_sec,
            true,
            wildcard,
            remote_lan,
        )
        .await
        .unwrap();
        assert_eq!(remote_a, a_pub);
        assert_eq!(outbound.await.unwrap().unwrap(), b_pub);

        // Localhost connection accepted on a wildcard 0.0.0.0 listener has
        // loopback accepted local_addr and peer_addr, so test_mode bypass
        // remains compatible with Python mininode.py's 64-byte write_auth.
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client_task = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            write_frame(&mut stream, &codec, a_pub.as_bytes().to_vec())
                .await
                .unwrap();
            let mut buf = BytesMut::new();
            read_frame(&mut stream, &mut buf, &codec)
                .await
                .unwrap()
                .unwrap()
        });
        let (mut accepted, peer_addr) = listener.accept().await.unwrap();
        let accepted_local_addr = accepted.local_addr().unwrap();
        assert!(is_loopback_ip(accepted_local_addr.ip()));
        assert!(is_loopback_ip(peer_addr.ip()));
        let mut s_buf = BytesMut::new();
        let seen_a = run_handshake_inbound_with_test_mode(
            &mut accepted,
            &mut s_buf,
            &codec,
            b_pub,
            &b_sec,
            true,
            accepted_local_addr,
            peer_addr,
        )
        .await
        .unwrap();
        let seen_b = client_task.await.unwrap();
        assert_eq!(seen_a, a_pub);
        assert_eq!(&seen_b[..], b_pub.as_bytes());
    }

    #[tokio::test]
    async fn bypass_cryptography_outbound_and_inbound_roundtrip() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();
        let wrong_keys = Random.generate().unwrap();
        let codec = ConfluxFrameCodec::default();
        let loopback: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let (mut a, mut b) = tokio::io::duplex(2048);

        let a_pub = *a_keys.public();
        let a_sec = a_keys.secret().clone();
        let b_pub = *b_keys.public();
        let b_sec = b_keys.secret().clone();

        let outbound = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            run_outbound_bypass_for_test(
                &mut a, &mut buf, &codec, b_pub, a_pub, &a_sec,
            )
            .await
        });

        let mut b_buf = BytesMut::new();
        let remote_a = run_handshake_inbound_with_test_mode(
            &mut b,
            &mut b_buf,
            &codec,
            b_pub,
            &b_sec,
            true,
            loopback,
            loopback,
        )
        .await
        .unwrap();
        let remote_b = outbound.await.unwrap().unwrap();
        assert_eq!(remote_a, a_pub);
        assert_eq!(remote_b, b_pub);

        // Mismatched peer public key must fail in ReadingBypassAck.
        let (mut out_m, init) = HandshakeMachine::try_new_outbound_bypass_for_test(
            *b_keys.public(),
            a_pub,
            a_keys.secret().clone(),
        );
        assert_eq!(init.unwrap().as_slice(), a_pub.as_bytes());
        assert!(matches!(
            out_m.on_frame(wrong_keys.public().as_bytes()),
            Err(Error::BadProtocol)
        ));
    }

    #[tokio::test]
    async fn ecies_outbound_succeeds_against_bypass_inbound() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();
        let codec = ConfluxFrameCodec::default();
        let loopback: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let (mut a, mut b) = tokio::io::duplex(2048);

        let a_pub = *a_keys.public();
        let a_sec = a_keys.secret().clone();
        let b_pub = *b_keys.public();
        let b_sec = b_keys.secret().clone();

        let outbound = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            run_handshake(
                &mut a,
                &mut buf,
                &codec,
                HandshakeRole::Outbound { remote_id: b_pub },
                a_pub,
                &a_sec,
            )
            .await
        });

        let mut b_buf = BytesMut::new();
        let remote_a = run_handshake_inbound_with_test_mode(
            &mut b,
            &mut b_buf,
            &codec,
            b_pub,
            &b_sec,
            true,
            loopback,
            loopback,
        )
        .await
        .unwrap();
        let remote_b = outbound.await.unwrap().unwrap();
        assert_eq!(remote_a, a_pub);
        assert_eq!(remote_b, b_pub);
    }

    #[tokio::test]
    async fn handshake_codec_rejects_oversized_frame() {
        use crate::wire::frame::DATA_LEN_BYTES;
        use tokio::io::AsyncWriteExt;

        let keys = Random.generate().unwrap();
        let pub_key = *keys.public();
        let secret = keys.secret().clone();
        let handshake_codec = ConfluxFrameCodec::new(
            DATA_LEN_BYTES,
            Some(DATA_LEN_BYTES + AUTH_PACKET_SIZE),
        );
        let (mut client, mut server) = tokio::io::duplex(256);

        let oversized_len = (AUTH_PACKET_SIZE + 1).to_le_bytes();
        client
            .write_all(&oversized_len[..DATA_LEN_BYTES])
            .await
            .unwrap();

        let mut buf = BytesMut::new();
        let err = run_handshake(
            &mut server,
            &mut buf,
            &handshake_codec,
            HandshakeRole::Inbound,
            pub_key,
            &secret,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::OversizedPacket));
    }

    #[tokio::test]
    async fn run_handshake_flushes_buffered_streams() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();
        let codec = ConfluxFrameCodec::default();
        let (a, b) = tokio::io::duplex(2048);
        let mut a_buf = tokio::io::BufStream::new(a);
        let mut b_buf = tokio::io::BufStream::new(b);

        let a_pub = *a_keys.public();
        let a_sec = a_keys.secret().clone();
        let b_pub = *b_keys.public();
        let b_sec = b_keys.secret().clone();

        let outbound = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            run_handshake(
                &mut a_buf,
                &mut buf,
                &codec,
                HandshakeRole::Outbound { remote_id: b_pub },
                a_pub,
                &a_sec,
            )
            .await
        });
        let inbound = async move {
            let mut buf = BytesMut::new();
            run_handshake(
                &mut b_buf,
                &mut buf,
                &codec,
                HandshakeRole::Inbound,
                b_pub,
                &b_sec,
            )
            .await
        };

        let (remote_a, remote_b) = tokio::time::timeout(
            Duration::from_secs(2),
            async { (inbound.await.unwrap(), outbound.await.unwrap().unwrap()) },
        )
        .await
        .expect("handshake over BufStream must flush and complete without stalling");
        assert_eq!(remote_a, a_pub);
        assert_eq!(remote_b, b_pub);
    }
}
