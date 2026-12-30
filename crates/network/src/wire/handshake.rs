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
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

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
    pub fn try_new(
        role: HandshakeRole, local_public: Public, local_secret: Secret,
        bypass_crypto: bool,
    ) -> Result<(Self, Option<Vec<u8>>), Error> {
        let nonce = H256::random();
        match role {
            HandshakeRole::Outbound { remote_id } => {
                if bypass_crypto {
                    let machine = Self {
                        state: HandshakeState::ReadingBypassAck,
                        remote_id,
                        nonce,
                        local_public,
                        local_secret,
                        bypass_crypto,
                    };
                    Ok((machine, Some(local_public.as_bytes().to_vec())))
                } else {
                    let auth =
                        Self::build_auth(&remote_id, &local_public, &nonce)?;
                    let machine = Self {
                        state: HandshakeState::ReadingAckOfAuth,
                        remote_id,
                        nonce,
                        local_public,
                        local_secret,
                        bypass_crypto,
                    };
                    Ok((machine, Some(auth)))
                }
            }
            HandshakeRole::Inbound => Ok((
                Self {
                    state: HandshakeState::ReadingAuth,
                    remote_id: NodeId::default(),
                    nonce,
                    local_public,
                    local_secret,
                    bypass_crypto,
                },
                None,
            )),
        }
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
    bypass_crypto: bool,
) -> Result<NodeId, Error> {
    let (mut machine, initial_frame) = HandshakeMachine::try_new(
        role,
        local_public,
        local_secret.clone(),
        bypass_crypto,
    )?;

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
                false,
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
            false,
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
            false,
        )
        .unwrap();
        let (mut in_m, _) = HandshakeMachine::try_new(
            HandshakeRole::Inbound,
            *b_keys.public(),
            b_keys.secret().clone(),
            false,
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
    async fn bypass_cryptography_inbound_mode() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();
        let codec = ConfluxFrameCodec::default();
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
        let seen_a = run_handshake(
            &mut b,
            &mut b_buf,
            &codec,
            HandshakeRole::Inbound,
            b_pub,
            &b_sec,
            true,
        )
        .await
        .unwrap();

        let seen_b = client.await.unwrap();
        assert_eq!(seen_a, a_pub);
        assert_eq!(&seen_b[..], b_pub.as_bytes());
    }

    #[tokio::test]
    async fn bypass_cryptography_outbound_and_inbound_roundtrip() {
        let a_keys = Random.generate().unwrap();
        let b_keys = Random.generate().unwrap();
        let wrong_keys = Random.generate().unwrap();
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
                true,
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
            true,
        )
        .await
        .unwrap();
        let remote_b = outbound.await.unwrap().unwrap();
        assert_eq!(remote_a, a_pub);
        assert_eq!(remote_b, b_pub);

        // Mismatched peer public key must fail in ReadingBypassAck.
        let (mut out_m, init) = HandshakeMachine::try_new(
            HandshakeRole::Outbound {
                remote_id: *b_keys.public(),
            },
            a_pub,
            a_keys.secret().clone(),
            true,
        )
        .unwrap();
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
                false,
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
            true,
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
            false,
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
                false,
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
                false,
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
