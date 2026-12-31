// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::Error;
use bytes::{BufMut, BytesMut};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const DATA_LEN_BYTES: usize = 3;
pub const MAX_PAYLOAD_SIZE: usize = (1 << 24) - 1;
pub const MAX_DATA_LEN: usize = MAX_PAYLOAD_SIZE - DATA_LEN_BYTES;

/// Wire-compatible Conflux TCP frame codec.
///
/// Matches legacy `PacketWithLenAssembler` byte-for-byte:
/// - `data_len >= 3`: `[len_le_3B, data[3..], data[0..3]]`
/// - `data_len < 3`:  `[len_le_3B, data[0..len]]`
///
/// Unlike the legacy assembler, `decode` rejects frames claiming a length
/// above `max_data_len` before reserving or waiting for bytes.
#[derive(Debug, Clone, Copy)]
pub struct ConfluxFrameCodec {
    data_len_bytes: usize,
    max_data_len: usize,
}

impl ConfluxFrameCodec {
    pub fn new(data_len_bytes: usize, max_packet_len: Option<usize>) -> Self {
        assert!(data_len_bytes > 0 && data_len_bytes <= 3);

        let max = usize::MAX >> (64 - 8 * data_len_bytes);
        let max_packet_len = max_packet_len.unwrap_or(max);
        assert!(max_packet_len > data_len_bytes && max_packet_len <= max);

        Self {
            data_len_bytes,
            max_data_len: max_packet_len - data_len_bytes,
        }
    }

    #[inline]
    pub fn max_data_len(&self) -> usize { self.max_data_len }

    #[inline]
    pub fn is_oversized(&self, len: usize) -> bool { len > self.max_data_len }

    /// Encode `data` in place into a newly allocated wire frame buffer.
    pub fn encode_vec(&self, mut data: Vec<u8>) -> Result<Vec<u8>, Error> {
        if self.is_oversized(data.len()) {
            return Err(Error::OversizedPacket);
        }

        let n = self.data_len_bytes;
        let data_len = data.len();
        let swap_len = data_len.min(n);

        let mut swapped = [0u8; 3];
        swapped[..swap_len].copy_from_slice(&data[..swap_len]);

        data.resize(data_len + n, 0);
        data[..n].copy_from_slice(&data_len.to_le_bytes()[..n]);

        let start = data.len() - swap_len;
        data[start..].copy_from_slice(&swapped[..swap_len]);

        Ok(data)
    }

    /// Encode `payload` into `dst`.
    pub fn encode_slice(
        &self, payload: &[u8], dst: &mut BytesMut,
    ) -> Result<(), Error> {
        if self.is_oversized(payload.len()) {
            return Err(Error::OversizedPacket);
        }

        let n = self.data_len_bytes;
        let data_len = payload.len();
        dst.reserve(n + data_len);
        dst.put_slice(&data_len.to_le_bytes()[..n]);
        if data_len >= n {
            dst.put_slice(&payload[n..]);
            dst.put_slice(&payload[..n]);
        } else {
            dst.put_slice(payload);
        }
        Ok(())
    }

    /// Attempt to decode a single frame from `src`.
    ///
    /// Returns:
    /// - `Ok(Some(payload))` when a full frame is available.
    /// - `Ok(None)` when more bytes are needed.
    /// - `Err(Error::OversizedPacket)` when the length prefix exceeds
    ///   `max_data_len`.
    pub fn decode(&self, src: &mut BytesMut) -> Result<Option<BytesMut>, Error> {
        let n = self.data_len_bytes;
        if src.len() < n {
            return Ok(None);
        }

        let mut le_bytes = [0u8; 8];
        le_bytes[..n].copy_from_slice(&src[..n]);
        let data_size = usize::from_le_bytes(le_bytes);

        if data_size > self.max_data_len {
            return Err(Error::OversizedPacket);
        }

        let total_len = n + data_size;
        if src.len() < total_len {
            src.reserve((total_len - src.len()).min(64 * 1024));
            return Ok(None);
        }

        let mut packet = src.split_to(total_len);
        const LARGE_BUF_DETACH_THRESHOLD: usize = 64 * 1024;
        if src.is_empty() {
            if total_len >= LARGE_BUF_DETACH_THRESHOLD
                || src.capacity() >= LARGE_BUF_DETACH_THRESHOLD
            {
                *src = BytesMut::new();
            }
        } else if total_len >= LARGE_BUF_DETACH_THRESHOLD
            && src.len() < LARGE_BUF_DETACH_THRESHOLD
        {
            let mut fresh = BytesMut::with_capacity(src.len());
            fresh.extend_from_slice(src);
            *src = fresh;
        }
        if data_size >= n {
            let swapped = packet.split_off(data_size);
            packet[..n].copy_from_slice(&swapped);
        } else {
            let _ = packet.split_to(n);
        }

        Ok(Some(packet))
    }
}

impl Default for ConfluxFrameCodec {
    fn default() -> Self {
        Self::new(DATA_LEN_BYTES, Some(MAX_PAYLOAD_SIZE))
    }
}

/// Read the next frame from `reader` using `buf` as the persistent read buffer.
///
/// Calls `on_read(buf.len())` only when a read returns positive bytes, so
/// callers can track partial-frame progress without bumping last-read times on
/// EOF or error.
///
/// Returns `Ok(None)` on clean EOF with no buffered bytes remaining, and
/// `Err(Error::Io(UnexpectedEof))` if EOF happens mid-frame.
pub async fn read_frame_with_progress<R, F>(
    reader: &mut R, buf: &mut BytesMut, codec: &ConfluxFrameCodec,
    mut on_read: F,
) -> Result<Option<BytesMut>, Error>
where
    R: AsyncRead + Unpin,
    F: FnMut(usize),
{
    loop {
        if let Some(frame) = codec.decode(buf)? {
            return Ok(Some(frame));
        }

        let read_bytes = reader.read_buf(buf).await?;
        if read_bytes > 0 {
            on_read(buf.len());
            continue;
        }
        if buf.is_empty() {
            return Ok(None);
        } else {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed mid-frame",
            )));
        }
    }
}

/// Read the next frame from `reader` using `buf` as the persistent read buffer.
///
/// Returns `Ok(None)` on clean EOF with no buffered bytes remaining, and
/// `Err(Error::Io(UnexpectedEof))` if EOF happens mid-frame.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R, buf: &mut BytesMut, codec: &ConfluxFrameCodec,
) -> Result<Option<BytesMut>, Error> {
    read_frame_with_progress(reader, buf, codec, |_| {}).await
}

/// Encode `payload` and write the entire frame to `writer`.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W, codec: &ConfluxFrameCodec, payload: Vec<u8>,
) -> Result<(), Error> {
    let encoded = codec.encode_vec(payload)?;
    writer.write_all(&encoded).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_wire_vectors() {
        let codec = ConfluxFrameCodec::default();

        // Exact wire vectors matching legacy `PacketWithLenAssembler`:
        // - data_len < 3:  [len_le_3B, data[0..len]]
        // - data_len >= 3: [len_le_3B, data[3..], data[0..3]]
        let cases: &[(&[u8], &[u8])] = &[
            (&[], &[0, 0, 0]),
            (&[0x07], &[1, 0, 0, 0x07]),
            (&[1, 2], &[2, 0, 0, 1, 2]),
            (&[1, 2, 3], &[3, 0, 0, 1, 2, 3]),
            (&[1, 2, 3, 4, 5], &[5, 0, 0, 4, 5, 1, 2, 3]),
        ];

        for &(payload, expected_wire) in cases {
            let encoded = codec.encode_vec(payload.to_vec()).unwrap();
            assert_eq!(encoded, expected_wire, "encode_vec mismatch for len={}", payload.len());

            let mut slice_buf = BytesMut::new();
            codec.encode_slice(payload, &mut slice_buf).unwrap();
            assert_eq!(&slice_buf[..], expected_wire, "encode_slice mismatch for len={}", payload.len());

            let mut decode_buf = BytesMut::from(expected_wire);
            let decoded = codec.decode(&mut decode_buf).unwrap().unwrap();
            assert_eq!(&decoded[..], payload, "decode mismatch for len={}", payload.len());
            assert!(decode_buf.is_empty());
        }

        // Larger payload round-trips checking length prefix + swapped 3-byte head.
        for len in [4usize, 64, 4096, 65536] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let encoded = codec.encode_vec(payload.clone()).unwrap();
            assert_eq!(encoded.len(), DATA_LEN_BYTES + len);
            assert_eq!(&encoded[..DATA_LEN_BYTES], &len.to_le_bytes()[..DATA_LEN_BYTES]);
            assert_eq!(&encoded[DATA_LEN_BYTES..len], &payload[DATA_LEN_BYTES..]);
            assert_eq!(&encoded[len..], &payload[..DATA_LEN_BYTES]);

            let mut slice_buf = BytesMut::new();
            codec.encode_slice(&payload, &mut slice_buf).unwrap();
            assert_eq!(&slice_buf[..], &encoded[..]);

            let mut decode_buf = BytesMut::from(&encoded[..]);
            let decoded = codec.decode(&mut decode_buf).unwrap().unwrap();
            assert_eq!(&decoded[..], &payload[..]);
            assert!(decode_buf.is_empty());
        }

        // Partial headers / frames and trailing bytes from next frame.
        assert!(codec.decode(&mut BytesMut::from(&[5u8][..])).unwrap().is_none());
        assert!(codec.decode(&mut BytesMut::from(&[5u8, 0, 0][..])).unwrap().is_none());
        assert!(codec.decode(&mut BytesMut::from(&[5u8, 0, 0, 4, 5, 1, 2][..])).unwrap().is_none());
        let mut combined = BytesMut::from(&[5u8, 0, 0, 4, 5, 1, 2, 3, 6, 7][..]);
        let first = codec.decode(&mut combined).unwrap().unwrap();
        assert_eq!(&first[..], &[1, 2, 3, 4, 5]);
        assert_eq!(&combined[..], &[6, 7]);
    }

    #[test]
    fn chunked_one_byte_decode() {
        let codec = ConfluxFrameCodec::default();
        let p1 = b"a".to_vec();
        let p2 = b"xy".to_vec();
        let p3 = b"hello conflux wire!".to_vec();

        let mut stream = Vec::new();
        stream.extend(codec.encode_vec(p1.clone()).unwrap());
        stream.extend(codec.encode_vec(p2.clone()).unwrap());
        stream.extend(codec.encode_vec(p3.clone()).unwrap());

        let mut buf = BytesMut::new();
        let mut decoded = Vec::new();
        for b in stream {
            buf.put_u8(b);
            if let Some(frame) = codec.decode(&mut buf).unwrap() {
                decoded.push(frame.to_vec());
            }
        }
        assert!(buf.is_empty());
        assert_eq!(decoded, vec![p1, p2, p3]);
    }

    #[test]
    fn oversized_encode_and_decode_rejected() {
        let codec = ConfluxFrameCodec::new(3, Some(16));
        assert_eq!(codec.max_data_len(), 13);

        assert!(matches!(
            codec.encode_vec(vec![0u8; 14]),
            Err(Error::OversizedPacket)
        ));

        let mut oversized_slice = BytesMut::new();
        assert!(matches!(
            codec.encode_slice(&vec![0u8; 14], &mut oversized_slice),
            Err(Error::OversizedPacket)
        ));

        // Claim length = 14 (only 3-byte prefix present, no payload allocated).
        let mut src = BytesMut::from(&[14u8, 0, 0][..]);
        assert!(matches!(codec.decode(&mut src), Err(Error::OversizedPacket)));
    }

    #[tokio::test]
    async fn async_duplex_roundtrip_and_eof() {
        let codec = ConfluxFrameCodec::default();
        let (mut a, mut b) = tokio::io::duplex(1024);

        let messages = vec![
            vec![],
            vec![42],
            vec![1, 2],
            vec![1, 2, 3],
            (0..500).map(|i| (i & 0xff) as u8).collect(),
        ];

        let send_msgs = messages.clone();
        let writer = tokio::spawn(async move {
            for msg in send_msgs {
                write_frame(&mut a, &codec, msg).await.unwrap();
            }
            a.shutdown().await.unwrap();
        });

        let mut read_buf = BytesMut::new();
        let mut received = Vec::new();
        while let Some(frame) = read_frame(&mut b, &mut read_buf, &codec)
            .await
            .unwrap()
        {
            received.push(frame.to_vec());
        }
        writer.await.unwrap();

        assert_eq!(received, messages);
    }

    #[tokio::test]
    async fn async_truncated_frame_errors() {
        let codec = ConfluxFrameCodec::default();
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[10, 0, 0, 1, 2]).await.unwrap();
        a.shutdown().await.unwrap();

        let mut buf = BytesMut::new();
        let err = read_frame(&mut b, &mut buf, &codec).await.unwrap_err();
        assert!(matches!(err, Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));
    }

    #[test]
    fn large_frame_detaches_read_buffer_backing_allocation() {
        let codec = ConfluxFrameCodec::default();
        let large_payload = vec![0xabu8; 128 * 1024];

        // Case 1: buffer becomes empty after decoding a large frame.
        let mut src = BytesMut::from(codec.encode_vec(large_payload.clone()).unwrap().as_slice());
        assert!(src.capacity() >= 64 * 1024);
        let decoded = codec.decode(&mut src).unwrap().unwrap();
        assert_eq!(decoded.len(), large_payload.len());
        assert!(src.is_empty());
        assert!(src.capacity() < 64 * 1024, "capacity={}", src.capacity());

        // Case 2: small trailing frame remains after decoding a large frame.
        let mut buf = codec.encode_vec(large_payload.clone()).unwrap();
        let small = vec![0x42u8; 16];
        buf.extend_from_slice(&codec.encode_vec(small.clone()).unwrap());
        let mut src = BytesMut::from(buf.as_slice());
        let decoded_large = codec.decode(&mut src).unwrap().unwrap();
        assert_eq!(decoded_large.len(), large_payload.len());
        assert!(src.capacity() < 64 * 1024, "capacity={}", src.capacity());
        let decoded_small = codec.decode(&mut src).unwrap().unwrap();
        assert_eq!(decoded_small.as_ref(), small.as_slice());
    }
}
