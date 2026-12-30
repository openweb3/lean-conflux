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
    pub fn data_len_bytes(&self) -> usize { self.data_len_bytes }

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

    /// Peek the declared body length prefix without consuming bytes.
    ///
    /// Returns:
    /// - `Ok(Some(data_size))` when the length prefix is available and valid.
    /// - `Ok(None)` when fewer than `data_len_bytes` are buffered.
    /// - `Err(Error::OversizedPacket)` when `data_size > max_data_len`.
    pub fn peek_frame_len(&self, src: &[u8]) -> Result<Option<usize>, Error> {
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
        Ok(Some(data_size))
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
        if data_size >= n {
            let swapped = packet.split_off(data_size);
            packet[..n].copy_from_slice(&swapped);
        } else {
            let _ = packet.split_to(n);
        }

        Ok(Some(packet))
    }
}

/// Detach a `Bytes` payload from a disproportionately large receive slab so
/// queued dispatch callbacks do not pin multi-MiB backing allocations.
/// Detaching once at dispatch avoids double-copying on the receive path.
pub(crate) fn detach_if_large_slab(
    data: bytes::Bytes, slab_cap: usize,
) -> bytes::Bytes {
    if slab_cap > data.len().saturating_mul(2).max(4096) {
        bytes::Bytes::copy_from_slice(&data)
    } else {
        data
    }
}

impl Default for ConfluxFrameCodec {
    fn default() -> Self {
        Self::new(DATA_LEN_BYTES, Some(MAX_PAYLOAD_SIZE))
    }
}

/// Read until at least `data_len_bytes` are buffered and return the validated
/// declared frame body length. Returns `Ok(None)` on clean EOF with an empty
/// buffer.
pub async fn read_frame_header_with_progress<R, F>(
    reader: &mut R, buf: &mut BytesMut, codec: &ConfluxFrameCodec,
    mut on_read: F,
) -> Result<Option<usize>, Error>
where
    R: AsyncRead + Unpin,
    F: FnMut(usize),
{
    loop {
        if let Some(len) = codec.peek_frame_len(buf)? {
            return Ok(Some(len));
        }
        let missing = codec.data_len_bytes().saturating_sub(buf.len());
        let read_bytes = reader.take(missing as u64).read_buf(buf).await?;
        if read_bytes > 0 {
            on_read(buf.len());
            continue;
        }
        if buf.is_empty() {
            return Ok(None);
        }
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed mid-frame header",
        )));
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

        let missing = match codec.peek_frame_len(buf)? {
            None => codec.data_len_bytes().saturating_sub(buf.len()),
            Some(body_len) => (codec.data_len_bytes() + body_len)
                .saturating_sub(buf.len()),
        };
        let read_bytes = reader.take(missing as u64).read_buf(buf).await?;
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

/// Encode `payload` and write the entire frame to `writer`, reporting the
/// remaining encoded byte count via `on_progress` after each positive write.
pub async fn write_frame_with_progress<W, F>(
    writer: &mut W, codec: &ConfluxFrameCodec, payload: Vec<u8>,
    mut on_progress: F,
) -> Result<(), Error>
where
    W: AsyncWrite + Unpin,
    F: FnMut(usize),
{
    let encoded = codec.encode_vec(payload)?;
    let mut written = 0usize;
    while written < encoded.len() {
        let n = writer.write(&encoded[written..]).await?;
        if n == 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole frame",
            )));
        }
        written += n;
        on_progress(encoded.len() - written);
    }
    Ok(())
}

/// Encode `payload` and write the entire frame to `writer`.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W, codec: &ConfluxFrameCodec, payload: Vec<u8>,
) -> Result<(), Error> {
    write_frame_with_progress(writer, codec, payload, |_| {}).await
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
    fn small_frame_detaches_from_large_backing_buffer() {
        let large_len = 256 * 1024;
        let small = vec![0xABu8; 16];
        let mut slab = BytesMut::with_capacity(large_len + 64);
        slab.resize(large_len, 0x11);
        slab.extend_from_slice(&small);
        let orig_start = slab.as_ptr() as usize;
        let orig_end = orig_start + slab.capacity();
        let slab_cap = slab.capacity();

        let _large = slab.split_to(large_len);
        let tail = slab.freeze();
        let detached = detach_if_large_slab(tail, slab_cap);
        assert_eq!(&detached[..], &small[..]);
        let detached_ptr = detached.as_ptr() as usize;
        assert!(
            !(orig_start..orig_end).contains(&detached_ptr),
            "small frame still points into large backing slab ({orig_start:#x}..{orig_end:#x}, ptr={detached_ptr:#x})"
        );
    }

    #[test]
    fn peek_frame_len_validates_prefix_and_limit() {
        let codec = ConfluxFrameCodec::new(3, Some(10));
        assert_eq!(codec.peek_frame_len(&[1, 0]).unwrap(), None);
        assert_eq!(codec.peek_frame_len(&[7, 0, 0]).unwrap(), Some(7));
        assert!(matches!(
            codec.peek_frame_len(&[8, 0, 0]),
            Err(Error::OversizedPacket)
        ));
    }

    #[tokio::test]
    async fn write_frame_with_progress_reports_partial_writes() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        struct ShortWriter {
            max_chunk: usize,
            written: Vec<u8>,
        }
        impl AsyncWrite for ShortWriter {
            fn poll_write(
                mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let n = buf.len().min(self.max_chunk);
                self.written.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            fn poll_flush(
                self: Pin<&mut Self>, _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>, _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let codec = ConfluxFrameCodec::default();
        let payload = vec![0x42u8; 7]; // encoded len = 10
        let mut writer = ShortWriter {
            max_chunk: 4,
            written: Vec::new(),
        };
        let mut progress = Vec::new();
        write_frame_with_progress(&mut writer, &codec, payload.clone(), |rem| {
            progress.push(rem);
        })
        .await
        .unwrap();

        assert_eq!(progress, vec![6, 2, 0]);
        assert_eq!(writer.written, codec.encode_vec(payload).unwrap());
    }

    #[tokio::test]
    async fn bounded_header_and_body_reads_do_not_read_ahead() {
        let codec = ConfluxFrameCodec::default();
        let f1 = vec![0x11u8; 10];
        let f2 = vec![0x22u8; 25];
        let (mut a, mut b) = tokio::io::duplex(256);
        write_frame(&mut a, &codec, f1.clone()).await.unwrap();
        write_frame(&mut a, &codec, f2.clone()).await.unwrap();
        a.shutdown().await.unwrap();

        let mut buf = BytesMut::with_capacity(128);
        let len1 = read_frame_header_with_progress(&mut b, &mut buf, &codec, |_| {})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len1, f1.len());
        assert_eq!(buf.len(), DATA_LEN_BYTES);

        let got1 = read_frame_with_progress(&mut b, &mut buf, &codec, |_| {})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got1[..], &f1[..]);
        assert!(buf.is_empty(), "body read must not pull bytes from next frame");

        let got2 = read_frame(&mut b, &mut buf, &codec).await.unwrap().unwrap();
        assert_eq!(&got2[..], &f2[..]);
        assert!(buf.is_empty());
    }
}
