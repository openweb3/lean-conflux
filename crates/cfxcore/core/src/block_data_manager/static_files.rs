// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use cfx_types::H256;
use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use parking_lot::{Mutex, RwLock};

const SEG_MAGIC_V1: &[u8; 8] = b"CFXSF001";
const IDX_MAGIC_V1: &[u8; 8] = b"CFXSI001";
const SEG_MAGIC_V2: &[u8; 8] = b"CFXSF002";
const IDX_MAGIC_V2: &[u8; 8] = b"CFXSI002";
const FLT_MAGIC_V2: &[u8; 8] = b"CFXSB002";
const IDX_HEADER_SIZE: u64 = 16; // magic (8) + entry_count (8)
const IDX_ENTRY_SIZE_V1: u64 = 44; // key (32) + offset (8) + len (4)
const IDX_ENTRY_SIZE_V2: u64 = 48; // key (32) + frame_offset (8) + in_frame_offset (4) + raw_len (4)
const FRAME_HEADER_SIZE: usize = 8; // compressed_len (4) + raw_len (4)
const FRAME_TARGET_RAW_BYTES: usize = 64 * 1024;
const MAX_STATIC_RECORD_BYTES: usize = 64 * 1024 * 1024;
const MAX_STATIC_COMPRESSED_FRAME_BYTES: usize =
    MAX_STATIC_RECORD_BYTES + (MAX_STATIC_RECORD_BYTES / 1024) + 1024;
const MAX_OPEN_SEGMENT_HANDLES: usize = 64;
const BLOOM_BITS_PER_KEY: usize = 10;
const BLOOM_NUM_PROBES: usize = 7;
const FROZEN_META_FILE: &str = "frozen_era.meta";

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegmentVersion {
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StaticFileKind {
    Headers,
    Bodies,
    Receipts,
    Traces,
    TxIndices,
}

impl StaticFileKind {
    pub fn prefix(self) -> &'static str {
        match self {
            StaticFileKind::Headers => "headers",
            StaticFileKind::Bodies => "bodies",
            StaticFileKind::Receipts => "receipts",
            StaticFileKind::Traces => "traces",
            StaticFileKind::TxIndices => "tx_indices",
        }
    }

    fn from_prefix(s: &str) -> Option<Self> {
        match s {
            "headers" => Some(StaticFileKind::Headers),
            "bodies" => Some(StaticFileKind::Bodies),
            "receipts" => Some(StaticFileKind::Receipts),
            "traces" => Some(StaticFileKind::Traces),
            "tx_indices" => Some(StaticFileKind::TxIndices),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FreezeStats {
    pub era_id: u64,
    pub headers: usize,
    pub bodies: usize,
    pub receipts: usize,
    pub traces: usize,
    pub tx_indices: usize,
}

/// Compact Bloom filter (10 bits/key, 7 probes) stored in `<prefix>_<era>.flt`
/// sidecar files to skip non-matching segments without hitting disk.
struct StaticBloom {
    num_bits: usize,
    bits: Vec<u8>,
}

impl StaticBloom {
    fn new(entry_count: usize) -> Self {
        let num_bits = (entry_count.saturating_mul(BLOOM_BITS_PER_KEY)).max(64);
        let num_bytes = (num_bits + 7) / 8;
        Self {
            num_bits,
            bits: vec![0u8; num_bytes],
        }
    }

    #[inline]
    fn hashes(key: &[u8; 32]) -> (u64, u64) {
        let h1 = u64::from_le_bytes(key[0..8].try_into().unwrap())
            ^ u64::from_le_bytes(key[16..24].try_into().unwrap()).rotate_left(17);
        let h2 = u64::from_le_bytes(key[8..16].try_into().unwrap())
            ^ u64::from_le_bytes(key[24..32].try_into().unwrap()).rotate_left(31)
            | 1;
        (
            h1.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            h2.wrapping_mul(0xbf58_476d_1ce4_e5b9) | 1,
        )
    }

    fn insert(&mut self, key: &[u8; 32]) {
        let (h1, h2) = Self::hashes(key);
        let m = self.num_bits as u64;
        for i in 0..BLOOM_NUM_PROBES as u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
            self.bits[bit >> 3] |= 1u8 << (bit & 7);
        }
    }

    fn may_contain(&self, key: &[u8; 32]) -> bool {
        let (h1, h2) = Self::hashes(key);
        let m = self.num_bits as u64;
        for i in 0..BLOOM_NUM_PROBES as u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
            if (self.bits[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }

    fn checksum(idx_len: u64, num_bits: u64, bits: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(16 + bits.len());
        buf.extend_from_slice(&idx_len.to_le_bytes());
        buf.extend_from_slice(&num_bits.to_le_bytes());
        buf.extend_from_slice(bits);
        keccak_hash::keccak(&buf).0
    }

    fn write_atomic(&self, path: &Path, idx_len: u64) -> io::Result<()> {
        let tmp = path.with_extension("flt.tmp");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        let num_bits = self.num_bits as u64;
        let digest = Self::checksum(idx_len, num_bits, &self.bits);
        f.write_all(FLT_MAGIC_V2)?;
        f.write_all(&idx_len.to_le_bytes())?;
        f.write_all(&digest)?;
        f.write_all(&num_bits.to_le_bytes())?;
        f.write_all(&self.bits)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    }

    fn read_if_exists(path: &Path, expected_idx_len: u64) -> io::Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let data = fs::read(path)?;
        // Header: magic (8) + idx_len (8) + checksum (32) + num_bits (8) = 56 bytes.
        if data.len() < 56 || &data[..8] != FLT_MAGIC_V2 {
            return Ok(None);
        }
        let idx_len = u64::from_le_bytes(data[8..16].try_into().unwrap());
        if idx_len != expected_idx_len {
            return Ok(None);
        }
        let stored_digest: [u8; 32] = data[16..48].try_into().unwrap();
        let num_bits_u64 = u64::from_le_bytes(data[48..56].try_into().unwrap());
        let num_bits = num_bits_u64 as usize;
        if num_bits == 0 {
            return Ok(None);
        }
        let expected_bytes = (num_bits + 7) / 8;
        if data.len() != 56 + expected_bytes {
            return Ok(None);
        }
        let bits = &data[56..];
        if Self::checksum(idx_len, num_bits_u64, bits) != stored_digest {
            return Ok(None);
        }
        Ok(Some(Self {
            num_bits,
            bits: bits.to_vec(),
        }))
    }
}

struct OpenSegmentHandles {
    #[cfg(unix)]
    seg_file: File,
    #[cfg(unix)]
    idx_file: File,
    #[cfg(not(unix))]
    seg_file: Mutex<File>,
    #[cfg(not(unix))]
    idx_file: Mutex<File>,
    /// Single-frame cache avoiding redundant decompression on sequential reads.
    last_frame: Mutex<Option<(u64, Arc<Vec<u8>>)>>,
}

impl OpenSegmentHandles {
    fn open(seg_path: &Path, idx_path: &Path) -> io::Result<Self> {
        let seg_file = File::open(seg_path)?;
        let idx_file = File::open(idx_path)?;
        #[cfg(unix)]
        {
            Ok(Self {
                seg_file,
                idx_file,
                last_frame: Mutex::new(None),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                seg_file: Mutex::new(seg_file),
                idx_file: Mutex::new(idx_file),
                last_frame: Mutex::new(None),
            })
        }
    }

    fn read_idx_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.idx_file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut f = self.idx_file.lock();
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        }
    }

    fn read_seg_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.seg_file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut f = self.seg_file.lock();
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)
        }
    }
}

struct SegmentMeta {
    kind: StaticFileKind,
    era_id: u64,
    seg_path: PathBuf,
    idx_path: PathBuf,
    version: SegmentVersion,
    entry_count: u64,
    min_key: [u8; 32],
    max_key: [u8; 32],
    bloom: Option<Arc<StaticBloom>>,
}

impl SegmentMeta {
    fn read_index_key(handles: &OpenSegmentHandles, version: SegmentVersion, idx: u64) -> io::Result<[u8; 32]> {
        let entry_size = match version {
            SegmentVersion::V1 => IDX_ENTRY_SIZE_V1,
            SegmentVersion::V2 => IDX_ENTRY_SIZE_V2,
        };
        let off = idx
            .checked_mul(entry_size)
            .and_then(|v| IDX_HEADER_SIZE.checked_add(v))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "static file index offset overflow"))?;
        let mut key = [0u8; 32];
        handles.read_idx_at(off, &mut key)?;
        Ok(key)
    }

    fn open_meta(
        kind: StaticFileKind, era_id: u64, seg_path: PathBuf,
        idx_path: PathBuf, flt_path: &Path,
    ) -> io::Result<Self> {
        let handles = OpenSegmentHandles::open(&seg_path, &idx_path)?;

        let mut seg_hdr = [0u8; 8];
        handles.read_seg_at(0, &mut seg_hdr)?;
        let version = match &seg_hdr {
            SEG_MAGIC_V1 => SegmentVersion::V1,
            SEG_MAGIC_V2 => SegmentVersion::V2,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid static file segment magic",
                ));
            }
        };

        let mut idx_hdr = [0u8; IDX_HEADER_SIZE as usize];
        handles.read_idx_at(0, &mut idx_hdr)?;
        let expected_idx_magic = match version {
            SegmentVersion::V1 => IDX_MAGIC_V1,
            SegmentVersion::V2 => IDX_MAGIC_V2,
        };
        if &idx_hdr[..8] != expected_idx_magic {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid static file index magic",
            ));
        }
        let entry_size = match version {
            SegmentVersion::V1 => IDX_ENTRY_SIZE_V1,
            SegmentVersion::V2 => IDX_ENTRY_SIZE_V2,
        };
        let entry_count = u64::from_le_bytes(idx_hdr[8..16].try_into().unwrap());
        let expected_idx_len = entry_count
            .checked_mul(entry_size)
            .and_then(|v| IDX_HEADER_SIZE.checked_add(v))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "static file index length overflow",
                )
            })?;
        let actual_idx_len = fs::metadata(&idx_path)?.len();
        if actual_idx_len < expected_idx_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated static file index",
            ));
        }

        let (min_key, max_key) = if entry_count > 0 {
            (
                Self::read_index_key(&handles, version, 0)?,
                Self::read_index_key(&handles, version, entry_count - 1)?,
            )
        } else {
            ([0u8; 32], [0u8; 32])
        };

        let bloom = match StaticBloom::read_if_exists(flt_path, actual_idx_len) {
            Ok(opt) => opt.map(Arc::new),
            Err(e) => {
                log::warn!(
                    "Failed to read static file bloom filter {:?}: {}; falling back to index-only lookup",
                    flt_path, e
                );
                None
            }
        };

        Ok(Self {
            kind,
            era_id,
            seg_path,
            idx_path,
            version,
            entry_count,
            min_key,
            max_key,
            bloom,
        })
    }

    #[inline]
    fn may_contain(&self, target: &[u8; 32]) -> bool {
        if self.entry_count == 0
            || *target < self.min_key
            || *target > self.max_key
        {
            return false;
        }
        match &self.bloom {
            Some(bloom) => bloom.may_contain(target),
            None => true,
        }
    }

    fn read_index_entry_v1(
        handles: &OpenSegmentHandles, idx: u64,
    ) -> io::Result<([u8; 32], u64, u32)> {
        let mut rec = [0u8; IDX_ENTRY_SIZE_V1 as usize];
        let off = idx
            .checked_mul(IDX_ENTRY_SIZE_V1)
            .and_then(|v| IDX_HEADER_SIZE.checked_add(v))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "v1 idx offset overflow")
            })?;
        handles.read_idx_at(off, &mut rec)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&rec[0..32]);
        let offset = u64::from_le_bytes(rec[32..40].try_into().unwrap());
        let len = u32::from_le_bytes(rec[40..44].try_into().unwrap());
        Ok((key, offset, len))
    }

    fn read_index_entry_v2(
        handles: &OpenSegmentHandles, idx: u64,
    ) -> io::Result<([u8; 32], u64, u32, u32)> {
        let mut rec = [0u8; IDX_ENTRY_SIZE_V2 as usize];
        let off = idx
            .checked_mul(IDX_ENTRY_SIZE_V2)
            .and_then(|v| IDX_HEADER_SIZE.checked_add(v))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "v2 idx offset overflow")
            })?;
        handles.read_idx_at(off, &mut rec)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&rec[0..32]);
        let frame_offset = u64::from_le_bytes(rec[32..40].try_into().unwrap());
        let in_frame_offset =
            u32::from_le_bytes(rec[40..44].try_into().unwrap());
        let raw_len = u32::from_le_bytes(rec[44..48].try_into().unwrap());
        Ok((key, frame_offset, in_frame_offset, raw_len))
    }

    fn read_frame_decompressed(
        handles: &OpenSegmentHandles, frame_offset: u64,
    ) -> io::Result<Arc<Vec<u8>>> {
        if let Some((cached_off, ref data)) = *handles.last_frame.lock() {
            if cached_off == frame_offset {
                return Ok(data.clone());
            }
        }
        let mut hdr = [0u8; FRAME_HEADER_SIZE];
        handles.read_seg_at(frame_offset, &mut hdr)?;
        let compressed_len =
            u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let raw_len =
            u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        if compressed_len > MAX_STATIC_COMPRESSED_FRAME_BYTES
            || raw_len > MAX_STATIC_RECORD_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "static file frame exceeds max record size (compressed={}, raw={})",
                    compressed_len, raw_len
                ),
            ));
        }
        let mut compressed = vec![0u8; compressed_len];
        let payload_off = frame_offset
            .checked_add(FRAME_HEADER_SIZE as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "frame offset overflow")
            })?;
        handles.read_seg_at(payload_off, &mut compressed)?;
        let decoder = DeflateDecoder::new(&compressed[..]);
        let mut limited = decoder.take((raw_len as u64) + 1);
        let mut raw = Vec::with_capacity(raw_len);
        limited.read_to_end(&mut raw)?;
        if raw.len() != raw_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed static file frame length mismatch",
            ));
        }
        let arc = Arc::new(raw);
        *handles.last_frame.lock() = Some((frame_offset, arc.clone()));
        Ok(arc)
    }

    fn get_with_handles(
        &self, handles: &OpenSegmentHandles, target: &[u8; 32],
    ) -> io::Result<Option<Vec<u8>>> {
        let mut lo = 0u64;
        let mut hi = self.entry_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.version {
                SegmentVersion::V1 => {
                    let (k, offset, len) = Self::read_index_entry_v1(handles, mid)?;
                    match k.cmp(target) {
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                        std::cmp::Ordering::Equal => {
                            let len_usize = len as usize;
                            if len_usize > MAX_STATIC_RECORD_BYTES {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "static file v1 record exceeds max size",
                                ));
                            }
                            let mut buf = vec![0u8; len_usize];
                            handles.read_seg_at(offset, &mut buf)?;
                            return Ok(Some(buf));
                        }
                    }
                }
                SegmentVersion::V2 => {
                    let (k, frame_offset, in_frame_offset, raw_len) =
                        Self::read_index_entry_v2(handles, mid)?;
                    match k.cmp(target) {
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                        std::cmp::Ordering::Equal => {
                            let frame =
                                Self::read_frame_decompressed(handles, frame_offset)?;
                            let start = in_frame_offset as usize;
                            let end = start.checked_add(raw_len as usize).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "static file record bounds overflow",
                                )
                            })?;
                            if end > frame.len() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "static file record out of frame bounds",
                                ));
                            }
                            return Ok(Some(frame[start..end].to_vec()));
                        }
                    }
                }
            }
        }
        Ok(None)
    }
}

/// Bounded LRU cache of open `(seg_file, idx_file)` pairs.
struct SegmentFdCache {
    cap: usize,
    order: VecDeque<(StaticFileKind, u64)>,
    map: HashMap<(StaticFileKind, u64), Arc<OpenSegmentHandles>>,
}

impl SegmentFdCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::with_capacity(cap),
            map: HashMap::with_capacity(cap),
        }
    }

    fn get_or_open(&mut self, meta: &SegmentMeta) -> io::Result<Arc<OpenSegmentHandles>> {
        let key = (meta.kind, meta.era_id);
        if let Some(h) = self.map.get(&key).cloned() {
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return Ok(h);
        }
        let handles = Arc::new(OpenSegmentHandles::open(&meta.seg_path, &meta.idx_path)?);
        while self.map.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(key);
        self.map.insert(key, handles.clone());
        Ok(handles)
    }

    fn invalidate(&mut self, kind: StaticFileKind, era_id: u64) {
        let key = (kind, era_id);
        self.map.remove(&key);
        if let Some(pos) = self.order.iter().position(|k| *k == key) {
            self.order.remove(pos);
        }
    }
}

fn parse_idx_filename(name: &str) -> Option<(StaticFileKind, u64)> {
    let stem = name.strip_suffix(".idx")?;
    let (prefix, era_str) = stem.rsplit_once('_')?;
    let kind = StaticFileKind::from_prefix(prefix)?;
    let era_id = era_str.parse::<u64>().ok()?;
    Some((kind, era_id))
}

fn segment_paths(
    dir: &Path, kind: StaticFileKind, era_id: u64,
) -> (PathBuf, PathBuf, PathBuf) {
    let base = format!("{}_{:06}", kind.prefix(), era_id);
    (
        dir.join(format!("{}.seg", base)),
        dir.join(format!("{}.idx", base)),
        dir.join(format!("{}.flt", base)),
    )
}

/// Append-only segmented cold-storage freezer (§3.5) for immutable historical
/// era data (`headers`, `bodies`, `receipts`, `traces`, `tx_indices`).
pub struct StaticFileStore {
    dir: PathBuf,
    segments: RwLock<HashMap<StaticFileKind, Vec<Arc<SegmentMeta>>>>,
    staged_segments: RwLock<HashMap<(StaticFileKind, u64), Arc<SegmentMeta>>>,
    fd_cache: Mutex<SegmentFdCache>,
    /// Next era ID that has not yet been frozen (0 if none frozen yet).
    next_era_to_freeze: AtomicU64,
}

impl MallocSizeOf for StaticFileStore {
    fn size_of(&self, _ops: &mut MallocSizeOfOps) -> usize {
        self.segments
            .read()
            .values()
            .map(|v| {
                v.iter()
                    .map(|m| {
                        std::mem::size_of::<SegmentMeta>()
                            + m.bloom.as_ref().map_or(0, |b| b.bits.len())
                    })
                    .sum::<usize>()
            })
            .sum()
    }
}

impl StaticFileStore {
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;

        // Trust frozen_era.meta strictly; fail if corrupt or on non-NotFound
        // I/O errors. If absent (legacy store without frozen_era.meta), default
        // next_era_to_freeze to 0 WITHOUT deleting existing segments on disk.
        let meta_path = dir.join(FROZEN_META_FILE);
        let (has_frozen_meta, next_era_to_freeze) = match fs::read(&meta_path) {
            Ok(bytes) => {
                if bytes.len() != 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "corrupt {}: expected 8 bytes, got {}",
                            FROZEN_META_FILE,
                            bytes.len()
                        ),
                    ));
                }
                (true, u64::from_be_bytes(bytes[..8].try_into().unwrap()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (false, 0),
            Err(e) => return Err(e),
        };

        let mut segments: HashMap<StaticFileKind, Vec<Arc<SegmentMeta>>> =
            HashMap::new();

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            // Ignore interrupted temp files left behind by a crash.
            if name.ends_with(".tmp") {
                continue;
            }
            let Some((kind, era_id)) = parse_idx_filename(name) else {
                continue;
            };
            let (seg_path, idx_path, flt_path) = segment_paths(dir, kind, era_id);
            if has_frozen_meta && era_id >= next_era_to_freeze {
                log::warn!(
                    "Removing uncommitted static file segment {:?} era {} (next_era_to_freeze={})",
                    kind,
                    era_id,
                    next_era_to_freeze
                );
                let _ = fs::remove_file(&seg_path);
                let _ = fs::remove_file(&idx_path);
                let _ = fs::remove_file(&flt_path);
                continue;
            }
            if !seg_path.exists() {
                continue;
            }
            let meta = Arc::new(SegmentMeta::open_meta(
                kind, era_id, seg_path, idx_path, &flt_path,
            )?);
            segments.entry(kind).or_default().push(meta);
        }

        // Sort segments newest-era-first for faster lookups of recent cold data.
        for list in segments.values_mut() {
            list.sort_unstable_by(|a, b| b.era_id.cmp(&a.era_id));
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            segments: RwLock::new(segments),
            staged_segments: RwLock::new(HashMap::new()),
            fd_cache: Mutex::new(SegmentFdCache::new(MAX_OPEN_SEGMENT_HANDLES)),
            next_era_to_freeze: AtomicU64::new(next_era_to_freeze),
        })
    }

    pub fn dir(&self) -> &Path { &self.dir }

    pub fn next_era_to_freeze(&self) -> u64 {
        self.next_era_to_freeze.load(Ordering::Acquire)
    }

    pub fn mark_era_frozen(&self, era_id: u64) -> io::Result<()> {
        let next_era = era_id + 1;
        let current = self.next_era_to_freeze.load(Ordering::Acquire);
        if next_era <= current {
            return Ok(());
        }
        let meta_path = self.dir.join(FROZEN_META_FILE);
        let tmp_path = self.dir.join(format!("{}.tmp", FROZEN_META_FILE));
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(&next_era.to_be_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &meta_path)?;
        sync_dir(&self.dir)?;
        self.next_era_to_freeze.store(next_era, Ordering::Release);

        // Publish staged segments for all eras <= era_id now that they are committed.
        let mut to_publish = Vec::new();
        {
            let mut staged = self.staged_segments.write();
            let keys: Vec<(StaticFileKind, u64)> = staged
                .keys()
                .copied()
                .filter(|&(_, e)| e <= era_id)
                .collect();
            for k in keys {
                if let Some(meta) = staged.remove(&k) {
                    to_publish.push(meta);
                }
            }
        }
        if !to_publish.is_empty() {
            let mut segments = self.segments.write();
            for meta in to_publish {
                let list = segments.entry(meta.kind).or_default();
                list.retain(|r| r.era_id != meta.era_id);
                list.push(meta);
                list.sort_unstable_by(|a, b| b.era_id.cmp(&a.era_id));
            }
        }
        Ok(())
    }

    /// Atomically write a sorted, deduplicated era segment for `kind` with a
    /// companion Bloom filter sidecar (`.flt`).
    pub fn write_era_segment(
        &self, kind: StaticFileKind, era_id: u64,
        mut entries: Vec<([u8; 32], Vec<u8>)>,
    ) -> io::Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|a, b| a.0 == b.0);
        self.write_era_segment_streaming(kind, era_id, entries)
    }

    /// Write an era segment lazily by sorting/deduplicating only the 32-byte
    /// keys in memory and fetching each payload on demand inside the frame
    /// streaming loop (O(frame_size) payload RAM).
    pub fn write_era_segment_lazy<F>(
        &self, kind: StaticFileKind, era_id: u64, mut keys: Vec<[u8; 32]>,
        mut load_payload: F,
    ) -> io::Result<usize>
    where F: FnMut(&[u8; 32]) -> Option<Vec<u8>> {
        if keys.is_empty() {
            return Ok(0);
        }
        keys.sort_unstable();
        keys.dedup();

        let (seg_path, idx_path, flt_path) = segment_paths(&self.dir, kind, era_id);
        let seg_tmp = seg_path.with_extension("seg.tmp");
        let idx_tmp = idx_path.with_extension("idx.tmp");
        if era_id >= self.next_era_to_freeze.load(Ordering::Acquire) {
            self.fd_cache.lock().invalidate(kind, era_id);
            let _ = fs::remove_file(&seg_path);
            let _ = fs::remove_file(&idx_path);
            let _ = fs::remove_file(&flt_path);
        }

        let mut seg_writer = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&seg_tmp)?,
        );
        seg_writer.write_all(SEG_MAGIC_V2)?;
        let mut frame_offset = SEG_MAGIC_V2.len() as u64;

        let mut idx_writer = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&idx_tmp)?,
        );
        idx_writer.write_all(IDX_MAGIC_V2)?;
        // Placeholder entry count; backpatched after all payloads are streamed.
        idx_writer.write_all(&0u64.to_le_bytes())?;

        let mut bloom = StaticBloom::new(keys.len());
        let mut frame_raw: Vec<u8> = Vec::with_capacity(FRAME_TARGET_RAW_BYTES);
        let mut pending_idx: Vec<([u8; 32], u32, u32)> = Vec::new();
        let mut written_count = 0usize;

        let flush_frame =
            |frame_raw: &mut Vec<u8>,
             pending_idx: &mut Vec<([u8; 32], u32, u32)>,
             frame_offset: &mut u64,
             seg_writer: &mut BufWriter<File>,
             idx_writer: &mut BufWriter<File>|
             -> io::Result<()> {
                if pending_idx.is_empty() {
                    return Ok(());
                }
                let raw_len = u32::try_from(frame_raw.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "static file frame exceeds u32::MAX",
                    )
                })?;
                let mut encoder =
                    DeflateEncoder::new(Vec::new(), Compression::fast());
                encoder.write_all(frame_raw)?;
                let compressed = encoder.finish()?;
                if compressed.len() > MAX_STATIC_COMPRESSED_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "compressed static file frame exceeds max frame size ({} > {})",
                            compressed.len(),
                            MAX_STATIC_COMPRESSED_FRAME_BYTES
                        ),
                    ));
                }
                let compressed_len =
                    u32::try_from(compressed.len()).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "compressed static file frame exceeds u32::MAX",
                        )
                    })?;

                let this_frame_offset = *frame_offset;
                seg_writer.write_all(&compressed_len.to_le_bytes())?;
                seg_writer.write_all(&raw_len.to_le_bytes())?;
                seg_writer.write_all(&compressed)?;
                *frame_offset +=
                    FRAME_HEADER_SIZE as u64 + compressed.len() as u64;

                for (k, in_frame_off, rec_len) in pending_idx.drain(..) {
                    idx_writer.write_all(&k)?;
                    idx_writer.write_all(&this_frame_offset.to_le_bytes())?;
                    idx_writer.write_all(&in_frame_off.to_le_bytes())?;
                    idx_writer.write_all(&rec_len.to_le_bytes())?;
                }
                frame_raw.clear();
                Ok(())
            };

        for key in &keys {
            let Some(payload) = load_payload(key) else {
                continue;
            };
            if payload.len() > MAX_STATIC_RECORD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "static file record exceeds MAX_STATIC_RECORD_BYTES",
                ));
            }
            let len = u32::try_from(payload.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "static file record exceeds u32::MAX",
                )
            })?;
            bloom.insert(key);
            if !frame_raw.is_empty()
                && frame_raw.len() + payload.len() > FRAME_TARGET_RAW_BYTES
            {
                flush_frame(
                    &mut frame_raw,
                    &mut pending_idx,
                    &mut frame_offset,
                    &mut seg_writer,
                    &mut idx_writer,
                )?;
            }
            let in_frame_off = u32::try_from(frame_raw.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "static file in-frame offset exceeds u32::MAX",
                )
            })?;
            frame_raw.extend_from_slice(&payload);
            pending_idx.push((*key, in_frame_off, len));
            written_count += 1;
        }

        if written_count == 0 {
            drop(seg_writer);
            drop(idx_writer);
            let _ = fs::remove_file(&seg_tmp);
            let _ = fs::remove_file(&idx_tmp);
            return Ok(0);
        }

        flush_frame(
            &mut frame_raw,
            &mut pending_idx,
            &mut frame_offset,
            &mut seg_writer,
            &mut idx_writer,
        )?;

        let seg_file = seg_writer.into_inner()?;
        seg_file.sync_all()?;
        drop(seg_file);

        let mut idx_file = idx_writer.into_inner()?;
        idx_file.seek(SeekFrom::Start(IDX_MAGIC_V2.len() as u64))?;
        idx_file.write_all(&(written_count as u64).to_le_bytes())?;
        idx_file.sync_all()?;
        let idx_len = idx_file.metadata()?.len();
        drop(idx_file);

        bloom.write_atomic(&flt_path, idx_len)?;
        fs::rename(&seg_tmp, &seg_path)?;
        fs::rename(&idx_tmp, &idx_path)?;
        sync_dir(&self.dir)?;

        self.fd_cache.lock().invalidate(kind, era_id);
        let meta = Arc::new(SegmentMeta::open_meta(
            kind, era_id, seg_path, idx_path, &flt_path,
        )?);
        if era_id < self.next_era_to_freeze.load(Ordering::Acquire) {
            let mut segments = self.segments.write();
            let list = segments.entry(kind).or_default();
            list.retain(|r| r.era_id != era_id);
            list.push(meta);
            list.sort_unstable_by(|a, b| b.era_id.cmp(&a.era_id));
        } else {
            self.staged_segments.write().insert((kind, era_id), meta);
        }

        Ok(written_count)
    }

    /// Write an already-sorted, deduplicated era segment from any iterator.
    pub fn write_era_segment_streaming<I>(
        &self, kind: StaticFileKind, era_id: u64, entries: I,
    ) -> io::Result<usize>
    where I: IntoIterator<Item = ([u8; 32], Vec<u8>)> {
        let mut map: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        for (k, v) in entries {
            map.entry(k).or_insert(v);
        }
        let keys: Vec<[u8; 32]> = map.keys().copied().collect();
        self.write_era_segment_lazy(kind, era_id, keys, |k| map.remove(k))
    }

    pub fn get(&self, kind: StaticFileKind, key: &H256) -> io::Result<Option<Vec<u8>>> {
        let target: [u8; 32] = key.0;
        let metas: Vec<Arc<SegmentMeta>> = match self.segments.read().get(&kind) {
            Some(list) => list.clone(),
            None => return Ok(None),
        };
        let mut first_err: Option<io::Error> = None;
        for meta in metas {
            if !meta.may_contain(&target) {
                continue;
            }
            let handles = match self.fd_cache.lock().get_or_open(&meta) {
                Ok(h) => h,
                Err(e) => {
                    log::warn!(
                        "Failed to open static file segment {:?} era {}: {}",
                        meta.kind,
                        meta.era_id,
                        e
                    );
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
            };
            match meta.get_with_handles(&handles, &target) {
                Ok(Some(val)) => return Ok(Some(val)),
                Ok(None) => {}
                Err(e) => {
                    log::warn!(
                        "Failed to read static file segment {:?} era {}: {}",
                        meta.kind,
                        meta.era_id,
                        e
                    );
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_data_manager::{
        db_manager::DBManager, BlockExecutionResult,
        BlockExecutionResultWithEpoch, BlockTracesWithEpoch, DataVersionTuple,
    };
    use crate::pow::PowComputer;
    use cfx_execute_helper::exec_tracer::{
        BlockExecTraces, TransactionExecTraces,
    };
    use cfx_internal_common::DatabaseEncodable;
    use primitives::{
        block::Block,
        block_header::BlockHeaderBuilder,
        receipt::{BlockReceipts, Receipt, TransactionStatus},
        TransactionIndex,
    };
    use std::sync::Arc;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "{}_{}_{}",
                prefix,
                std::process::id(),
                rand::random::<u64>()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path { &self.0 }
    }

    impl Drop for TempDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn key_u64(n: u64) -> H256 {
        let mut h = H256::zero();
        h.as_bytes_mut()[24..32].copy_from_slice(&n.to_be_bytes());
        h
    }

    #[test]
    fn test_static_files_write_read_reopen_and_atomic_tmp_cleanup() {
        let dir = TempDir::new("cfx_static_files_test");
        let store = StaticFileStore::open(dir.path()).unwrap();

        let kinds = [
            StaticFileKind::Headers,
            StaticFileKind::Bodies,
            StaticFileKind::Receipts,
            StaticFileKind::Traces,
            StaticFileKind::TxIndices,
        ];
        for era in 0..2u64 {
            for (ki, &kind) in kinds.iter().enumerate() {
                let mut entries = Vec::new();
                for i in 0..20u64 {
                    let k = key_u64(era * 1000 + ki as u64 * 100 + i);
                    let v = format!("{}-{}-{}", kind.prefix(), era, i).into_bytes();
                    entries.push((k.0, v));
                }
                entries.push(entries[0].clone());
                let written = store.write_era_segment(kind, era, entries).unwrap();
                assert_eq!(written, 20);
            }
            store.mark_era_frozen(era).unwrap();
        }

        fs::write(dir.path().join("headers_000002.seg.tmp"), b"partial").unwrap();
        fs::write(dir.path().join("headers_000002.idx.tmp"), b"partial").unwrap();
        drop(store);

        let reopened = StaticFileStore::open(dir.path()).unwrap();
        assert_eq!(reopened.next_era_to_freeze(), 2);

        for era in 0..2u64 {
            for (ki, &kind) in kinds.iter().enumerate() {
                for i in 0..20u64 {
                    let k = key_u64(era * 1000 + ki as u64 * 100 + i);
                    let expected =
                        format!("{}-{}-{}", kind.prefix(), era, i).into_bytes();
                    assert_eq!(reopened.get(kind, &k).unwrap(), Some(expected));
                }
                assert_eq!(reopened.get(kind, &key_u64(999_999)).unwrap(), None);
            }
        }
    }

    #[test]
    fn test_static_files_corrupt_meta_and_absent_meta_behavior() {
        let dir = TempDir::new("cfx_static_meta_test");
        let store = StaticFileStore::open(dir.path()).unwrap();
        store
            .write_era_segment(StaticFileKind::Headers, 0, vec![(key_u64(1).0, b"h".to_vec())])
            .unwrap();
        drop(store);

        // Without frozen_era.meta, next_era_to_freeze MUST be 0 (not inferred from files),
        // and existing segments MUST be preserved and readable (not deleted).
        let reopened = StaticFileStore::open(dir.path()).unwrap();
        assert_eq!(reopened.next_era_to_freeze(), 0);
        assert_eq!(
            reopened.get(StaticFileKind::Headers, &key_u64(1)).unwrap(),
            Some(b"h".to_vec())
        );
        drop(reopened);

        // With frozen_era.meta present and set to 0, uncommitted era 0 IS removed.
        fs::write(dir.path().join(FROZEN_META_FILE), 0u64.to_be_bytes()).unwrap();
        let reopened_committed = StaticFileStore::open(dir.path()).unwrap();
        assert_eq!(reopened_committed.next_era_to_freeze(), 0);
        assert_eq!(
            reopened_committed
                .get(StaticFileKind::Headers, &key_u64(1))
                .unwrap(),
            None
        );
        drop(reopened_committed);

        // Corrupt frozen_era.meta (wrong length) MUST return Err.
        fs::write(dir.path().join(FROZEN_META_FILE), b"bad").unwrap();
        assert!(StaticFileStore::open(dir.path()).is_err());
    }

    #[test]
    fn test_db_manager_transparent_fallback_after_hot_prune() {
        let dir = TempDir::new("cfx_static_fallback_test");
        let db_dir = dir.path().join("sqlite");
        let sf_dir = dir.path().join("static_files");

        let pow = Arc::new(PowComputer::new(true));
        let mut db_man = DBManager::new_from_sqlite(&db_dir, pow);
        let store = Arc::new(StaticFileStore::open(&sf_dir).unwrap());
        db_man.set_static_files(store.clone());

        let header = BlockHeaderBuilder::new().with_height(42).build();
        let block_hash = header.hash();
        let block = Block::new(header.clone(), Vec::new());

        let exec_res: BlockExecutionResultWithEpoch = DataVersionTuple(
            H256::from_low_u64_be(1),
            BlockExecutionResult {
                block_receipts: Arc::new(BlockReceipts {
                    receipts: vec![Receipt {
                        accumulated_gas_used: 21000.into(),
                        gas_fee: 0.into(),
                        gas_sponsor_paid: false,
                        log_bloom: Default::default(),
                        logs: Vec::new(),
                        outcome_status: TransactionStatus::Success,
                        storage_sponsor_paid: false,
                        storage_collateralized: Vec::new(),
                        storage_released: Vec::new(),
                        burnt_gas_fee: None,
                    }],
                    block_number: 42,
                    secondary_reward: 0.into(),
                    tx_execution_error_messages: vec![String::new()],
                }),
                bloom: Default::default(),
            },
        );

        let traces: BlockTracesWithEpoch = DataVersionTuple(
            H256::from_low_u64_be(1),
            BlockExecTraces(vec![TransactionExecTraces(Vec::new())]),
        );

        let tx_hash = H256::from_low_u64_be(0xabcd);
        let tx_index = TransactionIndex {
            block_hash,
            real_index: 0,
            is_phantom: false,
            rpc_index: Some(0),
        };

        db_man.insert_block_header_to_db(&header);
        db_man.insert_block_body_to_db(&block);
        db_man.insert_block_execution_result_to_db(&block_hash, &exec_res);
        db_man.insert_block_traces_to_db(&block_hash, &traces);
        db_man.insert_transaction_index_to_db(&tx_hash, &tx_index);

        store
            .write_era_segment(
                StaticFileKind::Headers,
                0,
                vec![(
                    block_hash.0,
                    db_man.raw_block_header_from_db(&block_hash).unwrap().to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::Bodies,
                0,
                vec![(
                    block_hash.0,
                    db_man.raw_block_body_from_db(&block_hash).unwrap().to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::Receipts,
                0,
                vec![(
                    block_hash.0,
                    db_man
                        .raw_block_execution_result_from_db(&block_hash)
                        .unwrap()
                        .to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::Traces,
                0,
                vec![(
                    block_hash.0,
                    db_man.raw_block_traces_from_db(&block_hash).unwrap().to_vec(),
                )],
            )
            .unwrap();
        store
            .write_era_segment(
                StaticFileKind::TxIndices,
                0,
                vec![(
                    tx_hash.0,
                    db_man
                        .raw_transaction_index_from_db(&tx_hash)
                        .unwrap()
                        .to_vec(),
                )],
            )
            .unwrap();
        store.mark_era_frozen(0).unwrap();

        db_man.remove_block_header_from_db(&block_hash);
        db_man.remove_block_body_from_db(&block_hash);
        db_man.remove_block_execution_result_from_db(&block_hash);
        db_man.remove_block_trace_from_db(&block_hash);
        db_man.remove_transaction_index_from_db(&tx_hash);

        let got_header = db_man.block_header_from_db(&block_hash).expect("header");
        assert_eq!(got_header.hash(), block_hash);
        assert_eq!(got_header.height(), 42);

        let got_body = db_man.block_body_from_db(&block_hash).expect("body");
        assert_eq!(got_body.len(), 0);

        let got_exec = db_man
            .block_execution_result_from_db(&block_hash)
            .expect("exec_res");
        assert_eq!(got_exec.db_encode(), exec_res.db_encode());

        let got_traces = db_man.block_traces_from_db(&block_hash).expect("traces");
        assert_eq!(got_traces.db_encode(), traces.db_encode());

        let got_tx_idx = db_man
            .transaction_index_from_db(&tx_hash)
            .expect("tx_index");
        assert_eq!(got_tx_idx.block_hash, block_hash);
        assert_eq!(got_tx_idx.real_index, 0);
        assert_eq!(got_tx_idx.rpc_index, Some(0));
    }

    #[test]
    fn test_static_files_v2_compression_ratio_and_v1_compat() {
        let dir = TempDir::new("cfx_static_v2_compat_test");
        let store = StaticFileStore::open(dir.path()).unwrap();

        let mut entries = Vec::new();
        let mut raw_total = 0usize;
        for i in 0..500u64 {
            let k = key_u64(i);
            let mut v = format!("receipt-log-prefix-{:04}-", i % 5).into_bytes();
            v.extend(std::iter::repeat(b'A' + (i % 4) as u8).take(512));
            raw_total += v.len();
            entries.push((k.0, v));
        }
        assert_eq!(
            store
                .write_era_segment(StaticFileKind::Receipts, 1, entries.clone())
                .unwrap(),
            500
        );
        store.mark_era_frozen(1).unwrap();
        let (seg_path, _, _) = segment_paths(dir.path(), StaticFileKind::Receipts, 1);
        let seg_len = fs::metadata(&seg_path).unwrap().len() as usize;
        assert!(
            seg_len * 100 < raw_total * 45,
            "expected <45% compression ratio, got seg_len={} vs raw_total={}",
            seg_len,
            raw_total
        );
        for (k, expected) in &entries {
            assert_eq!(
                store.get(StaticFileKind::Receipts, &H256(*k)).unwrap().as_ref(),
                Some(expected)
            );
        }
        drop(store);

        // Hand-craft a legacy V1 segment (CFXSF001/CFXSI001) and verify read compat.
        let (v1_seg, v1_idx, _) = segment_paths(dir.path(), StaticFileKind::Headers, 0);
        let v1_key = key_u64(42).0;
        let v1_val = b"legacy-v1-header-rlp".to_vec();
        let mut seg_bytes = Vec::new();
        seg_bytes.extend_from_slice(SEG_MAGIC_V1);
        seg_bytes.extend_from_slice(&(v1_val.len() as u32).to_le_bytes());
        let payload_off = seg_bytes.len() as u64;
        seg_bytes.extend_from_slice(&v1_val);
        fs::write(&v1_seg, seg_bytes).unwrap();

        let mut idx_bytes = Vec::new();
        idx_bytes.extend_from_slice(IDX_MAGIC_V1);
        idx_bytes.extend_from_slice(&1u64.to_le_bytes());
        idx_bytes.extend_from_slice(&v1_key);
        idx_bytes.extend_from_slice(&payload_off.to_le_bytes());
        idx_bytes.extend_from_slice(&(v1_val.len() as u32).to_le_bytes());
        fs::write(&v1_idx, idx_bytes).unwrap();

        let reopened = StaticFileStore::open(dir.path()).unwrap();
        assert_eq!(
            reopened.get(StaticFileKind::Headers, &H256(v1_key)).unwrap(),
            Some(v1_val)
        );
        for (k, expected) in &entries {
            assert_eq!(
                reopened.get(StaticFileKind::Receipts, &H256(*k)).unwrap().as_ref(),
                Some(expected)
            );
        }
        drop(reopened);

        // Corrupt a byte inside the `.flt` bitset while preserving file length;
        // reopen must detect the checksum mismatch and fall back to `.idx` lookup.
        let (_, _, flt_path) = segment_paths(dir.path(), StaticFileKind::Receipts, 1);
        let mut flt_bytes = fs::read(&flt_path).unwrap();
        let last = flt_bytes.len() - 1;
        flt_bytes[last] ^= 0xFF;
        fs::write(&flt_path, flt_bytes).unwrap();

        let reopened_bad_flt = StaticFileStore::open(dir.path()).unwrap();
        assert_eq!(
            reopened_bad_flt
                .get(StaticFileKind::Receipts, &H256(entries[0].0))
                .unwrap()
                .as_ref(),
            Some(&entries[0].1)
        );
    }
}
