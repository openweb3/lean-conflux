// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Saved snapshot window boundaries, the restart points after an unclean stop.
//!
//! The delta tries of recent epochs live in memory and are saved only on a
//! clean shutdown. To execute the first epoch of a window, however, only two
//! things are needed: the snapshot on disk (or one that it can be rolled back
//! to) and the delta trie of the last epoch of the previous window. So these
//! boundary epochs are saved together with every snapshot transition. After a
//! kill the node executes at most the epochs since such a boundary again.
//!
//! Rows are stored in `CF_WINDOW_DELTA` under `[epoch_id][row: u64 BE]`. Row 0
//! holds the epoch metadata, the other rows hold trie nodes. Rows of the clean
//! shutdown checkpoint have 8-byte keys and do not collide with them.

use std::collections::HashMap;

use primitives::EpochId;

use super::{
    delta_mpt::{ByteCursor, V2DeltaMpt},
    rocksdb_store::{V2RocksDb, WriteOp, CF_WINDOW_DELTA},
    state_manager::{
        decode_epoch_meta, encode_epoch_meta, h256_from_bytes, V2EpochMeta,
    },
};
use crate::impls::errors::*;

const BOUNDARY_MAGIC: &[u8; 8] = b"V2WB0001";

#[derive(Clone, Copy)]
struct SavedBoundary {
    height: u64,
    node_rows: u64,
}

/// The boundary epochs that are on disk.
#[derive(Clone, Default)]
pub struct SavedBoundaries(HashMap<EpochId, SavedBoundary>);

fn row_key(epoch_id: &EpochId, row: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(40);
    key.extend_from_slice(epoch_id.as_bytes());
    key.extend_from_slice(&row.to_be_bytes());
    key
}

fn encode(meta: &V2EpochMeta) -> (Vec<WriteOp>, SavedBoundary) {
    let mut next_row = 1;
    let mut nodes = Vec::new();
    let delta_row = match &meta.delta_root {
        None => 0,
        Some(root) => V2DeltaMpt::serialize_node(
            root,
            &mut next_row,
            &mut HashMap::new(),
            &mut nodes,
        ),
    };
    let node_rows = nodes.len() as u64;
    let mut ops: Vec<WriteOp> = nodes
        .into_iter()
        .map(|(row, node)| {
            (CF_WINDOW_DELTA, row_key(&meta.epoch_id, row), Some(node))
        })
        .collect();
    let mut buf = BOUNDARY_MAGIC.to_vec();
    buf.extend_from_slice(&node_rows.to_be_bytes());
    encode_epoch_meta(&mut buf, meta, delta_row);
    ops.push((CF_WINDOW_DELTA, row_key(&meta.epoch_id, 0), Some(buf)));
    let saved = SavedBoundary {
        height: meta.height,
        node_rows,
    };
    (ops, saved)
}

fn decode(rows: HashMap<u64, Vec<u8>>) -> Result<(V2EpochMeta, SavedBoundary)> {
    let buf = rows.get(&0).ok_or_else(|| {
        Error::Msg("v2 window boundary has no metadata".into())
    })?;
    let mut cur = ByteCursor::new(buf, "v2 window boundary");
    if cur.take_slice(8)? != BOUNDARY_MAGIC {
        return Err(Error::Msg("unknown v2 window boundary format".into()));
    }
    let node_rows = cur.take_u64()?;
    let (mut meta, delta_row) = decode_epoch_meta(&mut cur)?;
    if delta_row != 0 {
        meta.delta_root = Some(V2DeltaMpt::deserialize_node(
            delta_row,
            &rows,
            &mut HashMap::new(),
        )?);
    }
    let saved = SavedBoundary {
        height: meta.height,
        node_rows,
    };
    Ok((meta, saved))
}

impl SavedBoundaries {
    pub fn load(db: &V2RocksDb) -> Result<(Self, Vec<V2EpochMeta>)> {
        let mut by_epoch: HashMap<EpochId, HashMap<u64, Vec<u8>>> =
            HashMap::new();
        db.for_each_kv_cf(CF_WINDOW_DELTA, |key, value| {
            if key.len() == 40 {
                let epoch_id = h256_from_bytes(&key[..32])?;
                let row = u64::from_be_bytes(key[32..].try_into().unwrap());
                by_epoch
                    .entry(epoch_id)
                    .or_default()
                    .insert(row, value.to_vec());
            }
            Ok(())
        })?;
        let mut saved = Self::default();
        let mut metas = Vec::with_capacity(by_epoch.len());
        for (epoch_id, rows) in by_epoch {
            let (meta, boundary) = decode(rows)?;
            saved.0.insert(epoch_id, boundary);
            metas.push(meta);
        }
        Ok((saved, metas))
    }

    /// The writes that save the boundaries among `epochs` above `min_height`
    /// and delete the saved ones that are not above it. Also returns what is
    /// on disk after these writes.
    pub fn prepare_update(
        &self, epochs: &HashMap<EpochId, V2EpochMeta>, window: u32,
        min_height: u64,
    ) -> (Vec<WriteOp>, Self) {
        let mut ops = Vec::new();
        let mut saved = self.clone();
        saved.0.retain(|epoch_id, boundary| {
            let keep = boundary.height > min_height;
            if !keep {
                for row in 0..=boundary.node_rows {
                    ops.push((CF_WINDOW_DELTA, row_key(epoch_id, row), None));
                }
            }
            keep
        });
        for (epoch_id, meta) in epochs {
            if meta.delta_trie_height == window
                && meta.height > min_height
                && !saved.0.contains_key(epoch_id)
            {
                let (rows, boundary) = encode(meta);
                ops.extend(rows);
                saved.0.insert(*epoch_id, boundary);
            }
        }
        (ops, saved)
    }
}
