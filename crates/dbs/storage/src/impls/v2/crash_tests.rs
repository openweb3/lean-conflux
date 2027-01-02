// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Recovery after SIGKILL or power loss.
//!
//! Dropping a `StateManager` shuts it down cleanly, so an unclean stop is
//! simulated by copying the files of a running manager: this is what a killed
//! process leaves behind.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

use cfx_internal_common::StateRootWithAuxInfo;
use primitives::{EpochId, StorageKey, StorageKeyWithSpace};

use super::tests::{
    addr_bytes, epoch_id_from_u64, make_archive_manager, make_manager,
    slot_bytes, TempDir,
};
use crate::{
    impls::state_manager::StateManager,
    state::StateTrait,
    state_manager::{StateIndex, StateManagerTrait},
    StorageEngine,
};

const WINDOW: u32 = 7;
/// `DEFERRED_STATE_EPOCH_COUNT` in the consensus code.
const DEFERRED: u64 = 5;
const CONTRACT: u64 = 0x77;

type Model = BTreeMap<Vec<u8>, Vec<u8>>;

/// An account write, a slot write, a slot delete and sometimes the removal of
/// the whole contract storage. The last one makes the state root depend on
/// which keys were deleted in earlier windows.
fn write_epoch(
    state: &mut dyn StateTrait, model: &mut Model, height: u64, fork: u64,
) {
    let contract = addr_bytes(CONTRACT);
    let mut set = |key: StorageKeyWithSpace, value: String| {
        model.insert(key.to_key_bytes(), value.clone().into_bytes());
        state
            .set(key, value.into_bytes().into_boxed_slice())
            .unwrap();
    };
    set(
        StorageKey::AccountKey(&addr_bytes(1)).with_native_space(),
        format!("tip-{height}-{fork}"),
    );
    set(
        StorageKey::AccountKey(&addr_bytes(1000 + height)).with_native_space(),
        format!("new-{height}-{fork}"),
    );
    let slot = |i: u64| slot_bytes(i % 11);
    let written = slot(height * 2 + fork);
    set(
        StorageKey::StorageKey {
            address_bytes: &contract,
            storage_key: &written,
        }
        .with_native_space(),
        format!("slot-{height}-{fork}"),
    );
    let deleted = slot(height * 5 + 3);
    let deleted = StorageKey::StorageKey {
        address_bytes: &contract,
        storage_key: &deleted,
    }
    .with_native_space();
    state.delete(deleted).unwrap();
    model.remove(&deleted.to_key_bytes());
    if (height + fork) % 9 == 0 {
        let all = StorageKey::StorageRootKey(&contract).with_native_space();
        state.delete_all(all).unwrap();
        let prefix = all.to_key_bytes();
        model.retain(|k, _| !k.starts_with(&prefix));
    }
}

/// A chain with the state roots that the v1 engine computes for it.
#[derive(Clone)]
struct Chain {
    epochs: Vec<EpochId>,
    roots: Vec<StateRootWithAuxInfo>,
    models: Vec<Model>,
    forks: Vec<u64>,
}

impl Chain {
    /// The chain has `fork` 0 up to `fork_after`, and `fork` above it.
    fn new(len: u64, fork_after: u64, fork: u64) -> Self {
        let mut chain = Chain {
            epochs: vec![],
            roots: vec![],
            models: vec![],
            forks: vec![],
        };
        for height in 0..=len {
            let tag = if height > fork_after { fork } else { 0 };
            chain.forks.push(tag);
            chain
                .epochs
                .push(epoch_id_from_u64(1 + height + tag * 10_000));
        }
        let dir = TempDir::new();
        let v1 = make_manager(
            dir.path().to_str().unwrap(),
            StorageEngine::V1,
            WINDOW,
            false,
        );
        for height in 0..=len {
            let mut model = chain.models.last().cloned().unwrap_or_default();
            let root = chain.execute(&v1, height, &mut model);
            chain.roots.push(root);
            chain.models.push(model);
        }
        chain
    }

    fn execute(
        &self, m: &Arc<StateManager>, height: u64, model: &mut Model,
    ) -> StateRootWithAuxInfo {
        let h = height as usize;
        let mut state = if height == 0 {
            m.get_state_for_genesis_write()
        } else {
            m.get_state_for_next_epoch(
                StateIndex::new_for_next_epoch(
                    &self.epochs[h - 1],
                    &self.roots[h - 1],
                    height - 1,
                    WINDOW,
                ),
                false,
            )
            .unwrap()
            .unwrap_or_else(|| panic!("no parent state at height {height}"))
        };
        write_epoch(&mut *state, model, height, self.forks[h]);
        let root = state.compute_state_root().unwrap();
        state.commit(self.epochs[h]).unwrap();
        root
    }

    fn run(&self, m: &Arc<StateManager>, from: u64, to: u64) {
        for height in from..=to {
            let root = self.execute(m, height, &mut Model::new());
            assert_eq!(
                root.state_root, self.roots[height as usize].state_root,
                "state root at height {height}"
            );
        }
    }

    /// The height after which the consensus code starts to execute again. It
    /// has commitments up to height `known`.
    fn resume_height(&self, m: &Arc<StateManager>, known: u64) -> u64 {
        let mut live = 0;
        for height in (1..=known).rev() {
            let h = height as usize;
            let index =
                StateIndex::new_for_readonly(&self.epochs[h], &self.roots[h]);
            if m.has_live_state(index).unwrap() {
                live += 1;
            } else {
                live = 0;
            }
            if live > DEFERRED || m.can_resume_after(&self.epochs[h]) {
                return height;
            }
        }
        0
    }

    /// What a node does when it starts: commit the genesis state, then
    /// execute again from the best saved state.
    fn restart(&self, m: &Arc<StateManager>, known: u64, to: u64) -> u64 {
        self.run(m, 0, 0);
        let resumed = self.resume_height(m, known);
        // A node can not execute everything again: it keeps only recent
        // epochs and has to start from one of them.
        assert!(
            resumed + 2 * WINDOW as u64 >= known,
            "resumed at {resumed}, known {known}"
        );
        m.check_can_execute_after(&self.epochs[resumed as usize])
            .unwrap();
        self.run(m, resumed + 1, to);
        resumed
    }

    fn check_values(&self, m: &Arc<StateManager>, tip: u64) {
        self.check_values_from(m, 0, tip);
    }

    /// Check the values of all heights from `first` if `m` is an archive, and
    /// of the tip otherwise.
    fn check_values_from(&self, m: &Arc<StateManager>, first: u64, tip: u64) {
        let v2 = m.get_v2_manager().unwrap();
        let first = if v2.archive.is_some() { first } else { tip };
        for height in first..=tip {
            let h = height as usize;
            let state = m
                .get_state_no_commit(
                    StateIndex::new_for_readonly(
                        &self.epochs[h],
                        &self.roots[h],
                    ),
                    false,
                    None,
                )
                .unwrap()
                .unwrap_or_else(|| panic!("no state at height {height}"));
            for key in self.models[tip as usize]
                .keys()
                .chain(self.models[h].keys())
            {
                let expected = self.models[h].get(key).map(|v| &v[..]);
                let storage_key = StorageKeyWithSpace::from_key_bytes::<
                    primitives::SkipInputCheck,
                >(key);
                assert_eq!(
                    state.get(storage_key).unwrap().as_deref(),
                    expected,
                    "value at height {height} with tip {tip}"
                );
                if v2.archive.is_some() {
                    assert_eq!(
                        v2.archive_get_at_height(height, key)
                            .unwrap()
                            .as_deref(),
                        expected,
                        "archive value at height {height} with tip {tip}"
                    );
                }
            }
        }
    }
}

fn open(dir: &TempDir, archive: bool) -> Arc<StateManager> {
    let path = dir.path().to_str().unwrap();
    if archive {
        make_archive_manager(path, WINDOW)
    } else {
        make_manager(path, StorageEngine::V2, WINDOW, false)
    }
}

/// The files that a kill at this moment leaves behind. RocksDB compacts in the
/// background, so the copy is repeated until no file changed during it.
fn killed(running: &TempDir) -> TempDir {
    fn list(dir: &Path, files: &mut Vec<(PathBuf, u64)>) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                list(&entry.path(), files)?;
            } else {
                files.push((entry.path(), metadata.len()));
            }
        }
        Ok(())
    }
    fn try_copy(running: &Path, image: &Path) -> io::Result<bool> {
        let (mut before, mut after) = (Vec::new(), Vec::new());
        list(running, &mut before)?;
        for (file, _) in &before {
            let target = image.join(file.strip_prefix(running).unwrap());
            fs::create_dir_all(target.parent().unwrap())?;
            fs::copy(file, target)?;
        }
        list(running, &mut after)?;
        before.sort();
        after.sort();
        Ok(before == after)
    }
    for _ in 0..100 {
        let image = TempDir::new();
        if matches!(try_copy(running.path(), image.path()), Ok(true)) {
            return image;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("the database files keep changing");
}

fn check_kill_at_every_height(archive: bool) {
    let w = WINDOW as u64;
    let last = 5 * w + 1;
    let chain = Chain::new(last + w + 2, u64::MAX, 0);
    let dir = TempDir::new();
    let m = open(&dir, archive);
    chain.run(&m, 0, 0);
    for height in 1..=last {
        chain.run(&m, height, height);
        let image = killed(&dir);
        let m = open(&image, archive);
        let tip = height + w + 2;
        let resumed = chain.restart(&m, height, tip);
        // The first snapshot is written at height 2w + 1. From then on at
        // most one window is executed again.
        if height > 2 * w {
            assert_eq!(resumed, (height - 1) / w * w, "killed at {height}");
        }
        chain.check_values(&m, tip);
    }
}

#[test]
fn test_v2_full_recovers_when_killed_at_any_height() {
    check_kill_at_every_height(false);
}

#[test]
fn test_v2_archive_recovers_when_killed_at_any_height() {
    check_kill_at_every_height(true);
}

/// A reorg during the restart, or a block database that lost its newest
/// blocks in a power loss: the saved state is ahead of the chain.
fn check_state_ahead_of_chain(archive: bool) {
    let w = WINDOW as u64;
    for height in [3 * w, 4 * w + 1, 4 * w + 3, 5 * w, 5 * w + 1] {
        let old = Chain::new(height, u64::MAX, 0);
        let dir = TempDir::new();
        let m = open(&dir, archive);
        old.run(&m, 0, height);
        for lost in [1, 3, w - 1, w + 1] {
            let known = height - lost;
            let tip = height + w + 2;
            let image = killed(&dir);
            let m = open(&image, archive);
            let chain = Chain::new(tip, known, 1);
            chain.restart(&m, known, tip);
            chain.check_values(&m, tip);
        }
    }
}

#[test]
fn test_v2_full_recovers_when_state_is_ahead_of_chain() {
    check_state_ahead_of_chain(false);
}

#[test]
fn test_v2_archive_recovers_when_state_is_ahead_of_chain() {
    check_state_ahead_of_chain(true);
}

/// Kill, kill again soon after the restart, then stop cleanly.
fn check_repeated_stops(archive: bool) {
    let w = WINDOW as u64;
    let chain = Chain::new(9 * w, u64::MAX, 0);
    for height in [2 * w + 1, 4 * w, 4 * w + 1, 6 * w + 3] {
        for again in [0, 1, 3, w] {
            let dir = TempDir::new();
            let m = open(&dir, archive);
            chain.run(&m, 0, height);
            let first = killed(&dir);

            let m = open(&first, archive);
            let resumed = chain.restart(&m, height, 0);
            chain.run(&m, resumed + 1, resumed + again);
            let second = killed(&first);

            let m = open(&second, archive);
            let known = height.max(resumed + again);
            let stop = known + 2;
            chain.restart(&m, known, stop);
            drop(m);

            let m = open(&second, archive);
            chain.restart(&m, stop, stop + w + 1);
            chain.check_values(&m, stop + w + 1);
        }
    }
}

#[test]
fn test_v2_full_recovers_from_repeated_stops() {
    check_repeated_stops(false);
}

#[test]
fn test_v2_archive_recovers_from_repeated_stops() {
    check_repeated_stops(true);
}

/// A clean stop must work at every height too. Soon after a new window starts
/// fewer than `DEFERRED` epochs are live.
#[test]
fn test_v2_recovers_from_clean_stop_at_any_height() {
    let w = WINDOW as u64;
    let last = 5 * w + 1;
    let chain = Chain::new(last, u64::MAX, 0);
    for archive in [false, true] {
        let dir = TempDir::new();
        let mut m = open(&dir, archive);
        chain.run(&m, 0, 1);
        for height in 2..=last {
            drop(m);
            m = open(&dir, archive);
            chain.restart(&m, height - 1, height);
            chain.check_values(&m, height);
        }
    }
}

/// A reorg below the persisted archive tip removes persisted history. A kill
/// right after that must not leave history and flat tip on different forks.
#[test]
fn test_v2_archive_recovers_when_killed_after_reorg() {
    let w = WINDOW as u64;
    let boundary = 4 * w;
    let old = Chain::new(boundary + w, u64::MAX, 0);
    for fork_after in [boundary - 3, boundary - 1, boundary] {
        let new = Chain::new(boundary + 2 * w, fork_after, 2);
        for executed in 1..=5 {
            let dir = TempDir::new();
            let m = open(&dir, true);
            old.run(&m, 0, boundary + 1);
            new.run(&m, fork_after + 1, fork_after + executed);
            // The node may go on with either chain.
            for (chain, known) in
                [(&old, boundary + 1), (&new, fork_after + executed)]
            {
                let image = killed(&dir);
                let m = open(&image, true);
                chain.restart(&m, known, known);
                chain.check_values(&m, known);
                let tip = boundary + w;
                chain.run(&m, known + 1, tip);
                chain.check_values(&m, tip);
            }
        }
    }
}

/// A node that synced from a snapshot has no delta tries of older epochs. It
/// continues from that snapshot until two more windows are complete.
#[test]
fn test_v2_recovers_when_killed_after_snapshot_sync() {
    let w = WINDOW as u64;
    let synced = 2 * w;
    let chain = Chain::new(synced + 4 * w, u64::MAX, 0);

    let source_dir = TempDir::new();
    let source = open(&source_dir, false);
    chain.run(&source, 0, synced + w + 1);
    let source = source.get_v2_manager().unwrap();
    let snapshot = chain.epochs[synced as usize];
    assert_eq!(*source.current_snapshot_epoch.read(), snapshot);
    let (keys, values): (Vec<_>, Vec<_>) = source
        .db
        .scan_snapshot_kv_range(&[], None)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.to_vec()))
        .unzip();
    let parent = chain.epochs[w as usize];
    let parent_root = source.snapshot_roots_by_epoch.read()[&parent];
    let root = *source.current_snapshot_root.read();

    for archive in [false, true] {
        let mut chain = chain.clone();
        let dir = TempDir::new();
        let m = open(&dir, archive);
        chain.run(&m, 0, 0);
        let mut restorer = m
            .get_v2_manager()
            .unwrap()
            .begin_streaming_snapshot_restore(snapshot, root)
            .unwrap();
        restorer.append_chunk(&keys, &values).unwrap();
        restorer
            .finalize(
                synced,
                Some((parent, parent_root)),
                chain.roots[synced as usize].state_root.delta_root,
            )
            .unwrap();

        for height in synced + 1..=synced + 3 * w {
            chain.roots[height as usize] =
                chain.execute(&m, height, &mut Model::new());
            let image = killed(&dir);
            let m = open(&image, archive);
            let resumed = chain.restart(&m, height, height);
            assert!(resumed >= synced, "{resumed} when killed at {height}");
            chain.check_values_from(&m, synced + 1, height);
        }
    }
}

/// Without a saved boundary the node must refuse to go on, with a message that
/// tells what to do.
#[test]
fn test_v2_reports_missing_boundaries_after_kill() {
    use super::rocksdb_store::CF_WINDOW_DELTA;
    let w = WINDOW as u64;
    let chain = Chain::new(5 * w + 1, u64::MAX, 0);
    let dir = TempDir::new();
    let m = open(&dir, false);
    chain.run(&m, 0, 5 * w + 1);
    m.get_v2_manager()
        .unwrap()
        .db
        .clear_cf(CF_WINDOW_DELTA)
        .unwrap();
    let image = killed(&dir);
    let m = open(&image, false);
    chain.run(&m, 0, 0);
    assert_eq!(chain.resume_height(&m, 5 * w + 1), 0);
    for height in [0, 3 * w, 4 * w, 5 * w] {
        let error = m
            .check_can_execute_after(&chain.epochs[height as usize])
            .unwrap_err()
            .to_string();
        assert!(error.contains("sync again"), "{error}");
    }
}
