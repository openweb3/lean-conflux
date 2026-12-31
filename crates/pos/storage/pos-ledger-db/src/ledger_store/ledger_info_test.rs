// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::*;
use crate::{change_set::ChangeSet, PosLedgerDB};
use diem_types::{
    proptest_types::{AccountInfoUniverse, LedgerInfoWithSignaturesGen},
    transaction::Version,
};
use proptest::{collection::vec, prelude::*};
use std::path::Path;
use tempfile::TempDir;

fn arb_ledger_infos_with_sigs(
) -> impl Strategy<Value = Vec<LedgerInfoWithSignatures>> {
    (
        any_with::<AccountInfoUniverse>(3),
        vec((any::<LedgerInfoWithSignaturesGen>(), 1..10usize), 1..10),
    )
        .prop_map(|(mut universe, gens)| {
            let ledger_infos_with_sigs: Vec<_> = gens
                .into_iter()
                .map(|(ledger_info_gen, block_size)| {
                    ledger_info_gen.materialize(&mut universe, block_size)
                })
                .collect();
            assert_eq!(get_first_epoch(&ledger_infos_with_sigs), 0);
            ledger_infos_with_sigs
        })
}

fn get_first_epoch(ledger_infos_with_sigs: &[LedgerInfoWithSignatures]) -> u64 {
    ledger_infos_with_sigs
        .first()
        .unwrap()
        .ledger_info()
        .epoch()
}

fn get_last_epoch(ledger_infos_with_sigs: &[LedgerInfoWithSignatures]) -> u64 {
    ledger_infos_with_sigs.last().unwrap().ledger_info().epoch()
}

fn get_last_version(
    ledger_infos_with_sigs: &[LedgerInfoWithSignatures],
) -> Version {
    ledger_infos_with_sigs
        .last()
        .unwrap()
        .ledger_info()
        .version()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20))]

    #[test]
    fn test_epoch_ending_ledger_infos_iter(
        (ledger_infos_with_sigs, start_epoch, end_epoch) in arb_ledger_infos_with_sigs()
            .prop_flat_map(|ledger_infos_with_sigs| {
                let first_epoch = get_first_epoch(&ledger_infos_with_sigs);
                let last_epoch = get_last_epoch(&ledger_infos_with_sigs);
                (
                    Just(ledger_infos_with_sigs),
                    first_epoch..=last_epoch,
                )
            })
            .prop_flat_map(|(ledger_infos_with_sigs, start_epoch)| {
                let last_epoch = get_last_epoch(&ledger_infos_with_sigs);
                (
                    Just(ledger_infos_with_sigs),
                    Just(start_epoch),
                    (start_epoch..=last_epoch),
                )
            })
    ) {
        let tmp_dir = TempDir::new().unwrap();
        let db = set_up(&tmp_dir, &ledger_infos_with_sigs);

        let actual = db
            .ledger_store
            .get_epoch_ending_ledger_info_iter(start_epoch, end_epoch)
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap();

        let expected: Vec<_> = ledger_infos_with_sigs
            .into_iter()
            .filter(|ledger_info_with_sigs| {
                let li = ledger_info_with_sigs.ledger_info();
                start_epoch <= li.epoch()
                    && li.epoch() < end_epoch
                    && li.next_epoch_state().is_some()
            }).collect();
        prop_assert_eq!(actual, expected);
    }

    #[test]
    fn test_get_epoch(
        (ledger_infos_with_sigs, version) in arb_ledger_infos_with_sigs()
            .prop_flat_map(|ledger_infos_with_sigs| {
                let last_version = get_last_version(&ledger_infos_with_sigs);
                (
                    Just(ledger_infos_with_sigs),
                    0..=last_version,
                )
            })
    ) {
        let tmp_dir = TempDir::new().unwrap();
        let db = set_up(&tmp_dir, &ledger_infos_with_sigs);

        let actual = db.ledger_store.get_epoch(version).unwrap();
        // Find the first LI that is at or after version.
        let index = ledger_infos_with_sigs
            .iter()
            .position(|x| x.ledger_info().version() >= version)
            .unwrap();
        let expected = ledger_infos_with_sigs[index].ledger_info().epoch();
        prop_assert_eq!(actual, expected);
    }

    #[test]
    fn test_get_epoch_state(ledger_infos_with_sigs in arb_ledger_infos_with_sigs()) {
        let tmp_dir = TempDir::new().unwrap();
        let db = set_up(&tmp_dir, &ledger_infos_with_sigs);

        assert!(db.ledger_store.get_epoch_state(0).is_err());

        for li_with_sigs in ledger_infos_with_sigs {
            let li = li_with_sigs.ledger_info();
            if li.next_epoch_state().is_some() {
                assert_eq!(
                    db.ledger_store.get_epoch_state(li.epoch()+1).unwrap(),
                    *li.next_epoch_state().unwrap(),
                );
            }

        }
    }

    /*
    #[test]
    fn test_get_startup_info(
        (ledger_infos_with_sigs, txn_infos) in arb_ledger_infos_with_sigs()
            .prop_flat_map(|lis| {
                let num_committed_txns = get_last_version(&lis) as usize + 1;
                (
                    Just(lis),
                    vec(any::<TransactionInfo>(), num_committed_txns..num_committed_txns + 10),
                )
            })
    ) {
        let tmp_dir = TempDir::new().unwrap();
        let db = set_up(&tmp_dir, &ledger_infos_with_sigs);
        put_transaction_infos(&db, &txn_infos);

        let startup_info = db.ledger_store.get_startup_info().unwrap().unwrap();
        let latest_li = ledger_infos_with_sigs.last().unwrap().ledger_info();
        assert_eq!(startup_info.latest_ledger_info, *ledger_infos_with_sigs.last().unwrap());
        let expected_epoch_state = if latest_li.next_epoch_state().is_none() {
            Some(db.ledger_store.get_epoch_state(latest_li.epoch()).unwrap())
        } else {
            None
        };
        assert_eq!(startup_info.latest_epoch_state, expected_epoch_state);
        let committed_version = get_last_version(&ledger_infos_with_sigs);
        assert_eq!(
            startup_info.committed_tree_state.account_state_root_hash,
            txn_infos[committed_version as usize].state_root_hash(),
        );
        let synced_version = (txn_infos.len() - 1) as u64;
        if synced_version > committed_version {
            assert_eq!(
                startup_info.synced_tree_state.unwrap().account_state_root_hash,
                txn_infos.last().unwrap().state_root_hash(),
            );
        } else {
            assert!(startup_info.synced_tree_state.is_none());
        }
    }*/
}

fn set_up(
    path: &impl AsRef<Path>,
    ledger_infos_with_sigs: &[LedgerInfoWithSignatures],
) -> PosLedgerDB {
    let db = PosLedgerDB::new_for_test(path);
    let store = &db.ledger_store;

    // Write LIs to DB.
    let mut cs = ChangeSet::new();
    ledger_infos_with_sigs
        .iter()
        .map(|info| store.put_ledger_info(info, &mut cs))
        .collect::<Result<Vec<_>>>()
        .unwrap();
    store.db.write_schemas(cs.batch, true).unwrap();
    store
        .set_latest_ledger_info(ledger_infos_with_sigs.last().unwrap().clone());

    db
}

#[allow(unused)]
fn put_transaction_infos(db: &PosLedgerDB, txn_infos: &[TransactionInfo]) {
    let mut cs = ChangeSet::new();
    db.ledger_store
        .put_transaction_infos(0, txn_infos, &mut cs)
        .unwrap();
    db.db.write_schemas(cs.batch, true).unwrap()
}

#[test]
fn test_get_committed_blocks_after() {
    use diem_types::{
        block_info::PivotBlockDecision, committed_block::CommittedBlock,
    };

    let tmp_dir = TempDir::new().unwrap();
    let db = PosLedgerDB::new_for_test(&tmp_dir);
    let store = &db.ledger_store;

    let hash_u64 = |v: u64| {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&v.to_be_bytes());
        HashValue::new(bytes)
    };
    let make_block = |idx: u64, parent: HashValue| {
        let pivot_bytes =
            bcs::to_bytes(&(idx, format!("0x{:064x}", 0x1000 + idx))).unwrap();
        CommittedBlock {
            hash: hash_u64(idx),
            miner: None,
            parent_hash: parent,
            epoch: 1,
            round: idx,
            pivot_decision: PivotBlockDecision::from_bytes(&pivot_bytes)
                .unwrap(),
            version: idx,
            timestamp: idx,
            view: idx,
            is_skipped: false,
        }
    };

    let b1 = make_block(1, HashValue::zero());
    let b2 = make_block(2, b1.hash);
    let b3 = make_block(3, b2.hash);
    let mut cs = ChangeSet::new();
    store.put_committed_block(&b1, &mut cs).unwrap();
    store.put_committed_block(&b2, &mut cs).unwrap();
    store.put_committed_block(&b3, &mut cs).unwrap();
    store.db.write_schemas(cs.batch, true).unwrap();

    // Same block returns empty and reached_target = true.
    assert_eq!(
        store
            .get_committed_blocks_after(&b1.hash, &b1.hash, 10)
            .unwrap(),
        Some((vec![], b1.hash, true))
    );

    // One-block advance reuses up_to_block and returns its pivot decision.
    assert_eq!(
        store
            .get_committed_blocks_after(&b1.hash, &b2.hash, 10)
            .unwrap(),
        Some((vec![(b2.hash, b2.pivot_decision.block_hash.0)], b2.hash, true))
    );

    // Pagination stops at `limit` and sets reached_target = false.
    assert_eq!(
        store
            .get_committed_blocks_after(&b1.hash, &b3.hash, 1)
            .unwrap(),
        Some((
            vec![(b2.hash, b2.pivot_decision.block_hash.0)],
            b2.hash,
            false
        ))
    );

    // Missing endpoint or reversed order returns Ok(None).
    let missing = hash_u64(999);
    assert_eq!(
        store
            .get_committed_blocks_after(&b1.hash, &missing, 10)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .get_committed_blocks_after(&b3.hash, &b1.hash, 10)
            .unwrap(),
        None
    );
}
