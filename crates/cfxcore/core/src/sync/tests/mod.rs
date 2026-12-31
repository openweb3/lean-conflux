// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    block_data_manager::DbType,
    sync::{
        utils::{create_simple_block_impl, initialize_synchronization_graph},
        SynchronizationGraphNode,
    },
};
use cfx_parameters::consensus::GENESIS_GAS_LIMIT;
use cfx_types::{BigEndianHash, H256, U256};
use primitives::{Block, BlockHeader};
use std::{
    fs,
    sync::Arc,
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[test]
fn test_remove_expire_blocks() {
    {
        let (sync, _, _, _) = initialize_synchronization_graph(
            "./test.db/",
            1,
            1,
            1,
            1,
            50000,
            DbType::Rocksdb,
        );
        // test initialization
        {
            let inner = sync.inner.read();
            assert!(inner.arena.len() == 1);
            assert!(inner.hash_to_arena_indices.len() == 1);
            assert!(inner.not_ready_blocks_frontier.len() == 0);
        }

        // prepare graph data
        {
            let mut blocks: Vec<Block> = Vec::new();
            let parent: Vec<i64> =
                vec![-1, 0, 0, 0, 3, 100, 2, 100, 4, 100, 9, 7];
            let childrens: Vec<Vec<usize>> = vec![
                vec![1, 2, 3],
                vec![],
                vec![6],
                vec![4],
                vec![8],
                vec![],
                vec![],
                vec![11],
                vec![],
                vec![10],
                vec![],
                vec![],
            ];
            let referrers: Vec<Vec<usize>> = vec![
                vec![],
                vec![4],
                vec![],
                vec![],
                vec![6],
                vec![4],
                vec![],
                vec![4],
                vec![],
                vec![],
                vec![11],
                vec![],
            ];
            let referee: Vec<Vec<usize>> = vec![
                vec![],
                vec![],
                vec![],
                vec![],
                vec![1, 5, 7],
                vec![],
                vec![4],
                vec![],
                vec![],
                vec![],
                vec![],
                vec![10],
            ];
            let graph_status = vec![4, 4, 4, 4, 2, 1, 1, 1, 1, 1, 1, 1];
            for i in 0..12 {
                let parent_hash = {
                    if parent[i as usize] == -1 {
                        H256::default()
                    } else if parent[i as usize] >= i {
                        BigEndianHash::from_uint(&U256::from(100 + i as usize))
                    } else {
                        blocks[parent[i as usize] as usize].hash()
                    }
                };
                let (_, block) = create_simple_block_impl(
                    parent_hash,
                    vec![],
                    0,
                    U256::from(i),
                    U256::from(10),
                    1,
                    false,
                );
                blocks.push(block);
            }

            let mut inner = sync.inner.write();
            for i in 1..12 {
                let parent_index = if parent[i] > 12 {
                    !0 as usize
                } else {
                    parent[i] as usize
                };
                let me = inner.arena.insert(SynchronizationGraphNode {
                    graph_status: graph_status[i as usize],
                    block_ready: false,
                    parent_reclaimed: false,
                    submitted_to_consensus: false,
                    parent: parent_index,
                    children: childrens[i as usize].clone(),
                    referees: referee[i as usize].clone(),
                    pending_referee_count: 0,
                    referrers: referrers[i as usize].clone(),
                    block_header: Arc::new(blocks[i].block_header.clone()),
                    last_update_timestamp: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs()
                        - 100,
                });
                assert_eq!(me, i);
                inner
                    .hash_to_arena_indices
                    .insert(blocks[i as usize].hash(), me);
                if graph_status[i as usize] != 4
                    && (parent_index > 12 || graph_status[parent_index] == 4)
                {
                    let status = {
                        if parent_index > 12 {
                            5
                        } else {
                            graph_status[parent_index]
                        }
                    };
                    println!(
                        "insert {} parent {} parent_status {}",
                        i, parent_index, status
                    );
                    inner.not_ready_blocks_frontier.insert(me);
                }
            }

            println!(
                "not_ready_blocks_frontier={:?}",
                inner.not_ready_blocks_frontier.get_frontier()
            );
            assert!(inner.arena.len() == 12);
            assert!(inner.hash_to_arena_indices.len() == 12);
            assert!(inner.not_ready_blocks_frontier.len() == 5);
            assert!(inner.not_ready_blocks_frontier.contains(&(4 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(5 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(6 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(7 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(9 as usize)));
        }

        // not expire any blocks
        {
            sync.remove_expire_blocks(1000 /* expire_time */);
            let inner = sync.inner.read();
            assert!(inner.arena.len() == 12);
            assert!(inner.hash_to_arena_indices.len() == 12);
            assert!(inner.not_ready_blocks_frontier.len() == 5);
            assert!(inner.not_ready_blocks_frontier.contains(&(4 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(5 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(6 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(7 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(9 as usize)));
        }

        // expire [10, 11]
        {
            let mut inner = sync.inner.write();
            inner.arena[10].last_update_timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 1000;
        }
        {
            sync.remove_expire_blocks(500 /* expire_time */);
            let inner = sync.inner.read();
            assert!(inner.arena.len() == 10);
            assert!(inner.hash_to_arena_indices.len() == 10);
            assert!(inner.not_ready_blocks_frontier.len() == 5);
            assert!(inner.not_ready_blocks_frontier.contains(&(4 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(5 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(6 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(7 as usize)));
            assert!(inner.not_ready_blocks_frontier.contains(&(9 as usize)));
        }

        // expire [9, 7]
        {
            let mut inner = sync.inner.write();
            inner.arena[7].last_update_timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 1000;
            inner.arena[9].last_update_timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 1000;
        }
        {
            sync.remove_expire_blocks(500 /* expire_time */);
            let inner = sync.inner.read();
            assert!(inner.arena.len() == 5);
            assert!(inner.hash_to_arena_indices.len() == 5);
            assert!(inner.not_ready_blocks_frontier.len() == 1);
            assert!(inner.not_ready_blocks_frontier.contains(&(5 as usize)));
        }
    }

    let mut retry = 3;
    while let Err(e) = fs::remove_dir_all("./test.db") {
        println!("failed to remove directory test.db, err = {:?}", e);
        assert!(retry > 0);
        retry -= 1;
        sleep(Duration::from_millis(300));
    }
}

fn test_sync_graph(
    dir: &tempfile::TempDir,
) -> (crate::SharedSynchronizationGraph, H256) {
    use crate::{
        pow::PowComputer,
        sync::utils::{
            initialize_data_manager,
            initialize_synchronization_graph_with_data_manager,
        },
    };
    use cfx_executor::machine::VmFactory;

    let vm = VmFactory::new(1024 * 32);
    let pow =
        Arc::new(PowComputer::new(false).with_nonce64_transition(Some(2)));
    let (data_man, genesis) = initialize_data_manager(
        dir.path().to_str().unwrap(),
        DbType::Rocksdb,
        pow.clone(),
        vm.clone(),
    );
    let (sync, _) = initialize_synchronization_graph_with_data_manager(
        data_man, 1, 1, 1, 1, 50000, pow, vm,
    );

    (sync, genesis.hash())
}

#[test]
fn header_insertion_enforces_nonce_width_at_activation() {
    let dir = tempfile::tempdir().unwrap();
    let (sync, genesis) = test_sync_graph(&dir);
    let make_header = |parent, height, nonce| {
        test_header(&sync, parent, height, nonce, GENESIS_GAS_LIMIT)
    };
    let wide = U256::one() << 64;
    let mut parent = make_header(genesis, 1, wide);
    let mut at_limit = make_header(parent.hash(), 2, u64::MAX.into());
    let mut too_wide = make_header(parent.hash(), 2, wide);

    // The width check runs on admission, even while the parent is missing.
    let insert = |h: &mut BlockHeader| {
        sync.insert_block_header(h, true, false, false, true).0
    };
    assert!(insert(&mut too_wide).is_invalid());
    assert!(!sync.contains_block_header(&too_wide.hash()));
    assert!(insert(&mut at_limit).is_new_valid());
    let child_hash = at_limit.hash();
    let body =
        sync.insert_block(Block::new(at_limit, vec![]), true, true, false);
    assert!(body.is_valid() && !body.should_relay());
    let (result, relay) =
        sync.insert_block_header(&mut parent, true, false, false, true);
    assert!(result.is_new_valid());
    assert_eq!(relay, vec![child_hash]);
    assert!(sync
        .insert_block(Block::new(parent, vec![]), true, true, false)
        .should_relay());
}

fn test_header(
    sync: &crate::SynchronizationGraph, parent: H256, height: u64, nonce: U256,
    gas_limit: u64,
) -> BlockHeader {
    use crate::pow::{PowComputer, ProofOfWorkProblem, ProofOfWorkSolution};
    use primitives::{
        block_header::CIP112_TRANSITION_HEIGHT, BlockHeaderBuilder,
    };

    let machine = sync.machine();
    let params = machine.params();
    CIP112_TRANSITION_HEIGHT.get_or_init(|| params.transition_heights.cip112);
    let mut header = BlockHeaderBuilder::new()
        .with_parent_hash(parent)
        .with_height(height)
        .with_nonce(nonce)
        .with_gas_limit(gas_limit.into())
        .with_difficulty(10.into())
        .with_custom(params.custom_prefix(height).unwrap_or_default())
        .build();
    // Produce valid test PoW for each fixed nonce. Only the receiving
    // graph applies the activation height.
    let pow = PowComputer::new(false);
    let solution = ProofOfWorkSolution { nonce };
    for timestamp in height * 1000..(height + 1) * 1000 {
        header.set_timestamp(timestamp);
        if pow.validate(
            &ProofOfWorkProblem::from_block_header(&header),
            &solution,
        ) {
            return header;
        }
    }
    panic!("no test proof found")
}

#[test]
fn header_readiness_checks_each_block_against_its_parent() {
    let dir = tempfile::tempdir().unwrap();
    let (sync, genesis) = test_sync_graph(&dir);
    let make_header = |parent, height, gas_limit| {
        test_header(&sync, parent, height, U256::zero(), gas_limit)
    };
    let mut parent = make_header(genesis, 1, GENESIS_GAS_LIMIT);
    let mut child = make_header(parent.hash(), 2, GENESIS_GAS_LIMIT);
    let mut wrong_height = make_header(parent.hash(), 3, GENESIS_GAS_LIMIT);
    let mut wrong_gas = make_header(parent.hash(), 2, GENESIS_GAS_LIMIT * 2);

    let mut skipped_height = make_header(genesis, 2, GENESIS_GAS_LIMIT);
    assert!(sync
        .insert_block_header(&mut skipped_height, false, false, false, true)
        .0
        .is_invalid());

    // A locally inserted parent's exemptions must not carry over to children.
    for header in [&mut child, &mut wrong_height, &mut wrong_gas] {
        let (result, _) =
            sync.insert_block_header(header, true, false, false, true);
        assert!(result.is_new_valid());
    }
    let (result, _) =
        sync.insert_block_header(&mut parent, false, false, false, true);
    assert!(result.is_new_valid());
    assert!(sync
        .insert_block(Block::new(child, vec![]), true, false, false)
        .should_relay());
    for header in [wrong_height, wrong_gas] {
        assert!(!sync.contains_block_header(&header.hash()));
        assert!(sync.data_man.verified_invalid(&header.hash()).0);
    }
}

// During catch-up `insert_block` does not run `propagate_graph_status`, so a
// body is only checked against its parent header when
// `complete_filling_block_bodies` promotes the block.
#[test]
fn catch_up_body_is_checked_against_parent_before_promotion() {
    use crate::{
        sync::synchronization_graph::BlockInsertionResult,
        verification::compute_transaction_root,
    };
    use cfx_types::{Address, AddressUtil};
    use cfxkey::{Generator, Random};
    use primitives::{
        transaction::native_transaction::{
            NativeTransaction, TypedNativeTransaction,
        },
        Action, BlockHeaderBuilder, Transaction,
    };

    let db_dir = std::env::temp_dir()
        .join(format!("conflux-catch-up-body-{}", std::process::id()));
    let db_dir = db_dir.to_str().unwrap();
    {
        let (sync, _, data_man, genesis_block) =
            initialize_synchronization_graph(
                db_dir,
                1,
                1,
                1,
                1,
                50000,
                DbType::Rocksdb,
            );
        let chain_id = sync.consensus.best_chain_id().in_native_space();
        let keypair = Random.generate().unwrap();

        // A block whose only transaction passes every per-transaction check
        // and packs `gas` in total.
        let make_block = |parent: H256, height: u64, gas: u64, nonce: u64| {
            let tx = Arc::new(
                Transaction::Native(TypedNativeTransaction::Cip155(
                    NativeTransaction {
                        nonce: 0.into(),
                        gas_price: U256::one(),
                        gas: gas.into(),
                        action: Action::Create,
                        value: U256::zero(),
                        storage_limit: 0,
                        epoch_height: height,
                        chain_id,
                        data: vec![],
                    },
                ))
                .sign(keypair.secret()),
            );
            let txs = vec![tx];
            let mut author = Address::zero();
            author.set_user_account_type_bits();
            let header = BlockHeaderBuilder::new()
                .with_parent_hash(parent)
                .with_height(height)
                .with_gas_limit(GENESIS_GAS_LIMIT.into())
                .with_nonce(U256::from(nonce))
                .with_difficulty(U256::from(10))
                .with_author(author)
                .with_transactions_root(compute_transaction_root(&txs))
                .build();
            Block::new(header, txs)
        };
        let mut good = make_block(genesis_block.hash(), 1, 100_000, 1);
        let mut bad =
            make_block(genesis_block.hash(), 1, GENESIS_GAS_LIMIT + 1, 2);
        let mut bad_child = make_block(bad.hash(), 2, 100_000, 3);
        let good_hash = good.hash();
        let bad_hash = bad.hash();
        let bad_child_hash = bad_child.hash();

        sync.future_blocks
            .insert(good.block_header.clone(), Default::default());
        assert!(sync.admitted_block_header(&good_hash).is_none());
        for block in [&mut good, &mut bad, &mut bad_child] {
            let (result, _) = sync.insert_block_header(
                &mut block.block_header,
                false, /* need_to_verify */
                true,  /* bench_mode */
                false, /* insert_to_consensus */
                true,  /* persistent */
            );
            assert!(result.is_new_valid());
        }

        sync.inner.write().locked_for_catchup = true;
        assert_eq!(
            sync.admitted_block_header(&good_hash).unwrap().hash(),
            good_hash
        );
        for block in [good, bad, bad_child] {
            assert!(matches!(
                sync.insert_block(block, true, true, false),
                BlockInsertionResult::AlreadyProcessed
            ));
        }

        assert!(sync.complete_filling_block_bodies());

        let inner = sync.inner.read();
        assert!(!inner.locked_for_catchup);
        // Only graph ready blocks survive the promotion.
        assert!(inner.hash_to_arena_indices.contains_key(&good_hash));
        assert!(!inner.hash_to_arena_indices.contains_key(&bad_hash));
        assert!(!inner.hash_to_arena_indices.contains_key(&bad_child_hash));
        assert!(!data_man.verified_invalid(&good_hash).0);
        assert!(data_man.verified_invalid(&bad_hash).0);
        assert!(data_man.verified_invalid(&bad_child_hash).0);
    }
    fs::remove_dir_all(db_dir).unwrap();
}

#[test]
fn test_locked_for_catchup_buffers_and_replays_headers() {
    let dir = tempfile::tempdir().unwrap();
    let (sync, genesis) = test_sync_graph(&dir);
    let mut buffered_header =
        test_header(&sync, genesis, 1, U256::zero(), GENESIS_GAS_LIMIT);
    let buffered_hash = buffered_header.hash();

    sync.inner.write().locked_for_catchup = true;
    let (res, _) = sync.insert_block_header(
        &mut buffered_header,
        true,
        false,
        false,
        true,
    );
    assert!(matches!(
        res,
        crate::sync::synchronization_graph::BlockHeaderInsertionResult::TemporarySkipped
    ));
    assert_eq!(sync.inner.read().catchup_buffered_headers.len(), 1);
    assert!(
        !sync
            .inner
            .read()
            .hash_to_arena_indices
            .contains_key(&buffered_hash)
    );

    assert!(sync.complete_filling_block_bodies());

    let inner = sync.inner.read();
    assert!(!inner.locked_for_catchup);
    assert!(inner.catchup_buffered_headers.is_empty());
    assert!(inner.hash_to_arena_indices.contains_key(&buffered_hash));
}

#[test]
fn test_try_clear_old_era_blocks_retains_deferred_consensus_lag() {
    use crate::block_data_manager::{BlockStatus, LocalBlockInfo};

    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    let mut b1 = test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let mut b2 =
        test_header(&sync, b1.hash(), 2, U256::from(2), GENESIS_GAS_LIMIT);
    let mut b3 =
        test_header(&sync, b2.hash(), 3, U256::from(3), GENESIS_GAS_LIMIT);
    let b1_hash = b1.hash();
    let b2_hash = b2.hash();
    let b3_hash = b3.hash();

    assert!(sync
        .insert_block_header(&mut b1, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b2, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b3, true, false, false, true)
        .0
        .is_new_valid());

    // Mark G0 and B3 (era genesis) as graph-ready in DB, leaving B1 without
    // local_block_info to simulate async consensus worker lag.
    data_man.insert_local_block_info(
        &g0,
        LocalBlockInfo::new(BlockStatus::Valid, 1, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &b3_hash,
        LocalBlockInfo::new(
            BlockStatus::Valid,
            100,
            data_man.get_instance_id(),
        ),
    );
    data_man.set_cur_consensus_era_genesis_hash(&b3_hash, &b3_hash);

    {
        let mut inner = sync.inner.write();
        for h in [b1_hash, b2_hash, b3_hash] {
            let idx = *inner.hash_to_arena_indices.get(&h).unwrap();
            inner.arena[idx].submitted_to_consensus = true;
        }
        inner.try_clear_old_era_blocks(16);

        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        let b1_idx = *inner.hash_to_arena_indices.get(&b1_hash).unwrap();
        assert!(inner.old_era_blocks_frontier_set.contains(&b1_idx));
        assert!(inner.old_era_blocks_frontier.contains(&b1_idx));
        assert!(inner.hash_to_arena_indices.contains_key(&b2_hash));
        assert!(inner.hash_to_arena_indices.contains_key(&b3_hash));
    }

    // Once consensus persists local_block_info for B1 and B2, GC resumes and
    // clears both while keeping era_genesis B3.
    data_man.insert_local_block_info(
        &b1_hash,
        LocalBlockInfo::new(BlockStatus::Valid, 50, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &b2_hash,
        LocalBlockInfo::new(BlockStatus::Valid, 60, data_man.get_instance_id()),
    );

    {
        let mut inner = sync.inner.write();
        inner.try_clear_old_era_blocks(16);

        assert!(!inner.hash_to_arena_indices.contains_key(&b1_hash));
        assert!(!inner.hash_to_arena_indices.contains_key(&b2_hash));
        assert!(inner.hash_to_arena_indices.contains_key(&b3_hash));
        let b3_idx = *inner.hash_to_arena_indices.get(&b3_hash).unwrap();
        assert!(inner.old_era_blocks_frontier_set.contains(&b3_idx));
        assert!(inner.old_era_blocks_frontier.contains(&b3_idx));
    }
}

#[test]
fn test_try_clear_old_era_blocks_defers_unprocessed_side_branch() {
    use crate::block_data_manager::{BlockStatus, LocalBlockInfo};

    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    let mut b1 = test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let mut b2 =
        test_header(&sync, b1.hash(), 2, U256::from(2), GENESIS_GAS_LIMIT);
    let mut b3 =
        test_header(&sync, g0, 1, U256::from(3), GENESIS_GAS_LIMIT);
    let b1_hash = b1.hash();
    let b2_hash = b2.hash();
    let b3_hash = b3.hash();

    assert!(sync
        .insert_block_header(&mut b1, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b2, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b3, true, false, false, true)
        .0
        .is_new_valid());

    // B1 and B2 form an unprocessed side-branch without local_block_info and
    // not yet submitted to consensus. After G0 is reclaimed, B1 must NOT be
    // polled on every insertion, B2.parent_reclaimed stays false, and GC must
    // still protect G0 while pending B1 needs its parent header.
    data_man.insert_local_block_info(
        &g0,
        LocalBlockInfo::new(BlockStatus::Valid, 1, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &b3_hash,
        LocalBlockInfo::new(
            BlockStatus::Valid,
            100,
            data_man.get_instance_id(),
        ),
    );
    data_man.set_cur_consensus_era_genesis_hash(&b3_hash, &b3_hash);

    {
        let mut inner = sync.inner.write();
        inner.try_clear_old_era_blocks(16);

        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        let b1_idx = *inner.hash_to_arena_indices.get(&b1_hash).unwrap();
        let b2_idx = *inner.hash_to_arena_indices.get(&b2_hash).unwrap();
        assert!(!inner.old_era_blocks_frontier_set.contains(&b1_idx));
        assert!(!inner.old_era_blocks_frontier.contains(&b1_idx));
        assert!(inner.arena[b1_idx].parent_reclaimed);
        assert!(!inner.arena[b2_idx].parent_reclaimed);
        assert!(inner.hash_to_arena_indices.contains_key(&b3_hash));
    }

    // Reclaimed parent G0 stays protected while pending B1 is < BLOCK_GRAPH_READY.
    let protected = sync.protected_hashes_for_gc();
    assert!(protected.contains(&g0));
    assert!(protected.contains(&b1_hash));

    // When B1 becomes graph-ready and is submitted to consensus, it is
    // re-queued into old_era_blocks_frontier.
    {
        let mut inner = sync.inner.write();
        let b1_idx = *inner.hash_to_arena_indices.get(&b1_hash).unwrap();
        sync.set_graph_ready(&mut inner, b1_idx);
        assert!(inner.arena[b1_idx].submitted_to_consensus);
        assert!(inner.old_era_blocks_frontier_set.contains(&b1_idx));
        assert!(inner.old_era_blocks_frontier.contains(&b1_idx));
    }
}

#[test]
fn test_try_clear_old_era_blocks_handles_invalid_block_without_reclaiming_parent() {
    use crate::{
        block_data_manager::{BlockStatus, LocalBlockInfo},
        pow::{PowComputer, ProofOfWorkProblem, ProofOfWorkSolution},
    };
    use primitives::{
        block_header::CIP112_TRANSITION_HEIGHT, BlockHeaderBuilder,
    };

    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    let mut b_bad = test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let mut b_bad_child = test_header(
        &sync,
        b_bad.hash(),
        2,
        U256::from(2),
        GENESIS_GAS_LIMIT,
    );
    let mut b_good =
        test_header(&sync, g0, 1, U256::from(3), GENESIS_GAS_LIMIT);
    let b_bad_hash = b_bad.hash();
    let b_bad_child_hash = b_bad_child.hash();
    let b_good_hash = b_good.hash();

    let machine = sync.machine();
    let params = machine.params();
    CIP112_TRANSITION_HEIGHT.get_or_init(|| params.transition_heights.cip112);
    let nonce = U256::from(4);
    let mut b_ref = BlockHeaderBuilder::new()
        .with_parent_hash(b_good_hash)
        .with_referee_hashes(vec![b_bad_hash])
        .with_height(2)
        .with_nonce(nonce)
        .with_gas_limit(GENESIS_GAS_LIMIT.into())
        .with_difficulty(10.into())
        .with_custom(params.custom_prefix(2).unwrap_or_default())
        .build();
    let pow = PowComputer::new(false);
    let solution = ProofOfWorkSolution { nonce };
    let mut found = false;
    for timestamp in 2000..3000 {
        b_ref.set_timestamp(timestamp);
        if pow.validate(
            &ProofOfWorkProblem::from_block_header(&b_ref),
            &solution,
        ) {
            found = true;
            break;
        }
    }
    assert!(found);
    let b_ref_hash = b_ref.hash();

    assert!(sync
        .insert_block_header(&mut b_bad, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b_bad_child, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b_good, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b_ref, true, false, false, true)
        .0
        .is_new_valid());

    data_man.insert_local_block_info(
        &g0,
        LocalBlockInfo::new(BlockStatus::Valid, 1, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &b_bad_hash,
        LocalBlockInfo::new(
            BlockStatus::Invalid,
            50,
            data_man.get_instance_id(),
        ),
    );
    data_man.insert_local_block_info(
        &b_good_hash,
        LocalBlockInfo::new(
            BlockStatus::Valid,
            100,
            data_man.get_instance_id(),
        ),
    );
    data_man.set_cur_consensus_era_genesis_hash(&b_good_hash, &b_good_hash);

    {
        let mut inner = sync.inner.write();
        let bad_idx = *inner.hash_to_arena_indices.get(&b_bad_hash).unwrap();
        inner.arena[bad_idx].submitted_to_consensus = true;

        // With budget = 2, only G0 and B_bad are cleared in the first call;
        // B_bad_child and live-parent referrer B_ref are detached and queued
        // as BLOCK_INVALID without parent_reclaimed.
        inner.try_clear_old_era_blocks(2);

        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        assert!(!inner.hash_to_arena_indices.contains_key(&b_bad_hash));
        for pending_hash in [b_bad_child_hash, b_ref_hash] {
            let idx = *inner.hash_to_arena_indices.get(&pending_hash).unwrap();
            assert!(!inner.arena[idx].parent_reclaimed);
            assert_eq!(inner.arena[idx].graph_status, 0);
            assert!(inner.old_era_blocks_frontier_set.contains(&idx));
            assert!(inner.old_era_blocks_frontier.contains(&idx));
        }
        assert!(inner.hash_to_arena_indices.contains_key(&b_good_hash));
        let good_idx = *inner.hash_to_arena_indices.get(&b_good_hash).unwrap();
        let ref_idx = *inner.hash_to_arena_indices.get(&b_ref_hash).unwrap();
        assert!(!inner.arena[good_idx].children.contains(&ref_idx));
        assert!(data_man.verified_invalid(&b_bad_hash).0);
        assert!(!data_man.verified_invalid(&b_good_hash).0);
    }

    {
        let mut inner = sync.inner.write();
        inner.try_clear_old_era_blocks(16);

        assert!(!inner.hash_to_arena_indices.contains_key(&b_bad_child_hash));
        assert!(!inner.hash_to_arena_indices.contains_key(&b_ref_hash));
        assert!(inner.hash_to_arena_indices.contains_key(&b_good_hash));
        assert!(data_man.verified_invalid(&b_bad_child_hash).0);
        assert!(data_man.verified_invalid(&b_ref_hash).0);
        assert!(!data_man.verified_invalid(&b_good_hash).0);
    }
}

#[test]
fn test_try_clear_old_era_blocks_unlinks_orphan_invalid_referrer() {
    use crate::{
        block_data_manager::{BlockStatus, LocalBlockInfo},
        pow::{PowComputer, ProofOfWorkProblem, ProofOfWorkSolution},
    };
    use primitives::{
        block_header::CIP112_TRANSITION_HEIGHT, BlockHeaderBuilder,
    };

    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    let mut b_bad = test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let mut b_good =
        test_header(&sync, g0, 1, U256::from(2), GENESIS_GAS_LIMIT);
    let missing_parent =
        test_header(&sync, g0, 1, U256::from(3), GENESIS_GAS_LIMIT);
    let b_bad_hash = b_bad.hash();
    let b_good_hash = b_good.hash();
    let missing_parent_hash = missing_parent.hash();

    let machine = sync.machine();
    let params = machine.params();
    CIP112_TRANSITION_HEIGHT.get_or_init(|| params.transition_heights.cip112);
    let nonce = U256::from(4);
    let mut b_ref_orphan = BlockHeaderBuilder::new()
        .with_parent_hash(missing_parent_hash)
        .with_referee_hashes(vec![b_bad_hash])
        .with_height(2)
        .with_nonce(nonce)
        .with_gas_limit(GENESIS_GAS_LIMIT.into())
        .with_difficulty(10.into())
        .with_custom(params.custom_prefix(2).unwrap_or_default())
        .build();
    let pow = PowComputer::new(false);
    let solution = ProofOfWorkSolution { nonce };
    let mut found = false;
    for timestamp in 2000..3000 {
        b_ref_orphan.set_timestamp(timestamp);
        if pow.validate(
            &ProofOfWorkProblem::from_block_header(&b_ref_orphan),
            &solution,
        ) {
            found = true;
            break;
        }
    }
    assert!(found);
    let b_ref_orphan_hash = b_ref_orphan.hash();

    assert!(sync
        .insert_block_header(&mut b_bad, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b_good, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut b_ref_orphan, true, false, false, true)
        .0
        .is_new_valid());

    data_man.insert_local_block_info(
        &g0,
        LocalBlockInfo::new(BlockStatus::Valid, 1, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &b_bad_hash,
        LocalBlockInfo::new(
            BlockStatus::Invalid,
            50,
            data_man.get_instance_id(),
        ),
    );
    data_man.insert_local_block_info(
        &b_good_hash,
        LocalBlockInfo::new(
            BlockStatus::Valid,
            100,
            data_man.get_instance_id(),
        ),
    );
    data_man.set_cur_consensus_era_genesis_hash(&b_good_hash, &b_good_hash);

    {
        let mut inner = sync.inner.write();
        let bad_idx = *inner.hash_to_arena_indices.get(&b_bad_hash).unwrap();
        inner.arena[bad_idx].submitted_to_consensus = true;

        // With budget = 2, G0 and b_bad are cleared while b_ref_orphan stays
        // queued as BLOCK_INVALID with parent == NULL. It must be unlinked
        // from children_by_hash before yielding between batches.
        inner.try_clear_old_era_blocks(2);

        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        assert!(!inner.hash_to_arena_indices.contains_key(&b_bad_hash));
        assert!(!inner.has_pending_children_for(&missing_parent_hash));
        let ref_idx =
            *inner.hash_to_arena_indices.get(&b_ref_orphan_hash).unwrap();
        assert_eq!(inner.arena[ref_idx].parent, usize::MAX);
        assert!(inner.old_era_blocks_frontier_set.contains(&ref_idx));
    }

    // Arriving missing_parent must NOT reattach the queued invalid referrer.
    // Call `inner.insert` directly so we can assert `parent == NULL` before
    // the next `try_clear_old_era_blocks` pass runs (which `insert_block_header`
    // also invokes automatically).
    {
        let mut inner = sync.inner.write();
        inner.insert(Arc::new(missing_parent));
        let ref_idx =
            *inner.hash_to_arena_indices.get(&b_ref_orphan_hash).unwrap();
        assert_eq!(inner.arena[ref_idx].parent, usize::MAX);

        inner.try_clear_old_era_blocks(16);
        assert!(!inner.hash_to_arena_indices.contains_key(&b_ref_orphan_hash));
        assert!(data_man.verified_invalid(&b_ref_orphan_hash).0);
    }
}

#[test]
fn test_try_clear_old_era_blocks_skips_when_era_genesis_not_bootstrapped() {
    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    // Case 1: era genesis hash is not yet present in the sync arena.
    let missing_genesis = H256::from_low_u64_be(0xdead_beef);
    data_man.set_cur_consensus_era_genesis_hash(&missing_genesis, &g0);
    assert_eq!(sync.inner.write().try_clear_old_era_blocks(16), 0);

    // Case 2: era genesis header is in the arena, but local_block_info is not
    // yet persisted.
    data_man.set_cur_consensus_era_genesis_hash(&g0, &g0);
    let mut b1 = test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let b1_hash = b1.hash();
    assert!(sync
        .insert_block_header(&mut b1, true, false, false, true)
        .0
        .is_new_valid());
    data_man.set_cur_consensus_era_genesis_hash(&b1_hash, &b1_hash);
    assert_eq!(sync.inner.write().try_clear_old_era_blocks(16), 0);
}

#[test]
fn test_gc_pos_pivot_cache_resumes_past_cap_tracks_delta_and_reuses_snapshot() {
    use crate::sync::synchronization_graph::{
        GcDeltaTracker, GcPosPivotCache,
    };
    use primitives::{pos::PosBlockId, BlockHeaderBuilder};
    use std::collections::HashSet;

    // 40 committed + 40 uncommitted = 80 distinct refs (> max_entries=16 + budget=8).
    let mut cache = GcPosPivotCache::with_max_entries(8, 16);
    let tip1 = PosBlockId::from_low_u64_be(1);
    let tip2 = PosBlockId::from_low_u64_be(2);
    let committed_refs: Vec<PosBlockId> =
        (100..140).map(PosBlockId::from_low_u64_be).collect();
    let uncommitted_refs: Vec<PosBlockId> =
        (200..240).map(PosBlockId::from_low_u64_be).collect();
    let committed_set: HashSet<PosBlockId> =
        committed_refs.iter().copied().collect();

    let mut graph_delta = GcDeltaTracker::default();
    let future_delta = GcDeltaTracker::default();
    let mut headers = Vec::new();
    for &r in committed_refs.iter().chain(uncommitted_refs.iter()) {
        let parent = H256::from_slice(r.as_bytes());
        let h = BlockHeaderBuilder::new()
            .with_parent_hash(parent)
            .with_pos_reference(Some(r))
            .build();
        graph_delta.note_added(&h, false);
        headers.push(h);
    }

    let mut collect_calls = 0usize;
    let mut total_lookups = 0usize;
    let mut ticks = 0usize;
    let mid_header_parent = H256::from_low_u64_be(0xabcd_ef01);
    let mid_header = BlockHeaderBuilder::new()
        .with_parent_hash(mid_header_parent)
        .with_pos_reference(Some(PosBlockId::from_low_u64_be(500)))
        .build();
    let mid_pivot = H256::from_low_u64_be(0xabcd_ef02);

    let completed = loop {
        ticks += 1;
        assert!(ticks <= 20, "scan should finish past cache saturation");
        cache.begin_tick(8);

        // Inject a newly added header mid-scan after tick 2.
        if ticks == 3 {
            graph_delta.note_added(&mid_header, false);
            headers.push(mid_header.clone());
        }

        let res = cache.resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            Some(tip1),
            |emit| {
                collect_calls += 1;
                for h in &headers {
                    emit(h, false);
                }
            },
            |id| {
                total_lookups += 1;
                if *id == PosBlockId::from_low_u64_be(500) {
                    Ok(Some(mid_pivot))
                } else if committed_set.contains(id) {
                    Ok(Some(H256::from_slice(id.as_bytes())))
                } else {
                    Ok(None)
                }
            },
            |_, _, _| Ok(None),
        );
        match res {
            Ok(set) => break set.clone(),
            Err(()) => {
                // Calling again in the same tick must short-circuit with 0 lookups.
                assert!(cache.has_failed_this_tick());
                let before = total_lookups;
                assert!(cache
                    .resolve_external_protected_with(
                        &graph_delta,
                        &future_delta,
                        Some(tip1),
                        |_| panic!("must not re-collect after tick failure"),
                        |_| panic!("must not lookup after tick failure"),
                        |_, _, _| panic!("must not diff after tick failure"),
                    )
                    .is_err());
                assert_eq!(total_lookups, before);
            }
        }
    };

    assert_eq!(collect_calls, 1, "in-progress scan must resume via deltas");
    assert_eq!(total_lookups, 81);
    assert!(cache.committed_len() <= 16);
    assert!(cache.uncommitted_len() <= 16);
    for &r in &committed_refs {
        assert!(completed.contains(&H256::from_slice(r.as_bytes())));
    }
    assert!(completed.contains(&mid_header_parent));
    assert!(completed.contains(&mid_pivot));

    // Unchanged snapshot must reuse cached result with 0 lookups and 0 collects.
    let before = total_lookups;
    let reused = cache
        .resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            Some(tip1),
            |_| panic!("unchanged snapshot must not re-collect"),
            |_| panic!("unchanged snapshot must not lookup"),
            |_, _, _| panic!("unchanged snapshot must not diff"),
        )
        .unwrap();
    assert_eq!(reused.len(), completed.len());
    assert_eq!(total_lookups, before);

    // Tip change with incremental committed diff updates snapshot with 0
    // full re-collects and protects newly committed references.
    cache.begin_tick(100);
    let newly_committed = uncommitted_refs[0];
    let newly_committed_pivot = H256::from_low_u64_be(0xdead_beef);
    let after_tip2 = cache
        .resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            Some(tip2),
            |_| panic!("incremental tip update must not re-collect"),
            |_| panic!("incremental tip update must not full-rescan"),
            |after, up_to, _limit| {
                assert_eq!(*after, tip1);
                assert_eq!(*up_to, tip2);
                Ok(Some((
                    vec![(newly_committed, newly_committed_pivot)],
                    tip2,
                    true,
                )))
            },
        )
        .unwrap();
    assert!(after_tip2.contains(&newly_committed_pivot));
    assert!(after_tip2.contains(&mid_pivot));
}

#[test]
fn test_gc_pos_pivot_cache_progresses_across_tip_changes_above_budget() {
    use crate::sync::synchronization_graph::{GcDeltaTracker, GcPosPivotCache};
    use primitives::{pos::PosBlockId, BlockHeaderBuilder};

    // 600 distinct uncommitted refs with budget 512 and a new PoS tip every tick.
    const TOTAL_REFS: u64 = 600;
    const BUDGET: usize = 512;
    let mut cache = GcPosPivotCache::new(BUDGET);
    let mut graph_delta = GcDeltaTracker::default();
    let future_delta = GcDeltaTracker::default();
    let mut headers = Vec::with_capacity(TOTAL_REFS as usize);
    let refs: Vec<PosBlockId> = (1000..1000 + TOTAL_REFS)
        .map(PosBlockId::from_low_u64_be)
        .collect();
    for &r in &refs {
        let h = BlockHeaderBuilder::new()
            .with_parent_hash(H256::from_slice(r.as_bytes()))
            .with_pos_reference(Some(r))
            .build();
        graph_delta.note_added(&h, false);
        headers.push(h);
    }

    let tip1 = PosBlockId::from_low_u64_be(1);
    let tip2 = PosBlockId::from_low_u64_be(2);
    let committed_on_tip2 = refs[0];
    let committed_pivot = H256::from_low_u64_be(0xfeed_face);

    // Tick 1: scans first 512 refs (all uncommitted) and hits budget.
    cache.begin_tick(BUDGET);
    let mut tick1_lookups = 0usize;
    assert!(cache
        .resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            Some(tip1),
            |emit| {
                for h in &headers {
                    emit(h, false);
                }
            },
            |_| {
                tick1_lookups += 1;
                Ok(None)
            },
            |_, _, _| Ok(None),
        )
        .is_err());
    assert_eq!(tick1_lookups, BUDGET);

    // Tick 2: PoS tip advances to tip2, committing `refs[0]` along the way.
    // Incremental diff updates tip1 -> tip2 in 1 unit of budget, leaving 511
    // budget to finish the remaining 88 unvisited refs cleanly.
    cache.begin_tick(BUDGET);
    let mut tick2_lookups = 0usize;
    let protected = cache
        .resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            Some(tip2),
            |_| panic!("must resume scan across tip change"),
            |_| {
                tick2_lookups += 1;
                Ok(None)
            },
            |after, up_to, _limit| {
                assert_eq!(*after, tip1);
                assert_eq!(*up_to, tip2);
                Ok(Some((
                    vec![(committed_on_tip2, committed_pivot)],
                    tip2,
                    true,
                )))
            },
        )
        .expect("scan must finish on tick 2 even with advancing tip");
    assert_eq!(tick2_lookups, (TOTAL_REFS as usize) - BUDGET);
    assert!(protected.contains(&committed_pivot));

    // Also verify FIFO fallback when `committed_after` returns `Ok(None)`:
    // previously-uncommitted refs go to the back so remaining unvisited refs
    // still get visited instead of being starved.
    let mut fallback_cache = GcPosPivotCache::new(BUDGET);
    fallback_cache.begin_tick(BUDGET);
    assert!(fallback_cache
        .resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            Some(tip1),
            |emit| {
                for h in &headers {
                    emit(h, false);
                }
            },
            |_| Ok(None),
            |_, _, _| Ok(None),
        )
        .is_err());
    fallback_cache.begin_tick(BUDGET);
    let mut visited_tick2 = std::collections::HashSet::new();
    let _ = fallback_cache.resolve_external_protected_with(
        &graph_delta,
        &future_delta,
        Some(tip2),
        |_| panic!("must resume scan on fallback tip change"),
        |id| {
            visited_tick2.insert(*id);
            Ok(None)
        },
        |_, _, _| Ok(None),
    );
    for &r in &refs[BUDGET..] {
        assert!(
            visited_tick2.contains(&r),
            "FIFO fallback must visit previously unvisited ref {:?}",
            r
        );
    }
}

#[test]
fn test_gc_pos_pivot_cache_discards_lookup_error_scan_after_removal() {
    use crate::sync::synchronization_graph::{GcDeltaTracker, GcPosPivotCache};
    use primitives::{pos::PosBlockId, BlockHeaderBuilder};

    let bad_ref = PosBlockId::from_low_u64_be(9001);
    let good_ref = PosBlockId::from_low_u64_be(9002);
    let good_pivot = H256::from_low_u64_be(0x9002);

    let bad_header = BlockHeaderBuilder::new()
        .with_parent_hash(H256::from_low_u64_be(1))
        .with_pos_reference(Some(bad_ref))
        .build();
    let good_header = BlockHeaderBuilder::new()
        .with_parent_hash(H256::from_low_u64_be(2))
        .with_pos_reference(Some(good_ref))
        .build();

    let mut cache = GcPosPivotCache::new(10);
    let mut graph_delta = GcDeltaTracker::default();
    let future_delta = GcDeltaTracker::default();
    graph_delta.note_added(&bad_header, false);
    graph_delta.note_added(&good_header, false);

    // Tick 1: lookup error on `bad_ref`.
    cache.begin_tick(10);
    assert!(cache
        .resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            None,
            |emit| {
                emit(&bad_header, false);
                emit(&good_header, false);
            },
            |id| {
                if *id == bad_ref {
                    Err(())
                } else {
                    Ok(Some(good_pivot))
                }
            },
            |_, _, _| Ok(None),
        )
        .is_err());

    // Remove the obsolete bad header; next tick must discard the errored scan
    // and succeed cleanly on the remaining `good_header`.
    graph_delta.note_removed();
    cache.begin_tick(10);
    let mut collect_calls = 0usize;
    let protected = cache
        .resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            None,
            |emit| {
                collect_calls += 1;
                emit(&good_header, false);
            },
            |id| {
                assert_ne!(*id, bad_ref, "obsolete errored ref must be dropped");
                Ok(Some(good_pivot))
            },
            |_, _, _| Ok(None),
        )
        .expect("scan must rebuild and succeed after removal");
    assert_eq!(collect_calls, 1);
    assert!(protected.contains(&good_pivot));

    // Normal budget exhaustion must still resume across removals without
    // re-collecting.
    let mut budget_cache = GcPosPivotCache::new(1);
    let mut d2 = GcDeltaTracker::default();
    let h1 = BlockHeaderBuilder::new()
        .with_parent_hash(H256::from_low_u64_be(11))
        .with_pos_reference(Some(PosBlockId::from_low_u64_be(11)))
        .build();
    let h2 = BlockHeaderBuilder::new()
        .with_parent_hash(H256::from_low_u64_be(12))
        .with_pos_reference(Some(PosBlockId::from_low_u64_be(12)))
        .build();
    d2.note_added(&h1, false);
    d2.note_added(&h2, false);
    budget_cache.begin_tick(1);
    assert!(budget_cache
        .resolve_external_protected_with(
            &d2,
            &future_delta,
            None,
            |emit| {
                emit(&h1, false);
                emit(&h2, false);
            },
            |id| Ok(Some(H256::from_slice(id.as_bytes()))),
            |_, _, _| Ok(None),
        )
        .is_err());
    d2.note_removed();
    budget_cache.begin_tick(1);
    let mut budget_collects = 0usize;
    let res = budget_cache
        .resolve_external_protected_with(
            &d2,
            &future_delta,
            None,
            |_| budget_collects += 1,
            |id| Ok(Some(H256::from_slice(id.as_bytes()))),
            |_, _, _| Ok(None),
        )
        .expect("budget-exhausted scan should resume and finish");
    assert_eq!(budget_collects, 0);
    assert!(res.contains(&H256::from_slice(PosBlockId::from_low_u64_be(12).as_bytes())));
}

#[test]
fn test_buffers_reject_oversized_referee_headers() {
    use primitives::BlockHeaderBuilder;

    let dir = tempfile::tempdir().unwrap();
    let (sync, _) = test_sync_graph(&dir);
    let referee_bound = sync.verification_config.referee_bound;
    let too_many_refs: Vec<H256> = (1..=(referee_bound as u64 + 1))
        .map(H256::from_low_u64_be)
        .collect();
    let mut bad_header = BlockHeaderBuilder::new()
        .with_height(1)
        .with_referee_hashes(too_many_refs)
        .build();
    let bad_hash = bad_header.hash();

    // Future buffer rejects oversized referee header and leaves gc_delta untouched.
    let future_add_before = sync.future_blocks.read_guard().gc_delta.add_seq();
    sync.future_blocks.insert(bad_header.clone(), Default::default());
    assert!(!sync.future_blocks.contains(&bad_hash));
    assert_eq!(
        sync.future_blocks.read_guard().gc_delta.add_seq(),
        future_add_before
    );

    // Catch-up buffer rejects oversized referee header and leaves gc_delta untouched.
    let graph_add_before = {
        let mut inner = sync.inner.write();
        inner.locked_for_catchup = true;
        inner.gc_delta.add_seq()
    };
    let (res, _) = sync.insert_block_header(
        &mut bad_header,
        false, /* need_to_verify */
        false, /* bench_mode */
        false, /* insert_to_consensus */
        false, /* persistent */
    );
    assert!(res.is_invalid());
    {
        let inner = sync.inner.read();
        assert!(inner.catchup_buffered_headers.is_empty());
        assert_eq!(inner.gc_delta.add_seq(), graph_add_before);
    }
}

#[test]
fn test_gc_pos_pivot_cache_bounds_in_progress_scan_under_churn() {
    use crate::sync::synchronization_graph::{GcDeltaTracker, GcPosPivotCache};
    use primitives::{pos::PosBlockId, BlockHeaderBuilder};

    const BUDGET: usize = 2;
    const LIVE_WINDOW: usize = 8;
    const TOTAL_TICKS: usize = 200;
    const ADDS_PER_TICK: usize = 4;

    let mut cache = GcPosPivotCache::new(BUDGET);
    let mut graph_delta = GcDeltaTracker::default();
    let future_delta = GcDeltaTracker::default();
    let mut live = std::collections::VecDeque::new();
    let mut next_id = 1u64;
    let mut max_queued_seen = 0usize;

    let push_header =
        |id: u64,
         delta: &mut GcDeltaTracker,
         live: &mut std::collections::VecDeque<primitives::BlockHeader>| {
            let hdr = BlockHeaderBuilder::new()
                .with_parent_hash(H256::from_low_u64_be(id))
                .with_pos_reference(Some(PosBlockId::from_low_u64_be(id)))
                .build();
            delta.note_added(&hdr, false);
            live.push_back(hdr);
            if live.len() > LIVE_WINDOW {
                live.pop_front();
                delta.note_removed();
            }
        };

    // Seed live window.
    for _ in 0..LIVE_WINDOW {
        push_header(next_id, &mut graph_delta, &mut live);
        next_id += 1;
    }

    // Repeatedly churn >BUDGET new uncached headers per tick without overflowing
    // MAX_GC_DELTA_LOG. The scan must periodically rebuild from live headers
    // so pending/queued sets stay strictly bounded.
    for _ in 0..TOTAL_TICKS {
        for _ in 0..ADDS_PER_TICK {
            push_header(next_id, &mut graph_delta, &mut live);
            next_id += 1;
        }
        cache.begin_tick(BUDGET);
        assert!(cache
            .resolve_external_protected_with(
                &graph_delta,
                &future_delta,
                None,
                |emit| {
                    for hdr in &live {
                        emit(hdr, false);
                    }
                },
                |id| Ok(Some(H256::from_slice(id.as_bytes()))),
                |_, _, _| Ok(None),
            )
            .is_err());
        if let Some((pending, queued, protected)) = cache.in_progress_stats() {
            max_queued_seen = max_queued_seen.max(queued);
            assert!(
                queued <= LIVE_WINDOW + 64,
                "queued_or_resolved_pos_refs grew unbounded: queued={} pending={} protected={}",
                queued,
                pending,
                protected
            );
        }
    }
    assert!(max_queued_seen <= LIVE_WINDOW + 64);

    // Once churn stops, remaining live headers resolve cleanly within a few ticks.
    let live_ids: std::collections::HashSet<PosBlockId> = live
        .iter()
        .filter_map(|h| h.pos_reference().clone())
        .collect();
    let mut completed = false;
    for _ in 0..10 {
        cache.begin_tick(BUDGET);
        if let Ok(protected) = cache.resolve_external_protected_with(
            &graph_delta,
            &future_delta,
            None,
            |emit| {
                for hdr in &live {
                    emit(hdr, false);
                }
            },
            |id| Ok(Some(H256::from_slice(id.as_bytes()))),
            |_, _, _| Ok(None),
        ) {
            for id in &live_ids {
                assert!(protected.contains(&H256::from_slice(id.as_bytes())));
            }
            completed = true;
            break;
        }
    }
    assert!(completed, "scan should complete once churn stops");
}

#[test]
fn test_gc_pos_pivot_cache_unlocked_io_plan() {
    use crate::sync::synchronization_graph::{
        GcDeltaTracker, GcPosPendingIo, GcPosPivotCache,
    };
    use primitives::{pos::PosBlockId, BlockHeaderBuilder};

    // Use a cache smaller than the lookup batch to verify forward progress
    // does not depend on retaining every entry in BoundedPosCache.
    let mut cache = GcPosPivotCache::with_max_entries(4, 1);
    let mut graph_delta = GcDeltaTracker::default();
    let future_delta = GcDeltaTracker::default();

    let refs: Vec<PosBlockId> =
        (1..=3).map(PosBlockId::from_low_u64_be).collect();
    let headers: Vec<_> = refs
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let h = BlockHeaderBuilder::new()
                .with_parent_hash(H256::from_low_u64_be((idx + 10) as u64))
                .with_pos_reference(Some(*r))
                .build();
            graph_delta.note_added(&h, false);
            h
        })
        .collect();

    let tip1 = PosBlockId::from_low_u64_be(100);
    let tip2 = PosBlockId::from_low_u64_be(101);
    cache.begin_tick(4);

    // Step 1: plan LookupRefs without performing inline I/O.
    let plan = match cache.try_resolve_external_protected_or_plan_io(
        &graph_delta,
        &future_delta,
        Some(tip1),
        |emit| {
            for h in &headers {
                emit(h, false);
            }
        },
    ) {
        Err(Some(plan)) => plan,
        _ => panic!("expected LookupRefs I/O plan"),
    };
    assert!(matches!(plan, GcPosPendingIo::LookupRefs(ref batch) if batch.len() == 3));

    // Step 2: execute LookupRefs unlocked (ref[0] uncommitted, others committed).
    cache.execute_pending_io(
        plan,
        |id| {
            if *id == refs[0] {
                Ok(None)
            } else {
                Ok(Some(H256::from_slice(id.as_bytes())))
            }
        },
        |_, _, _| panic!("unexpected committed_after"),
    );

    // Step 3: re-enter locked check with same tip -> succeeds immediately.
    let protected = cache
        .try_resolve_external_protected_or_plan_io(
            &graph_delta,
            &future_delta,
            Some(tip1),
            |_| panic!("should reuse in-progress scan"),
        )
        .expect("should finish after unlocked lookup");
    assert!(protected.contains(&H256::from_slice(refs[1].as_bytes())));
    assert!(protected.contains(&H256::from_slice(refs[2].as_bytes())));

    // Step 4: tip advance plans CommittedAfter instead of inline I/O.
    cache.begin_tick(4);
    let tip_plan = match cache.try_resolve_external_protected_or_plan_io(
        &graph_delta,
        &future_delta,
        Some(tip2),
        |_| panic!("tip diff should be planned before collect"),
    ) {
        Err(Some(plan)) => plan,
        _ => panic!("expected CommittedAfter I/O plan"),
    };
    assert!(matches!(
        tip_plan,
        GcPosPendingIo::CommittedAfter {
            old_tip,
            new_tip,
            limit: 4
        } if old_tip == tip1 && new_tip == tip2
    ));

    let committed_pivot = H256::from_low_u64_be(0xdead);
    cache.execute_pending_io(
        tip_plan,
        |_| panic!("unexpected lookup"),
        |after, up_to, _limit| {
            assert_eq!(*after, tip1);
            assert_eq!(*up_to, tip2);
            Ok(Some((vec![(refs[0], committed_pivot)], tip2, true)))
        },
    );

    let protected_after = cache
        .try_resolve_external_protected_or_plan_io(
            &graph_delta,
            &future_delta,
            Some(tip2),
            |_| panic!("should reuse cached snapshot after tip diff"),
        )
        .expect("snapshot should be up-to-date after CommittedAfter");
    assert!(protected_after.contains(&committed_pivot));
    assert!(protected_after.contains(&H256::from_slice(refs[1].as_bytes())));
    assert!(protected_after.contains(&H256::from_slice(refs[2].as_bytes())));
}

#[test]
fn test_future_header_admission_enforces_header_params() {
    use crate::{
        pow::{ProofOfWorkProblem, ProofOfWorkSolution},
        sync::message::GetBlockHeadersResponse,
    };
    use primitives::BlockHeaderBuilder;

    let temp_dir = std::env::temp_dir().join(format!(
        "cfx_future_header_params_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();

    let (sync, _consensus, _data_man, genesis) =
        initialize_synchronization_graph(
            temp_dir.to_str().unwrap(),
            1,
            1,
            1,
            1,
            50000,
            DbType::Rocksdb,
        );
    assert!(!sync.is_consortium());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let future_ts = now + 3600;
    let machine = sync.machine();
    let params = machine.params();
    let parent_hash = genesis.hash();
    let nonce = U256::from(4);
    let solution = ProofOfWorkSolution { nonce };

    let mut valid_header = BlockHeaderBuilder::new()
        .with_parent_hash(parent_hash)
        .with_height(1)
        .with_nonce(nonce)
        .with_timestamp(future_ts)
        .with_gas_limit(GENESIS_GAS_LIMIT.into())
        .with_difficulty(10.into())
        .with_custom(params.custom_prefix(1).unwrap_or_default())
        .build();
    let mut solved = false;
    for ts in future_ts..future_ts + 1000 {
        valid_header.set_timestamp(ts);
        if sync.pow.validate(
            &ProofOfWorkProblem::from_block_header(&valid_header),
            &solution,
        ) {
            solved = true;
            break;
        }
    }
    assert!(solved);
    // Invalid: duplicate referee equal to parent hash fails verify_header_params
    // even with a valid PoW solution.
    let mut invalid_header = BlockHeaderBuilder::new()
        .with_parent_hash(parent_hash)
        .with_referee_hashes(vec![parent_hash])
        .with_height(1)
        .with_nonce(nonce)
        .with_timestamp(future_ts)
        .with_gas_limit(GENESIS_GAS_LIMIT.into())
        .with_difficulty(10.into())
        .with_custom(params.custom_prefix(1).unwrap_or_default())
        .build();
    let mut invalid_solved = false;
    for ts in future_ts..future_ts + 1000 {
        invalid_header.set_timestamp(ts);
        if sync.pow.validate(
            &ProofOfWorkProblem::from_block_header(&invalid_header),
            &solution,
        ) {
            invalid_solved = true;
            break;
        }
    }
    assert!(invalid_solved);
    assert!(sync
        .verification_config
        .verify_pow(&sync.pow, &mut invalid_header)
        .is_ok());

    assert!(GetBlockHeadersResponse::can_admit_future_header(
        &sync,
        &mut valid_header,
        None
    ));
    assert!(GetBlockHeadersResponse::can_admit_future_header(
        &sync,
        &mut valid_header,
        Some(true)
    ));
    assert!(!GetBlockHeadersResponse::can_admit_future_header(
        &sync,
        &mut invalid_header,
        None
    ));
    assert!(!GetBlockHeadersResponse::can_admit_future_header(
        &sync,
        &mut invalid_header,
        Some(false)
    ));

    drop(sync);
    drop(_consensus);
    drop(_data_man);
    let _ = fs::remove_dir_all(&temp_dir);
}
