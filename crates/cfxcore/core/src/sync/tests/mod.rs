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

        let (completed, buffered_headers) =
            sync.complete_filling_block_bodies();
        assert!(completed);
        assert!(buffered_headers.is_empty());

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

    let (completed, buffered_headers) = sync.complete_filling_block_bodies();
    assert!(completed);
    assert_eq!(buffered_headers.len(), 1);
    for mut header in buffered_headers {
        sync.insert_block_header(&mut header, true, false, false, true);
    }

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
        inner.try_clear_old_era_blocks(16, false);

        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        let b1_idx = *inner.hash_to_arena_indices.get(&b1_hash).unwrap();
        assert!(inner.old_era_blocks_frontier_set.contains(&b1_idx));
        assert!(inner.old_era_blocks_deferred.contains(&b1_idx));
        assert!(!inner.old_era_blocks_frontier.contains(&b1_idx));
        assert!(inner.hash_to_arena_indices.contains_key(&b2_hash));
        assert!(inner.hash_to_arena_indices.contains_key(&b3_hash));
    }

    // Once consensus persists local_block_info for B1 and B2, insertion-path
    // cleanup skips deferred entries while periodic GC drains them cleanly.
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
        inner.try_clear_old_era_blocks(16, false);
        assert!(inner.hash_to_arena_indices.contains_key(&b1_hash));

        inner.try_clear_old_era_blocks(16, true);

        assert!(!inner.hash_to_arena_indices.contains_key(&b1_hash));
        assert!(!inner.hash_to_arena_indices.contains_key(&b2_hash));
        assert!(inner.hash_to_arena_indices.contains_key(&b3_hash));
        let b3_idx = *inner.hash_to_arena_indices.get(&b3_hash).unwrap();
        assert!(inner.old_era_blocks_frontier.contains(&b3_idx));
    }
}

#[test]
fn test_try_clear_old_era_blocks_clears_invalid_branch_without_stalling() {
    use crate::{
        block_data_manager::{BlockStatus, LocalBlockInfo},
        pow::{PowComputer, ProofOfWorkProblem, ProofOfWorkSolution},
    };
    use primitives::BlockHeaderBuilder;

    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    let mut bad_root =
        test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let mut bad_child = test_header(
        &sync,
        bad_root.hash(),
        2,
        U256::from(2),
        GENESIS_GAS_LIMIT,
    );
    let mut era_g =
        test_header(&sync, g0, 1, U256::from(10), GENESIS_GAS_LIMIT);
    let bad_root_hash = bad_root.hash();
    let bad_child_hash = bad_child.hash();
    let era_g_hash = era_g.hash();

    // Child of current era_genesis that references the invalid old-era block.
    let machine = sync.machine();
    let params = machine.params();
    let mut era_g_ref = BlockHeaderBuilder::new()
        .with_parent_hash(era_g_hash)
        .with_referee_hashes(vec![bad_root_hash])
        .with_height(2)
        .with_nonce(U256::from(11))
        .with_gas_limit(GENESIS_GAS_LIMIT.into())
        .with_difficulty(10.into())
        .with_custom(params.custom_prefix(2).unwrap_or_default())
        .build();
    let pow = PowComputer::new(false);
    let solution = ProofOfWorkSolution {
        nonce: U256::from(11),
    };
    let mut found = false;
    for timestamp in 2000..3000 {
        era_g_ref.set_timestamp(timestamp);
        if pow.validate(
            &ProofOfWorkProblem::from_block_header(&era_g_ref),
            &solution,
        ) {
            found = true;
            break;
        }
    }
    assert!(found, "no test proof found for era_g_ref");
    let era_g_ref_hash = era_g_ref.hash();

    assert!(sync
        .insert_block_header(&mut bad_root, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut bad_child, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut era_g, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut era_g_ref, true, false, false, true)
        .0
        .is_new_valid());

    data_man.insert_local_block_info(
        &g0,
        LocalBlockInfo::new(BlockStatus::Valid, 1, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &bad_root_hash,
        LocalBlockInfo::new(
            BlockStatus::Invalid,
            2,
            data_man.get_instance_id(),
        ),
    );
    data_man.insert_local_block_info(
        &era_g_hash,
        LocalBlockInfo::new(
            BlockStatus::Valid,
            100,
            data_man.get_instance_id(),
        ),
    );
    data_man.set_cur_consensus_era_genesis_hash(&era_g_hash, &era_g_hash);

    {
        let mut inner = sync.inner.write();
        inner.try_clear_old_era_blocks(16, false);

        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        assert!(!inner.hash_to_arena_indices.contains_key(&bad_root_hash));
        assert!(!inner.hash_to_arena_indices.contains_key(&bad_child_hash));
        assert!(!inner.hash_to_arena_indices.contains_key(&era_g_ref_hash));
        assert!(inner.hash_to_arena_indices.contains_key(&era_g_hash));
        let era_g_idx = *inner.hash_to_arena_indices.get(&era_g_hash).unwrap();
        assert!(inner.old_era_blocks_frontier.contains(&era_g_idx));
        assert!(inner.arena[era_g_idx].children.is_empty());
    }

    assert!(data_man.verified_invalid(&bad_root_hash).0);
    assert!(data_man.verified_invalid(&bad_child_hash).0);
    assert!(data_man.verified_invalid(&era_g_ref_hash).0);
    assert!(!data_man.verified_invalid(&era_g_hash).0);
}

#[test]
fn test_try_clear_old_era_blocks_rotates_deferred_past_ready_siblings() {
    use crate::block_data_manager::{BlockStatus, LocalBlockInfo};

    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    let mut deferred_b =
        test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let mut ready_b =
        test_header(&sync, g0, 1, U256::from(2), GENESIS_GAS_LIMIT);
    let mut era_g =
        test_header(&sync, g0, 1, U256::from(3), GENESIS_GAS_LIMIT);
    let deferred_hash = deferred_b.hash();
    let ready_hash = ready_b.hash();
    let era_g_hash = era_g.hash();

    assert!(sync
        .insert_block_header(&mut deferred_b, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut ready_b, true, false, false, true)
        .0
        .is_new_valid());
    assert!(sync
        .insert_block_header(&mut era_g, true, false, false, true)
        .0
        .is_new_valid());

    data_man.insert_local_block_info(
        &g0,
        LocalBlockInfo::new(BlockStatus::Valid, 1, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &ready_hash,
        LocalBlockInfo::new(BlockStatus::Valid, 50, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &era_g_hash,
        LocalBlockInfo::new(
            BlockStatus::Valid,
            100,
            data_man.get_instance_id(),
        ),
    );
    data_man.set_cur_consensus_era_genesis_hash(&era_g_hash, &era_g_hash);

    {
        let mut inner = sync.inner.write();
        inner.try_clear_old_era_blocks(16, false);

        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        assert!(!inner.hash_to_arena_indices.contains_key(&ready_hash));
        let deferred_idx =
            *inner.hash_to_arena_indices.get(&deferred_hash).unwrap();
        assert!(inner.old_era_blocks_frontier_set.contains(&deferred_idx));
        assert!(inner.old_era_blocks_deferred.contains(&deferred_idx));
        assert!(!inner.old_era_blocks_frontier.contains(&deferred_idx));
        assert!(inner.hash_to_arena_indices.contains_key(&era_g_hash));
        let era_g_idx = *inner.hash_to_arena_indices.get(&era_g_hash).unwrap();
        assert!(inner.old_era_blocks_frontier.contains(&era_g_idx));
    }
}

#[test]
fn test_clear_old_era_blocks_skips_when_locked_for_catchup() {
    use crate::block_data_manager::{BlockStatus, LocalBlockInfo};

    let dir = tempfile::tempdir().unwrap();
    let (sync, g0) = test_sync_graph(&dir);
    let data_man = sync.data_man.clone();

    let mut era_g =
        test_header(&sync, g0, 1, U256::from(1), GENESIS_GAS_LIMIT);
    let era_g_hash = era_g.hash();
    assert!(sync
        .insert_block_header(&mut era_g, true, false, false, true)
        .0
        .is_new_valid());

    data_man.insert_local_block_info(
        &g0,
        LocalBlockInfo::new(BlockStatus::Valid, 1, data_man.get_instance_id()),
    );
    data_man.insert_local_block_info(
        &era_g_hash,
        LocalBlockInfo::new(
            BlockStatus::Valid,
            100,
            data_man.get_instance_id(),
        ),
    );
    data_man.set_cur_consensus_era_genesis_hash(&era_g_hash, &era_g_hash);

    {
        let mut inner = sync.inner.write();
        inner.locked_for_catchup = true;
        inner.block_to_fill_set.insert(g0);
    }

    sync.clear_old_era_blocks();
    {
        let inner = sync.inner.read();
        assert!(inner.hash_to_arena_indices.contains_key(&g0));
        assert!(inner.block_to_fill_set.contains(&g0));
    }

    sync.inner.write().locked_for_catchup = false;
    sync.clear_old_era_blocks();
    {
        let inner = sync.inner.read();
        assert!(!inner.hash_to_arena_indices.contains_key(&g0));
        assert!(!inner.block_to_fill_set.contains(&g0));
        assert!(inner.hash_to_arena_indices.contains_key(&era_g_hash));
    }
}
