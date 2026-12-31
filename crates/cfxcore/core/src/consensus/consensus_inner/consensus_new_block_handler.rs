// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::blame_verifier::BlameVerifier;
use crate::{
    block_data_manager::{BlockDataManager, BlockStatus, LocalBlockInfo},
    channel::Channel,
    consensus::{
        consensus_inner::{
            confirmation_meter::ConfirmationMeter,
            consensus_executor::{ConsensusExecutor, EpochExecutionTask},
            ConsensusGraphInner, NULL,
        },
        pivot_hint::PivotHint,
        pos_handler::PosVerifier,
        ConsensusConfig,
    },
    state_exposer::{ConsensusGraphBlockState, STATE_EXPOSER},
    statistics::SharedStatistics,
    NodeType, Notifications, SharedTransactionPool,
};
use cfx_parameters::{consensus::*, consensus_internal::*};
use cfx_storage::{storage_db::SnapshotDbManagerTrait, StateIndex};
use cfx_types::H256;
use hibitset::{BitSet, BitSetLike, DrainableBitSet};
use parking_lot::Mutex;
use primitives::{MERKLE_NULL_NODE, NULL_EPOCH};
use std::{
    cmp::{max, min},
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    slice::Iter,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};

pub struct ConsensusNewBlockHandler {
    conf: ConsensusConfig,
    txpool: SharedTransactionPool,
    data_man: Arc<BlockDataManager>,
    executor: Arc<ConsensusExecutor>,
    pos_verifier: Arc<PosVerifier>,
    statistics: SharedStatistics,

    /// Channel used to send epochs to PubSub
    /// Each element is <epoch_number, epoch_hashes>
    epochs_sender: Arc<Channel<(u64, Vec<H256>)>>,

    /// API used for verifying blaming on light nodes.
    blame_verifier: Mutex<BlameVerifier>,

    /// The type of this node: Archive, Full, or Light.
    node_type: NodeType,

    pivot_hint: Option<Arc<PivotHint>>,

    /// Counter used to throttle `persist_terminals` DB writes during catch-up.
    terminals_persist_counter: AtomicU64,
}

/// ConsensusNewBlockHandler contains all sub-routines for handling new arriving
/// blocks from network or db. It manipulates and updates ConsensusGraphInner
/// object accordingly.
impl ConsensusNewBlockHandler {
    pub fn new(
        conf: ConsensusConfig, txpool: SharedTransactionPool,
        data_man: Arc<BlockDataManager>, executor: Arc<ConsensusExecutor>,
        statistics: SharedStatistics, notifications: Arc<Notifications>,
        node_type: NodeType, pos_verifier: Arc<PosVerifier>,
        pivot_hint: Option<Arc<PivotHint>>,
    ) -> Self {
        let epochs_sender = notifications.epochs_ordered.clone();
        let blame_verifier =
            Mutex::new(BlameVerifier::new(data_man.clone(), notifications));

        Self {
            pos_verifier,
            conf,
            txpool,
            data_man,
            executor,
            statistics,
            epochs_sender,
            blame_verifier,
            node_type,
            pivot_hint,
            terminals_persist_counter: AtomicU64::new(0),
        }
    }

    /// Return (old_era_block_set, new_era_block_set).
    /// `old_era_block_set` includes the blocks in the past of
    /// `new_era_block_arena_index`. `new_era_block_set` includes all other
    /// blocks (the anticone and the future).
    fn compute_old_era_and_new_era_block_set(
        inner: &mut ConsensusGraphInner, new_era_block_arena_index: usize,
    ) -> (HashSet<usize>, HashSet<usize>) {
        // We first compute the set of blocks inside the new era and we
        // recompute the past_weight inside the stable height.
        let mut old_era_block_arena_index_set = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(new_era_block_arena_index);
        while let Some(x) = queue.pop_front() {
            if inner.arena[x].parent != NULL
                && !old_era_block_arena_index_set
                    .contains(&inner.arena[x].parent)
            {
                old_era_block_arena_index_set.insert(inner.arena[x].parent);
                queue.push_back(inner.arena[x].parent);
            }
            for referee in &inner.arena[x].referees {
                if *referee != NULL
                    && !old_era_block_arena_index_set.contains(referee)
                {
                    old_era_block_arena_index_set.insert(*referee);
                    queue.push_back(*referee);
                }
            }
        }
        let mut new_era_block_arena_index_set = HashSet::new();
        for (i, _) in &inner.arena {
            if !old_era_block_arena_index_set.contains(&i) {
                new_era_block_arena_index_set.insert(i);
            }
        }
        (old_era_block_arena_index_set, new_era_block_arena_index_set)
    }

    /// Note that there is an important assumption: the timer chain must have no
    /// block in the anticone of new_era_block_arena_index. If this is not
    /// true, it cannot become a checkpoint block
    fn make_checkpoint_at(
        inner: &mut ConsensusGraphInner, new_era_block_arena_index: usize,
    ) -> Vec<usize> {
        let new_era_height = inner.arena[new_era_block_arena_index].height;
        let (outside_block_arena_indices, new_era_block_arena_index_set) =
            Self::compute_old_era_and_new_era_block_set(
                inner,
                new_era_block_arena_index,
            );

        // This is the arena indices for legacy blocks.
        let mut new_era_genesis_subtree = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(new_era_block_arena_index);
        while let Some(x) = queue.pop_front() {
            new_era_genesis_subtree.insert(x);
            for child in &inner.arena[x].children {
                queue.push_back(*child);
            }
        }
        let new_era_legacy_block_arena_index_set: HashSet<_> =
            new_era_block_arena_index_set
                .difference(&new_era_genesis_subtree)
                .collect();

        // Next we are going to recompute all referee and referrer information
        // in arena
        let new_era_pivot_index = inner.height_to_pivot_index(new_era_height);
        for v in new_era_block_arena_index_set.iter() {
            let me = *v;
            // It is necessary to process `referees` and
            // `blockset_in_own_view_of_epoch` because
            // `new_era_block_arena_index_set` include the blocks in
            // the anticone of the new era genesis.
            inner.arena[me]
                .referees
                .retain(|v| new_era_block_arena_index_set.contains(v));
            inner.arena[me]
                .data
                .blockset_in_own_view_of_epoch
                .retain(|v| new_era_block_arena_index_set.contains(v));
            if !new_era_block_arena_index_set.contains(
                &inner.arena[me].data.past_view_last_timer_block_arena_index,
            ) {
                inner.arena[me].data.past_view_last_timer_block_arena_index =
                    NULL;
            }
            if !new_era_block_arena_index_set
                .contains(&inner.arena[me].data.force_confirm)
            {
                inner.arena[me].data.force_confirm = new_era_block_arena_index;
            }
        }
        // reassign the parent for outside era blocks
        let instance_id = inner.data_man.get_instance_id();
        for v in new_era_legacy_block_arena_index_set {
            let me = *v;
            let mut parent = inner.arena[me].parent;
            if inner.arena[me].era_block != NULL {
                inner.split_root(me);
            }
            if !new_era_block_arena_index_set.contains(&parent) {
                parent = NULL;
            }
            inner.arena[me].parent = parent;
            inner.arena[me].era_block = NULL;
            if !inner.arena[me].data.activated {
                let hash = inner.arena[me].hash;
                let existing = inner.data_man.local_block_info_by_hash(&hash);
                if existing
                    .as_ref()
                    .is_none_or(|info| info.get_instance_id() != instance_id)
                {
                    let status = existing
                        .map(|info| info.get_status())
                        .unwrap_or_else(|| {
                            if inner.arena[me].data.partial_invalid {
                                BlockStatus::PartialInvalid
                            } else {
                                BlockStatus::Pending
                            }
                        });
                    inner.data_man.insert_local_block_info(
                        &hash,
                        LocalBlockInfo::new(
                            status,
                            inner.arena[me].data.sequence_number,
                            instance_id,
                        ),
                    );
                }
            }
            let legacy_hash = inner.arena[me].hash;
            inner.terminal_hashes.remove(&legacy_hash);
            inner.unreplayed_active_terminals.remove(&legacy_hash);
            inner.clear_inactive_terminal(&legacy_hash, false);
        }
        // Now we are ready to cleanup outside blocks in inner data structures
        inner
            .pastset_cache
            .intersect_update(&outside_block_arena_indices);
        for index in outside_block_arena_indices {
            let hash = inner.arena[index].hash;
            if !inner.arena[index].data.activated {
                let existing = inner.data_man.local_block_info_by_hash(&hash);
                if existing
                    .as_ref()
                    .is_none_or(|info| info.get_instance_id() != instance_id)
                {
                    let status = existing
                        .map(|info| info.get_status())
                        .unwrap_or_else(|| {
                            if inner.arena[index].data.partial_invalid {
                                BlockStatus::PartialInvalid
                            } else {
                                BlockStatus::Pending
                            }
                        });
                    inner.data_man.insert_local_block_info(
                        &hash,
                        LocalBlockInfo::new(
                            status,
                            inner.arena[index].data.sequence_number,
                            instance_id,
                        ),
                    );
                }
            }
            inner.hash_to_arena_indices.remove(&hash);
            inner.terminal_hashes.remove(&hash);
            inner.unreplayed_active_terminals.remove(&hash);
            inner.clear_inactive_terminal(&hash, false);
            inner.arena.remove(index);
            // remove useless data in BlockDataManager
            inner.data_man.remove_epoch_execution_commitment(&hash);
            inner.data_man.remove_epoch_execution_context(&hash);
        }
        inner.flush_deferred_terminals();

        // Now we truncate the timer chain that are outside the genesis.
        let mut timer_chain_truncate = 0;
        while timer_chain_truncate < inner.timer_chain.len()
            && !new_era_block_arena_index_set
                .contains(&inner.timer_chain[timer_chain_truncate])
        {
            timer_chain_truncate += 1;
        }
        inner.cur_era_genesis_timer_chain_height += timer_chain_truncate as u64;
        assert_eq!(
            inner.cur_era_genesis_timer_chain_height,
            inner.arena[new_era_block_arena_index]
                .data
                .ledger_view_timer_chain_height
        );
        for i in 0..(inner.timer_chain.len() - timer_chain_truncate) {
            inner.timer_chain[i] = inner.timer_chain[i + timer_chain_truncate];
            if i + timer_chain_truncate
                < inner.timer_chain_accumulative_lca.len()
            {
                inner.timer_chain_accumulative_lca[i] = inner
                    .timer_chain_accumulative_lca[i + timer_chain_truncate];
            }
        }
        inner
            .timer_chain
            .resize(inner.timer_chain.len() - timer_chain_truncate, 0);
        if inner.timer_chain_accumulative_lca.len() > timer_chain_truncate {
            inner.timer_chain_accumulative_lca.resize(
                inner.timer_chain_accumulative_lca.len() - timer_chain_truncate,
                0,
            );
        } else {
            inner.timer_chain_accumulative_lca.clear();
        }
        // Move LCA to new genesis if necessary!
        for i in 0..inner.timer_chain_accumulative_lca.len() {
            if i < inner.inner_conf.timer_chain_beta as usize - 1
                || !new_era_genesis_subtree
                    .contains(&inner.timer_chain_accumulative_lca[i])
            {
                inner.timer_chain_accumulative_lca[i] =
                    new_era_block_arena_index;
            }
        }

        assert!(new_era_pivot_index < inner.pivot_chain.len());
        inner.pivot_chain = inner.pivot_chain.split_off(new_era_pivot_index);
        inner.pivot_chain_metadata =
            inner.pivot_chain_metadata.split_off(new_era_pivot_index);
        // Recompute past weight values
        inner.pivot_chain_metadata[0].past_weight =
            inner.block_weight(new_era_block_arena_index);
        for i in 1..inner.pivot_chain_metadata.len() {
            let pivot = inner.pivot_chain[i];
            inner.pivot_chain_metadata[i].past_weight =
                inner.pivot_chain_metadata[i - 1].past_weight
                    + inner.total_weight_in_own_epoch(
                        &inner.arena[pivot].data.blockset_in_own_view_of_epoch,
                        new_era_block_arena_index,
                    )
                    + inner.block_weight(pivot)
        }
        for d in inner.pivot_chain_metadata.iter_mut() {
            d.last_pivot_in_past_blocks
                .retain(|v| new_era_block_arena_index_set.contains(v));
        }
        inner
            .anticone_cache
            .intersect_update(&new_era_genesis_subtree);

        // Clear best_terminals_lca_caches
        inner.best_terminals_lca_height_cache.clear();

        // Clear has_timer_block_in_anticone cache
        inner.has_timer_block_in_anticone_cache.clear();

        // Chop off all link-cut-trees in the inner data structure
        inner.split_root(new_era_block_arena_index);

        inner.cur_era_genesis_block_arena_index = new_era_block_arena_index;
        inner.cur_era_genesis_height = new_era_height;

        let cur_era_hash = inner.arena[new_era_block_arena_index].hash.clone();
        let stable_era_arena_index =
            inner.get_pivot_block_arena_index(inner.cur_era_stable_height);
        let stable_era_hash = inner.arena[stable_era_arena_index].hash.clone();

        // This must be true given our checkpoint rule!
        for (_, x) in &inner.invalid_block_queue {
            assert!(new_era_block_arena_index_set.contains(x))
        }
        let mut ready_legacy = Vec::new();
        let mut ready_legacy_set = HashSet::new();
        inner
            .deferred_preactivation_by_parent
            .retain(|parent_hash, children| {
                let parent_retained = inner
                    .hash_to_arena_indices
                    .get(parent_hash)
                    .is_some_and(|idx| {
                        new_era_block_arena_index_set.contains(idx)
                    });
                children.retain(|&idx| {
                    if !new_era_block_arena_index_set.contains(&idx)
                        || !inner.arena.contains(idx)
                        || inner.arena[idx].data.activated
                        || inner.arena[idx].data.partial_invalid
                    {
                        return false;
                    }
                    if inner.arena[idx].era_block == NULL {
                        // Surviving legacy/out-of-era child no longer requires
                        // difficulty preactivation; return it to be scheduled
                        // once its dependencies are satisfied so new-era
                        // blocks referencing it never stall.
                        if inner.arena[idx].data.inactive_dependency_cnt == 0
                            && ready_legacy_set.insert(idx)
                        {
                            ready_legacy.push(idx);
                        }
                        return false;
                    }
                    parent_retained
                });
                parent_retained && !children.is_empty()
            });
        ready_legacy.sort_by_key(|&idx| {
            (
                inner.arena[idx].height,
                inner.arena[idx].data.sequence_number,
            )
        });

        inner.data_man.set_cur_consensus_era_genesis_hash(
            &cur_era_hash,
            &stable_era_hash,
        );
        inner
            .data_man
            .new_checkpoint(new_era_height, inner.best_epoch_number());
        ready_legacy
    }

    pub fn compute_anticone_bruteforce(
        inner: &ConsensusGraphInner, me: usize,
    ) -> BitSet {
        let parent = inner.arena[me].parent;
        if parent == NULL {
            // This is genesis, so the anticone should be empty
            return BitSet::new();
        }
        let mut last_in_pivot = inner.arena[parent].data.last_pivot_in_past;
        for referee in &inner.arena[me].referees {
            last_in_pivot = max(
                last_in_pivot,
                inner.arena[*referee].data.last_pivot_in_past,
            );
        }
        let mut visited = BitSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(me);
        visited.add(me as u32);
        while let Some(index) = queue.pop_front() {
            let parent = inner.arena[index].parent;
            if parent != NULL
                && inner.arena[parent].data.epoch_number > last_in_pivot
                && !visited.contains(parent as u32)
            {
                visited.add(parent as u32);
                queue.push_back(parent);
            }
            for referee in &inner.arena[index].referees {
                if inner.arena[*referee].data.epoch_number > last_in_pivot
                    && !visited.contains(*referee as u32)
                {
                    visited.add(*referee as u32);
                    queue.push_back(*referee);
                }
            }
        }
        // Now we traverse all future of me, when adding new block, this is
        // empty
        queue.clear();
        queue.push_back(me);
        while let Some(index) = queue.pop_front() {
            for child in &inner.arena[index].children {
                if !visited.contains(*child as u32) {
                    visited.add(*child as u32);
                    queue.push_back(*child);
                }
            }
            for referrer in &inner.arena[index].referrers {
                if !visited.contains(*referrer as u32) {
                    visited.add(*referrer as u32);
                    queue.push_back(*referrer);
                }
            }
        }

        let mut anticone = BitSet::with_capacity(inner.arena.capacity() as u32);
        for (i, node) in inner.arena.iter() {
            if node.data.epoch_number > last_in_pivot
                && !visited.contains(i as u32)
                && (node.data.activated || node.data.inactive_dependency_cnt == NULL) /* We include only preactivated blocks */
                && node.era_block != NULL
            /* We exclude out-of-era blocks */
            {
                anticone.add(i as u32);
            }
        }
        anticone
    }

    pub fn compute_anticone_hashset_bruteforce(
        inner: &ConsensusGraphInner, me: usize,
    ) -> HashSet<usize> {
        let s =
            ConsensusNewBlockHandler::compute_anticone_bruteforce(inner, me);
        let mut ret = HashSet::new();
        for index in s.iter() {
            ret.insert(index as usize);
        }
        ret
    }

    /// Note that this function is not a pure computation function. It has the
    /// sideeffect of updating all existing anticone set in the anticone
    /// cache
    fn compute_and_update_anticone(
        inner: &mut ConsensusGraphInner, me: usize,
    ) -> (BitSet, BitSet) {
        let parent = inner.arena[me].parent;

        // If we do not have the anticone of its parent, we compute it with
        // brute force!
        let parent_anticone_opt = inner.anticone_cache.get(parent);
        let mut anticone;
        if parent_anticone_opt.is_none() {
            anticone = ConsensusNewBlockHandler::compute_anticone_bruteforce(
                inner, me,
            );
        } else {
            // anticone = parent_anticone + parent_future - my_past
            // Compute future set of parent
            anticone = inner.compute_future_bitset(parent);
            anticone.remove(me as u32);

            for index in parent_anticone_opt.unwrap() {
                anticone.add(*index as u32);
            }
            let mut my_past = BitSet::new();
            let mut queue: VecDeque<usize> = VecDeque::new();
            queue.push_back(me);
            while let Some(index) = queue.pop_front() {
                if my_past.contains(index as u32) {
                    continue;
                }

                debug_assert!(index != parent);
                if index != me {
                    my_past.add(index as u32);
                }

                let idx_parent = inner.arena[index].parent;
                if idx_parent != NULL {
                    if anticone.contains(idx_parent as u32)
                        || inner.arena[idx_parent].era_block == NULL
                    {
                        queue.push_back(idx_parent);
                    }
                }

                for referee in &inner.arena[index].referees {
                    if anticone.contains(*referee as u32)
                        || inner.arena[*referee].era_block == NULL
                    {
                        queue.push_back(*referee);
                    }
                }
            }
            for index in my_past.drain() {
                anticone.remove(index);
            }

            // We only consider non-lagacy blocks when computing anticone.
            for index in anticone.clone().iter() {
                if inner.arena[index as usize].era_block == NULL {
                    anticone.remove(index);
                }
            }
        }

        inner.anticone_cache.update(me, &anticone);

        let mut anticone_barrier = BitSet::new();
        for index in anticone.clone().iter() {
            let parent = inner.arena[index as usize].parent as u32;
            if !anticone.contains(parent) {
                anticone_barrier.add(index);
            }
        }

        debug!(
            "Block {} anticone size {}",
            inner.arena[me].hash,
            anticone.len()
        );

        (anticone, anticone_barrier)
    }

    fn check_correct_parent_brutal(
        inner: &ConsensusGraphInner, me: usize, subtree_weight: &Vec<i128>,
        checking_candidate: Iter<usize>,
    ) -> bool {
        let mut valid = true;
        let parent = inner.arena[me].parent;
        let force_confirm = inner.arena[me].data.force_confirm;
        let force_confirm_height = inner.arena[force_confirm].height;

        // Check the pivot selection decision.
        for consensus_arena_index_in_epoch in checking_candidate {
            let lca = inner.lca(*consensus_arena_index_in_epoch, parent);
            assert!(lca != *consensus_arena_index_in_epoch);
            // If it is outside current era, we will skip!
            if lca == NULL || inner.arena[lca].height < force_confirm_height {
                continue;
            }
            if lca == parent {
                valid = false;
                break;
            }

            let fork = inner.ancestor_at(
                *consensus_arena_index_in_epoch,
                inner.arena[lca].height + 1,
            );
            let pivot = inner.ancestor_at(parent, inner.arena[lca].height + 1);

            let fork_subtree_weight = subtree_weight[fork];
            let pivot_subtree_weight = subtree_weight[pivot];

            if ConsensusGraphInner::is_heavier(
                (fork_subtree_weight, &inner.arena[fork].hash),
                (pivot_subtree_weight, &inner.arena[pivot].hash),
            ) {
                valid = false;
                break;
            }
        }

        valid
    }

    fn check_correct_parent(
        inner: &mut ConsensusGraphInner, me: usize, anticone_barrier: &BitSet,
        weight_tuple: Option<&Vec<i128>>,
    ) -> bool {
        let parent = inner.arena[me].parent;
        // FIXME: Because now we allow partial invalid blocks as parent, we need
        // to consider more for block candidates. This may cause a
        // performance issue and we should consider another optimized strategy.
        let mut candidate;
        let blockset =
            inner.exchange_or_compute_blockset_in_own_view_of_epoch(me, None);
        // Note that here we have to be conservative. If it is pending we have
        // to treat it as if it is partial invalid.
        let candidate_iter = if inner.arena[parent].data.partial_invalid
            || inner.arena[parent].data.pending
        {
            candidate = blockset.clone();
            let mut p = parent;
            while p != NULL
                && (inner.arena[p].data.partial_invalid
                    || inner.arena[p].data.pending)
            {
                let blockset_p = inner
                    .exchange_or_compute_blockset_in_own_view_of_epoch(p, None);
                candidate.extend(blockset_p.iter());
                inner.exchange_or_compute_blockset_in_own_view_of_epoch(
                    p,
                    Some(blockset_p),
                );
                p = inner.arena[p].parent;
            }
            candidate.iter()
        } else {
            blockset.iter()
        };

        if let Some(subtree_weight) = weight_tuple {
            let res = ConsensusNewBlockHandler::check_correct_parent_brutal(
                inner,
                me,
                subtree_weight,
                candidate_iter,
            );
            // We have to put but the blockset here! Otherwise the
            // blockset_in_own_view_of_epoch will be corrupted.
            inner.exchange_or_compute_blockset_in_own_view_of_epoch(
                me,
                Some(blockset),
            );
            return res;
        }
        let mut valid = true;
        let force_confirm = inner.arena[me].data.force_confirm;
        let force_confirm_height = inner.arena[force_confirm].height;

        let mut weight_delta = HashMap::new();

        for index in anticone_barrier {
            let delta = inner.weight_tree.get(index as usize);
            weight_delta.insert(index as usize, delta);
        }

        // Remove weight contribution of anticone
        for (index, delta) in &weight_delta {
            inner.weight_tree.path_apply(*index, -delta);
        }

        // Check the pivot selection decision.
        for consensus_arena_index_in_epoch in candidate_iter {
            let lca = inner.lca(*consensus_arena_index_in_epoch, parent);
            assert!(lca != *consensus_arena_index_in_epoch);
            // If it is outside the era, we will skip!
            if lca == NULL || inner.arena[lca].height < force_confirm_height {
                continue;
            }
            if lca == parent {
                debug!("Block invalid (index = {}), referenced block {} index {} is in the subtree of parent block {} index {}!", me, inner.arena[*consensus_arena_index_in_epoch].hash, *consensus_arena_index_in_epoch, inner.arena[parent].hash, parent);
                valid = false;
                break;
            }

            let fork = inner.ancestor_at(
                *consensus_arena_index_in_epoch,
                inner.arena[lca].height + 1,
            );
            let pivot = inner.ancestor_at(parent, inner.arena[lca].height + 1);

            let fork_subtree_weight = inner.weight_tree.get(fork);
            let pivot_subtree_weight = inner.weight_tree.get(pivot);

            if ConsensusGraphInner::is_heavier(
                (fork_subtree_weight, &inner.arena[fork].hash),
                (pivot_subtree_weight, &inner.arena[pivot].hash),
            ) {
                debug!("Block invalid (index = {}), referenced block {} index {} fork is heavier than the parent block {} index {} fork! Ref fork block {} weight {}, parent fork block {} weight {}!",
                       me, inner.arena[*consensus_arena_index_in_epoch].hash, *consensus_arena_index_in_epoch, inner.arena[parent].hash, parent,
                       inner.arena[fork].hash, fork_subtree_weight, inner.arena[pivot].hash, pivot_subtree_weight);
                valid = false;
                break;
            } else {
                trace!("Pass one validity check, block index = {}. Referenced block {} index {} fork is not heavier than the parent block {} index {} fork. Ref fork block {} weight {}, parent fork block {} weight {}!",
                       me, inner.arena[*consensus_arena_index_in_epoch].hash, *consensus_arena_index_in_epoch, inner.arena[parent].hash, parent,
                       inner.arena[fork].hash, fork_subtree_weight, inner.arena[pivot].hash, pivot_subtree_weight);
            }
        }

        inner.exchange_or_compute_blockset_in_own_view_of_epoch(
            me,
            Some(blockset),
        );

        for (index, delta) in &weight_delta {
            inner.weight_tree.path_apply(*index, *delta);
        }

        valid
    }

    fn check_block_full_validity(
        &self, new: usize, inner: &mut ConsensusGraphInner, adaptive: bool,
        anticone_barrier: &BitSet, weight_tuple: Option<&Vec<i128>>,
        expected_difficulty: cfx_types::U256,
    ) -> bool {
        let parent = inner.arena[new].parent;
        let force_confirm = inner.arena[new].data.force_confirm;

        if inner.lca(parent, force_confirm) != force_confirm {
            warn!("Partially invalid due to picking incorrect parent (force confirmation {:?} violation). {:?}", force_confirm, inner.arena[new].hash);
            return false;
        }

        // Check whether the new block select the correct parent block
        if !ConsensusNewBlockHandler::check_correct_parent(
            inner,
            new,
            anticone_barrier,
            weight_tuple,
        ) {
            warn!(
                "Partially invalid due to picking incorrect parent. {:?}",
                inner.arena[new].hash
            );
            return false;
        }

        // Check whether difficulty is set correctly
        if inner.arena[new].difficulty != expected_difficulty {
            warn!(
                "Partially invalid due to wrong difficulty. {:?}",
                inner.arena[new].hash
            );
            return false;
        }

        // Check adaptivity match. Note that in bench mode we do not check
        // the adaptive field correctness. We simply override its value
        // with the right one.
        if !self.conf.bench_mode {
            if inner.arena[new].adaptive != adaptive {
                warn!(
                    "Partially invalid due to invalid adaptive field. {:?}",
                    inner.arena[new].hash
                );
                return false;
            }
        }

        // Check if `new` is in the subtree of its pos reference.
        if self
            .pos_verifier
            .is_enabled_at_height(inner.arena[new].height)
        {
            let pivot_decision = inner
                .get_pos_reference_pivot_decision(&inner.arena[new].hash)
                .expect("pos reference checked");
            match inner.hash_to_arena_indices.get(&pivot_decision) {
                // Pivot decision is before checkpoint or fake.
                // Check if it's on the pivot chain.
                None => {
                    warn!("Possibly partial invalid due to pos_reference's pivot decision not in consensus graph");
                    return inner.pivot_block_processed(&pivot_decision);
                }
                Some(pivot_decision_arena_index) => {
                    if inner.lca(new, *pivot_decision_arena_index)
                        != *pivot_decision_arena_index
                    {
                        warn!("Partial invalid due to not in the subtree of pos_reference's pivot decision");
                        // Not in the subtree of pivot_decision, mark as partial
                        // invalid.
                        return false;
                    }
                }
            }
        }

        return true;
    }

    #[inline]
    /// Subroutine called by on_new_block()
    pub(crate) fn update_lcts_initial(
        &self, inner: &mut ConsensusGraphInner, me: usize,
    ) {
        let parent = inner.arena[me].parent;

        inner.weight_tree.make_tree(me);
        inner.weight_tree.link(parent, me);

        inner.adaptive_tree.make_tree(me);
        inner.adaptive_tree.link(parent, me);
    }

    #[inline]
    /// Subroutine called by on_new_block()
    fn update_lcts_finalize(&self, inner: &mut ConsensusGraphInner, me: usize) {
        let parent = inner.arena[me].parent;
        let parent_tw = inner.weight_tree.get(parent);
        let parent_w = inner.block_weight(parent);
        inner.adaptive_tree.set(me, -parent_tw + parent_w);

        let weight = inner.block_weight(me);
        inner.weight_tree.path_apply(me, weight);
        inner.adaptive_tree.path_apply(me, 2 * weight);
        inner.adaptive_tree.caterpillar_apply(parent, -weight);
    }

    fn recycle_tx_in_block(
        &self, inner: &ConsensusGraphInner, block_hash: &H256,
    ) {
        info!("recycle_tx_in_block: block_hash={:?}", block_hash);
        if let Some(block) = inner
            .data_man
            .block_by_hash(block_hash, true /* update_cache */)
        {
            self.txpool.recycle_transactions(block.transactions.clone());
        } else {
            // This should only happen for blocks in the anticone of
            // checkpoints.
            warn!("recycle_tx_in_block: block {:?} not in db", block_hash);
        }
    }

    fn should_move_stable_height(
        &self, inner: &mut ConsensusGraphInner,
    ) -> u64 {
        if let Some(sync_state_starting_epoch) =
            self.conf.sync_state_starting_epoch
        {
            if inner.header_only
                && inner.cur_era_stable_height == sync_state_starting_epoch
            {
                // We want to use sync_state_starting_epoch as our stable
                // checkpoint when we enter
                // CatchUpCheckpointPhase, so we do not want to move forward our
                // stable checkpoint. Since we will enter
                // CatchUpCheckpointPhase the next time we check phase changes,
                // it's impossible for the delayed checkpoint making to cause
                // OOM.
                return inner.cur_era_stable_height;
            }
        }
        let new_stable_height =
            inner.cur_era_stable_height + inner.inner_conf.era_epoch_count;
        // We make sure there is an additional era before the best for moving it
        if new_stable_height + inner.inner_conf.era_epoch_count
            > inner.best_epoch_number()
        {
            return inner.cur_era_stable_height;
        }
        let new_stable_pivot_arena_index =
            inner.get_pivot_block_arena_index(new_stable_height);
        // Now we need to make sure that this new stable block is
        // force_confirmed in our current graph
        if inner.timer_chain_accumulative_lca.len() == 0 {
            return inner.cur_era_stable_height;
        }
        if let Some(last) = inner.timer_chain_accumulative_lca.last() {
            let lca = inner.lca(*last, new_stable_pivot_arena_index);
            if lca == new_stable_pivot_arena_index {
                return new_stable_height;
            }
        }
        return inner.cur_era_stable_height;
    }

    fn should_form_checkpoint_at(
        &self, inner: &mut ConsensusGraphInner,
    ) -> usize {
        let stable_pivot_block =
            inner.get_pivot_block_arena_index(inner.cur_era_stable_height);
        let mut new_genesis_height =
            inner.cur_era_genesis_height + inner.inner_conf.era_epoch_count;

        // FIXME: Here is a chicken and egg problem. In our full node sync
        // FIXME: logic, we first run consensus on headers to determine
        // FIXME: the checkpoint location. And then run the full blocks.
        // FIXME: However, when we do not have the body, we cannot faithfully
        // FIXME: check this condition. The consequence is that if
        // FIXME: attacker managed to generate a lot blame blocks. New full
        // FIXME: nodes will not correctly determine the safe checkpoint
        // FIXME: location to start the sync. Causing potential panic
        // FIXME: when computing `state_valid` and `blame_info`.
        if !inner.header_only && !self.conf.bench_mode {
            // Stable block must have a blame vector that does not stretch
            // beyond the new genesis
            if !inner.arena[stable_pivot_block].data.state_valid.unwrap() {
                if inner.arena[stable_pivot_block]
                    .data
                    .blame_info
                    .unwrap()
                    .blame as u64
                    + new_genesis_height
                    + DEFERRED_STATE_EPOCH_COUNT
                    >= inner.cur_era_stable_height
                {
                    return inner.cur_era_genesis_block_arena_index;
                }
            }
        }

        // We cannot move beyond the stable block/height
        'out: while new_genesis_height < inner.cur_era_stable_height {
            let new_genesis_block_arena_index =
                inner.get_pivot_block_arena_index(new_genesis_height);
            assert!(inner.arena[stable_pivot_block].data.force_confirm != NULL);
            if inner.lca(
                new_genesis_block_arena_index,
                inner.arena[stable_pivot_block].data.force_confirm,
            ) != new_genesis_block_arena_index
            {
                // All following era genesis candidates are on the same fork,
                // so they are not force_confirmed by stable now.
                return inner.cur_era_genesis_block_arena_index;
            }

            // Because the timer chain is unlikely to reorganize at this point.
            // We will just skip this height if we found timer block
            // in its anticone before.
            if inner
                .has_timer_block_in_anticone_cache
                .contains(&new_genesis_block_arena_index)
            {
                new_genesis_height += inner.inner_conf.era_epoch_count;
                continue 'out;
            }

            // Now we need to make sure that no timer chain block is in the
            // anticone of the new genesis. This is required for our
            // checkpoint algorithm.
            let mut visited = BitSet::new();
            let mut queue = VecDeque::new();
            queue.push_back(new_genesis_block_arena_index);
            visited.add(new_genesis_block_arena_index as u32);
            while let Some(x) = queue.pop_front() {
                for child in &inner.arena[x].children {
                    if !visited.contains(*child as u32) {
                        visited.add(*child as u32);
                        queue.push_back(*child);
                    }
                }
                for referrer in &inner.arena[x].referrers {
                    if !visited.contains(*referrer as u32) {
                        visited.add(*referrer as u32);
                        queue.push_back(*referrer);
                    }
                }
            }
            let start_timer_chain_height = inner.arena
                [new_genesis_block_arena_index]
                .data
                .ledger_view_timer_chain_height;
            let start_timer_chain_index = (start_timer_chain_height
                - inner.cur_era_genesis_timer_chain_height)
                as usize;
            for i in start_timer_chain_index..inner.timer_chain.len() {
                if !visited.contains(inner.timer_chain[i] as u32) {
                    inner
                        .has_timer_block_in_anticone_cache
                        .insert(new_genesis_block_arena_index);
                    // This era genesis candidate has a timer chain block in its
                    // anticone, so we move to check the next one.
                    new_genesis_height += inner.inner_conf.era_epoch_count;
                    continue 'out;
                }
            }
            return new_genesis_block_arena_index;
        }
        // We cannot make a new checkpoint.
        inner.cur_era_genesis_block_arena_index
    }

    fn persist_terminals(&self, inner: &ConsensusGraphInner) {
        inner.persist_terminals();
    }

    fn try_clear_blockset_in_own_view_of_epoch(
        inner: &mut ConsensusGraphInner, me: usize,
    ) {
        if inner.arena[me].data.blockset_in_own_view_of_epoch.len() as u64
            > BLOCKSET_IN_OWN_VIEW_OF_EPOCH_CAP
        {
            inner.arena[me].data.blockset_in_own_view_of_epoch =
                Default::default();
            inner.arena[me].data.skipped_epoch_blocks = Default::default();
            inner.arena[me].data.blockset_cleared = true;
        }
    }

    // This function computes the timer chain in the view of the new block.
    // The first returned value is the fork height of the timer chain.
    // The second is a map that overwrites timer_chain_height values after the
    // fork height.
    fn compute_timer_chain_tuple(
        inner: &ConsensusGraphInner, me: usize, anticone: &BitSet,
    ) -> (u64, HashMap<usize, u64>, Vec<usize>, Vec<usize>) {
        inner.compute_timer_chain_tuple(
            inner.arena[me].parent,
            &inner.arena[me].referees,
            Some(anticone),
        )
    }

    fn compute_invalid_block_start_timer(
        &self, inner: &ConsensusGraphInner, me: usize,
    ) -> u64 {
        let last_index =
            inner.arena[me].data.past_view_last_timer_block_arena_index;
        if last_index == NULL {
            inner.inner_conf.timer_chain_beta
        } else {
            inner.arena[last_index].data.ledger_view_timer_chain_height
                + inner.inner_conf.timer_chain_beta
                + if inner.get_timer_chain_index(last_index) != NULL {
                    1
                } else {
                    0
                }
        }
    }

    fn preactivate_block_with_failed_parents(
        &self, inner: &mut ConsensusGraphInner, me: usize,
        failed_difficulty_parents: &mut HashSet<H256>,
        coalesce_known_deferred_parents: bool,
    ) -> Option<BlockStatus> {
        debug!(
            "Start to preactivate block {} index = {}",
            inner.arena[me].hash, me
        );
        let parent = inner.arena[me].parent;
        let (mut pending, in_future) = {
            if let Some(f) = inner.initial_stable_future.as_ref() {
                let mut in_future = false;
                if inner.arena[me].hash == inner.cur_era_stable_block_hash {
                    in_future = true;
                }
                if parent != NULL && f.contains(parent as u32) {
                    in_future = true;
                }
                if !in_future {
                    for referee in &inner.arena[me].referees {
                        if f.contains(*referee as u32) {
                            in_future = true;
                            break;
                        }
                    }
                }
                (!in_future, in_future)
            } else {
                let mut last_pivot_in_past = if parent != NULL {
                    inner.arena[parent].data.last_pivot_in_past
                } else {
                    inner.cur_era_genesis_height
                };
                for referee in &inner.arena[me].referees {
                    last_pivot_in_past = max(
                        last_pivot_in_past,
                        inner.arena[*referee].data.last_pivot_in_past,
                    );
                }
                (last_pivot_in_past < inner.cur_era_stable_height, false)
            }
        };

        // Ensure difficulty adjustment history exists BEFORE mutating
        // `initial_stable_future`, anticone state, or persisting block status.
        // Only check difficulty history for non-pending blocks so side-branch
        // blocks whose `last_pivot_in_past` fell behind `cur_era_stable_height`
        // can still activate as `Pending`.
        let expected_difficulty = if !pending {
            let parent_hash = inner.arena[parent].hash;
            if failed_difficulty_parents.contains(&parent_hash)
                || (coalesce_known_deferred_parents
                    && inner
                        .deferred_preactivation_by_parent
                        .contains_key(&parent_hash))
            {
                return None;
            }
            let Some(diff) = inner.try_expected_difficulty(&parent_hash)
            else {
                error!(
                    "Deferring preactivation of block {:?} (index {}): missing difficulty adjustment history for parent {:?}; leaving block unactivated without marking PartialInvalid",
                    inner.arena[me].hash, me, parent_hash
                );
                failed_difficulty_parents.insert(parent_hash);
                return None;
            };
            Some(diff)
        } else {
            None
        };

        if let Some(f) = inner.initial_stable_future.as_mut() {
            if in_future {
                f.add(me as u32);
            }
        }

        // Because the following computation relies on all previous blocks being
        // active, We have to delay it till now
        let (timer_longest_difficulty, last_timer_block_arena_index) = inner
            .compute_timer_chain_past_view_info(
                parent,
                &inner.arena[me].referees,
            );

        inner.arena[me].data.past_view_timer_longest_difficulty =
            timer_longest_difficulty;
        inner.arena[me].data.past_view_last_timer_block_arena_index =
            last_timer_block_arena_index;

        inner.arena[me].data.force_confirm =
            inner.cur_era_genesis_block_arena_index;

        let fully_valid;

        // Note that this function also updates the anticone for other nodes, so
        // we have to call it even for pending blocks!
        let (anticone, anticone_barrier) =
            ConsensusNewBlockHandler::compute_and_update_anticone(inner, me);

        if let Some(expected_difficulty) = expected_difficulty {
            let timer_chain_tuple =
                ConsensusNewBlockHandler::compute_timer_chain_tuple(
                    inner, me, &anticone,
                );

            inner.arena[me].data.force_confirm = inner
                .compute_block_force_confirm(
                    &timer_chain_tuple,
                    self.data_man
                        .pos_reference_by_hash(&inner.arena[me].hash)
                        .expect("header exist"),
                );
            debug!(
                "Force confirm block index {} in the past view of block index={}",
                inner.arena[me].data.force_confirm, me
            );

            let weight_tuple = if anticone_barrier.len() >= ANTICONE_BARRIER_CAP
            {
                Some(inner.compute_subtree_weights(me, &anticone_barrier))
            } else {
                None
            };

            let adaptive = inner.adaptive_weight(
                me,
                &anticone_barrier,
                weight_tuple.as_ref(),
                &timer_chain_tuple,
            );

            fully_valid = self.check_block_full_validity(
                me,
                inner,
                adaptive,
                &anticone_barrier,
                weight_tuple.as_ref(),
                expected_difficulty,
            );

            if self.conf.bench_mode && fully_valid {
                inner.arena[me].adaptive = adaptive;
            }
        } else {
            let block_status_in_db = self
                .data_man
                .local_block_info_by_hash(&inner.arena[me].hash)
                .map(|info| info.get_status())
                .unwrap_or(BlockStatus::Pending);
            fully_valid = block_status_in_db != BlockStatus::PartialInvalid;
            pending = block_status_in_db == BlockStatus::Pending;
            debug!(
                "Fetch the block validity status {} from the local data base",
                fully_valid
            );
        }

        debug!(
            "Finish preactivation block {} index = {}",
            inner.arena[me].hash, me
        );
        let block_status = if pending {
            BlockStatus::Pending
        } else if fully_valid {
            BlockStatus::Valid
        } else {
            BlockStatus::PartialInvalid
        };
        self.persist_block_info(inner, me, block_status);

        Some(block_status)
    }

    fn activate_block(
        &self, inner: &mut ConsensusGraphInner, me: usize,
        meter: &ConfirmationMeter, queue: &mut VecDeque<usize>,
    ) {
        inner.arena[me].data.activated = true;
        let me_hash = inner.arena[me].hash;
        self.statistics.inc_consensus_graph_activated_block_count();
        let mut succ_list = inner.arena[me].children.clone();
        succ_list.extend(inner.arena[me].referrers.iter());
        for succ in &succ_list {
            assert!(inner.arena[*succ].data.inactive_dependency_cnt > 0);
            inner.arena[*succ].data.inactive_dependency_cnt -= 1;
            if inner.arena[*succ].data.inactive_dependency_cnt == 0 {
                queue.push_back(*succ);
            }
        }
        // The above is the only thing we need to do for out-of-era blocks
        // so for these blocks, we quit here.
        if inner.arena[me].era_block == NULL {
            inner.unreplayed_active_terminals.remove(&me_hash);
            inner.clear_inactive_terminal(&me_hash, false);
            debug!(
                "Updated active counters for out-of-era block in ConsensusGraph: index = {:?} hash={:?}",
                me, inner.arena[me].hash,
            );
            return;
        } else {
            debug!(
                "Start activating block in ConsensusGraph: index = {:?} hash={:?} height={:?}",
                me, inner.arena[me].hash, inner.arena[me].height,
            );
        }

        let parent = inner.arena[me].parent;
        // Update terminal hashes for mining
        if parent != NULL {
            let parent_hash = inner.arena[parent].hash;
            inner.terminal_hashes.remove(&parent_hash);
            inner.unreplayed_active_terminals.remove(&parent_hash);
        }
        inner.unreplayed_active_terminals.remove(&me_hash);
        inner.terminal_hashes.insert(me_hash);
        for referee in &inner.arena[me].referees {
            let r_hash = inner.arena[*referee].hash;
            inner.terminal_hashes.remove(&r_hash);
            inner.unreplayed_active_terminals.remove(&r_hash);
        }
        // Mark deferred tip removed *after* updating `terminal_hashes` so the
        // batch flush persists the replacement active terminal before clearing
        // `DEFERRED_TERMINAL_KEY`.
        inner.clear_inactive_terminal(&me_hash, true);

        self.update_lcts_finalize(inner, me);
        let my_weight = inner.block_weight(me);
        let mut extend_pivot = false;
        let mut pivot_changed = false;
        // ``fork_at`` stores the first pivot chain height that we need to
        // update (because of the new inserted block). If the new block
        // extends the pivot chain, ``fork_at`` will equal to the new pivot
        // chain height (end of the pivot chain).
        let mut fork_at;
        let old_pivot_chain_len = inner.pivot_chain.len();

        // Update consensus inner with a possibly new pos_reference.
        inner.update_pos_pivot_decision(me);

        // Now we are going to maintain the timer chain.
        let diff = inner.arena[me].data.past_view_timer_longest_difficulty
            + inner.get_timer_difficulty(me);
        if inner.arena[me].is_timer
            && !inner.arena[me].data.partial_invalid
            && ConsensusGraphInner::is_heavier(
                (diff, &inner.arena[me].hash),
                (
                    inner.best_timer_chain_difficulty,
                    &inner.best_timer_chain_hash,
                ),
            )
        {
            inner.best_timer_chain_difficulty = diff;
            inner.best_timer_chain_hash = inner.arena[me].hash.clone();
            inner.update_timer_chain(me);
            // Now we go over every element in the ``invalid_block_queue``
            // because their timer may change.
            if !self.conf.bench_mode {
                let mut new_block_queue = BinaryHeap::new();
                for (_, x) in &inner.invalid_block_queue {
                    let timer =
                        self.compute_invalid_block_start_timer(inner, *x);
                    new_block_queue.push((-(timer as i128), *x));
                    debug!(
                        "Partial invalid Block {} (hash = {}) start timer is now {}",
                        *x, inner.arena[*x].hash, timer
                    );
                }
                inner.invalid_block_queue = new_block_queue;
            }
        } else {
            let mut timer_chain_height =
                inner.arena[parent].data.ledger_view_timer_chain_height;
            if inner.get_timer_chain_index(parent) != NULL {
                timer_chain_height += 1;
            }
            for referee in &inner.arena[me].referees {
                let timer_bit = if inner.get_timer_chain_index(*referee) != NULL
                {
                    1
                } else {
                    0
                };
                if inner.arena[*referee].data.ledger_view_timer_chain_height
                    + timer_bit
                    > timer_chain_height
                {
                    timer_chain_height = inner.arena[*referee]
                        .data
                        .ledger_view_timer_chain_height
                        + timer_bit;
                }
            }
            inner.arena[me].data.ledger_view_timer_chain_height =
                timer_chain_height;
        }

        meter.aggregate_total_weight_in_past(my_weight);
        let force_confirm = inner.compute_global_force_confirm();
        let force_height = inner.arena[force_confirm].height;
        let last = inner.pivot_chain.last().cloned().unwrap();
        let force_lca = inner.lca(force_confirm, last);

        if force_lca == force_confirm && inner.arena[me].parent == last {
            let me_height = inner.arena[me].height;
            let me_hash = inner.arena[me].hash;
            let allow_extend = self
                .pivot_hint
                .as_ref()
                .map_or(true, |hint| hint.allow_extend(me_height, me_hash));
            if allow_extend {
                inner.pivot_chain.push(me);
                inner.set_epoch_number_in_epoch(
                    me,
                    inner.pivot_index_to_height(inner.pivot_chain.len()) - 1,
                );
                inner.pivot_chain_metadata.push(Default::default());
                extend_pivot = true;
                pivot_changed = true;
                fork_at = inner.pivot_index_to_height(old_pivot_chain_len);
            } else {
                debug!("Chain extend rejected by pivot hint: height={me_height}, hash={me_hash:?}");
                fork_at = inner.pivot_index_to_height(old_pivot_chain_len);
            }
        } else {
            let lca = inner.lca(last, me);
            let new;
            if self.pivot_hint.is_some() && lca == last {
                // If pivot hint is enabled, `me` could be an extend of the
                // pivot chain, but its parent block is not on the pivot chain.
                // This special case can only happen
                debug!("Chain extend rejected by pivot hint because parent is rejected.");
                fork_at = inner.pivot_index_to_height(old_pivot_chain_len);
                // In this case, `pivot_changed` is false. So `new` can be
                // aribitrary value.
                new = 0;
            } else if force_confirm != force_lca {
                debug!(
                    "pivot chain switch to force_confirm={} force_height={}",
                    force_confirm, force_height
                );
                fork_at = inner.arena[force_lca].height + 1;
                new = inner.ancestor_at(force_confirm, fork_at);
                pivot_changed = true;
            } else {
                fork_at = inner.arena[lca].height + 1;
                let prev = inner.get_pivot_block_arena_index(fork_at);
                let prev_weight = inner.weight_tree.get(prev);
                new = inner.ancestor_at(me, fork_at);
                let new_weight = inner.weight_tree.get(new);

                let me_height = inner.arena[me].height;
                let me_ancestor_hash_at =
                    |height| inner.arena[inner.ancestor_at(me, height)].hash;

                // Note that for properly set consensus parameters, fork_at will
                // always after the force_height (i.e., the
                // force confirmation is always stable).
                // But during testing, we may want to stress the consensus.
                // Therefore we add this condition fork_at >
                // force_height to maintain consistency.
                if fork_at > force_height
                    && ConsensusGraphInner::is_heavier(
                        (new_weight, &inner.arena[new].hash),
                        (prev_weight, &inner.arena[prev].hash),
                    )
                    && self.pivot_hint.as_ref().map_or(true, |hint| {
                        hint.allow_switch(
                            fork_at,
                            me_height,
                            me_ancestor_hash_at,
                        )
                    })
                {
                    pivot_changed = true;
                } else {
                    // The previous subtree is still heavier, nothing is
                    // updated
                    debug!("Old pivot chain is heavier, pivot chain unchanged");
                    fork_at = inner.pivot_index_to_height(old_pivot_chain_len);
                }
            }
            if pivot_changed {
                // The new subtree is heavier, update pivot chain
                let fork_pivot_index = inner.height_to_pivot_index(fork_at);
                assert!(fork_pivot_index < inner.pivot_chain.len());
                for discarded_idx in
                    inner.pivot_chain.split_off(fork_pivot_index)
                {
                    // Reset the epoch_number of the discarded fork
                    inner.reset_epoch_number_in_epoch(discarded_idx);
                    ConsensusNewBlockHandler::try_clear_blockset_in_own_view_of_epoch(inner,
                    discarded_idx);
                }
                let mut u = new;
                loop {
                    inner.compute_blockset_in_own_view_of_epoch(u);
                    inner.pivot_chain.push(u);
                    inner.set_epoch_number_in_epoch(
                        u,
                        inner.pivot_index_to_height(inner.pivot_chain.len())
                            - 1,
                    );
                    if inner.arena[u].height >= force_height {
                        let mut heaviest = NULL;
                        let mut heaviest_weight = 0;
                        for index in &inner.arena[u].children {
                            if !inner.arena[*index].data.activated {
                                continue;
                            }
                            let weight = inner.weight_tree.get(*index);
                            if heaviest == NULL
                                || ConsensusGraphInner::is_heavier(
                                    (weight, &inner.arena[*index].hash),
                                    (
                                        heaviest_weight,
                                        &inner.arena[heaviest].hash,
                                    ),
                                )
                            {
                                heaviest = *index;
                                heaviest_weight = weight;
                            }
                        }
                        if heaviest == NULL {
                            break;
                        }
                        u = heaviest;
                    } else {
                        u = inner.ancestor_at(
                            force_confirm,
                            inner.arena[u].height + 1,
                        );
                    }
                }
            }
        };
        debug!(
            "Forked at height {}, fork parent block {}",
            fork_at,
            &inner.arena[inner.get_pivot_block_arena_index(fork_at - 1)].hash,
        );

        // Now compute last_pivot_in_block and update pivot_metadata.
        // Note that we need to do this for partially invalid blocks to
        // propagate information!
        if !extend_pivot {
            let update_at = fork_at - 1;
            let mut last_pivot_to_update = HashSet::new();
            last_pivot_to_update.insert(me);
            if pivot_changed {
                inner.best_terminals_reorg_height =
                    min(inner.best_terminals_reorg_height, update_at);
                let update_pivot_index = inner.height_to_pivot_index(update_at);
                for pivot_index in update_pivot_index..old_pivot_chain_len {
                    for x in &inner.pivot_chain_metadata[pivot_index]
                        .last_pivot_in_past_blocks
                    {
                        last_pivot_to_update.insert(*x);
                    }
                }
                inner.recompute_metadata(fork_at, last_pivot_to_update);
            } else {
                // pivot chain not extend and not change
                ConsensusNewBlockHandler::try_clear_blockset_in_own_view_of_epoch(inner, me);
                inner.recompute_metadata(
                    inner.get_pivot_height(),
                    last_pivot_to_update,
                );
            }
        } else {
            let height = inner.arena[me].height;
            inner.arena[me].data.last_pivot_in_past = height;
            let pivot_index = inner.height_to_pivot_index(height);
            inner.pivot_chain_metadata[pivot_index]
                .last_pivot_in_past_blocks
                .insert(me);
            let blockset = inner
                .exchange_or_compute_blockset_in_own_view_of_epoch(me, None);
            inner.pivot_chain_metadata[pivot_index].past_weight =
                inner.pivot_chain_metadata[pivot_index - 1].past_weight
                    + inner.total_weight_in_own_epoch(
                        &blockset,
                        inner.cur_era_genesis_block_arena_index,
                    )
                    + inner.block_weight(me);
            inner.exchange_or_compute_blockset_in_own_view_of_epoch(
                me,
                Some(blockset),
            );
        }

        // Only process blocks in the subtree of stable
        if (inner.arena[me].height <= inner.cur_era_stable_height
            || (inner.arena[me].height > inner.cur_era_stable_height
                && inner.arena
                    [inner.ancestor_at(me, inner.cur_era_stable_height)]
                .hash
                    != inner.cur_era_stable_block_hash))
            && !self.conf.bench_mode
        {
            self.persist_terminals(inner);
            if pivot_changed {
                if inner.has_deferred_difficulty() {
                    meter.invalidate_from_epoch(fork_at);
                }
                // If we switch to a chain without stable block,
                // we should avoid execute unavailable states.
                // TODO It is handled by processing
                // `state_availability_boundary` at the end,
                // we can probably refactor to move that part of code before
                // this skip and remove this special case.
                self.data_man
                    .state_availability_boundary
                    .write()
                    .optimistic_executed_height = None;
            }
            debug!(
                "Finish activating block in ConsensusGraph: index={:?} hash={:?},\
                 block is not in the subtree of stable",
                me, inner.arena[me].hash
            );
            return;
        }
        // Note that only pivot chain height after the capped_fork_at needs to
        // update execution state.
        let capped_fork_at = max(inner.cur_era_stable_height + 1, fork_at);

        inner.adjust_difficulty(*inner.pivot_chain.last().expect("not empty"));
        if pivot_changed && inner.has_deferred_difficulty() {
            meter.invalidate_from_epoch(fork_at);
        } else if me % CONFIRMATION_METER_UPDATE_FREQUENCY == 0 || pivot_changed
        {
            meter.update_confirmation_risks(inner);
        }

        if pivot_changed {
            if inner.pivot_chain.len() > EPOCH_SET_PERSISTENCE_DELAY as usize {
                let capped_fork_at_pivot_index =
                    inner.height_to_pivot_index(capped_fork_at);
                // Starting from old_len ensures that all epochs within
                // [old_len - delay, new_len - delay) will be inserted to db, so
                // no epochs will be skipped. Starting from
                // fork_at ensures that any epoch set change will be
                // overwritten.
                let start_pivot_index = if old_pivot_chain_len
                    >= EPOCH_SET_PERSISTENCE_DELAY as usize
                {
                    min(
                        capped_fork_at_pivot_index,
                        old_pivot_chain_len
                            - EPOCH_SET_PERSISTENCE_DELAY as usize,
                    )
                } else {
                    capped_fork_at_pivot_index
                };
                let to_persist_pivot_index = inner.pivot_chain.len()
                    - EPOCH_SET_PERSISTENCE_DELAY as usize;
                for pivot_index in start_pivot_index..to_persist_pivot_index {
                    inner.persist_epoch_set_hashes(pivot_index);
                }
            }
        }

        // Note that after the checkpoint (if happens), the old_pivot_chain_len
        // value will become obsolete
        let old_pivot_chain_height =
            inner.pivot_index_to_height(old_pivot_chain_len);
        let prev_stable_height = inner.cur_era_stable_height;
        let prev_genesis_height = inner.cur_era_genesis_height;

        if inner.best_epoch_number() > inner.cur_era_stable_height
            && inner.arena
                [inner.get_pivot_block_arena_index(inner.cur_era_stable_height)]
            .hash
                == inner.cur_era_stable_block_hash
        {
            let new_stable_height = self.should_move_stable_height(inner);
            if inner.cur_era_stable_height != new_stable_height {
                inner.cur_era_stable_height = new_stable_height;
                let stable_arena_index =
                    inner.get_pivot_block_arena_index(new_stable_height);

                // Ensure all blocks on the pivot chain before
                // the new stable block to have state_valid computed
                if !inner.header_only && !self.conf.bench_mode {
                    // FIXME: this asserion doesn't hold any more
                    // assert!(
                    //     new_stable_height
                    //         >= inner
                    //             .data_man
                    //             .state_availability_boundary
                    //             .read()
                    //             .lower_bound
                    // );
                    // If new_era_genesis should have available state,
                    // make sure state execution is finished before setting
                    // lower_bound
                    // to the new_checkpoint_era_genesis.
                    self.executor
                        .wait_for_result(inner.arena[stable_arena_index].hash)
                        .expect(
                            "Execution state of the pivot chain is corrupted!",
                        );
                    inner
                        .compute_state_valid_and_blame_info(
                            stable_arena_index,
                            &self.executor,
                        )
                        .expect(
                            "New stable node should have available state_valid",
                        );
                }

                let genesis_hash =
                    &inner.arena[inner.cur_era_genesis_block_arena_index].hash;
                let stable_hash = &inner.arena[stable_arena_index].hash;
                inner.cur_era_stable_block_hash = stable_hash.clone();
                inner.data_man.set_cur_consensus_era_genesis_hash(
                    genesis_hash,
                    stable_hash,
                );
                inner.initial_stable_future = None;
                debug!(
                    "Move era stable genesis to height={} hash={:?}",
                    new_stable_height, stable_hash
                );
            }
        }

        // We are only going to check the checkpoint movement after the stable
        // is on the pivot chain (will not always be true during the recovery).
        // The code inside assumes this assumption.
        if inner.cur_era_stable_height < inner.best_epoch_number()
            && inner.arena
                [inner.get_pivot_block_arena_index(inner.cur_era_stable_height)]
            .hash
                == inner.cur_era_stable_block_hash
        {
            let new_checkpoint_era_genesis =
                self.should_form_checkpoint_at(inner);
            if new_checkpoint_era_genesis
                != inner.cur_era_genesis_block_arena_index
            {
                info!(
                    "Working on new checkpoint, old checkpoint block {} height {}",
                    &inner.arena[inner.cur_era_genesis_block_arena_index].hash,
                    inner.cur_era_genesis_height
                );

                let ready_legacy = ConsensusNewBlockHandler::make_checkpoint_at(
                    inner,
                    new_checkpoint_era_genesis,
                );
                for idx in ready_legacy {
                    queue.push_back(idx);
                }
                let stable_era_genesis_arena_index =
                    inner.ancestor_at(me, inner.cur_era_stable_height);
                meter.reset_for_checkpoint(
                    inner.weight_tree.get(stable_era_genesis_arena_index),
                    inner.cur_era_stable_height,
                );
                meter.update_confirmation_risks(inner);
                info!(
                    "New checkpoint formed at block {} stable block {} height {}",
                    &inner.arena[inner.cur_era_genesis_block_arena_index].hash,
                    &inner.arena[stable_era_genesis_arena_index].hash,
                    inner.cur_era_genesis_height
                );
            }
        }

        // send updated pivot chain to pubsub
        let from = capped_fork_at;
        let to = inner.pivot_index_to_height(inner.pivot_chain.len());

        for epoch_number in from..to {
            let arena_index = inner.get_pivot_block_arena_index(epoch_number);
            let epoch_hashes = inner.get_epoch_block_hashes(arena_index);

            // send epoch to pub-sub layer
            self.epochs_sender.send((epoch_number, epoch_hashes));

            // send epoch to blame verifier
            if let NodeType::Light = self.node_type {
                // ConsensusNewBlockHandler is single-threaded,
                // lock should always succeed.
                self.blame_verifier.lock().process(inner, epoch_number);
            }
        }

        // If we are inserting header only, we will skip execution and
        // tx_pool-related operations
        if !inner.header_only {
            // FIXME: Now we have to pass a conservative stable_height here.
            // FIXME: Because the storage layer does not handle the case when
            // FIXME: this confirmed point being reverted. We have to be extra
            // FIXME: conservatively but this will cost storage space.
            // FIXME: Eventually, we should implement the logic to recover from
            // FIXME: the database if such a rare reversion case happens.
            //
            // FIXME: we need a function to compute the deferred epoch
            // FIXME: number. the current codebase may not be
            // FIXME: consistent at all places.
            let mut confirmed_height = meter.get_confirmed_epoch_num();
            if confirmed_height < DEFERRED_STATE_EPOCH_COUNT {
                confirmed_height = 0;
            } else {
                confirmed_height -= DEFERRED_STATE_EPOCH_COUNT;
            }
            confirmed_height =
                inner.confirmed_height_for_state_maintenance(confirmed_height);
            self.data_man
                .storage_manager
                .get_storage_manager()
                .maintain_state_confirmed(
                    inner,
                    inner.cur_era_stable_height,
                    self.conf.inner_conf.era_epoch_count,
                    confirmed_height,
                    &self.data_man.state_availability_boundary,
                )
                // FIXME: propogate error.
                .expect(&concat!(file!(), ":", line!(), ":", column!()));
            self.set_block_tx_packed(inner, me);
            self.delayed_tx_recycle_in_skipped_blocks(inner, capped_fork_at);

            let to_state_pos = if inner
                .pivot_index_to_height(inner.pivot_chain.len())
                < DEFERRED_STATE_EPOCH_COUNT
            {
                0
            } else {
                inner.pivot_index_to_height(inner.pivot_chain.len())
                    - DEFERRED_STATE_EPOCH_COUNT
                    + 1
            };
            let mut state_at = capped_fork_at;
            if capped_fork_at + DEFERRED_STATE_EPOCH_COUNT
                > old_pivot_chain_height
            {
                if old_pivot_chain_height > DEFERRED_STATE_EPOCH_COUNT {
                    state_at =
                        old_pivot_chain_height - DEFERRED_STATE_EPOCH_COUNT + 1;
                } else {
                    state_at = 1;
                }
            }
            {
                let mut state_availability_boundary =
                    inner.data_man.state_availability_boundary.write();
                if pivot_changed {
                    assert!(
                        capped_fork_at > state_availability_boundary.lower_bound,
                        "forked_at {} should > boundary_lower_bound, boundary {:?}",
                        capped_fork_at,
                        state_availability_boundary
                    );
                    if extend_pivot {
                        state_availability_boundary
                            .pivot_chain
                            .push(inner.arena[me].hash);
                    } else {
                        let split_off_index = capped_fork_at
                            - state_availability_boundary.lower_bound;
                        state_availability_boundary
                            .pivot_chain
                            .truncate(split_off_index as usize);
                        for i in inner.height_to_pivot_index(capped_fork_at)
                            ..inner.pivot_chain.len()
                        {
                            state_availability_boundary
                                .pivot_chain
                                .push(inner.arena[inner.pivot_chain[i]].hash);
                        }
                        if state_availability_boundary.upper_bound
                            >= capped_fork_at
                        {
                            state_availability_boundary.upper_bound =
                                capped_fork_at - 1;
                        }
                    }
                    state_availability_boundary.optimistic_executed_height =
                        if to_state_pos
                            > state_availability_boundary.lower_bound
                        {
                            Some(to_state_pos)
                        } else {
                            None
                        };
                }
                // For full node, we don't execute blocks before available
                // states. This skip should only happen in
                // `SyncBlockPhase` for full nodes
                if state_at < state_availability_boundary.lower_bound + 1 {
                    state_at = state_availability_boundary.lower_bound + 1;
                }
            }

            // Apply transactions in the determined total order
            while state_at < to_state_pos {
                let epoch_arena_index =
                    inner.get_pivot_block_arena_index(state_at);
                let reward_execution_info = self
                    .executor
                    .get_reward_execution_info_deferred(
                        inner,
                        epoch_arena_index,
                    );
                self.executor.enqueue_epoch(
                    EpochExecutionTask::new_with_reward_info(
                        epoch_arena_index,
                        inner,
                        reward_execution_info,
                        true,  /* on_local_pivot */
                        false, /* force_recompute */
                    ),
                );

                state_at += 1;
            }
        }

        let era_moved = inner.cur_era_stable_height != prev_stable_height
            || inner.cur_era_genesis_height != prev_genesis_height;
        if self.txpool.ready_for_mining()
            || era_moved
            || self.terminals_persist_counter.fetch_add(1, Relaxed) % 64 == 0
        {
            self.persist_terminals(inner);
        }
        debug!(
            "Finish activating block in ConsensusGraph: index={:?} hash={:?} cur_era_stable_height={} cur_era_genesis_height={}",
            me, inner.arena[me].hash, inner.cur_era_stable_height, inner.cur_era_genesis_height
        );
    }

    /// The top level function invoked by ConsensusGraph to insert a new block.
    pub fn on_new_block(
        &self, inner: &mut ConsensusGraphInner, meter: &ConfirmationMeter,
        hash: &H256,
    ) {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::ConsensusOnNewBlock,
        );
        let block_header = self
            .data_man
            .block_header_by_hash(hash)
            .expect("header exist for consensus");
        debug!(
            "insert new block into consensus: header_only={:?} block={:?}",
            inner.header_only, &block_header
        );
        let parent_hash = block_header.parent_hash();
        let parent_index = inner.hash_to_arena_indices.get(&parent_hash);
        let me = if parent_index.is_none()
            || inner.arena[*parent_index.unwrap()].era_block == NULL
        {
            // current block is outside of the current era.
            debug!(
                "parent={:?} not in consensus graph or not in the genesis subtree, inserted as an out-era block stub",
                parent_hash
            );
            let block_status_in_db = self
                .data_man
                .local_block_info_by_hash(hash)
                .map(|info| info.get_status())
                .unwrap_or(BlockStatus::Pending);
            let (sn, me) = inner.insert_out_era_block(
                &block_header,
                block_status_in_db == BlockStatus::PartialInvalid,
            );
            let block_info = LocalBlockInfo::new(
                block_status_in_db,
                sn,
                self.data_man.get_instance_id(),
            );
            self.data_man.insert_local_block_info(hash, block_info);
            // If me is NULL, it means that this block does not have any stub,
            // so we can safely ignore it in the consensus besides
            // update its sequence number in the data manager.
            if me == NULL {
                inner.unreplayed_active_terminals.remove(hash);
                inner.clear_inactive_terminal(hash, false);
                inner.flush_deferred_terminals();
                // Block body in the anticone of a checkpoint is not needed for
                // full nodes, but they are still needed to sync
                // an archive node in the current implementation (to make their
                // child blocks `graph_ready`), so we still keep
                // them for now.

                // self.data_man
                //     .remove_block_body(hash, true /* remove_db */);
                return;
            }
            me
        } else {
            let (me, indices_len) = inner.insert(&block_header);
            self.statistics
                .set_consensus_graph_inserted_block_count(indices_len);
            self.update_lcts_initial(inner, me);
            me
        };

        let mut just_failed_parents = HashSet::new();
        if inner.arena[me].data.inactive_dependency_cnt == 0 {
            let mut queue: VecDeque<usize> = VecDeque::new();
            queue.push_back(me);
            self.process_activation_queue(
                inner,
                meter,
                &mut queue,
                &mut just_failed_parents,
                true,
            );
        } else {
            if inner.arena[me].era_block != NULL {
                inner.record_inactive_terminal(me);
            }
            debug!(
                "Block {} (hash = {}) is non-active with active counter {}",
                me,
                inner.arena[me].hash,
                inner.arena[me].data.inactive_dependency_cnt
            );
        }
        const DEFERRED_RETRY_INTERVAL: Duration = Duration::from_secs(2);
        if !inner.deferred_preactivation_by_parent.is_empty()
            && (inner.cur_era_stable_height
                > inner.deferred_retry_last_stable_height
                || inner.deferred_retry_last_probe.elapsed()
                    >= DEFERRED_RETRY_INTERVAL)
        {
            self.retry_deferred_preactivations_skipping(
                inner,
                meter,
                &just_failed_parents,
            );
        }
        inner.flush_deferred_terminals();
    }

    pub(crate) fn retry_deferred_preactivations(
        &self, inner: &mut ConsensusGraphInner, meter: &ConfirmationMeter,
    ) -> bool {
        self.retry_deferred_preactivations_skipping(
            inner,
            meter,
            &HashSet::new(),
        )
    }

    fn retry_deferred_preactivations_skipping(
        &self, inner: &mut ConsensusGraphInner, meter: &ConfirmationMeter,
        skip_parents: &HashSet<H256>,
    ) -> bool {
        inner.deferred_retry_last_stable_height = inner.cur_era_stable_height;
        inner.deferred_retry_last_probe = Instant::now();

        let best_hash = inner.best_block_hash();
        let difficulty_refreshed = if skip_parents.contains(&best_hash) {
            false
        } else {
            inner.try_refresh_deferred_difficulty()
        };
        let deferred =
            std::mem::take(&mut inner.deferred_preactivation_by_parent);
        let mut failed_difficulty_parents = skip_parents.clone();
        if inner.has_deferred_difficulty() {
            failed_difficulty_parents.insert(best_hash);
        }
        // Snapshot block hashes (not raw slab indices) before processing so a
        // synchronous `make_checkpoint_at` during activation cannot leave
        // stale or reused slab indices in the local retry queue.
        let mut ready_entries = Vec::new();
        for (_parent, mut children) in deferred {
            children.retain(|&idx| {
                inner.arena.contains(idx)
                    && !inner.arena[idx].data.activated
                    && !inner.arena[idx].data.partial_invalid
                    && inner.arena[idx].data.inactive_dependency_cnt == 0
            });
            if children.is_empty() {
                continue;
            }
            for idx in children {
                ready_entries.push((
                    (
                        inner.arena[idx].height,
                        inner.arena[idx].data.sequence_number,
                    ),
                    inner.arena[idx].hash,
                ));
            }
        }
        ready_entries.sort_by_key(|(key, _)| *key);
        let mut activated_any = false;
        for (_, hash) in ready_entries {
            let Some(&idx) = inner.hash_to_arena_indices.get(&hash) else {
                continue;
            };
            if !inner.arena.contains(idx)
                || inner.arena[idx].data.activated
                || inner.arena[idx].data.partial_invalid
                || inner.arena[idx].data.inactive_dependency_cnt != 0
            {
                continue;
            }
            let mut ready_queue = VecDeque::from([idx]);
            if self.process_activation_queue(
                inner,
                meter,
                &mut ready_queue,
                &mut failed_difficulty_parents,
                false,
            ) {
                activated_any = true;
            }
        }
        if difficulty_refreshed && !inner.has_deferred_difficulty() {
            meter.update_confirmation_risks(inner);
        }
        inner.flush_deferred_terminals();
        activated_any || difficulty_refreshed
    }

    fn process_activation_queue(
        &self, inner: &mut ConsensusGraphInner, meter: &ConfirmationMeter,
        queue: &mut VecDeque<usize>,
        failed_difficulty_parents: &mut HashSet<H256>,
        coalesce_known_deferred_parents: bool,
    ) -> bool {
        let mut activated_any = false;
        while let Some(me) = queue.pop_front() {
            if !inner.arena.contains(me) || inner.arena[me].data.activated {
                continue;
            }
            // For out-of-era blocks, we just fetch the results from the
            // already filled field. We do not run
            // preactivate_block() on them.
            let Some(block_status) = (if inner.arena[me].era_block != NULL {
                self.preactivate_block_with_failed_parents(
                    inner,
                    me,
                    failed_difficulty_parents,
                    coalesce_known_deferred_parents,
                )
            } else if inner.arena[me].data.partial_invalid {
                Some(BlockStatus::PartialInvalid)
            } else {
                Some(BlockStatus::Pending)
            }) else {
                inner.enqueue_deferred_preactivation(me);
                inner.record_inactive_terminal(me);
                continue;
            };

            activated_any = true;
            let me_hash = inner.arena[me].hash;
            if block_status == BlockStatus::PartialInvalid {
                inner.deferred_preactivation_by_parent.remove(&me_hash);
                inner.arena[me].data.partial_invalid = true;
                let timer =
                    self.compute_invalid_block_start_timer(inner, me);
                // We are not going to delay partial invalid blocks in the
                // bench mode
                if self.conf.bench_mode {
                    inner.invalid_block_queue.push((0, me));
                } else {
                    inner.invalid_block_queue.push((-(timer as i128), me));
                }
                inner.arena[me].data.inactive_dependency_cnt = NULL;
                debug!(
                    "Block {} (hash = {}) is partially invalid, all of its future will be non-active till timer height {}",
                    me, inner.arena[me].hash, timer
                );
            } else {
                if block_status == BlockStatus::Pending {
                    inner.arena[me].data.pending = true;
                    debug!(
                        "Block {} (hash = {}) is pending but processed",
                        me, inner.arena[me].hash
                    );
                } else {
                    debug!(
                        "Block {} (hash = {}) is fully valid",
                        me, inner.arena[me].hash
                    );
                }
                self.activate_block(inner, me, meter, queue);
            }
            // Now we are going to check all invalid blocks in the delay
            // queue Activate them if the timer is up
            let timer = if let Some(x) = inner.timer_chain.last() {
                inner.arena[*x].data.ledger_view_timer_chain_height + 1
            } else {
                inner.cur_era_genesis_timer_chain_height
            };
            loop {
                if let Some((t, _)) = inner.invalid_block_queue.peek() {
                    if timer < (-*t) as u64 {
                        break;
                    }
                } else {
                    break;
                }
                let (_, x) = inner.invalid_block_queue.pop().unwrap();
                assert!(
                    inner.arena[x].data.inactive_dependency_cnt == NULL
                );
                inner.arena[x].data.inactive_dependency_cnt = 0;
                self.activate_block(inner, x, meter, queue);
            }
        }
        activated_any
    }

    fn persist_block_info(
        &self, inner: &mut ConsensusGraphInner, me: usize,
        block_status: BlockStatus,
    ) {
        let block_info = LocalBlockInfo::new(
            block_status,
            inner.arena[me].data.sequence_number,
            self.data_man.get_instance_id(),
        );
        self.data_man
            .insert_local_block_info(&inner.arena[me].hash, block_info);
        let era_block = inner.arena[me].era_block();
        let era_block_hash = if era_block != NULL {
            inner.arena[era_block].hash
        } else {
            Default::default()
        };
        if inner.inner_conf.enable_state_expose {
            STATE_EXPOSER.consensus_graph.lock().block_state_vec.push(
                ConsensusGraphBlockState {
                    block_hash: inner.arena[me].hash,
                    best_block_hash: inner.best_block_hash(),
                    block_status: block_info.get_status(),
                    era_block_hash,
                    adaptive: inner.arena[me].adaptive(),
                },
            )
        }
    }

    /// construct_pivot_state() rebuild pivot chain state info from db
    /// avoiding intermediate redundant computation triggered by
    /// on_new_block().
    /// It also recovers receipts_root and logs_bloom_hash in pivot chain.
    /// This function is only invoked from recover_graph_from_db with
    /// header_only being false.
    pub fn construct_pivot_state(
        &self, inner: &mut ConsensusGraphInner, meter: &ConfirmationMeter,
    ) {
        // FIXME: this line doesn't exactly match its purpose.
        // FIXME: Is it the checkpoint or synced snapshot or could it be
        // anything else?
        let state_boundary_height =
            self.data_man.state_availability_boundary.read().lower_bound;
        let start_pivot_index =
            (state_boundary_height - inner.cur_era_genesis_height) as usize;
        debug!(
            "construct_pivot_state: start={}, pivot_chain.len()={}, state_boundary_height={}",
            start_pivot_index,
            inner.pivot_chain.len(),
            state_boundary_height
        );
        if start_pivot_index >= inner.pivot_chain.len() {
            // The pivot chain of recovered blocks is before state lower_bound,
            // so we do not need to construct any pivot state.
            return;
        }
        let start_hash = inner.arena[inner.pivot_chain[start_pivot_index]].hash;
        // Here, we should ensure the epoch_execution_commitment for stable hash
        // must be loaded into memory. Since, in some rare cases, the number of
        // blocks between stable and best_epoch is less than
        // DEFERRED_STATE_EPOCH_COUNT, the for loop below will not load
        // epoch_execution_commitment for stable hash.
        if start_hash != inner.data_man.true_genesis.hash()
            && self
                .data_man
                .get_epoch_execution_commitment(&start_hash)
                .is_none()
        {
            self.data_man.load_epoch_execution_commitment_from_db(&start_hash)
                .expect("epoch_execution_commitment for stable hash must exist in disk");
        }
        {
            let mut state_availability_boundary =
                self.data_man.state_availability_boundary.write();
            assert!(
                state_availability_boundary.lower_bound
                    == state_availability_boundary.upper_bound
            );
            for pivot_index in start_pivot_index + 1..inner.pivot_chain.len() {
                state_availability_boundary
                    .pivot_chain
                    .push(inner.arena[inner.pivot_chain[pivot_index]].hash);
            }
        }

        if inner.pivot_chain.len() < DEFERRED_STATE_EPOCH_COUNT as usize {
            return;
        }

        let end_index =
            inner.pivot_chain.len() - DEFERRED_STATE_EPOCH_COUNT as usize + 1;
        for pivot_index in start_pivot_index + 1..end_index {
            let pivot_arena_index = inner.pivot_chain[pivot_index];
            let pivot_hash = inner.arena[pivot_arena_index].hash;

            // Ensure that the commitments for the blocks on
            // pivot_chain after cur_era_stable_genesis are kept in memory.
            if self
                .data_man
                .load_epoch_execution_commitment_from_db(&pivot_hash)
                .is_none()
            {
                break;
            }
        }

        // Retrieve the most recently executed epoch
        let mut start_compute_epoch_pivot_index =
            self.get_force_compute_index(inner, start_pivot_index, end_index);

        // Retrieve the earliest non-executed epoch
        for pivot_index in start_pivot_index + 1..end_index {
            let pivot_arena_index = inner.pivot_chain[pivot_index];
            let pivot_hash = inner.arena[pivot_arena_index].hash;

            if self
                .data_man
                .get_epoch_execution_commitment(&pivot_hash)
                .is_none()
            {
                start_compute_epoch_pivot_index =
                    min(pivot_index, start_compute_epoch_pivot_index);
                debug!(
                    "Start compute epoch pivot index {}, height {}",
                    pivot_index, inner.arena[pivot_arena_index].height
                );
                break;
            }
        }

        let snapshot_epoch_count = inner
            .data_man
            .storage_manager
            .get_storage_manager()
            .get_snapshot_epoch_count();
        let mut need_set_intermediate_trie_root_merkle = false;
        let max_snapshot_epoch_index_has_mpt = self
            .recover_latest_mpt_snapshot_if_needed(
                inner,
                &mut start_compute_epoch_pivot_index,
                start_pivot_index,
                end_index,
                &mut need_set_intermediate_trie_root_merkle,
                snapshot_epoch_count as u64,
            );
        self.set_intermediate_trie_root_merkle(
            inner,
            start_compute_epoch_pivot_index,
            need_set_intermediate_trie_root_merkle,
            snapshot_epoch_count as u64,
        );

        let confirmed_epoch_num = meter.get_confirmed_epoch_num();
        let first_compute_pivot_index =
            max(start_compute_epoch_pivot_index, start_pivot_index + 1);
        let compute_epoch_count =
            end_index.saturating_sub(first_compute_pivot_index);
        if compute_epoch_count > 0 {
            info!(
                "construct_pivot_state: start computing {} epochs from height {} to {}, \
                 pivot chain height from {} to {}",
                compute_epoch_count,
                inner.arena[inner.pivot_chain[first_compute_pivot_index]].height,
                inner.arena[inner.pivot_chain[end_index - 1]].height,
                inner.arena[inner.pivot_chain[start_pivot_index]].height,
                inner.arena[inner.pivot_chain[inner.pivot_chain.len() - 1]]
                    .height,
            );
        }
        let construct_start = Instant::now();
        let mut computed_epoch_count: usize = 0;
        for pivot_index in start_pivot_index + 1..end_index {
            let pivot_arena_index = inner.pivot_chain[pivot_index];
            let pivot_hash = inner.arena[pivot_arena_index].hash;
            let height = inner.arena[pivot_arena_index].height;

            let compute_epoch =
                if pivot_index >= start_compute_epoch_pivot_index {
                    true
                } else {
                    false
                };

            if self
                .data_man
                .get_epoch_execution_commitment(&pivot_hash)
                .is_some()
            {
                self.data_man
                    .state_availability_boundary
                    .write()
                    .upper_bound += 1;
            }

            info!(
                "construct_pivot_state: index {} height {} compute_epoch {}. \
                 computed {}/{} epochs, elapsed {:?}",
                pivot_index,
                height,
                compute_epoch,
                computed_epoch_count,
                compute_epoch_count,
                construct_start.elapsed(),
            );

            if compute_epoch {
                computed_epoch_count += 1;
                let reward_execution_info = self
                    .executor
                    .get_reward_execution_info(inner, pivot_arena_index);

                let recover_mpt_during_construct_pivot_state =
                    max_snapshot_epoch_index_has_mpt.map_or(true, |idx| {
                        pivot_index > idx + snapshot_epoch_count as usize
                    });
                info!(
                    "compute epoch recovery flag {}",
                    recover_mpt_during_construct_pivot_state
                );
                self.executor.compute_epoch(
                    EpochExecutionTask::new(
                        pivot_arena_index,
                        inner,
                        reward_execution_info,
                        true, /* on_local_pivot */
                        true, /* force_recompute */
                    ),
                    None,
                    recover_mpt_during_construct_pivot_state,
                );

                // Remove old-pivot state during start up to save disk,
                // otherwise, all state will be keep till normal phase, this
                // will occupy too many disk
                {
                    let mut confirmed_height = min(confirmed_epoch_num, height);
                    if confirmed_height < DEFERRED_STATE_EPOCH_COUNT {
                        confirmed_height = 0;
                    } else {
                        confirmed_height -= DEFERRED_STATE_EPOCH_COUNT;
                    }
                    confirmed_height = inner
                        .confirmed_height_for_state_maintenance(
                            confirmed_height,
                        );

                    self.data_man
                        .storage_manager
                        .get_storage_manager()
                        .maintain_state_confirmed(
                            inner,
                            inner.cur_era_stable_height,
                            self.conf.inner_conf.era_epoch_count,
                            confirmed_height,
                            &self.data_man.state_availability_boundary,
                        )
                        .expect(&concat!(
                            file!(),
                            ":",
                            line!(),
                            ":",
                            column!()
                        ));
                }
            }
        }

        if compute_epoch_count > 0 {
            info!(
                "construct_pivot_state: finish computing {} epochs in {:?}",
                computed_epoch_count,
                construct_start.elapsed(),
            );
        }

        inner
            .data_man
            .storage_manager
            .get_storage_manager()
            .get_snapshot_manager()
            .get_snapshot_db_manager()
            .clean_snapshot_epoch_id_before_recovered();
    }

    fn get_force_compute_index(
        &self, inner: &mut ConsensusGraphInner, start_pivot_index: usize,
        end_index: usize,
    ) -> usize {
        let mut force_compute_index = start_pivot_index + 1;
        let mut epoch_count = 0;
        for pivot_index in (start_pivot_index + 1..end_index).rev() {
            let pivot_arena_index = inner.pivot_chain[pivot_index];
            let pivot_hash = inner.arena[pivot_arena_index].hash;

            let maybe_epoch_execution_commitment =
                self.data_man.get_epoch_execution_commitment(&pivot_hash);
            if let Some(commitment) = *maybe_epoch_execution_commitment {
                if self
                    .data_man
                    .storage_manager
                    .get_state_no_commit_inner(
                        StateIndex::new_for_readonly(
                            &pivot_hash,
                            &commitment.state_root_with_aux_info,
                        ),
                        /* try_open = */ false,
                        false,
                    )
                    .expect("DB Error")
                    .is_some()
                {
                    epoch_count += 1;

                    // force to recompute last 5 epochs in case state database
                    // is not ready in last shutdown
                    if epoch_count > DEFERRED_STATE_EPOCH_COUNT {
                        let reward_execution_info =
                            self.executor.get_reward_execution_info(
                                inner,
                                pivot_arena_index,
                            );

                        let pivot_block_height = self
                            .data_man
                            .block_header_by_hash(&pivot_hash)
                            .expect("must exists")
                            .height();

                        // ensure current epoch is new executed whether there
                        // is a fork or not
                        if self.executor.epoch_executed_and_recovered(
                            &pivot_hash,
                            &inner.get_epoch_block_hashes(pivot_arena_index),
                            true,
                            &reward_execution_info,
                            pivot_block_height,
                        ) {
                            force_compute_index = pivot_index + 1;
                            debug!(
                                "Force compute start index {}",
                                force_compute_index
                            );
                            break;
                        }
                    }
                } else {
                    epoch_count = 0;
                }
            }
        }

        if let Some(height) = self
            .conf
            .inner_conf
            .force_recompute_height_during_construct_pivot
        {
            if height > inner.cur_era_stable_height {
                let pivot_idx = inner.height_to_pivot_index(height);
                debug!(
                    "force recompute height during constructing pivot {}",
                    pivot_idx
                );
                force_compute_index = min(force_compute_index, pivot_idx);
            }
        }

        force_compute_index
    }

    fn recover_latest_mpt_snapshot_if_needed(
        &self, inner: &mut ConsensusGraphInner,
        start_compute_epoch_pivot_index: &mut usize, start_pivot_index: usize,
        end_index: usize, need_set_intermediate_trie_root_merkle: &mut bool,
        snapshot_epoch_count: u64,
    ) -> Option<usize> {
        if !self.conf.inner_conf.use_isolated_db_for_mpt_table {
            return Some(end_index);
        }

        let (
            temp_snapshot_db_existing,
            removed_snapshots,
            latest_snapshot_epoch_height,
            max_snapshot_epoch_height_has_mpt,
        ) = if let Some((
            temp_snapshot_db_existing,
            removed_snapshots,
            latest_snapshot_epoch_height,
            max_snapshot_epoch_height_has_mpt,
        )) = inner
            .data_man
            .storage_manager
            .get_storage_manager()
            .persist_state_from_initialization
            .write()
            .take()
        {
            (
                temp_snapshot_db_existing,
                removed_snapshots,
                max(latest_snapshot_epoch_height, inner.cur_era_stable_height),
                max_snapshot_epoch_height_has_mpt,
            )
        } else {
            (None, HashSet::new(), inner.cur_era_stable_height, None)
        };

        debug!("latest snapshot epoch height: {}, temp snapshot status: {:?}, max snapshot epoch height has mpt: {:?}, removed snapshots {:?}",
            latest_snapshot_epoch_height, temp_snapshot_db_existing, max_snapshot_epoch_height_has_mpt, removed_snapshots);

        if removed_snapshots.len() == 1
            && removed_snapshots.contains(&NULL_EPOCH)
        {
            debug!("special case for synced snapshot");
            return Some(end_index);
        }

        if max_snapshot_epoch_height_has_mpt
            .is_some_and(|h| h == latest_snapshot_epoch_height)
        {
            inner
                .data_man
                .storage_manager
                .get_storage_manager()
                .get_snapshot_manager()
                .get_snapshot_db_manager()
                .recreate_latest_mpt_snapshot()
                .unwrap();

            info!(
                "snapshot for epoch height {} is still not use mpt database",
                start_compute_epoch_pivot_index
            );
            return Some(end_index);
        }

        // maximum epoch need to compute
        let maximum_height_to_create_next_snapshot =
            latest_snapshot_epoch_height + snapshot_epoch_count * 2;
        let index =
            inner.height_to_pivot_index(maximum_height_to_create_next_snapshot);
        if *start_compute_epoch_pivot_index > index {
            warn!("start_compute_epoch_pivot_index is greater than maximum epoch need to compute {}", index);
            *start_compute_epoch_pivot_index = index;
        }

        // Find the closest ear prior to the start_compute_epoch_height
        let start_compute_epoch_height = inner.arena
            [inner.pivot_chain[*start_compute_epoch_pivot_index]]
            .height;
        info!(
            "current start compute epoch height {}",
            start_compute_epoch_height
        );

        let recovery_latest_mpt_snapshot =
            if self.conf.inner_conf.recovery_latest_mpt_snapshot
                || start_compute_epoch_height <= latest_snapshot_epoch_height
                || (temp_snapshot_db_existing.is_some()
                    && latest_snapshot_epoch_height
                        < start_compute_epoch_height
                    && start_compute_epoch_height
                        <= latest_snapshot_epoch_height + snapshot_epoch_count)
            {
                true
            } else {
                let mut max_epoch_height = 0;
                for pivot_index in (start_pivot_index..end_index)
                    .step_by(snapshot_epoch_count as usize)
                {
                    let pivot_arena_index = inner.pivot_chain[pivot_index];
                    let pivot_hash = inner.arena[pivot_arena_index].hash;

                    debug!(
                        "snapshot pivot_index {} height {} ",
                        pivot_index, inner.arena[pivot_arena_index].height
                    );

                    if removed_snapshots.contains(&pivot_hash) {
                        max_epoch_height = max(
                            max_epoch_height,
                            inner.arena[pivot_arena_index].height,
                        );
                    }
                }

                // snapshots after latest_snapshot_epoch_height is removed
                latest_snapshot_epoch_height < max_epoch_height
            };

        // if the latest_snapshot_epoch_height is greater than
        // start_compute_epoch_height, the latest MPT snapshot is dirty
        if recovery_latest_mpt_snapshot {
            let era_pivot_epoch_height = if start_compute_epoch_height
                <= inner.cur_era_stable_height + snapshot_epoch_count
            {
                debug!("snapshot for cur_era_stable_height must be exist");
                inner.cur_era_stable_height
            } else {
                (start_compute_epoch_height - snapshot_epoch_count - 1)
                    / self.conf.inner_conf.era_epoch_count
                    * self.conf.inner_conf.era_epoch_count
            };

            if era_pivot_epoch_height > latest_snapshot_epoch_height {
                panic!("era_pivot_epoch_height is greater than latest_snapshot_epoch_height, this should not happen");
            }

            debug!(
                "need recovery latest mpt snapshot, start compute epoch height {}, era pivot epoch height {}",
                start_compute_epoch_height, era_pivot_epoch_height
            );

            if start_compute_epoch_height <= era_pivot_epoch_height {
                unreachable!("start_compute_epoch_height {} is smaller than era_pivot_epoch_height {}", start_compute_epoch_height, era_pivot_epoch_height);
            } else if start_compute_epoch_height
                <= era_pivot_epoch_height + snapshot_epoch_count
            {
                if start_compute_epoch_height % snapshot_epoch_count == 1 {
                    *need_set_intermediate_trie_root_merkle = true;
                }
            } else if start_compute_epoch_height
                <= era_pivot_epoch_height + snapshot_epoch_count * 2
            {
                // nothing need to do
            } else {
                let new_height =
                    era_pivot_epoch_height + snapshot_epoch_count * 2;
                let new_index = inner.height_to_pivot_index(new_height);

                info!("reset start_compute_epoch_pivot_index to {}", new_index);
                *start_compute_epoch_pivot_index = new_index;
            }

            let era_pivot_hash = if era_pivot_epoch_height == 0 {
                NULL_EPOCH
            } else {
                inner
                    .get_pivot_hash_from_epoch_number(era_pivot_epoch_height)
                    .expect("pivot hash should be exist")
            };

            let snapshot_db_manager = inner
                .data_man
                .storage_manager
                .get_storage_manager()
                .get_snapshot_manager()
                .get_snapshot_db_manager();

            snapshot_db_manager.update_latest_snapshot_id(
                era_pivot_hash.clone(),
                era_pivot_epoch_height,
            );

            if max_snapshot_epoch_height_has_mpt
                .is_some_and(|height| height >= era_pivot_epoch_height)
            {
                // mpt snapshot will be created from empty
                snapshot_db_manager.recreate_latest_mpt_snapshot().unwrap();
            } else {
                let pivot_hash_before_era = if era_pivot_epoch_height == 0 {
                    None
                } else {
                    Some(
                        inner
                            .get_pivot_hash_from_epoch_number(
                                era_pivot_epoch_height - snapshot_epoch_count,
                            )
                            .expect("pivot hash should be exist"),
                    )
                };

                // use ear snapshot replace latest
                snapshot_db_manager
                    .recovery_latest_mpt_snapshot_from_checkpoint(
                        &era_pivot_hash,
                        pivot_hash_before_era,
                    )
                    .unwrap();
            }

            max_snapshot_epoch_height_has_mpt.and_then(|v| {
                if v >= inner.cur_era_stable_height {
                    Some(inner.height_to_pivot_index(v))
                } else {
                    None
                }
            })
        } else {
            if temp_snapshot_db_existing.is_some()
                && latest_snapshot_epoch_height + snapshot_epoch_count
                    < start_compute_epoch_height
                && start_compute_epoch_height
                    <= latest_snapshot_epoch_height + 2 * snapshot_epoch_count
            {
                inner
                    .data_man
                    .storage_manager
                    .get_storage_manager()
                    .get_snapshot_manager()
                    .get_snapshot_db_manager()
                    .set_reconstruct_snapshot_id(temp_snapshot_db_existing);
            }

            debug!("the latest MPT snapshot is valid");
            Some(end_index)
        }
    }

    fn set_intermediate_trie_root_merkle(
        &self, inner: &mut ConsensusGraphInner,
        start_compute_epoch_pivot_index: usize,
        need_set_intermediate_trie_root_merkle: bool,
        snapshot_epoch_count: u64,
    ) {
        let storage_manager =
            inner.data_man.storage_manager.get_storage_manager();
        if !storage_manager
            .storage_conf
            .keep_snapshot_before_stable_checkpoint
            || need_set_intermediate_trie_root_merkle
        {
            let pivot_arena_index =
                inner.pivot_chain[start_compute_epoch_pivot_index - 1];
            let pivot_hash = inner.arena[pivot_arena_index].hash;
            let height = inner.arena[pivot_arena_index].height + 1;

            let intermediate_trie_root_merkle = match *self
                .data_man
                .get_epoch_execution_commitment(&pivot_hash)
            {
                Some(commitment) => {
                    if height % snapshot_epoch_count == 1 {
                        commitment
                            .state_root_with_aux_info
                            .state_root
                            .delta_root
                    } else {
                        commitment
                            .state_root_with_aux_info
                            .state_root
                            .intermediate_delta_root
                    }
                }
                None => MERKLE_NULL_NODE,
            };

            debug!("previous pivot hash {:?} intermediate trie root merkle for next pivot {:?}", pivot_hash, intermediate_trie_root_merkle);
            *storage_manager.intermediate_trie_root_merkle.write() =
                Some(intermediate_trie_root_merkle);
        }
    }

    fn set_block_tx_packed(&self, inner: &ConsensusGraphInner, me: usize) {
        if !self.txpool.ready_for_mining() {
            // Skip tx pool operation before catching up.
            return;
        }
        let parent = inner.arena[me].parent;
        if parent == NULL {
            warn!(
                "set_block_tx_packed skips block with empty parent {:?}",
                inner.arena[me].hash
            );
            return;
        }
        let era_genesis_height =
            inner.get_era_genesis_height(inner.arena[parent].height);
        let cur_pivot_era_block = if inner
            .pivot_index_to_height(inner.pivot_chain.len())
            > era_genesis_height
        {
            inner.get_pivot_block_arena_index(era_genesis_height)
        } else {
            NULL
        };
        let era_block = inner.get_era_genesis_block_with_parent(parent);

        // It's only correct to set tx stale after the block is considered
        // terminal for mining.
        // Note that we conservatively only mark those blocks inside the
        // current pivot era
        if era_block == cur_pivot_era_block {
            self.txpool.set_tx_packed(
                &self
                    .data_man
                    .block_by_hash(
                        &inner.arena[me].hash,
                        true, /* update_cache */
                    )
                    .expect("Already checked")
                    .transactions,
            );
        } else {
            warn!("set_block_tx_packed skips block {:?}", inner.arena[me].hash);
        }
    }

    fn delayed_tx_recycle_in_skipped_blocks(
        &self, inner: &mut ConsensusGraphInner, fork_height: u64,
    ) {
        if !self.txpool.ready_for_mining() {
            // Skip tx pool operation before catching up.
            return;
        }
        if inner.pivot_chain.len() > RECYCLE_TRANSACTION_DELAY as usize {
            let recycle_end_pivot_index = inner.pivot_chain.len()
                - RECYCLE_TRANSACTION_DELAY as usize
                - 1;
            // If the pivot reorg is deeper than `RECYCLE_TRANSACTION_DELAY`, we
            // will try to recycle all skipped blocks since the
            // forking point.
            let start = min(
                // `fork_height` has been capped by the caller.
                inner.height_to_pivot_index(fork_height),
                recycle_end_pivot_index,
            );
            for recycle_pivot_index in start..=recycle_end_pivot_index {
                let recycle_arena_index =
                    inner.pivot_chain[recycle_pivot_index];
                let skipped_blocks = inner
                    .get_or_compute_skipped_epoch_blocks(recycle_arena_index)
                    .clone();
                for h in &skipped_blocks {
                    self.recycle_tx_in_block(inner, h);
                }
            }
        }
    }
}

#[test]
fn out_of_era_child_waits_for_parent_activation() {
    use crate::{
        block_data_manager::DbType,
        sync::utils::initialize_synchronization_graph,
    };
    use primitives::BlockHeaderBuilder;

    let dir = tempfile::tempdir().unwrap();
    let (_sync, consensus, _, genesis) = initialize_synchronization_graph(
        dir.path().to_str().unwrap(),
        1,
        1,
        1,
        1,
        50_000,
        DbType::Rocksdb,
    );
    let mut inner = consensus.inner.write();

    // A known referee keeps the out-of-era parent in the graph.
    let parent = BlockHeaderBuilder::new()
        .with_height(1)
        .with_referee_hashes(vec![genesis.hash()])
        .build();
    let (_, parent_idx) = inner.insert_out_era_block(&parent, false);
    let mut child = BlockHeaderBuilder::new();
    child.with_parent_hash(parent.hash()).with_height(2);
    let (_, first) = inner.insert_out_era_block(&child.build(), false);
    assert_eq!(inner.arena[first].data.inactive_dependency_cnt, 1);

    let mut ready = VecDeque::new();
    consensus.new_block_handler.activate_block(
        &mut inner,
        parent_idx,
        &consensus.confirmation_meter,
        &mut ready,
    );
    assert_eq!(inner.arena[first].data.inactive_dependency_cnt, 0);
    assert_eq!(ready, [first]);

    let sibling = child.with_nonce(1.into()).build();
    let (_, second) = inner.insert_out_era_block(&sibling, false);
    assert_eq!(inner.arena[second].data.inactive_dependency_cnt, 0);
}

#[test]
fn make_checkpoint_drops_pruned_parent_deferred_entries() {
    use crate::{
        block_data_manager::DbType,
        sync::utils::{
            create_simple_block_impl, initialize_synchronization_graph,
        },
    };
    use primitives::BlockHeaderBuilder;

    let dir = tempfile::tempdir().unwrap();
    let (_sync, consensus, _, genesis) = initialize_synchronization_graph(
        dir.path().to_str().unwrap(),
        1,
        1,
        1,
        1,
        2,
        DbType::Rocksdb,
    );
    let data_man = consensus.data_manager();
    let (_, b1) = create_simple_block_impl(
        genesis.hash(),
        vec![],
        1,
        1.into(),
        1.into(),
        1,
        false,
    );
    let b1_hash = b1.hash();
    data_man.insert_block(Arc::new(b1), true);
    consensus.on_new_block(&b1_hash);

    let (_, b2) = create_simple_block_impl(
        b1_hash,
        vec![],
        2,
        2.into(),
        1.into(),
        1,
        false,
    );
    let b2_hash = b2.hash();
    data_man.insert_block(Arc::new(b2), true);
    consensus.on_new_block(&b2_hash);

    let child_of_b1 = BlockHeaderBuilder::new()
        .with_parent_hash(b1_hash)
        .with_height(2)
        .with_nonce(9.into())
        .with_difficulty(1.into())
        .build();
    let child_hash = child_of_b1.hash();
    let child_idx = consensus.test_enqueue_deferred_preactivation(&child_of_b1);
    let grandchild_of_b1 = BlockHeaderBuilder::new()
        .with_parent_hash(child_hash)
        .with_height(3)
        .with_nonce(10.into())
        .with_difficulty(1.into())
        .build();
    let grandchild_hash = grandchild_of_b1.hash();
    let grandchild_idx = {
        let mut inner = consensus.inner.write();
        let (idx, _) = inner.insert(&grandchild_of_b1);
        consensus.new_block_handler.update_lcts_initial(&mut inner, idx);
        idx
    };
    assert!(data_man.local_block_info_by_hash(&child_hash).is_none());
    assert!(data_man.local_block_info_by_hash(&grandchild_hash).is_none());

    // Pre-seed a stale LocalBlockInfo (old instance_id, Valid status) on
    // child_hash to verify checkpoint conversion refreshes instance_id while
    // preserving the recorded BlockStatus.
    let stale_instance_id = data_man.get_instance_id().wrapping_sub(1);
    data_man.insert_local_block_info(
        &child_hash,
        LocalBlockInfo::new(BlockStatus::Valid, 42, stale_instance_id),
    );

    let mut inner = consensus.inner.write();
    let b2_idx = *inner.hash_to_arena_indices.get(&b2_hash).unwrap();
    assert!(inner
        .deferred_preactivation_by_parent
        .contains_key(&b1_hash));

    inner.test_advance_stable_height_for_deferred_retry(2);
    let ready_legacy =
        ConsensusNewBlockHandler::make_checkpoint_at(&mut inner, b2_idx);
    assert!(!inner
        .deferred_preactivation_by_parent
        .contains_key(&b1_hash));
    assert!(!inner.has_deferred_preactivations());
    assert!(
        ready_legacy.contains(&child_idx),
        "surviving legacy child of pruned parent must be scheduled for activation"
    );
    let child_info = data_man
        .local_block_info_by_hash(&child_hash)
        .expect("ready deferred legacy block must persist LocalBlockInfo on checkpoint conversion");
    assert!(matches!(child_info.get_status(), BlockStatus::Valid));
    assert_eq!(child_info.get_instance_id(), data_man.get_instance_id());
    let grandchild_info = data_man
        .local_block_info_by_hash(&grandchild_hash)
        .expect("unactivated legacy descendant must persist LocalBlockInfo on checkpoint conversion");
    assert!(matches!(grandchild_info.get_status(), BlockStatus::Pending));
    assert_eq!(
        grandchild_info.get_instance_id(),
        data_man.get_instance_id()
    );
    let _ = grandchild_idx;

    // Activate the scheduled legacy child as out-of-era and verify a new-era
    // block referencing it activates instead of stalling on dependencies.
    let mut ready_queue: VecDeque<usize> = ready_legacy.into_iter().collect();
    let mut failed_parents = HashSet::new();
    consensus.new_block_handler.process_activation_queue(
        &mut inner,
        &consensus.confirmation_meter,
        &mut ready_queue,
        &mut failed_parents,
        false,
    );
    assert!(inner.test_is_activated(child_idx));

    // Inserting a new unrelated block that reuses the pruned arena slab index
    // must never see stale deferred children.
    let unrelated = BlockHeaderBuilder::new()
        .with_parent_hash(b2_hash)
        .with_height(3)
        .with_difficulty(1.into())
        .build();
    let (_reused_idx, _) = inner.insert(&unrelated);
    assert!(!inner
        .deferred_preactivation_by_parent
        .contains_key(&unrelated.hash()));
    drop(inner);

    let (_, ref_block) = create_simple_block_impl(
        b2_hash,
        vec![child_hash],
        3,
        3.into(),
        1.into(),
        1,
        false,
    );
    let ref_hash = ref_block.hash();
    data_man.insert_block(Arc::new(ref_block), true);
    consensus.on_new_block(&ref_hash);
    let inner = consensus.inner.read();
    let ref_idx = *inner.hash_to_arena_indices.get(&ref_hash).unwrap();
    assert!(
        inner.test_is_activated(ref_idx),
        "new-era block referencing surviving legacy child must activate"
    );
}

#[test]
fn test_deferred_branch_tips_persisted_and_recovered_across_restart() {
    use crate::{
        block_data_manager::DbType,
        sync::utils::{
            create_simple_block_impl, initialize_synchronization_graph,
        },
    };
    use primitives::BlockHeaderBuilder;

    let dir = tempfile::tempdir().unwrap();
    let (_sync, consensus, _, genesis) = initialize_synchronization_graph(
        dir.path().to_str().unwrap(),
        1,
        1,
        1,
        1,
        2,
        DbType::Rocksdb,
    );
    let data_man = consensus.data_manager();
    let genesis_hash = genesis.hash();

    let (_, b1) = create_simple_block_impl(
        genesis_hash,
        vec![],
        1,
        1.into(),
        1.into(),
        1,
        false,
    );
    let b1_hash = b1.hash();
    data_man.insert_block(Arc::new(b1), true);
    consensus.on_new_block(&b1_hash);

    // Insert a deferred child (simulating missing difficulty history on
    // preactivation) and a grandchild blocked behind it via
    // `inactive_dependency_cnt`.
    let child = BlockHeaderBuilder::new()
        .with_parent_hash(b1_hash)
        .with_height(2)
        .with_nonce(101.into())
        .with_difficulty(1.into())
        .build();
    let child_hash = child.hash();
    data_man.insert_block_header(child_hash, Arc::new(child.clone()), true);

    let grandchild = BlockHeaderBuilder::new()
        .with_parent_hash(child_hash)
        .with_height(3)
        .with_nonce(102.into())
        .with_difficulty(1.into())
        .build();
    let grandchild_hash = grandchild.hash();
    data_man.insert_block_header(
        grandchild_hash,
        Arc::new(grandchild.clone()),
        true,
    );

    let (child_idx, grandchild_idx) = {
        let mut inner = consensus.inner.write();
        let child_idx =
            inner.test_enqueue_deferred_preactivation(&child, |i, idx| {
                consensus.new_block_handler.update_lcts_initial(i, idx);
            });
        if inner.record_inactive_terminal(child_idx) {
            inner.persist_deferred_terminals();
        }
        assert_eq!(
            data_man.deferred_terminals_from_db(),
            Some(vec![child_hash])
        );

        let (grandchild_idx, _) = inner.insert(&grandchild);
        consensus
            .new_block_handler
            .update_lcts_initial(&mut inner, grandchild_idx);
        assert!(inner.arena[grandchild_idx].data.inactive_dependency_cnt > 0);
        if inner.record_inactive_terminal(grandchild_idx) {
            inner.persist_deferred_terminals();
        }
        (child_idx, grandchild_idx)
    };

    // Grandchild replaces child as the persisted inactive branch tip, while
    // mining terminals never expose it.
    assert_eq!(
        data_man.deferred_terminals_from_db(),
        Some(vec![grandchild_hash])
    );
    assert!(
        !data_man
            .terminals_from_db()
            .unwrap_or_default()
            .contains(&grandchild_hash),
        "mining terminals must not include deferred branch tips"
    );

    // Verify restart recovery on a fresh SynchronizationGraph instance loads
    // deferred branch tips and their ancestor chain from DEFERRED_TERMINAL_KEY.
    let dir2 = tempfile::tempdir().unwrap();
    let (sync2, consensus2, _, genesis2) = initialize_synchronization_graph(
        dir2.path().to_str().unwrap(),
        50,
        20000,
        500,
        50,
        50,
        DbType::Rocksdb,
    );
    let data_man2 = consensus2.data_manager();
    use cfx_types::{AddressUtil, U256};
    let mine_header = |parent_hash: H256, height: u64, start_nonce: u64| {
        let custom = sync2
            .verification_config
            .common_params()
            .custom_prefix(height)
            .unwrap_or_default();
        if !custom.is_empty() {
            primitives::block_header::CIP112_TRANSITION_HEIGHT.get_or_init(
                || {
                    sync2
                        .verification_config
                        .common_params()
                        .transition_heights
                        .cip112
                },
            );
        }
        let mut author = cfx_types::Address::zero();
        author.set_user_account_type_bits();
        let mut nonce = start_nonce;
        let mut last_err = None;
        for _ in 0..100_000 {
            let mut header = BlockHeaderBuilder::new()
                .with_parent_hash(parent_hash)
                .with_height(height)
                .with_gas_limit(
                    cfx_parameters::consensus::GENESIS_GAS_LIMIT.into(),
                )
                .with_nonce(U256::from(nonce))
                .with_difficulty(U256::from(10))
                .with_adaptive(false)
                .with_author(author)
                .with_custom(custom.clone())
                .build();
            header.compute_hash();
            header.pow_hash = None;
            match sync2
                .verification_config
                .verify_header_params(&sync2.pow, &mut header)
            {
                Ok(()) => return (header.hash(), header),
                Err(crate::core_error::CoreError::Block(
                    crate::core_error::BlockError::InvalidProofOfWork(_),
                )) => {
                    last_err = Some("InvalidProofOfWork".to_string());
                    nonce += 1;
                }
                Err(err) => {
                    panic!(
                        "unexpected non-PoW header verification error at height {}: {:?}",
                        height, err
                    );
                }
            }
        }
        panic!(
            "failed to mine valid header at height {} within 100000 attempts (last error: {:?})",
            height, last_err
        );
    };
    let (b1_hash2, b1_hdr2) = mine_header(genesis2.hash(), 1, 1);
    data_man2.insert_block_header(b1_hash2, Arc::new(b1_hdr2), true);
    let (child_hash2, child_hdr2) = mine_header(b1_hash2, 2, 101);
    data_man2.insert_block_header(child_hash2, Arc::new(child_hdr2), true);
    let (grandchild_hash2, grandchild_hdr2) = mine_header(child_hash2, 3, 201);
    data_man2.insert_block_header(
        grandchild_hash2,
        Arc::new(grandchild_hdr2),
        true,
    );
    data_man2.insert_terminals_to_db(vec![b1_hash2]);
    data_man2.insert_deferred_terminals_to_db(vec![grandchild_hash2]);
    sync2.recover_graph_from_db();
    assert!(
        sync2.contains_block_header(&grandchild_hash2),
        "recover_graph_from_db must load deferred branch tips"
    );
    assert!(
        sync2.contains_block_header(&child_hash2),
        "recover_graph_from_db must load ancestors of deferred branch tips"
    );

    // Activating the deferred tip clears it from DEFERRED_TERMINAL_KEY.
    {
        let mut inner = consensus.inner.write();
        let mut queue = VecDeque::new();
        consensus.new_block_handler.activate_block(
            &mut inner,
            child_idx,
            &consensus.confirmation_meter,
            &mut queue,
        );
        inner.flush_deferred_terminals();
        assert_eq!(
            data_man.deferred_terminals_from_db(),
            Some(vec![grandchild_hash])
        );
        consensus.new_block_handler.activate_block(
            &mut inner,
            grandchild_idx,
            &consensus.confirmation_meter,
            &mut queue,
        );
        inner.flush_deferred_terminals();
    }
    assert_eq!(data_man.deferred_terminals_from_db(), None);

    // Re-record a deferred tip and verify pruning in `make_checkpoint_at`
    // clears and persists removal.
    let stale_branch = BlockHeaderBuilder::new()
        .with_parent_hash(genesis_hash)
        .with_height(1)
        .with_nonce(103.into())
        .with_difficulty(1.into())
        .build();
    let stale_hash = stale_branch.hash();
    {
        let mut inner = consensus.inner.write();
        let stale_idx =
            inner.test_enqueue_deferred_preactivation(&stale_branch, |i, idx| {
                consensus.new_block_handler.update_lcts_initial(i, idx);
            });
        if inner.record_inactive_terminal(stale_idx) {
            inner.persist_deferred_terminals();
        }
        assert_eq!(
            data_man.deferred_terminals_from_db(),
            Some(vec![stale_hash])
        );
        let b1_idx = *inner.hash_to_arena_indices.get(&b1_hash).unwrap();
        inner.test_advance_stable_height_for_deferred_retry(1);
        ConsensusNewBlockHandler::make_checkpoint_at(&mut inner, b1_idx);
    }
    assert_eq!(data_man.deferred_terminals_from_db(), None);
}

#[test]
fn test_unreplayed_deferred_terminals_preserved_and_flushed_after_active() {
    use crate::{
        block_data_manager::DbType,
        sync::utils::{
            create_simple_block_impl, initialize_data_manager,
            initialize_synchronization_graph_with_data_manager,
        },
    };
    use crate::pow::PowComputer;
    use cfx_executor::machine::VmFactory;

    // 1. Persisted deferred tip B survives while ancestor A is deferred during
    //    replay, before B is replayed into the new ConsensusGraphInner.
    let dir = tempfile::tempdir().unwrap();
    let vm = VmFactory::new(1024 * 32);
    let pow = Arc::new(PowComputer::new(true));
    let (data_man, genesis) = initialize_data_manager(
        dir.path().to_str().unwrap(),
        DbType::Rocksdb,
        pow.clone(),
        vm.clone(),
    );
    let (_, a_block) = create_simple_block_impl(
        genesis.hash(),
        vec![],
        1,
        1.into(),
        10.into(),
        1,
        false,
    );
    let a_hash = a_block.hash();
    let (_, b_block) = create_simple_block_impl(
        a_hash,
        vec![],
        2,
        2.into(),
        10.into(),
        1,
        false,
    );
    let b_hash = b_block.hash();
    data_man.insert_block(Arc::new(a_block.clone()), true);
    data_man.insert_block(Arc::new(b_block.clone()), true);
    data_man.insert_deferred_terminals_to_db(vec![b_hash]);

    let (_sync, consensus) = initialize_synchronization_graph_with_data_manager(
        data_man.clone(),
        50,
        20000,
        500,
        50,
        50,
        pow.clone(),
        vm.clone(),
    );
    let a_idx = {
        let mut inner = consensus.inner.write();
        let idx = inner.test_enqueue_deferred_preactivation(
            &a_block.block_header,
            |i, idx| {
                consensus.new_block_handler.update_lcts_initial(i, idx);
            },
        );
        inner.record_inactive_terminal(idx);
        inner.flush_deferred_terminals();
        idx
    };
    let mut expected = vec![a_hash, b_hash];
    expected.sort();
    assert_eq!(data_man.deferred_terminals_from_db(), Some(expected));

    // 2. Activating deferred tip B flushes B into BLOCK_TERMINAL_KEY before
    //    clearing DEFERRED_TERMINAL_KEY, even between periodic 64-block flushes.
    let b_idx = {
        let mut inner = consensus.inner.write();
        let (idx, _) = inner.insert(&b_block.block_header);
        consensus
            .new_block_handler
            .update_lcts_initial(&mut inner, idx);
        let mut queue = VecDeque::new();
        consensus.new_block_handler.activate_block(
            &mut inner,
            a_idx,
            &consensus.confirmation_meter,
            &mut queue,
        );
        consensus.new_block_handler.activate_block(
            &mut inner,
            idx,
            &consensus.confirmation_meter,
            &mut queue,
        );
        inner.flush_deferred_terminals();
        idx
    };
    let _ = b_idx;
    assert_eq!(data_man.deferred_terminals_from_db(), None);
    assert!(
        data_man
            .terminals_from_db()
            .unwrap_or_default()
            .contains(&b_hash),
        "promoted deferred tip must be flushed to active BLOCK_TERMINAL_KEY before clearing DEFERRED_TERMINAL_KEY"
    );

    // 3. Batch retry activating multiple sibling deferred tips flushes active
    //    terminals and clears DEFERRED_TERMINAL_KEY in one pass.
    let (_, s1) = create_simple_block_impl(
        b_hash,
        vec![],
        3,
        3.into(),
        10.into(),
        1,
        false,
    );
    let (_, s2) = create_simple_block_impl(
        b_hash,
        vec![],
        3,
        4.into(),
        10.into(),
        1,
        false,
    );
    let s1_hash = s1.hash();
    let s2_hash = s2.hash();
    data_man.insert_block(Arc::new(s1.clone()), true);
    data_man.insert_block(Arc::new(s2.clone()), true);
    {
        let mut inner = consensus.inner.write();
        let i1 = inner.test_enqueue_deferred_preactivation(
            &s1.block_header,
            |i, idx| {
                consensus.new_block_handler.update_lcts_initial(i, idx);
            },
        );
        inner.record_inactive_terminal(i1);
        let i2 = inner.test_enqueue_deferred_preactivation(
            &s2.block_header,
            |i, idx| {
                consensus.new_block_handler.update_lcts_initial(i, idx);
            },
        );
        inner.record_inactive_terminal(i2);
        inner.flush_deferred_terminals();
    }
    let mut siblings = vec![s1_hash, s2_hash];
    siblings.sort();
    assert_eq!(data_man.deferred_terminals_from_db(), Some(siblings));

    consensus.retry_deferred_preactivations();
    assert_eq!(data_man.deferred_terminals_from_db(), None);
    let active_terminals = data_man.terminals_from_db().unwrap_or_default();
    assert!(active_terminals.contains(&s1_hash));
    assert!(active_terminals.contains(&s2_hash));
}

#[test]
fn test_unreplayed_active_terminals_preserved_without_mining_exposure() {
    use crate::{
        block_data_manager::DbType,
        sync::utils::{
            create_simple_block_impl, initialize_data_manager,
            initialize_synchronization_graph_with_data_manager,
        },
    };
    use crate::pow::PowComputer;
    use cfx_executor::machine::VmFactory;

    let dir = tempfile::tempdir().unwrap();
    let vm = VmFactory::new(1024 * 32);
    let pow = Arc::new(PowComputer::new(true));
    let (data_man, genesis) = initialize_data_manager(
        dir.path().to_str().unwrap(),
        DbType::Rocksdb,
        pow.clone(),
        vm.clone(),
    );
    let (_, x_block) = create_simple_block_impl(
        genesis.hash(),
        vec![],
        1,
        10.into(),
        10.into(),
        1,
        false,
    );
    let x_hash = x_block.hash();
    let (_, d_block) = create_simple_block_impl(
        genesis.hash(),
        vec![],
        1,
        20.into(),
        10.into(),
        1,
        false,
    );
    let d_hash = d_block.hash();
    data_man.insert_block(Arc::new(x_block.clone()), true);
    data_man.insert_block(Arc::new(d_block.clone()), true);
    data_man.insert_terminals_to_db(vec![x_hash]);
    data_man.insert_deferred_terminals_to_db(vec![d_hash]);

    let (_sync, consensus) = initialize_synchronization_graph_with_data_manager(
        data_man.clone(),
        50,
        20000,
        500,
        50,
        50,
        pow,
        vm,
    );

    // Unreplayed active tip X must NOT be exposed in mining terminal_hashes.
    assert!(!consensus.inner.read().terminal_hashes.contains(&x_hash));

    // Activating unrelated deferred tip D flushes BLOCK_TERMINAL_KEY while
    // preserving unreplayed active tip X.
    {
        let mut inner = consensus.inner.write();
        let d_idx = inner.test_enqueue_deferred_preactivation(
            &d_block.block_header,
            |i, idx| {
                consensus.new_block_handler.update_lcts_initial(i, idx);
            },
        );
        let mut queue = VecDeque::new();
        consensus.new_block_handler.activate_block(
            &mut inner,
            d_idx,
            &consensus.confirmation_meter,
            &mut queue,
        );
        inner.flush_deferred_terminals();
    }
    let persisted = data_man.terminals_from_db().unwrap_or_default();
    assert!(persisted.contains(&x_hash));
    assert!(persisted.contains(&d_hash));

    // Activating X moves it from unreplayed_active_terminals into terminal_hashes.
    {
        let mut inner = consensus.inner.write();
        let (x_idx, _) = inner.insert(&x_block.block_header);
        consensus
            .new_block_handler
            .update_lcts_initial(&mut inner, x_idx);
        let mut queue = VecDeque::new();
        consensus.new_block_handler.activate_block(
            &mut inner,
            x_idx,
            &consensus.confirmation_meter,
            &mut queue,
        );
        assert!(inner.terminal_hashes.contains(&x_hash));
        assert!(!inner.unreplayed_active_terminals.contains(&x_hash));
    }
}

#[test]
fn test_failed_retry_does_not_readd_covered_deferred_parent_or_invalid_tip() {
    use crate::{
        block_data_manager::DbType,
        sync::utils::{
            create_simple_block_impl, initialize_data_manager,
            initialize_synchronization_graph_with_data_manager,
        },
    };
    use crate::pow::PowComputer;
    use cfx_executor::machine::VmFactory;

    let dir = tempfile::tempdir().unwrap();
    let vm = VmFactory::new(1024 * 32);
    let pow = Arc::new(PowComputer::new(true));
    let (data_man, genesis) = initialize_data_manager(
        dir.path().to_str().unwrap(),
        DbType::Rocksdb,
        pow.clone(),
        vm.clone(),
    );
    let (_, a_block) = create_simple_block_impl(
        genesis.hash(),
        vec![],
        1,
        1.into(),
        10.into(),
        1,
        false,
    );
    let a_hash = a_block.hash();
    let (_, b_block) = create_simple_block_impl(
        a_hash,
        vec![],
        2,
        2.into(),
        10.into(),
        1,
        false,
    );
    let b_hash = b_block.hash();
    data_man.insert_block(Arc::new(a_block.clone()), true);
    data_man.insert_block(Arc::new(b_block.clone()), true);

    let (_sync, consensus) = initialize_synchronization_graph_with_data_manager(
        data_man.clone(),
        50,
        20000,
        500,
        50,
        50,
        pow.clone(),
        vm.clone(),
    );
    {
        let mut inner = consensus.inner.write();
        let a_idx = inner.test_enqueue_deferred_preactivation(
            &a_block.block_header,
            |i, idx| {
                consensus.new_block_handler.update_lcts_initial(i, idx);
            },
        );
        inner.record_inactive_terminal(a_idx);
        let (b_idx, _) = inner.insert(&b_block.block_header);
        consensus
            .new_block_handler
            .update_lcts_initial(&mut inner, b_idx);
        inner.record_inactive_terminal(b_idx);
        inner.flush_deferred_terminals();
        assert_eq!(data_man.deferred_terminals_from_db(), Some(vec![b_hash]));

        // Simulating a failed retry visiting only A must NOT re-add A because
        // in-era inactive child B already covers it.
        assert!(!inner.record_inactive_terminal(a_idx));
        inner.flush_deferred_terminals();
        assert_eq!(data_man.deferred_terminals_from_db(), Some(vec![b_hash]));
    }

    // Invalidating B removes its persisted deferred entry, and reloading
    // excludes any invalid deferred hash still present in DB.
    data_man.invalidate_block(b_hash);
    assert_eq!(data_man.deferred_terminals_from_db(), None);

    let (_, bad_block) = create_simple_block_impl(
        genesis.hash(),
        vec![],
        1,
        99.into(),
        10.into(),
        1,
        false,
    );
    let bad_hash = bad_block.hash();
    data_man.insert_deferred_terminals_to_db(vec![bad_hash]);
    data_man.insert_local_block_info(
        &bad_hash,
        LocalBlockInfo::new(BlockStatus::Invalid, NULLU64, NULLU64),
    );
    let (_sync2, consensus2) =
        initialize_synchronization_graph_with_data_manager(
            data_man.clone(),
            50,
            20000,
            500,
            50,
            50,
            pow,
            vm,
        );
    assert!(!consensus2
        .inner
        .read()
        .inactive_terminal_hashes
        .contains(&bad_hash));
    assert_eq!(data_man.deferred_terminals_from_db(), None);
}
