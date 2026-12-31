// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    cmp::max,
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    mem, panic,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cfx_parameters::consensus_internal::ELASTICITY_MULTIPLIER;
use parking_lot::{Mutex, RwLock};
use slab::Slab;
use tokio::sync::mpsc::error::TryRecvError;
use unexpected::{Mismatch, OutOfBounds};

use cfx_executor::machine::Machine;
use cfx_types::{H256, U256};
use cfxcore_errors::ProviderBlockError;
use dag::{Graph, RichDAG, RichTreeGraph, TreeGraph, DAG};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use metrics::{
    register_meter_with_group, register_queue, Meter, MeterTimer, Queue,
};
use primitives::{
    pos::PosBlockId, transaction::SignedTransaction, Block, BlockHeader,
    EpochNumber,
};

use crate::{
    block_data_manager::{BlockDataManager, BlockStatus},
    channel::Channel,
    consensus::{pos_handler::PosVerifier, SharedConsensusGraph},
    core_error::{BlockError, CoreError as Error},
    pow::{PowComputer, ProofOfWorkConfig},
    state_exposer::{SyncGraphBlockState, STATE_EXPOSER},
    statistics::SharedStatistics,
    sync::synchronization_protocol_handler::{
        FutureBlockContainer, FutureBlockContainerInner,
    },
    verification::*,
    Notifications,
};

lazy_static! {
    static ref SYNC_INSERT_HEADER: Arc<dyn Meter> =
        register_meter_with_group("timer", "sync::insert_block_header");
    static ref SYNC_INSERT_BLOCK: Arc<dyn Meter> =
        register_meter_with_group("timer", "sync::insert_block");
    static ref CONSENSUS_WORKER_QUEUE: Arc<dyn Queue> =
        register_queue("consensus_worker_queue");
}

const NULL: usize = !0;
const BLOCK_INVALID: u8 = 0;
const BLOCK_HEADER_ONLY: u8 = 1;
const BLOCK_HEADER_GRAPH_READY: u8 = 2;
const BLOCK_GRAPH_READY: u8 = 3;
/// Interval of progress logs while recovering block headers from db.
const RECOVER_PROGRESS_LOG_INTERVAL: Duration = Duration::from_secs(10);

fn verify_parent_timestamp(
    parent_timestamp: u64, timestamp: u64,
) -> Result<(), BlockError> {
    if timestamp < parent_timestamp {
        return Err(BlockError::InvalidTimestamp(OutOfBounds {
            min: Some(parent_timestamp),
            max: None,
            found: timestamp,
        }));
    }
    Ok(())
}

#[test]
fn parent_timestamp_ordering_uses_unix_seconds() {
    let max = u64::MAX;
    assert!(verify_parent_timestamp(0, max).is_ok());
    assert!(verify_parent_timestamp(max, max).is_ok());
    assert_eq!(
        verify_parent_timestamp(max, 0),
        Err(BlockError::InvalidTimestamp(OutOfBounds {
            min: Some(max),
            max: None,
            found: 0,
        }))
    );
}

#[derive(Copy, Clone)]
pub struct SyncGraphConfig {
    pub future_block_buffer_capacity: usize,
    pub enable_state_expose: bool,
    pub is_consortium: bool,
}

#[derive(Debug)]
pub struct SyncGraphStatistics {
    pub inserted_block_count: usize,
    pub inserted_header_count: usize,
}

impl SyncGraphStatistics {
    pub fn new() -> SyncGraphStatistics {
        SyncGraphStatistics {
            // Already counted genesis block
            inserted_header_count: 1,
            inserted_block_count: 1,
        }
    }

    pub fn clear(&mut self) {
        self.inserted_header_count = 1;
        self.inserted_block_count = 1;
    }
}

#[derive(DeriveMallocSizeOf)]
pub struct SynchronizationGraphNode {
    pub block_header: Arc<BlockHeader>,
    /// The status of graph connectivity in the current block view.
    pub graph_status: u8,
    /// Whether the block body is ready.
    pub block_ready: bool,
    /// Whether parent is in old era and already reclaimed
    pub parent_reclaimed: bool,
    /// Whether this block has been submitted to the consensus worker.
    pub submitted_to_consensus: bool,
    /// The index of the parent of the block.
    pub parent: usize,
    /// The indices of the children of the block.
    pub children: Vec<usize>,
    /// The indices of the blocks referenced by the block.
    pub referees: Vec<usize>,
    /// The number of blocks referenced by the block but
    /// haven't been inserted in synchronization graph.
    pub pending_referee_count: usize,
    /// The indices of the blocks referencing the block.
    pub referrers: Vec<usize>,
    /// the timestamp in seconds when graph_status updated
    pub last_update_timestamp: u64,
}

#[derive(DeriveMallocSizeOf)]
pub struct UnreadyBlockFrontier {
    frontier: HashSet<usize>,
    updated: bool,
}

impl UnreadyBlockFrontier {
    fn new() -> Self {
        UnreadyBlockFrontier {
            frontier: HashSet::new(),
            updated: false,
        }
    }

    pub fn reset_update_state(&mut self) { self.updated = false; }

    pub fn updated(&self) -> bool { self.updated }

    pub fn get_frontier(&self) -> &HashSet<usize> { &self.frontier }

    pub fn remove(&mut self, index: &usize) -> bool {
        self.updated = true;
        self.frontier.remove(index)
    }

    pub fn contains(&self, index: &usize) -> bool {
        self.frontier.contains(index)
    }

    pub fn insert(&mut self, index: usize) -> bool {
        self.updated = true;
        self.frontier.insert(index)
    }

    pub fn len(&self) -> usize { self.frontier.len() }
}

pub struct SynchronizationGraphInner {
    pub arena: Slab<SynchronizationGraphNode>,
    pub hash_to_arena_indices: HashMap<H256, usize>,
    pub data_man: Arc<BlockDataManager>,
    children_by_hash: HashMap<H256, Vec<usize>>,
    referrers_by_hash: HashMap<H256, Vec<usize>>,
    pub pow_config: ProofOfWorkConfig,
    pub pow: Arc<PowComputer>,
    pub config: SyncGraphConfig,
    /// The indices of blocks whose graph_status is not GRAPH_READY.
    /// It may consider not header-graph-ready in phases
    /// `CatchUpRecoverBlockHeaderFromDB` and `CatchUpSyncBlockHeader`.
    /// Or, it may consider not block-graph-ready in phases
    /// `CatchUpRecoverBlockFromDB`, `CatchUpSyncBlock`, and `Normal`.
    pub not_ready_blocks_frontier: UnreadyBlockFrontier,

    /// Blocks waiting for their PoS reference, its pivot decision or
    /// committed PoS data for a parent or referee.
    pub pos_not_ready_blocks_frontier: HashSet<usize>,
    /// All arena indices with `graph_status` in
    /// `{BLOCK_HEADER_ONLY, BLOCK_HEADER_GRAPH_READY}` so GC can scan only
    /// unready nodes instead of the entire arena.
    pub unready_nodes: HashSet<usize>,
    pub(crate) gc_delta: GcDeltaTracker,
    pub old_era_blocks_frontier: VecDeque<usize>,
    pub old_era_blocks_frontier_set: HashSet<usize>,

    /// Set to `true` in `CatchUpCheckpointPhase` and
    /// `CatchUpFillBlockBodyPhase` so that sync graph and consensus graph
    /// remain unchanged for consistency.
    pub locked_for_catchup: bool,
    /// The set of blocks that we need to download block bodies in
    /// `CatchUpFillBlockBodyPhase`.
    pub block_to_fill_set: HashSet<H256>,
    /// Headers received while `locked_for_catchup` is active, replayed once
    /// catch-up completes instead of being dropped.
    pub catchup_buffered_headers: VecDeque<BlockHeader>,
    machine: Arc<Machine>,
    pub pos_verifier: Arc<PosVerifier>,
}

const MAX_CATCHUP_BUFFERED_HEADERS: usize = 4096;

impl MallocSizeOf for SynchronizationGraphInner {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.arena.size_of(ops)
            + self.hash_to_arena_indices.size_of(ops)
            + self.data_man.size_of(ops)
            + self.children_by_hash.size_of(ops)
            + self.referrers_by_hash.size_of(ops)
            + self.pow_config.size_of(ops)
            + self.not_ready_blocks_frontier.size_of(ops)
            + self.unready_nodes.size_of(ops)
            + self.old_era_blocks_frontier.size_of(ops)
            + self.old_era_blocks_frontier_set.size_of(ops)
        // Does not count size_of machine.
    }
}

impl SynchronizationGraphInner {
    pub fn with_genesis_block(
        genesis_header: Arc<BlockHeader>, pow_config: ProofOfWorkConfig,
        pow: Arc<PowComputer>, config: SyncGraphConfig,
        data_man: Arc<BlockDataManager>, machine: Arc<Machine>,
        pos_verifier: Arc<PosVerifier>,
    ) -> Self {
        let mut inner = SynchronizationGraphInner {
            arena: Slab::new(),
            hash_to_arena_indices: HashMap::new(),
            data_man,
            children_by_hash: HashMap::new(),
            referrers_by_hash: HashMap::new(),
            pow_config,
            pow,
            config,
            not_ready_blocks_frontier: UnreadyBlockFrontier::new(),
            pos_not_ready_blocks_frontier: Default::default(),
            unready_nodes: Default::default(),
            gc_delta: GcDeltaTracker::default(),
            old_era_blocks_frontier: Default::default(),
            old_era_blocks_frontier_set: Default::default(),
            block_to_fill_set: Default::default(),
            catchup_buffered_headers: Default::default(),
            locked_for_catchup: false,
            machine,
            pos_verifier,
        };
        let genesis_hash = genesis_header.hash();
        let genesis_block_index = inner.insert(genesis_header);
        debug!(
            "genesis block {:?} has index {} in sync graph",
            genesis_hash, genesis_block_index
        );

        inner.old_era_blocks_frontier.push_back(genesis_block_index);
        inner
            .old_era_blocks_frontier_set
            .insert(genesis_block_index);

        inner
    }

    fn get_genesis_in_current_era(&self) -> usize {
        let genesis_hash = self.data_man.get_cur_consensus_era_genesis_hash();
        *self.hash_to_arena_indices.get(&genesis_hash).unwrap()
    }

    pub fn get_genesis_hash_and_height_in_current_era(&self) -> (H256, u64) {
        let era_genesis = self.get_genesis_in_current_era();
        (
            self.arena[era_genesis].block_header.hash(),
            self.arena[era_genesis].block_header.height(),
        )
    }

    pub fn get_stable_hash_and_height_in_current_era(&self) -> (H256, u64) {
        let stable_hash = self.data_man.get_cur_consensus_era_stable_hash();
        // The stable block may not be in the sync-graph when this function is
        // invoked during the synchronization phase, let's query the
        // data from data manager
        let height = self
            .data_man
            .block_header_by_hash(&stable_hash)
            .expect("stable block must exist in data manager")
            .height();
        (stable_hash, height)
    }

    #[inline]
    pub(super) fn set_graph_status(&mut self, index: usize, status: u8) {
        self.arena[index].graph_status = status;
        if status == BLOCK_HEADER_ONLY || status == BLOCK_HEADER_GRAPH_READY {
            if self.unready_nodes.insert(index) {
                self.gc_delta
                    .note_added(&self.arena[index].block_header, false);
            }
        } else if self.unready_nodes.remove(&index) {
            self.gc_delta.note_removed();
        }
    }

    #[cfg(test)]
    pub(super) fn has_pending_children_for(&self, parent_hash: &H256) -> bool {
        self.children_by_hash.contains_key(parent_hash)
    }

    fn unlink_from_children_by_hash(&mut self, index: usize) {
        let parent_hash = *self.arena[index].block_header.parent_hash();
        let mut remove_parent_hash = false;
        if let Some(children) = self.children_by_hash.get_mut(&parent_hash) {
            children.retain(|&x| x != index);
            remove_parent_hash = children.is_empty();
        }
        if remove_parent_hash {
            self.children_by_hash.remove(&parent_hash);
        }
    }

    pub(super) fn try_clear_old_era_blocks(
        &mut self, max_num_of_cleared_blocks: usize,
    ) -> usize {
        const MAX_DEFERRED_PER_CALL: usize = 16;
        let mut num_cleared = 0;
        let mut deferred = Vec::new();
        let era_genesis_hash =
            self.data_man.get_cur_consensus_era_genesis_hash();
        let Some(&era_genesis) =
            self.hash_to_arena_indices.get(&era_genesis_hash)
        else {
            return 0;
        };
        let Some(genesis_seq_num) = self
            .data_man
            .local_block_info_by_hash(&era_genesis_hash)
            .map(|info| info.get_seq_num())
        else {
            return 0;
        };
        let mut era_genesis_in_frontier = false;

        while let Some(index) = self.old_era_blocks_frontier.pop_front() {
            if index == era_genesis {
                era_genesis_in_frontier = true;
                continue;
            }

            // Remove node with index
            if !self.old_era_blocks_frontier_set.contains(&index) {
                continue;
            }

            let hash = self.arena[index].block_header.hash();
            let graph_status = self.arena[index].graph_status;
            assert!(self.arena[index].parent == NULL);

            let local_info = self.data_man.local_block_info_by_hash(&hash);
            let is_invalid = graph_status == BLOCK_INVALID
                || local_info
                    .as_ref()
                    .is_some_and(|info| info.get_status() == BlockStatus::Invalid);
            let ready_in_db = !is_invalid
                && local_info.as_ref().is_some_and(|info| {
                    info.get_seq_num() < genesis_seq_num
                        || info.get_instance_id()
                            == self.data_man.get_instance_id()
                });

            if is_invalid {
                self.data_man.invalidate_block(hash);
                self.unlink_from_children_by_hash(index);

                let referees: Vec<usize> =
                    self.arena[index].referees.iter().copied().collect();
                for referee in referees {
                    self.arena[referee].referrers.retain(|&x| x != index);
                }
                let referee_hashes: Vec<H256> = self.arena[index]
                    .block_header
                    .referee_hashes()
                    .iter()
                    .copied()
                    .collect();
                for referee_hash in referee_hashes {
                    let mut remove_referee_hash = false;
                    if let Some(referrers) =
                        self.referrers_by_hash.get_mut(&referee_hash)
                    {
                        referrers.retain(|&x| x != index);
                        remove_referee_hash = referrers.is_empty();
                    }
                    if remove_referee_hash {
                        self.referrers_by_hash.remove(&referee_hash);
                    }
                }

                let children: Vec<usize> =
                    self.arena[index].children.iter().copied().collect();
                for child in children {
                    self.arena[child].parent = NULL;
                    if child != era_genesis {
                        self.set_graph_status(child, BLOCK_INVALID);
                        if self.old_era_blocks_frontier_set.insert(child) {
                            self.old_era_blocks_frontier.push_back(child);
                        }
                    }
                }

                let referrers: Vec<usize> =
                    self.arena[index].referrers.iter().copied().collect();
                for referrer in referrers {
                    self.arena[referrer].referees.retain(|&x| x != index);
                    if referrer != era_genesis {
                        let ref_parent = self.arena[referrer].parent;
                        if ref_parent != NULL {
                            self.arena[ref_parent]
                                .children
                                .retain(|&x| x != referrer);
                            self.arena[referrer].parent = NULL;
                        } else {
                            self.unlink_from_children_by_hash(referrer);
                        }
                        self.arena[referrer].parent_reclaimed = false;
                        self.set_graph_status(referrer, BLOCK_INVALID);
                        if self.old_era_blocks_frontier_set.insert(referrer) {
                            self.old_era_blocks_frontier.push_back(referrer);
                        }
                    }
                }

                self.not_ready_blocks_frontier.remove(&index);
                self.pos_not_ready_blocks_frontier.remove(&index);
                if self.unready_nodes.remove(&index) {
                    self.gc_delta.note_removed();
                }
                self.old_era_blocks_frontier_set.remove(&index);
                self.block_to_fill_set.remove(&hash);
                self.arena.remove(index);
                self.hash_to_arena_indices.remove(&hash);
                self.data_man
                    .remove_useless_block(&hash, true /* remove_db */);

                num_cleared += 1;
                if num_cleared >= max_num_of_cleared_blocks {
                    break;
                }
                continue;
            }

            if !ready_in_db {
                if self.arena[index].submitted_to_consensus {
                    // Keep in frontier_set and retry later once consensus
                    // finishes persisting local_block_info.
                    // See https://github.com/Conflux-Chain/conflux-rust/issues/1426.
                    deferred.push(index);
                    if deferred.len() >= MAX_DEFERRED_PER_CALL {
                        break;
                    }
                    continue;
                }
                self.old_era_blocks_frontier_set.remove(&index);
                continue;
            }

            let referees: Vec<usize> =
                self.arena[index].referees.iter().map(|x| *x).collect();
            for referee in referees {
                self.arena[referee].referrers.retain(|&x| x != index);
            }
            let referee_hashes: Vec<H256> = self.arena[index]
                .block_header
                .referee_hashes()
                .iter()
                .map(|x| *x)
                .collect();
            for referee_hash in referee_hashes {
                let mut remove_referee_hash: bool = false;
                if let Some(referrers) =
                    self.referrers_by_hash.get_mut(&referee_hash)
                {
                    referrers.retain(|&x| x != index);
                    remove_referee_hash = referrers.len() == 0;
                }
                // clean empty key
                if remove_referee_hash {
                    self.referrers_by_hash.remove(&referee_hash);
                }
            }

            let children: Vec<usize> =
                self.arena[index].children.iter().map(|x| *x).collect();
            for child in children {
                self.arena[child].parent = NULL;
                if self.arena[child].graph_status != BLOCK_INVALID {
                    self.arena[child].parent_reclaimed = true;
                }
                // We will check readiness in DB before garbage
                // collecting the blocks in `old_era_blocks_frontier`,
                // so only enqueue children already submitted, invalid, or
                // equal to `era_genesis`.
                if (self.arena[child].submitted_to_consensus
                    || self.arena[child].graph_status == BLOCK_INVALID
                    || child == era_genesis)
                    && self.old_era_blocks_frontier_set.insert(child)
                {
                    self.old_era_blocks_frontier.push_back(child);
                }
            }

            let referrers: Vec<usize> =
                self.arena[index].referrers.iter().map(|x| *x).collect();
            for referrer in referrers {
                self.arena[referrer].referees.retain(|&x| x != index);
            }

            self.unlink_from_children_by_hash(index);

            self.not_ready_blocks_frontier.remove(&index);
            self.pos_not_ready_blocks_frontier.remove(&index);
            if self.unready_nodes.remove(&index) {
                self.gc_delta.note_removed();
            }
            self.old_era_blocks_frontier_set.remove(&index);
            self.block_to_fill_set.remove(&hash);
            self.arena.remove(index);
            self.hash_to_arena_indices.remove(&hash);
            // only remove block header in memory cache
            self.data_man
                .remove_block_header(&hash, false /* remove_db */);

            num_cleared += 1;
            if num_cleared >= max_num_of_cleared_blocks {
                break;
            }
        }

        for index in deferred {
            if self.old_era_blocks_frontier_set.contains(&index) {
                self.old_era_blocks_frontier.push_back(index);
            }
        }

        if era_genesis_in_frontier {
            self.old_era_blocks_frontier.push_front(era_genesis);
        }

        num_cleared
    }

    pub fn insert_invalid(&mut self, header: Arc<BlockHeader>) -> usize {
        let hash = header.hash();
        let me = self.arena.insert(SynchronizationGraphNode {
            graph_status: BLOCK_INVALID,
            block_ready: false,
            parent_reclaimed: false,
            submitted_to_consensus: false,
            parent: NULL,
            children: Vec::new(),
            referees: Vec::new(),
            pending_referee_count: 0,
            referrers: Vec::new(),
            block_header: header,
            last_update_timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        });
        self.hash_to_arena_indices.insert(hash, me);

        if let Some(children) = self.children_by_hash.remove(&hash) {
            for child in &children {
                self.arena[*child].parent = me;
            }
            self.arena[me].children = children;
        }
        if let Some(referrers) = self.referrers_by_hash.remove(&hash) {
            for referrer in &referrers {
                let ref mut node_referrer = self.arena[*referrer];
                node_referrer.referees.push(me);
                debug_assert!(node_referrer.pending_referee_count > 0);
                if node_referrer.pending_referee_count > 0 {
                    node_referrer.pending_referee_count =
                        node_referrer.pending_referee_count - 1;
                }
            }
            self.arena[me].referrers = referrers;
        }

        me
    }

    /// Return the index of the inserted block.
    pub fn insert(&mut self, header: Arc<BlockHeader>) -> usize {
        let hash = header.hash();
        let is_genesis =
            hash == self.data_man.get_cur_consensus_era_genesis_hash();

        let me = self.arena.insert(SynchronizationGraphNode {
            graph_status: if is_genesis {
                BLOCK_GRAPH_READY
            } else {
                BLOCK_HEADER_ONLY
            },
            block_ready: is_genesis,
            parent_reclaimed: false,
            submitted_to_consensus: is_genesis,
            parent: NULL,
            children: Vec::new(),
            referees: Vec::new(),
            pending_referee_count: 0,
            referrers: Vec::new(),
            block_header: header.clone(),
            last_update_timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        });
        self.hash_to_arena_indices.insert(hash, me);
        if !is_genesis {
            self.unready_nodes.insert(me);
            self.gc_delta.note_added(&header, false);
        }

        if !is_genesis {
            let parent_hash = header.parent_hash().clone();
            if let Some(parent) =
                self.hash_to_arena_indices.get(&parent_hash).cloned()
            {
                self.arena[me].parent = parent;
                self.arena[parent].children.push(me);
            } else {
                self.children_by_hash
                    .entry(parent_hash)
                    .or_insert(Vec::new())
                    .push(me);
            }
        }
        for referee_hash in header.referee_hashes() {
            if let Some(referee) =
                self.hash_to_arena_indices.get(referee_hash).cloned()
            {
                self.arena[me].referees.push(referee);
                self.arena[referee].referrers.push(me);
            } else {
                self.arena[me].pending_referee_count =
                    self.arena[me].pending_referee_count + 1;
                self.referrers_by_hash
                    .entry(*referee_hash)
                    .or_insert(Vec::new())
                    .push(me);
            }
        }

        if let Some(children) = self.children_by_hash.remove(&hash) {
            for child in &children {
                self.arena[*child].parent = me;
            }
            self.arena[me].children = children;
        }
        if let Some(referrers) = self.referrers_by_hash.remove(&hash) {
            for referrer in &referrers {
                let ref mut node_referrer = self.arena[*referrer];
                node_referrer.referees.push(me);
                debug_assert!(node_referrer.pending_referee_count > 0);
                if node_referrer.pending_referee_count > 0 {
                    node_referrer.pending_referee_count =
                        node_referrer.pending_referee_count - 1;
                }
            }
            self.arena[me].referrers = referrers;
        }

        me
    }

    // TODO local_block_info is also loaded for invalid check, so maybe we can
    // refactor code to avoid loading it twice.
    fn is_graph_ready_in_db(
        &self, parent_or_referee_hash: &H256, genesis_seq_num: u64,
    ) -> bool {
        if let Some(info) = self
            .data_man
            .local_block_info_by_hash(parent_or_referee_hash)
        {
            if info.get_status() == BlockStatus::Invalid {
                false
            } else {
                info.get_seq_num() < genesis_seq_num
                    || info.get_instance_id() == self.data_man.get_instance_id()
            }
        } else {
            false
        }
    }

    fn new_to_be_graph_ready(
        &mut self, index: usize, minimal_status: u8,
    ) -> bool {
        let ref node_me = self.arena[index];
        // If a block has become graph-ready before and reclaimed,
        // it will be marked as `already_processed`
        // in `insert_block_header`, so we do not need to handle this case here.
        // And thus we also won't propagate graph-ready to already processed
        // blocks.
        if node_me.graph_status >= minimal_status {
            return false;
        }

        let genesis_hash = self.data_man.get_cur_consensus_era_genesis_hash();
        let genesis_seq_num = self
            .data_man
            .local_block_info_by_hash(&genesis_hash)
            .expect("local_block_info for genesis must exist")
            .get_seq_num();
        let parent = self.arena[index].parent;
        let parent_graph_ready = if parent == NULL {
            self.arena[index].parent_reclaimed
                || self.is_graph_ready_in_db(
                    self.arena[index].block_header.parent_hash(),
                    genesis_seq_num,
                )
        } else {
            self.arena[parent].graph_status >= minimal_status
        };

        if !parent_graph_ready {
            return false;
        } else if parent == NULL {
            self.arena[index].parent_reclaimed = true;
        }

        // check whether referees are `BLOCK_HEADER_GRAPH_READY`
        // 1. referees which are in
        // memory and status is BLOCK_HEADER_GRAPH_READY.
        // 2. referees
        // which are not in memory and not invalid in disk
        // (assume these blocks are BLOCK_GRAPH_READY)
        let mut referee_hash_in_mem = HashSet::new();
        for referee in self.arena[index].referees.iter() {
            if self.arena[*referee].graph_status < minimal_status {
                return false;
            } else {
                referee_hash_in_mem
                    .insert(self.arena[*referee].block_header.hash());
            }
        }

        for referee_hash in self.arena[index].block_header.referee_hashes() {
            if !referee_hash_in_mem.contains(referee_hash) {
                if !self.is_graph_ready_in_db(referee_hash, genesis_seq_num) {
                    return false;
                }
            }
        }

        if !self.is_pos_reference_graph_ready(
            index,
            genesis_seq_num,
            minimal_status,
        ) {
            debug!(
                "Block {:?} not ready for its pos_reference: {:?}",
                self.arena[index].block_header.hash(),
                self.pos_verifier.get_pivot_decision(
                    self.arena[index]
                        .block_header
                        .pos_reference()
                        .as_ref()
                        .unwrap()
                )
            );
            // All its future will remain not ready.
            self.pos_not_ready_blocks_frontier.insert(index);
            return false;
        }

        // parent and referees are all header graph ready.
        true
    }

    fn new_to_be_header_graph_ready(&mut self, index: usize) -> bool {
        self.new_to_be_graph_ready(index, BLOCK_HEADER_GRAPH_READY)
    }

    fn new_to_be_block_graph_ready(&mut self, index: usize) -> bool {
        self.new_to_be_graph_ready(index, BLOCK_GRAPH_READY)
            && self.arena[index].block_ready
    }

    fn is_pos_reference_graph_ready(
        &self, index: usize, genesis_seq_num: u64, minimal_status: u8,
    ) -> bool {
        // Check if the pos reference is committed.
        match self.arena[index].block_header.pos_reference() {
            // TODO(lpl): Should we check if the pos reference will never be
            // committed?
            Some(pos_reference) => {
                match self.pos_verifier.get_pivot_decision(pos_reference) {
                    // The pos reference has not been committed.
                    None => false,
                    Some(pivot_decision) => {
                        // Check if this pivot_decision is graph_ready.
                        match self.hash_to_arena_indices.get(&pivot_decision) {
                            None => self.is_graph_ready_in_db(
                                &pivot_decision,
                                genesis_seq_num,
                            ),
                            Some(index) => {
                                self.arena[*index].graph_status
                                    >= minimal_status
                            }
                        }
                    }
                }
            }
            None => true,
        }
    }

    // Get parent (height, timestamp, gas_limit, difficulty,
    // parent_and_referee_pos_references) This function assumes that the
    // parent and referee information MUST exist in memory or in disk.
    fn get_parent_and_referee_info(
        &self, index: usize,
    ) -> (u64, u64, U256, U256, Vec<Option<PosBlockId>>) {
        let parent_height;
        let parent_timestamp;
        let parent_gas_limit;
        let parent_difficulty;
        // Since eventually all blocks should have pos_references, we do not
        // try to avoid loading them here before PoS is enabled.
        let mut pos_references = Vec::new();
        let parent = self.arena[index].parent;

        // Get info for parent.
        if parent != NULL {
            parent_height = self.arena[parent].block_header.height();
            parent_timestamp = self.arena[parent].block_header.timestamp();
            parent_gas_limit = *self.arena[parent].block_header.gas_limit();
            parent_difficulty = *self.arena[parent].block_header.difficulty();
            pos_references
                .push(self.arena[parent].block_header.pos_reference().clone())
        } else {
            let parent_hash = self.arena[index].block_header.parent_hash();
            let parent_header = self
                .data_man
                .block_header_by_hash(parent_hash)
                .unwrap()
                .clone();
            parent_height = parent_header.height();
            parent_timestamp = parent_header.timestamp();
            parent_gas_limit = *parent_header.gas_limit();
            parent_difficulty = *parent_header.difficulty();
            pos_references.push(parent_header.pos_reference().clone());
        }

        // Get pos references for referees.
        let mut referee_hash_in_mem = HashSet::new();
        for referee in self.arena[index].referees.iter() {
            pos_references.push(
                self.arena[*referee].block_header.pos_reference().clone(),
            );
            referee_hash_in_mem
                .insert(self.arena[*referee].block_header.hash());
        }

        for referee_hash in self.arena[index].block_header.referee_hashes() {
            if !referee_hash_in_mem.contains(referee_hash) {
                let referee_header = self
                    .data_man
                    .block_header_by_hash(referee_hash)
                    .unwrap()
                    .clone();
                pos_references.push(referee_header.pos_reference().clone());
            }
        }

        (
            parent_height,
            parent_timestamp,
            parent_gas_limit,
            parent_difficulty,
            pos_references,
        )
    }

    /// Return Ok(false) while dependencies are pending. Only a definitive
    /// validation error should cause the block to be marked invalid.
    fn verify_header_graph_ready_block(
        &mut self, index: usize, verify_context: bool,
    ) -> Result<bool, Error> {
        if !self.new_to_be_header_graph_ready(index) {
            return Ok(false);
        }
        let epoch = self.arena[index].block_header.height();
        let (
            parent_height,
            parent_timestamp,
            parent_gas_limit,
            parent_difficulty,
            predecessor_pos_references,
        ) = self.get_parent_and_referee_info(index);

        // Even local headers must use the height implied by their parent.
        if parent_height.checked_add(1) != Some(epoch) {
            bail!(BlockError::InvalidHeight(Mismatch {
                expected: parent_height.saturating_add(1),
                found: epoch,
            }));
        }
        if !verify_context {
            return Ok(true);
        }

        // Wall-clock drift is checked at receipt.
        // Conflux requires that the timestamp of each
        // block must be later than or equal to its parent's timestamp.
        // This is achieved through adjusting the timestamp of a newly
        // generated block to the one later than its parent's timestamp.
        // This is also enough for difficulty adjustment computation where
        // the timespan in the adjustment period is only computed based on
        // timestamps of pivot chain blocks.
        let my_timestamp = self.arena[index].block_header.timestamp();
        if let Err(error) =
            verify_parent_timestamp(parent_timestamp, my_timestamp)
        {
            warn!("Invalid timestamp: parent {:?} timestamp {}, me {:?} timestamp {}",
                  self.arena[index].block_header.parent_hash(),
                  parent_timestamp,
                  self.arena[index].block_header.hash(),
                  my_timestamp);
            return Err(error.into());
        }

        let parent_gas_limit = parent_gas_limit
            * if epoch == self.machine.params().transition_heights.cip1559 {
                ELASTICITY_MULTIPLIER
            } else {
                1
            };

        // Verify the gas limit is respected
        let self_gas_limit = *self.arena[index].block_header.gas_limit();
        let gas_limit_divisor = self.machine.params().gas_limit_bound_divisor;
        let min_gas_limit = self.machine.params().min_gas_limit;
        let gas_upper =
            parent_gas_limit + parent_gas_limit / gas_limit_divisor - 1;
        let gas_lower = max(
            parent_gas_limit - parent_gas_limit / gas_limit_divisor + 1,
            min_gas_limit,
        );

        if self_gas_limit < gas_lower || self_gas_limit > gas_upper {
            return Err(From::from(BlockError::InvalidGasLimit(OutOfBounds {
                min: Some(gas_lower),
                max: Some(gas_upper),
                found: self_gas_limit,
            })));
        }

        if !self.config.is_consortium {
            // Verify difficulty being correctly set
            let mut difficulty_invalid = false;
            let my_diff = *self.arena[index].block_header.difficulty();
            let mut min_diff = my_diff;
            let mut max_diff = my_diff;
            let initial_difficulty: U256 =
                self.pow_config.initial_difficulty.into();

            if parent_height
                < self
                    .pow_config
                    .difficulty_adjustment_epoch_period(parent_height)
            {
                if my_diff != initial_difficulty {
                    difficulty_invalid = true;
                    min_diff = initial_difficulty;
                    max_diff = initial_difficulty;
                }
            } else {
                let last_period_upper = (parent_height
                    / self
                        .pow_config
                        .difficulty_adjustment_epoch_period(parent_height))
                    * self
                        .pow_config
                        .difficulty_adjustment_epoch_period(parent_height);
                if last_period_upper != parent_height {
                    // parent_epoch should not trigger difficulty adjustment
                    if my_diff != parent_difficulty {
                        difficulty_invalid = true;
                        min_diff = parent_difficulty;
                        max_diff = parent_difficulty;
                    }
                } else {
                    let (lower, upper) =
                        self.pow_config.get_adjustment_bound(parent_difficulty);
                    min_diff = lower;
                    max_diff = upper;
                    if my_diff < min_diff || my_diff > max_diff {
                        difficulty_invalid = true;
                    }
                }
            }

            if difficulty_invalid {
                return Err(From::from(BlockError::InvalidDifficulty(
                    OutOfBounds {
                        min: Some(min_diff),
                        max: Some(max_diff),
                        found: my_diff,
                    },
                )));
            }
        }

        if let Some(pos_reference) =
            self.arena[index].block_header.pos_reference()
        {
            let mut pred_pos_ref_list = Vec::new();
            for maybe_pos_ref in predecessor_pos_references {
                if let Some(pos_ref) = maybe_pos_ref {
                    pred_pos_ref_list.push(pos_ref);
                }
            }
            match self.pos_verifier.try_verify_against_predecessors(
                pos_reference,
                &pred_pos_ref_list,
            ) {
                None => {
                    self.pos_not_ready_blocks_frontier.insert(index);
                    return Ok(false);
                }
                Some(false) => bail!(BlockError::InvalidPosReference),
                Some(true) => {}
            }
        }

        Ok(true)
    }

    fn verify_graph_ready_block(
        &self, index: usize, verification_config: &VerificationConfig,
    ) -> Result<(), Error> {
        let block_header = &self.arena[index].block_header;
        // TODO: Take the parent from the arena like
        // `get_parent_and_referee_info` does.
        let parent = self
            .data_man
            .block_header_by_hash(block_header.parent_hash())
            .expect("headers will not be deleted");
        let block = self
            .data_man
            .block_by_hash(&block_header.hash(), true)
            .expect("received");
        verification_config.verify_sync_graph_ready_block(&block, &parent)
    }

    fn process_invalid_blocks(&mut self, invalid_set: &HashSet<usize>) {
        for index in invalid_set {
            let hash = self.arena[*index].block_header.hash();
            // Mark this block as invalid, so we don't need to request/verify it
            // again
            self.data_man.invalidate_block(hash);
        }
        self.remove_blocks(&invalid_set);
    }

    fn remove_blocks(&mut self, to_remove_set: &HashSet<usize>) {
        for index in to_remove_set {
            let hash = self.arena[*index].block_header.hash();
            self.not_ready_blocks_frontier.remove(index);
            self.pos_not_ready_blocks_frontier.remove(index);
            self.old_era_blocks_frontier_set.remove(index);
            // This include invalid blocks and blocks not received after a long
            // time.
            self.block_to_fill_set.remove(&hash);

            let parent = self.arena[*index].parent;
            if parent != NULL {
                self.arena[parent].children.retain(|&x| x != *index);
            }
            let parent_hash = *self.arena[*index].block_header.parent_hash();
            let mut remove_parent_hash: bool = false;
            if let Some(children) = self.children_by_hash.get_mut(&parent_hash)
            {
                children.retain(|&x| x != *index);
                remove_parent_hash = children.len() == 0;
            }
            // clean empty hash key
            if remove_parent_hash {
                self.children_by_hash.remove(&parent_hash);
            }

            let referees: Vec<usize> =
                self.arena[*index].referees.iter().map(|x| *x).collect();
            for referee in referees {
                self.arena[referee].referrers.retain(|&x| x != *index);
            }
            let referee_hashes: Vec<H256> = self.arena[*index]
                .block_header
                .referee_hashes()
                .iter()
                .map(|x| *x)
                .collect();
            for referee_hash in referee_hashes {
                let mut remove_referee_hash: bool = false;
                if let Some(referrers) =
                    self.referrers_by_hash.get_mut(&referee_hash)
                {
                    referrers.retain(|&x| x != *index);
                    remove_referee_hash = referrers.len() == 0;
                }
                // clean empty hash key
                if remove_referee_hash {
                    self.referrers_by_hash.remove(&referee_hash);
                }
            }

            let children: Vec<usize> =
                self.arena[*index].children.iter().map(|x| *x).collect();
            for child in children {
                debug_assert!(to_remove_set.contains(&child));
                self.arena[child].parent = NULL;
            }

            let referrers: Vec<usize> =
                self.arena[*index].referrers.iter().map(|x| *x).collect();
            for referrer in referrers {
                debug_assert!(to_remove_set.contains(&referrer));
                self.arena[referrer].referees.retain(|&x| x != *index);
            }

            if self.unready_nodes.remove(index) {
                self.gc_delta.note_removed();
            }
            self.arena.remove(*index);
            self.hash_to_arena_indices.remove(&hash);
            // remove header/block in memory cache and header/block in db
            self.data_man
                .remove_useless_block(&hash, true /* remove_db */);
        }
    }

    fn set_and_propagate_invalid(
        &mut self, queue: &mut VecDeque<usize>,
        invalid_set: &mut HashSet<usize>, index: usize,
    ) {
        let children =
            mem::replace(&mut self.arena[index].children, Vec::new());
        for child in &children {
            if !invalid_set.contains(&child) {
                self.set_graph_status(*child, BLOCK_INVALID);
                queue.push_back(*child);
                invalid_set.insert(*child);
            }
        }
        self.arena[index].children = children;
        let referrers =
            mem::replace(&mut self.arena[index].referrers, Vec::new());
        for referrer in &referrers {
            if !invalid_set.contains(&referrer) {
                self.set_graph_status(*referrer, BLOCK_INVALID);
                queue.push_back(*referrer);
                invalid_set.insert(*referrer);
            }
        }
        self.arena[index].referrers = referrers;
    }
}

/// Manages the lifecycle of the consensus worker thread.
/// On drop, unsubscribes from the channel (closing the sender) so the worker's
/// `recv_blocking()` returns `None` and the loop exits naturally, then joins.
struct ConsensusWorkerHandle {
    thread: Mutex<Option<thread::JoinHandle<()>>>,
    /// Channel + subscription ID for unsubscribe-based shutdown.
    new_block_hashes: Arc<Channel<H256>>,
    worker_subscription_id: u64,
}

impl ConsensusWorkerHandle {
    fn stop(&self) {
        self.new_block_hashes
            .unsubscribe(self.worker_subscription_id);
        if let Some(handle) = self.thread.lock().take() {
            handle.join().expect("Consensus Worker should not panic");
        }
    }
}

impl Drop for ConsensusWorkerHandle {
    fn drop(&mut self) { self.stop(); }
}

pub struct SynchronizationGraph {
    pub inner: Arc<RwLock<SynchronizationGraphInner>>,
    pub consensus: SharedConsensusGraph,
    pub data_man: Arc<BlockDataManager>,
    pub pow: Arc<PowComputer>,
    pub pos_verifier: Arc<PosVerifier>,
    pub verification_config: VerificationConfig,
    pub sync_config: SyncGraphConfig,
    pub statistics: SharedStatistics,
    /// This is the boolean state shared with the underlying consensus worker
    /// to indicate whether the worker is now finished all pending blocks.
    /// Since the critical section is very short, a `Mutex` is enough.
    consensus_unprocessed_count: Arc<AtomicUsize>,

    /// Channel used to send block hashes to `ConsensusGraph` and PubSub.
    /// Each element is <block_hash, ignore_body>
    new_block_hashes: Arc<Channel<H256>>,

    /// Headers waiting to enter the acceptable time drift window.
    pub future_blocks: FutureBlockContainer,

    machine: Arc<Machine>,

    /// Handle to the consensus worker thread; joined on drop.
    #[allow(unused)]
    consensus_worker_handle: ConsensusWorkerHandle,
}

impl MallocSizeOf for SynchronizationGraph {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        let inner_size = self.inner.read().size_of(ops);
        let mut malloc_size = inner_size + self.data_man.size_of(ops);

        // TODO: Add statistics for consortium.
        if !self.is_consortium() {
            let consensus_graph = &*self.consensus;
            malloc_size += consensus_graph.size_of(ops);
        }
        // Does not count size_of machine.

        malloc_size
    }
}

pub type SharedSynchronizationGraph = Arc<SynchronizationGraph>;

#[derive(Clone, Debug)]
pub(crate) struct GcHeaderDeps {
    pub(crate) self_hash: Option<H256>,
    pub(crate) parent_hash: H256,
    pub(crate) referee_hashes: Vec<H256>,
    pub(crate) pos_reference: Option<PosBlockId>,
}

impl GcHeaderDeps {
    pub(crate) fn from_header(header: &BlockHeader, include_self: bool) -> Self {
        Self {
            self_hash: if include_self {
                Some(header.hash())
            } else {
                None
            },
            parent_hash: *header.parent_hash(),
            referee_hashes: header.referee_hashes().to_vec(),
            pos_reference: header.pos_reference().clone(),
        }
    }
}

const MAX_GC_DELTA_LOG: usize = 4096;
const MIN_IN_PROGRESS_SCAN_REMOVALS: u64 = 64;
const MAX_IN_PROGRESS_SCAN_REMOVALS: u64 = 1024;

#[derive(Default)]
pub(crate) struct GcDeltaTracker {
    add_seq: u64,
    remove_seq: u64,
    dropped_through: u64,
    added: VecDeque<(u64, GcHeaderDeps)>,
}

impl GcDeltaTracker {
    pub(crate) fn note_added(
        &mut self, header: &BlockHeader, include_self: bool,
    ) {
        self.add_seq = self.add_seq.saturating_add(1);
        if self.added.len() >= MAX_GC_DELTA_LOG {
            if let Some((evicted_seq, _)) = self.added.pop_front() {
                self.dropped_through = evicted_seq;
            }
        }
        self.added.push_back((
            self.add_seq,
            GcHeaderDeps::from_header(header, include_self),
        ));
    }

    pub(crate) fn note_removed(&mut self) {
        self.remove_seq = self.remove_seq.saturating_add(1);
    }

    pub(crate) fn add_seq(&self) -> u64 { self.add_seq }

    pub(crate) fn remove_seq(&self) -> u64 { self.remove_seq }

    pub(crate) fn added_since(
        &self, since_seq: u64,
    ) -> Option<impl Iterator<Item = &GcHeaderDeps>> {
        if since_seq < self.dropped_through || since_seq > self.add_seq {
            return None;
        }
        Some(
            self.added
                .iter()
                .filter(move |(seq, _)| *seq > since_seq)
                .map(|(_, deps)| deps),
        )
    }
}

struct BoundedPosCache<V> {
    map: HashMap<PosBlockId, V>,
    order: VecDeque<PosBlockId>,
    max_entries: usize,
}

impl<V> BoundedPosCache<V> {
    fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    fn get(&self, key: &PosBlockId) -> Option<&V> { self.map.get(key) }

    fn contains_key(&self, key: &PosBlockId) -> bool {
        self.map.contains_key(key)
    }

    fn remove(&mut self, key: &PosBlockId) -> bool {
        self.map.remove(key).is_some()
    }

    fn is_empty(&self) -> bool { self.map.is_empty() }

    fn insert(&mut self, key: PosBlockId, value: V) {
        if self.max_entries == 0 {
            return;
        }
        if self.map.contains_key(&key) {
            self.map.insert(key, value);
            return;
        }
        while self.map.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        if self.order.len() > self.max_entries.saturating_mul(2) {
            let map = &self.map;
            self.order.retain(|k| map.contains_key(k));
        }
        self.order.push_back(key);
        self.map.insert(key, value);
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize { self.map.len() }
}

#[derive(Clone, PartialEq, Eq)]
struct GcSnapshotKey {
    graph_add_seq: u64,
    graph_remove_seq: u64,
    future_add_seq: u64,
    future_remove_seq: u64,
    pos_tip: Option<PosBlockId>,
}

struct InProgressGcScan {
    graph_add_seq: u64,
    start_graph_remove_seq: u64,
    future_add_seq: u64,
    start_future_remove_seq: u64,
    pos_tip: Option<PosBlockId>,
    initial_live_headers: usize,
    pending_pos_refs: VecDeque<PosBlockId>,
    queued_or_resolved_pos_refs: HashSet<PosBlockId>,
    uncommitted_in_scan: HashSet<PosBlockId>,
    protected: HashSet<H256>,
    had_lookup_error: bool,
}

impl InProgressGcScan {
    fn stale_removals(&self, key: &GcSnapshotKey) -> u64 {
        key.graph_remove_seq
            .saturating_sub(self.start_graph_remove_seq)
            .saturating_add(
                key.future_remove_seq
                    .saturating_sub(self.start_future_remove_seq),
            )
    }

    fn max_stale_removals(&self) -> u64 {
        (self.initial_live_headers as u64)
            .clamp(MIN_IN_PROGRESS_SCAN_REMOVALS, MAX_IN_PROGRESS_SCAN_REMOVALS)
    }

    fn fold_parts(
        &mut self, self_hash: Option<H256>, parent_hash: &H256,
        referee_hashes: &[H256], pos_reference: &Option<PosBlockId>,
        committed: &BoundedPosCache<H256>, uncommitted: &BoundedPosCache<()>,
    ) {
        if let Some(h) = self_hash {
            self.protected.insert(h);
        }
        self.protected.insert(*parent_hash);
        for referee in referee_hashes {
            self.protected.insert(*referee);
        }
        if let Some(pos_ref) = *pos_reference {
            if self.queued_or_resolved_pos_refs.insert(pos_ref) {
                if let Some(&pivot) = committed.get(&pos_ref) {
                    self.protected.insert(pivot);
                } else if uncommitted.contains_key(&pos_ref) {
                    self.uncommitted_in_scan.insert(pos_ref);
                } else {
                    self.pending_pos_refs.push_back(pos_ref);
                }
            }
        }
    }

    fn fold_deps(
        &mut self, deps: &GcHeaderDeps, committed: &BoundedPosCache<H256>,
        uncommitted: &BoundedPosCache<()>,
    ) {
        self.fold_parts(
            deps.self_hash,
            &deps.parent_hash,
            &deps.referee_hashes,
            &deps.pos_reference,
            committed,
            uncommitted,
        );
    }

    fn fold_header(
        &mut self, header: &BlockHeader, include_self: bool,
        committed: &BoundedPosCache<H256>, uncommitted: &BoundedPosCache<()>,
    ) {
        let self_hash = if include_self {
            Some(header.hash())
        } else {
            None
        };
        self.fold_parts(
            self_hash,
            header.parent_hash(),
            header.referee_hashes(),
            header.pos_reference(),
            committed,
            uncommitted,
        );
    }
}

struct CachedGcSnapshot {
    key: GcSnapshotKey,
    valid_only_for_tick: Option<u64>,
    uncommitted_refs: HashSet<PosBlockId>,
    protected: HashSet<H256>,
}

#[derive(Debug)]
pub(crate) enum GcPosPendingIo {
    CommittedAfter {
        old_tip: PosBlockId,
        new_tip: PosBlockId,
        limit: usize,
    },
    LookupRefs(Vec<PosBlockId>),
}

pub(crate) struct GcPosPivotCache {
    committed: BoundedPosCache<H256>,
    uncommitted: BoundedPosCache<()>,
    uncommitted_tip: Option<PosBlockId>,
    remaining_lookups: usize,
    tick_id: u64,
    failed_this_tick: bool,
    in_progress: Option<InProgressGcScan>,
    cached_snapshot: Option<CachedGcSnapshot>,
}

impl GcPosPivotCache {
    pub(crate) const DEFAULT_MAX_ENTRIES: usize = 16_384;

    pub(crate) fn new(lookup_budget: usize) -> Self {
        Self::with_max_entries(lookup_budget, Self::DEFAULT_MAX_ENTRIES)
    }

    pub(crate) fn with_max_entries(
        lookup_budget: usize, max_entries: usize,
    ) -> Self {
        Self {
            committed: BoundedPosCache::new(max_entries),
            uncommitted: BoundedPosCache::new(max_entries),
            uncommitted_tip: None,
            remaining_lookups: lookup_budget,
            tick_id: 0,
            failed_this_tick: false,
            in_progress: None,
            cached_snapshot: None,
        }
    }

    pub(crate) fn begin_tick(&mut self, lookup_budget: usize) {
        self.tick_id = self.tick_id.saturating_add(1);
        self.remaining_lookups = lookup_budget;
        self.failed_this_tick = false;
        if let Some(ref snap) = self.cached_snapshot {
            if snap
                .valid_only_for_tick
                .is_some_and(|t| t != self.tick_id)
            {
                self.cached_snapshot = None;
            }
        }
    }

    pub(crate) fn has_failed_this_tick(&self) -> bool { self.failed_this_tick }

    pub(crate) fn mark_failed_this_tick(&mut self) {
        self.failed_this_tick = true;
    }

    fn invalidate_uncommitted_for_tip(&mut self, current_tip: Option<PosBlockId>) {
        self.uncommitted.clear();
        self.uncommitted_tip = current_tip;
        self.cached_snapshot = None;
        if let Some(ref mut scan) = self.in_progress {
            for pos_ref in scan.uncommitted_in_scan.drain() {
                scan.pending_pos_refs.push_back(pos_ref);
            }
            scan.pos_tip = current_tip;
        }
    }

    fn drain_cached_front_in_scan(&mut self) {
        let Some(ref mut scan) = self.in_progress else {
            return;
        };
        while let Some(&pos_ref) = scan.pending_pos_refs.front() {
            if let Some(&pivot) = self.committed.get(&pos_ref) {
                scan.pending_pos_refs.pop_front();
                scan.protected.insert(pivot);
            } else if self.uncommitted.contains_key(&pos_ref) {
                scan.pending_pos_refs.pop_front();
                scan.uncommitted_in_scan.insert(pos_ref);
            } else {
                break;
            }
        }
    }

    pub(crate) fn try_resolve_external_protected_or_plan_io(
        &mut self, graph_delta: &GcDeltaTracker, future_delta: &GcDeltaTracker,
        current_tip: Option<PosBlockId>,
        collect_all: impl FnOnce(&mut dyn FnMut(&BlockHeader, bool)),
    ) -> Result<&HashSet<H256>, Option<GcPosPendingIo>> {
        if self.failed_this_tick {
            return Err(None);
        }
        let key = GcSnapshotKey {
            graph_add_seq: graph_delta.add_seq(),
            graph_remove_seq: graph_delta.remove_seq(),
            future_add_seq: future_delta.add_seq(),
            future_remove_seq: future_delta.remove_seq(),
            pos_tip: current_tip,
        };
        if current_tip != self.uncommitted_tip {
            let has_tracked_uncommitted = !self.uncommitted.is_empty()
                || self
                    .in_progress
                    .as_ref()
                    .is_some_and(|s| !s.uncommitted_in_scan.is_empty())
                || self
                    .cached_snapshot
                    .as_ref()
                    .is_some_and(|s| !s.uncommitted_refs.is_empty());
            if !has_tracked_uncommitted {
                let old_tip = self.uncommitted_tip;
                self.uncommitted_tip = current_tip;
                if let Some(ref mut scan) = self.in_progress {
                    if scan.pos_tip == old_tip {
                        scan.pos_tip = current_tip;
                    }
                }
                if let Some(ref mut snap) = self.cached_snapshot {
                    if snap.key.pos_tip == old_tip {
                        snap.key.pos_tip = current_tip;
                    }
                }
            } else if let (Some(old_tip), Some(new_tip)) =
                (self.uncommitted_tip, current_tip)
            {
                if self.remaining_lookups == 0 {
                    self.failed_this_tick = true;
                    return Err(None);
                }
                return Err(Some(GcPosPendingIo::CommittedAfter {
                    old_tip,
                    new_tip,
                    limit: self.remaining_lookups,
                }));
            } else {
                self.invalidate_uncommitted_for_tip(current_tip);
            }
        }

        if let Some(ref snap) = self.cached_snapshot {
            let tick_ok = snap
                .valid_only_for_tick
                .is_none_or(|t| t == self.tick_id);
            if tick_ok && snap.key == key {
                return Ok(&self.cached_snapshot.as_ref().unwrap().protected);
            }
        }
        self.cached_snapshot = None;

        // Discard a scan that either hit a lookup error with any removal or
        // accumulated too many stale removals under high churn so pending and
        // protected sets stay bounded.
        if self.in_progress.as_ref().is_some_and(|scan| {
            let stale_removals = scan.stale_removals(&key);
            (scan.had_lookup_error && stale_removals > 0)
                || stale_removals >= scan.max_stale_removals()
        }) {
            self.in_progress = None;
        }

        let resumed = if let Some(ref mut scan) = self.in_progress {
            if let (Some(g_iter), Some(f_iter)) = (
                graph_delta.added_since(scan.graph_add_seq),
                future_delta.added_since(scan.future_add_seq),
            ) {
                if current_tip != scan.pos_tip {
                    for pos_ref in scan.uncommitted_in_scan.drain() {
                        scan.pending_pos_refs.push_back(pos_ref);
                    }
                    scan.pos_tip = current_tip;
                }
                for deps in g_iter {
                    scan.fold_deps(deps, &self.committed, &self.uncommitted);
                }
                for deps in f_iter {
                    scan.fold_deps(deps, &self.committed, &self.uncommitted);
                }
                scan.graph_add_seq = key.graph_add_seq;
                scan.future_add_seq = key.future_add_seq;
                true
            } else {
                false
            }
        } else {
            false
        };

        if !resumed {
            let mut scan = InProgressGcScan {
                graph_add_seq: key.graph_add_seq,
                start_graph_remove_seq: key.graph_remove_seq,
                future_add_seq: key.future_add_seq,
                start_future_remove_seq: key.future_remove_seq,
                pos_tip: key.pos_tip,
                initial_live_headers: 0,
                pending_pos_refs: VecDeque::new(),
                queued_or_resolved_pos_refs: HashSet::new(),
                uncommitted_in_scan: HashSet::new(),
                protected: HashSet::new(),
                had_lookup_error: false,
            };
            collect_all(&mut |header, include_self| {
                scan.initial_live_headers =
                    scan.initial_live_headers.saturating_add(1);
                scan.fold_header(
                    header,
                    include_self,
                    &self.committed,
                    &self.uncommitted,
                );
            });
            self.in_progress = Some(scan);
        }

        self.drain_cached_front_in_scan();
        let scan = self.in_progress.as_ref().unwrap();
        if scan.pending_pos_refs.is_empty() {
            let finished = self.in_progress.take().unwrap();
            let had_removals = finished.start_graph_remove_seq
                != key.graph_remove_seq
                || finished.start_future_remove_seq != key.future_remove_seq;
            self.cached_snapshot = Some(CachedGcSnapshot {
                key,
                valid_only_for_tick: if had_removals {
                    Some(self.tick_id)
                } else {
                    None
                },
                uncommitted_refs: finished.uncommitted_in_scan,
                protected: finished.protected,
            });
            return Ok(&self.cached_snapshot.as_ref().unwrap().protected);
        }
        if self.remaining_lookups == 0 {
            self.failed_this_tick = true;
            return Err(None);
        }
        let mut batch = Vec::with_capacity(
            scan.pending_pos_refs.len().min(self.remaining_lookups),
        );
        for &pos_ref in &scan.pending_pos_refs {
            if self.committed.contains_key(&pos_ref)
                || self.uncommitted.contains_key(&pos_ref)
            {
                continue;
            }
            batch.push(pos_ref);
            if batch.len() >= self.remaining_lookups {
                break;
            }
        }
        if batch.is_empty() {
            self.failed_this_tick = true;
            return Err(None);
        }
        Err(Some(GcPosPendingIo::LookupRefs(batch)))
    }

    pub(crate) fn execute_pending_io<F, D>(
        &mut self, io: GcPosPendingIo, mut lookup: F, mut committed_after: D,
    ) where
        F: FnMut(&PosBlockId) -> Result<Option<H256>, ()>,
        D: FnMut(
            &PosBlockId,
            &PosBlockId,
            usize,
        ) -> Result<Option<(Vec<(PosBlockId, H256)>, PosBlockId, bool)>, ()>,
    {
        match io {
            GcPosPendingIo::CommittedAfter {
                old_tip,
                new_tip,
                limit,
            } => {
                match committed_after(&old_tip, &new_tip, limit) {
                    Ok(Some((entries, new_cursor, reached_target))) => {
                        let used = entries.len().min(self.remaining_lookups);
                        self.remaining_lookups -= used;
                        if !reached_target {
                            self.remaining_lookups = 0;
                        }
                        for (pos_id, pivot) in entries {
                            self.uncommitted.remove(&pos_id);
                            self.committed.insert(pos_id, pivot);
                            if let Some(ref mut scan) = self.in_progress {
                                if scan.pos_tip == Some(old_tip)
                                    && scan.uncommitted_in_scan.remove(&pos_id)
                                {
                                    scan.protected.insert(pivot);
                                }
                            }
                            if let Some(ref mut snap) = self.cached_snapshot {
                                if snap.key.pos_tip == Some(old_tip)
                                    && snap.uncommitted_refs.remove(&pos_id)
                                {
                                    snap.protected.insert(pivot);
                                }
                            }
                        }
                        self.uncommitted_tip = Some(new_cursor);
                        if let Some(ref mut scan) = self.in_progress {
                            if scan.pos_tip == Some(old_tip) {
                                scan.pos_tip = Some(new_cursor);
                            }
                        }
                        if let Some(ref mut snap) = self.cached_snapshot {
                            if snap.key.pos_tip == Some(old_tip) {
                                snap.key.pos_tip = Some(new_cursor);
                            }
                        }
                        if !reached_target {
                            self.failed_this_tick = true;
                        }
                    }
                    Ok(None) => {
                        self.invalidate_uncommitted_for_tip(Some(new_tip));
                    }
                    Err(()) => {
                        if let Some(ref mut scan) = self.in_progress {
                            scan.had_lookup_error = true;
                        }
                        self.failed_this_tick = true;
                    }
                }
            }
            GcPosPendingIo::LookupRefs(batch) => {
                for pos_ref in batch {
                    self.drain_cached_front_in_scan();
                    if self.committed.contains_key(&pos_ref)
                        || self.uncommitted.contains_key(&pos_ref)
                    {
                        continue;
                    }
                    if self.remaining_lookups == 0 {
                        self.failed_this_tick = true;
                        break;
                    }
                    self.remaining_lookups -= 1;
                    match lookup(&pos_ref) {
                        Ok(Some(pivot)) => {
                            self.committed.insert(pos_ref, pivot);
                            if let Some(ref mut scan) = self.in_progress {
                                if scan.pending_pos_refs.front()
                                    == Some(&pos_ref)
                                {
                                    scan.pending_pos_refs.pop_front();
                                    scan.protected.insert(pivot);
                                }
                            }
                        }
                        Ok(None) => {
                            self.uncommitted.insert(pos_ref, ());
                            if let Some(ref mut scan) = self.in_progress {
                                if scan.pending_pos_refs.front()
                                    == Some(&pos_ref)
                                {
                                    scan.pending_pos_refs.pop_front();
                                    scan.uncommitted_in_scan.insert(pos_ref);
                                }
                            }
                        }
                        Err(()) => {
                            if let Some(ref mut scan) = self.in_progress {
                                scan.had_lookup_error = true;
                            }
                            self.failed_this_tick = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn resolve_external_protected_with<F, D>(
        &mut self, graph_delta: &GcDeltaTracker, future_delta: &GcDeltaTracker,
        current_tip: Option<PosBlockId>,
        collect_all: impl FnOnce(&mut dyn FnMut(&BlockHeader, bool)),
        mut lookup: F, mut committed_after: D,
    ) -> Result<&HashSet<H256>, ()>
    where
        F: FnMut(&PosBlockId) -> Result<Option<H256>, ()>,
        D: FnMut(
            &PosBlockId,
            &PosBlockId,
            usize,
        ) -> Result<Option<(Vec<(PosBlockId, H256)>, PosBlockId, bool)>, ()>,
    {
        let mut collect_all = Some(collect_all);
        loop {
            let io_plan = match self.try_resolve_external_protected_or_plan_io(
                graph_delta,
                future_delta,
                current_tip,
                |emit| {
                    if let Some(f) = collect_all.take() {
                        f(emit);
                    }
                },
            ) {
                Ok(_) => {
                    return Ok(
                        &self.cached_snapshot.as_ref().unwrap().protected
                    );
                }
                Err(None) => return Err(()),
                Err(Some(plan)) => plan,
            };
            self.execute_pending_io(
                io_plan,
                &mut lookup,
                &mut committed_after,
            );
            if self.failed_this_tick {
                return Err(());
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn committed_len(&self) -> usize { self.committed.len() }

    #[cfg(test)]
    pub(crate) fn uncommitted_len(&self) -> usize { self.uncommitted.len() }

    #[cfg(test)]
    pub(crate) fn in_progress_stats(&self) -> Option<(usize, usize, usize)> {
        self.in_progress.as_ref().map(|scan| {
            (
                scan.pending_pos_refs.len(),
                scan.queued_or_resolved_pos_refs.len(),
                scan.protected.len(),
            )
        })
    }
}

impl SynchronizationGraph {
    pub fn new(
        consensus: SharedConsensusGraph, data_man: Arc<BlockDataManager>,
        statistics: SharedStatistics, verification_config: VerificationConfig,
        pow_config: ProofOfWorkConfig, pow: Arc<PowComputer>,
        sync_config: SyncGraphConfig, notifications: Arc<Notifications>,
        machine: Arc<Machine>, pos_verifier: Arc<PosVerifier>,
    ) -> Self {
        let genesis_hash = data_man.get_cur_consensus_era_genesis_hash();
        let genesis_block_header = data_man
            .block_header_by_hash(&genesis_hash)
            .expect("genesis block header should exist here");

        // It should not be initialized to `true` now, otherwise consensus
        // worker will be blocked on waiting the first block forever.
        let consensus_unprocessed_count = Arc::new(AtomicUsize::new(0));
        let mut consensus_receiver = notifications.new_block_hashes.subscribe();
        let inner = Arc::new(RwLock::new(
            SynchronizationGraphInner::with_genesis_block(
                genesis_block_header.clone(),
                pow_config,
                pow.clone(),
                sync_config,
                data_man.clone(),
                machine.clone(),
                pos_verifier.clone(),
            ),
        ));
        let worker_subscription_id = consensus_receiver.id;

        // Clone Arcs before moving them into the worker thread closure.
        let worker_data_man = data_man.clone();
        let worker_consensus = consensus.clone();
        let worker_unprocessed_count = consensus_unprocessed_count.clone();
        let worker_pos_verifier = pos_verifier.clone();

        // It receives `BLOCK_GRAPH_READY` blocks in order and handles them in
        // `ConsensusGraph`
        let handle = thread::Builder::new()
            .name("Consensus Worker".into())
            // TODO: extract it in a seperated file
            .spawn(move || {
                // The Consensus Worker will prioritize blocks based on its parent epoch number while respecting the topological order. This has the following two benefits:
                //
                // 1. It will almost make sure that the self mined block being processed first
                //
                // 2. In case of a DoS attack that a malicious player releases a large chunk of old blocks. This strategy will make the consensus to process the meaningful blocks first.
                let mut priority_queue: BinaryHeap<(u64, H256)> = BinaryHeap::new();
                let mut reverse_map : HashMap<H256, Vec<H256>> = HashMap::new();
                let mut counter_map = HashMap::new();
                let mut pos_started = false;

                'outer: loop {
                    // Only block when we have processed all received blocks.
                    let mut blocking = priority_queue.is_empty();
                    'inner: loop {
                        // Use blocking `recv_blocking` for the first element, and then
                        // drain the receiver with non-blocking `try_recv`.
                        let maybe_item = if blocking {
                            blocking = false;
                            match consensus_receiver.recv_blocking() {
                                Some(item) => Ok(item),
                                None => break 'outer, // channel closed (unsubscribed)
                            }
                        } else {
                            consensus_receiver.try_recv()
                        };

                        match maybe_item {
                            // FIXME: We need to investigate why duplicate hash may send to the consensus worker
                            Ok(hash) => if !reverse_map.contains_key(&hash) {
                                debug!("Worker thread receive: block = {}", hash);
                                let header = worker_data_man.block_header_by_hash(&hash).expect("Header must exist before sending to the consensus worker!");

                                // start pos with an era advance.
                                if !pos_started && worker_pos_verifier.is_enabled_at_height(header.height() + worker_consensus.config().inner_conf.era_epoch_count) {
                                    if let Err(e) = worker_pos_verifier.initialize(worker_consensus.clone()) {
                                        info!("PoS cannot be started at the expected height: e={}", e);
                                    } else {
                                        pos_started = true;
                                    }
                                }

                                let mut cnt: usize = 0;
                                let parent_hash = header.parent_hash();
                                if let Some(v) = reverse_map.get_mut(parent_hash) {
                                    v.push(hash.clone());
                                    cnt += 1;
                                }
                                for referee in header.referee_hashes() {
                                    if let Some(v) = reverse_map.get_mut(referee) {
                                        v.push(hash.clone());
                                        cnt += 1;
                                    }
                                }
                                if let Some(pivot_decision) = header.pos_reference().as_ref().and_then(|pos_reference| worker_pos_verifier.get_pivot_decision(pos_reference)) {
                                    if let Some(v) = reverse_map.get_mut(&pivot_decision) {
                                        v.push(hash.clone());
                                        cnt += 1;
                                    }
                                }
                                reverse_map.insert(hash.clone(), Vec::new());
                                if cnt == 0 {
                                    let epoch_number = worker_consensus.get_block_epoch_number(parent_hash).unwrap_or(0);
                                    priority_queue.push((epoch_number, hash));
                                } else {
                                    counter_map.insert(hash, cnt);
                                }
                            } else {
                                warn!("Duplicate block = {} sent to the consensus worker", hash);
                            },
                            Err(TryRecvError::Empty) => break 'inner,
                            Err(TryRecvError::Disconnected) => break 'outer,
                        }
                    }
                    if let Some((_, hash)) = priority_queue.pop() {
                        CONSENSUS_WORKER_QUEUE.dequeue(1);
                        let successors = reverse_map.remove(&hash).unwrap();
                        for succ in successors {
                            let cnt_tuple = counter_map.get_mut(&succ).unwrap();
                            *cnt_tuple -= 1;
                            if *cnt_tuple == 0 {
                                counter_map.remove(&succ);
                                let header_succ = worker_data_man.block_header_by_hash(&succ).expect("Header must exist before sending to the consensus worker!");
                                let parent_succ = header_succ.parent_hash();
                                let epoch_number = worker_consensus.get_block_epoch_number(parent_succ).unwrap_or(0);
                                priority_queue.push((epoch_number, succ));
                            }
                        }
                        worker_consensus.on_new_block(
                            &hash,
                        );
                        worker_unprocessed_count.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            })
            .expect("Cannot fail");

        let consensus_worker_handle = ConsensusWorkerHandle {
            thread: Mutex::new(Some(handle)),
            new_block_hashes: notifications.new_block_hashes.clone(),
            worker_subscription_id,
        };

        let referee_bound = verification_config.referee_bound;
        let sync_graph = SynchronizationGraph {
            inner: inner.clone(),
            future_blocks: FutureBlockContainer::with_referee_bound(
                sync_config.future_block_buffer_capacity,
                referee_bound,
            ),
            data_man: data_man.clone(),
            pow: pow.clone(),
            pos_verifier,
            verification_config,
            sync_config,
            consensus: consensus.clone(),
            statistics: statistics.clone(),
            consensus_unprocessed_count: consensus_unprocessed_count.clone(),
            new_block_hashes: notifications.new_block_hashes.clone(),
            machine,
            consensus_worker_handle,
        };
        sync_graph
    }

    pub fn is_consortium(&self) -> bool { self.sync_config.is_consortium }

    pub fn machine(&self) -> Arc<Machine> { self.machine.clone() }

    pub fn get_genesis_hash_and_height_in_current_era(&self) -> (H256, u64) {
        self.inner
            .read()
            .get_genesis_hash_and_height_in_current_era()
    }

    /// Compute the expected difficulty for a block given its
    /// parent hash
    pub fn expected_difficulty(&self, parent_hash: &H256) -> U256 {
        self.consensus.expected_difficulty(parent_hash)
    }

    pub fn get_to_propagate_trans(
        &self,
    ) -> HashMap<H256, Arc<SignedTransaction>> {
        self.consensus.tx_pool().get_to_be_propagated_transactions()
    }

    pub fn set_to_propagate_trans(
        &self, transactions: HashMap<H256, Arc<SignedTransaction>>,
    ) {
        self.consensus
            .tx_pool()
            .set_to_be_propagated_transactions(transactions);
    }

    /// In full/archive node, this function can be invoked during
    /// CatchUpRecoverBlockHeaderFromDbPhase phase.
    /// It tries to construct the consensus graph based on header
    /// information stored in db.
    pub fn recover_graph_from_db(&self) {
        info!("Start fast recovery of the block DAG from database");

        // Recover the initial sequence number in consensus graph
        // based on the sequence number of genesis block in db.
        let genesis_hash = self.data_man.get_cur_consensus_era_genesis_hash();
        let genesis_local_info =
            self.data_man.local_block_info_by_hash(&genesis_hash);
        if genesis_local_info.is_none() {
            // Local info of genesis block must exist.
            panic!(
                "failed to get local block info from db for genesis[{}]",
                genesis_hash
            );
        }
        let genesis_seq_num = genesis_local_info.unwrap().get_seq_num();
        self.consensus.set_initial_sequence_number(genesis_seq_num);
        let genesis_header =
            self.data_man.block_header_by_hash(&genesis_hash).unwrap();
        debug!(
            "Get current genesis_block hash={:?}, height={}, seq_num={}",
            genesis_hash,
            genesis_header.height(),
            genesis_seq_num
        );

        // Get terminals stored in db.
        let terminals_opt = self.data_man.terminals_from_db();
        if terminals_opt.is_none() {
            return;
        }
        let terminals = terminals_opt.unwrap();
        debug!("Get terminals {:?}", terminals);

        // Reconstruct the consensus graph by traversing backward from
        // terminals. This traversal will visit all the blocks under the
        // future of current era genesis till the terminals. However,
        // some blocks may not be graph-ready since they may have
        // references or parents which are out of the current era. We
        // need to resolve these out-of-era dependencies later and make
        // those blocks be graph-ready again.
        let mut queue = VecDeque::new();
        let mut visited_blocks: HashSet<H256> = HashSet::new();
        for terminal in terminals {
            // header terminals and block terminals may contain the same hash
            if !visited_blocks.contains(&terminal) {
                queue.push_back(terminal);
                visited_blocks.insert(terminal);
            }
        }

        // Remember the hashes of blocks that belong to the current genesis
        // era but are missed in db. The missed blocks will be fetched from
        // peers.
        let mut missed_hashes = HashSet::new();
        let recover_start = Instant::now();
        let mut last_progress_log = recover_start;
        let mut recovered_header_count: usize = 0;
        while let Some(hash) = queue.pop_front() {
            if last_progress_log.elapsed() >= RECOVER_PROGRESS_LOG_INTERVAL {
                last_progress_log = Instant::now();
                info!(
                    "Recovering block headers from db: {} headers loaded, \
                     {} in queue, {} missing, elapsed {:?}",
                    recovered_header_count,
                    queue.len(),
                    missed_hashes.len(),
                    recover_start.elapsed(),
                );
            }
            if hash == genesis_hash {
                // Genesis block is already in consensus graph.
                continue;
            }

            // Ignore blocks beyond the future of current genesis era.
            // If block_local_info is missing, consider it is in current
            // genesis era.
            if let Some(block_local_info) =
                self.data_man.local_block_info_by_hash(&hash)
            {
                if block_local_info.get_seq_num() < genesis_seq_num {
                    debug!(
                        "Skip block {:?} before checkpoint: seq_num={}",
                        hash,
                        block_local_info.get_seq_num()
                    );
                    continue;
                }
            }

            if let Some(block_header) =
                self.data_man.block_header_by_hash(&hash)
            {
                self.insert_block_header(
                    &mut block_header.as_ref().clone(),
                    true,  /* need_to_verify */
                    false, /* bench_mode */
                    true,  /* insert_to_consensus */
                    false, /* persistent */
                );
                recovered_header_count += 1;
                let parent = block_header.parent_hash().clone();
                let referees = block_header.referee_hashes().clone();
                if !visited_blocks.contains(&parent) {
                    queue.push_back(parent);
                    visited_blocks.insert(parent);
                }
                for referee in referees {
                    if !visited_blocks.contains(&referee) {
                        queue.push_back(referee);
                        visited_blocks.insert(referee);
                    }
                }
            } else {
                missed_hashes.insert(hash);
            }
        }

        debug!(
            "Current frontier after recover from db: {:?}",
            self.inner.read().not_ready_blocks_frontier.get_frontier()
        );

        info!(
            "Finish reconstructing the pivot chain of length {}, start to sync from peers. \
             {} headers loaded from db in {:?}, {} missing; \
             the consensus worker may still be processing them",
            self.consensus.best_epoch_number(),
            recovered_header_count,
            recover_start.elapsed(),
            missed_hashes.len(),
        );
    }

    /// Only headers already in the arena can receive a block body.
    pub(super) fn admitted_block_header(
        &self, hash: &H256,
    ) -> Option<BlockHeader> {
        let inner = self.inner.read();
        let index = *inner.hash_to_arena_indices.get(hash)?;
        Some(inner.arena[index].block_header.as_ref().clone())
    }

    /// Return None if `hash` is not in sync graph
    pub fn block_header_by_hash(&self, hash: &H256) -> Option<BlockHeader> {
        if !self.contains_block_header(hash) {
            // Only return headers in sync graph
            return None;
        }
        self.data_man
            .block_header_by_hash(hash)
            .map(|header_ref| header_ref.as_ref().clone())
    }

    /// Return None if `hash` is not in sync graph
    pub fn block_height_by_hash(&self, hash: &H256) -> Option<u64> {
        self.block_header_by_hash(hash)
            .map(|header| header.height())
    }

    /// Return None if `hash` is not in sync graph
    pub fn block_timestamp_by_hash(&self, hash: &H256) -> Option<u64> {
        self.block_header_by_hash(hash)
            .map(|header| header.timestamp())
    }

    /// TODO Be more specific about which functions only return in-memory data
    /// and which can return the in-database data
    pub fn block_by_hash(&self, hash: &H256) -> Option<Arc<Block>> {
        self.data_man.block_by_hash(hash, true /* update_cache */)
    }

    pub fn contains_block_header(&self, hash: &H256) -> bool {
        self.inner.read().hash_to_arena_indices.contains_key(hash)
            || self.future_blocks.contains(hash)
    }

    fn parent_or_referees_invalid(&self, header: &BlockHeader) -> bool {
        self.data_man.verified_invalid(header.parent_hash()).0
            || header
                .referee_hashes()
                .iter()
                .any(|referee| self.data_man.verified_invalid(referee).0)
    }

    /// Propagate header readiness after insertion or a PoS dependency update.
    fn propagate_header_graph_status(
        &self, inner: &mut SynchronizationGraphInner,
        header_index_to_insert: usize, need_to_verify: bool,
        insert_to_consensus: bool, persistent: bool,
    ) -> (HashSet<usize>, Vec<H256>) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut need_to_relay: Vec<H256> = Vec::new();
        let mut invalid_set: HashSet<usize> = HashSet::new();
        let mut queue = VecDeque::from([header_index_to_insert]);
        if inner.arena[header_index_to_insert].graph_status == BLOCK_INVALID {
            invalid_set.insert(header_index_to_insert);
        }

        while let Some(index) = queue.pop_front() {
            if inner.arena[index].graph_status == BLOCK_INVALID {
                inner.set_and_propagate_invalid(
                    &mut queue,
                    &mut invalid_set,
                    index,
                );
                continue;
            }
            // Only the locally supplied header can skip the remaining
            // contextual checks. Its descendants must pass their own checks.
            let verify_context =
                need_to_verify || index != header_index_to_insert;
            let ready = match inner
                .verify_header_graph_ready_block(index, verify_context)
            {
                Ok(ready) => ready,
                Err(e) => {
                    warn!(
                        "Invalid header! inserted_header={:?} err={:?}",
                        inner.arena[index].block_header, e
                    );
                    invalid_set.insert(index);
                    inner.set_graph_status(index, BLOCK_INVALID);
                    inner.set_and_propagate_invalid(
                        &mut queue,
                        &mut invalid_set,
                        index,
                    );
                    continue;
                }
            };
            if ready {
                inner.set_graph_status(index, BLOCK_HEADER_GRAPH_READY);
                inner.arena[index].last_update_timestamp = now;
                debug!("BlockIndex {} parent_index {} hash {:?} is header graph ready", index,
                           inner.arena[index].parent, inner.arena[index].block_header.hash());

                // Maintain `old_era_blocks_frontier` for future garbage
                // collection after making a checkpoint.
                if inner.arena[index].parent_reclaimed
                    && insert_to_consensus
                    && inner.old_era_blocks_frontier_set.insert(index)
                {
                    inner.old_era_blocks_frontier.push_back(index);
                }

                // Note that when called by `insert_block_header` we have to
                // insert header here immediately instead of
                // after the loop because its children may
                // become ready and being processed in the loop later. It
                // requires this block already being inserted
                // into the BlockDataManager!
                if index == header_index_to_insert && persistent {
                    self.data_man.insert_block_header(
                        inner.arena[index].block_header.hash(),
                        inner.arena[index].block_header.clone(),
                        true,
                    );
                }
                if insert_to_consensus {
                    inner.arena[index].submitted_to_consensus = true;
                    CONSENSUS_WORKER_QUEUE.enqueue(1);

                    self.consensus_unprocessed_count
                        .fetch_add(1, Ordering::SeqCst);
                    assert!(
                        self.new_block_hashes
                            .send(inner.arena[index].block_header.hash(),),
                        "consensus receiver dropped"
                    );

                    // maintain not_ready_blocks_frontier
                    inner.not_ready_blocks_frontier.remove(&index);
                    // The children will be automatically added in
                    // `new_to_be_header_graph_ready` if they should be added.
                    inner.pos_not_ready_blocks_frontier.remove(&index);
                    for child in &inner.arena[index].children {
                        inner.not_ready_blocks_frontier.insert(*child);
                    }
                }

                // Passed verification on header_arc.
                if inner.arena[index].block_ready {
                    need_to_relay.push(inner.arena[index].block_header.hash());
                }

                for child in &inner.arena[index].children {
                    if inner.arena[*child].graph_status
                        < BLOCK_HEADER_GRAPH_READY
                    {
                        queue.push_back(*child);
                    }
                }
                for referrer in &inner.arena[index].referrers {
                    if inner.arena[*referrer].graph_status
                        < BLOCK_HEADER_GRAPH_READY
                    {
                        queue.push_back(*referrer);
                    }
                }
            } else {
                debug!(
                    "BlockIndex {} parent_index {} hash {:?} is not ready",
                    index,
                    inner.arena[index].parent,
                    inner.arena[index].block_header.hash()
                );
                if index == header_index_to_insert && persistent {
                    self.data_man.insert_block_header(
                        inner.arena[index].block_header.hash(),
                        inner.arena[index].block_header.clone(),
                        true,
                    );
                }
            }
        }
        (invalid_set, need_to_relay)
    }

    pub fn insert_block_header(
        &self, header: &mut BlockHeader, need_to_verify: bool,
        bench_mode: bool, insert_to_consensus: bool, persistent: bool,
    ) -> (BlockHeaderInsertionResult, Vec<H256>) {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::SyncInsertHeader,
        );
        let _timer = MeterTimer::time_func(SYNC_INSERT_HEADER.as_ref());
        self.statistics.inc_sync_graph_inserted_header_count();
        let hash = header.hash();

        // Perform PoW / parameter verification before acquiring the global
        // sync graph write lock so multi-threaded callers do not serialize
        // Octopus hashing under `self.inner.write()`.
        let pre_verify_params_result = if need_to_verify && !self.is_consortium()
        {
            let (invalid, local_info_opt) =
                self.data_man.verified_invalid(&hash);
            let skip_pre_verify = invalid
                || local_info_opt.is_some_and(|info| {
                    info.get_seq_num()
                        < self.consensus.current_era_genesis_seq_num()
                        || info.get_instance_id()
                            == self.data_man.get_instance_id()
                })
                || self.inner.read().hash_to_arena_indices.contains_key(&hash);
            if skip_pre_verify {
                None
            } else {
                Some(
                    self.verification_config
                        .verify_header_params(&self.pow, header),
                )
            }
        } else {
            None
        };

        let inner = &mut *self.inner.write();
        if inner.locked_for_catchup {
            if header.referee_hashes().len()
                > self.verification_config.referee_bound
            {
                warn!(
                    "Rejected catch-up header {} with {} referees (limit {})",
                    hash,
                    header.referee_hashes().len(),
                    self.verification_config.referee_bound
                );
                return (BlockHeaderInsertionResult::Invalid, Vec::new());
            }
            if let Some(Err(e)) = pre_verify_params_result {
                warn!("Rejected invalid catch-up header {}: err={}", hash, e);
                return (BlockHeaderInsertionResult::Invalid, Vec::new());
            }
            // Buffer received headers while downloading block bodies so they
            // can be replayed immediately after catch-up completes.
            if inner.catchup_buffered_headers.len()
                < MAX_CATCHUP_BUFFERED_HEADERS
            {
                inner.catchup_buffered_headers.push_back(header.clone());
                inner.gc_delta.note_added(header, true);
            }
            return (BlockHeaderInsertionResult::TemporarySkipped, Vec::new());
        }

        let (invalid, local_info_opt) = self.data_man.verified_invalid(&hash);
        if invalid {
            return (BlockHeaderInsertionResult::Invalid, Vec::new());
        }

        if let Some(info) = local_info_opt {
            // If the block is ordered before current era genesis or it has
            // already entered consensus graph in this run, we do not need to
            // process it. And in these two cases, the block is considered
            // valid.
            let already_processed = info.get_seq_num()
                < self.consensus.current_era_genesis_seq_num()
                || info.get_instance_id() == self.data_man.get_instance_id();
            if already_processed {
                if need_to_verify && !self.is_consortium() {
                    // Compute pow_quality, because the input header may be used
                    // as a part of block later
                    VerificationConfig::get_or_fill_header_pow_quality(
                        &self.pow, header,
                    );
                }
                return (
                    BlockHeaderInsertionResult::AlreadyProcessedInConsensus,
                    Vec::new(),
                );
            }
        }

        if inner.hash_to_arena_indices.contains_key(&hash) {
            if need_to_verify {
                // Compute pow_quality, because the input header may be used as
                // a part of block later
                VerificationConfig::get_or_fill_header_pow_quality(
                    &self.pow, header,
                );
            }
            return (
                BlockHeaderInsertionResult::AlreadyProcessedInSync,
                Vec::new(),
            );
        }

        // skip check for consortium currently
        debug!("is_consortium={:?}", self.is_consortium());
        let verification_passed = if need_to_verify {
            self.is_consortium()
                || !(self.parent_or_referees_invalid(header)
                    || pre_verify_params_result
                        .unwrap_or_else(|| {
                            self.verification_config
                                .verify_header_params(&self.pow, header)
                        })
                        .or_else(|e| {
                            warn!(
                                "Invalid header: err={} header={:?}",
                                e, header
                            );
                            Err(e)
                        })
                        .is_err())
        } else {
            if !bench_mode && !self.is_consortium() {
                self.verification_config
                    .verify_pow(&self.pow, header)
                    .expect("local mined block should pass this check!");
            }
            true
        };

        let header_arc = Arc::new(header.clone());
        let me = if verification_passed {
            inner.insert(header_arc.clone())
        } else {
            inner.insert_invalid(header_arc.clone())
        };

        // Currently, `inner.arena[me].graph_status` will only be
        //   1. `BLOCK_GRAPH_READY` for genesis block.
        //   2. `BLOCK_HEADER_ONLY` for non genesis block.
        //   3. `BLOCK_INVALID` for invalid block.
        if inner.arena[me].graph_status != BLOCK_GRAPH_READY {
            // This block will become a new `not_ready_blocks_frontier` if
            //   1. It's parent block has not inserted yet.
            //   2. We are in `Catch Up Blocks Phase` and the graph status of
            // parent block is `BLOCK_GRAPH_READY`.
            //   3. We are in `Catch Up Headers Phase` and the graph status of
            // parent block is `BLOCK_HEADER_GRAPH_READY`.
            //   4. The block is not graph ready because of not-ready
            // pos_reference, and parent is not in the frontier.
            if inner.arena[me].parent == NULL
                || inner.arena[inner.arena[me].parent].graph_status
                    == BLOCK_GRAPH_READY
                || (insert_to_consensus
                    && inner.arena[inner.arena[me].parent].graph_status
                        == BLOCK_HEADER_GRAPH_READY)
            {
                inner.not_ready_blocks_frontier.insert(me);
            }
            let mut to_be_removed = Vec::new();
            for child in &inner.arena[me].children {
                if inner.not_ready_blocks_frontier.contains(child) {
                    to_be_removed.push(*child);
                }
            }
            for x in to_be_removed {
                inner.not_ready_blocks_frontier.remove(&x);
            }
        }

        debug!("insert_block_header() Block = {:?}, index = {}, need_to_verify = {}, bench_mode = {} insert_to_consensus = {}",
               header.hash(), me, need_to_verify, bench_mode, insert_to_consensus);

        // Start to pass influence to descendants
        let (invalid_set, need_to_relay) = self.propagate_header_graph_status(
            inner,
            me,
            need_to_verify,
            insert_to_consensus,
            persistent,
        );

        let me_invalid = invalid_set.contains(&me);

        // Post-processing invalid blocks.
        inner.process_invalid_blocks(&invalid_set);

        if me_invalid {
            return (BlockHeaderInsertionResult::Invalid, need_to_relay);
        }

        inner.try_clear_old_era_blocks(16);

        (BlockHeaderInsertionResult::NewValid, need_to_relay)
    }

    pub fn clear_old_era_blocks(&self) {
        const TOTAL_BUDGET: usize = 4096;
        const BATCH_SIZE: usize = 64;
        let mut total_cleared = 0;
        while total_cleared < TOTAL_BUDGET {
            let batch = (TOTAL_BUDGET - total_cleared).min(BATCH_SIZE);
            let cleared = self.inner.write().try_clear_old_era_blocks(batch);
            total_cleared += cleared;
            if cleared == 0 {
                break;
            }
        }
    }

    pub fn protected_hashes_for_gc(&self) -> HashSet<H256> {
        let inner = self.inner.read();
        let future_inner = self.future_blocks.read_guard();
        let mut pos_pivot_cache = GcPosPivotCache::new(usize::MAX);
        let mut protected: HashSet<H256> =
            inner.hash_to_arena_indices.keys().copied().collect();
        if let Ok(external) = Self::resolve_external_protected_hashes_for_gc_locked(
            &inner,
            &future_inner,
            &mut pos_pivot_cache,
        ) {
            protected.extend(external.iter().copied());
        }
        protected
    }

    pub(crate) fn emit_gc_protected_headers_locked(
        inner: &SynchronizationGraphInner,
        future_inner: &FutureBlockContainerInner,
        emit: &mut dyn FnMut(&BlockHeader, bool),
    ) {
        for &index in &inner.unready_nodes {
            let node = &inner.arena[index];
            if node.graph_status > BLOCK_INVALID
                && node.graph_status < BLOCK_GRAPH_READY
            {
                emit(&node.block_header, false);
            }
        }
        for header in inner.catchup_buffered_headers.iter() {
            emit(header, true);
        }
        FutureBlockContainer::for_each_header_locked(future_inner, |header| {
            emit(header, true);
        });
    }

    pub(crate) fn with_gc_protected_locked<R>(
        &self, pos_cache: &mut GcPosPivotCache,
        f: impl FnOnce(
            &SynchronizationGraphInner,
            &FutureBlockContainerInner,
            &HashSet<H256>,
        ) -> R,
    ) -> Result<R, ()> {
        const MAX_UNLOCKED_IO_ROUNDS: usize = 4;
        for _ in 0..MAX_UNLOCKED_IO_ROUNDS {
            let current_tip = self.pos_verifier.try_get_latest_pos_reference();
            let io_plan = {
                let inner = self.inner.read();
                let future_inner = self.future_blocks.read_guard();
                match pos_cache.try_resolve_external_protected_or_plan_io(
                    &inner.gc_delta,
                    &future_inner.gc_delta,
                    current_tip,
                    |emit| {
                        Self::emit_gc_protected_headers_locked(
                            &inner,
                            &future_inner,
                            emit,
                        );
                    },
                ) {
                    Ok(ext) => return Ok(f(&inner, &future_inner, ext)),
                    Err(None) => return Err(()),
                    Err(Some(plan)) => plan,
                }
            };
            pos_cache.execute_pending_io(
                io_plan,
                |pos_ref| self.pos_verifier.try_get_pivot_decision(pos_ref),
                |after, up_to, limit| {
                    self.pos_verifier
                        .try_get_committed_blocks_after(after, up_to, limit)
                },
            );
            if pos_cache.has_failed_this_tick() {
                return Err(());
            }
        }
        let current_tip = self.pos_verifier.try_get_latest_pos_reference();
        let inner = self.inner.read();
        let future_inner = self.future_blocks.read_guard();
        match pos_cache.try_resolve_external_protected_or_plan_io(
            &inner.gc_delta,
            &future_inner.gc_delta,
            current_tip,
            |emit| {
                Self::emit_gc_protected_headers_locked(
                    &inner,
                    &future_inner,
                    emit,
                );
            },
        ) {
            Ok(ext) => Ok(f(&inner, &future_inner, ext)),
            Err(_) => {
                pos_cache.mark_failed_this_tick();
                Err(())
            }
        }
    }

    pub(crate) fn resolve_external_protected_hashes_for_gc_locked<'a>(
        inner: &SynchronizationGraphInner,
        future_inner: &FutureBlockContainerInner,
        pos_cache: &'a mut GcPosPivotCache,
    ) -> Result<&'a HashSet<H256>, ()> {
        let current_tip = inner.pos_verifier.try_get_latest_pos_reference();
        pos_cache.resolve_external_protected_with(
            &inner.gc_delta,
            &future_inner.gc_delta,
            current_tip,
            |emit| {
                Self::emit_gc_protected_headers_locked(
                    inner,
                    future_inner,
                    emit,
                );
            },
            |pos_ref| inner.pos_verifier.try_get_pivot_decision(pos_ref),
            |after, up_to, limit| {
                inner
                    .pos_verifier
                    .try_get_committed_blocks_after(after, up_to, limit)
            },
        )
    }

    pub fn contains_block(&self, hash: &H256) -> bool {
        let inner = self.inner.read();
        if let Some(index) = inner.hash_to_arena_indices.get(hash) {
            inner.arena[*index].block_ready
        } else {
            false
        }
    }

    pub(super) fn set_graph_ready(
        &self, inner: &mut SynchronizationGraphInner, index: usize,
    ) {
        inner.set_graph_status(index, BLOCK_GRAPH_READY);
        inner.arena[index].submitted_to_consensus = true;
        if inner.arena[index].parent == NULL
            && inner.arena[index].parent_reclaimed
            && inner.old_era_blocks_frontier_set.insert(index)
        {
            inner.old_era_blocks_frontier.push_back(index);
        }

        // maintain not_ready_blocks_frontier
        inner.not_ready_blocks_frontier.remove(&index);
        // The children will be automatically added in
        // `new_to_be_block_graph_ready` if they should be added.
        inner.pos_not_ready_blocks_frontier.remove(&index);
        for child in &inner.arena[index].children {
            inner.not_ready_blocks_frontier.insert(*child);
        }

        let h = inner.arena[index].block_header.hash();
        debug!("Block {:?} is graph ready", h);
        CONSENSUS_WORKER_QUEUE.enqueue(1);

        self.consensus_unprocessed_count
            .fetch_add(1, Ordering::SeqCst);
        assert!(self.new_block_hashes.send(h), "consensus receiver dropped");

        if inner.config.enable_state_expose {
            STATE_EXPOSER.sync_graph.lock().ready_block_vec.push(
                SyncGraphBlockState {
                    block_hash: h,
                    parent: inner.arena[index]
                        .block_header
                        .parent_hash()
                        .clone(),
                    referees: inner.arena[index]
                        .block_header
                        .referee_hashes()
                        .clone(),
                    nonce: inner.arena[index].block_header.nonce(),
                    timestamp: inner.arena[index].block_header.timestamp(),
                    adaptive: inner.arena[index].block_header.adaptive(),
                },
            );
        }
    }

    /// Propagate full block readiness or invalidate dependent blocks.
    fn propagate_graph_status(
        &self, inner: &mut SynchronizationGraphInner,
        frontier_index_list: Vec<usize>,
    ) -> HashSet<usize> {
        let mut queue = VecDeque::new();
        let mut invalid_set = HashSet::new();
        for index in frontier_index_list {
            if inner.arena[index].graph_status == BLOCK_INVALID {
                invalid_set.insert(index);
            }
            queue.push_back(index);
        }

        while let Some(index) = queue.pop_front() {
            if inner.arena[index].graph_status == BLOCK_INVALID {
                inner.set_and_propagate_invalid(
                    &mut queue,
                    &mut invalid_set,
                    index,
                );
            } else if inner.new_to_be_block_graph_ready(index) {
                // A PoS dependency can become ready between header and body
                // arrival. Finish the pending header checks on this event.
                if inner.arena[index].graph_status == BLOCK_HEADER_ONLY {
                    let (invalid_headers, _) = self
                        .propagate_header_graph_status(
                            inner, index, true,  /* need_to_verify */
                            false, /* insert_to_consensus */
                            false, /* header already stored */
                        );
                    invalid_set.extend(invalid_headers);
                }
                if inner.arena[index].graph_status != BLOCK_HEADER_GRAPH_READY {
                    continue;
                }
                let verify_result = inner
                    .verify_graph_ready_block(index, &self.verification_config);
                if verify_result.is_err() {
                    warn!(
                        "Invalid block! inserted_header={:?} err={:?}",
                        inner.arena[index].block_header.clone(),
                        verify_result
                    );
                    invalid_set.insert(index);
                    inner.set_graph_status(index, BLOCK_INVALID);
                    inner.set_and_propagate_invalid(
                        &mut queue,
                        &mut invalid_set,
                        index,
                    );
                    continue;
                }
                self.set_graph_ready(inner, index);
                for child in &inner.arena[index].children {
                    debug_assert!(
                        inner.arena[*child].graph_status < BLOCK_GRAPH_READY
                    );
                    queue.push_back(*child);
                }
                for referrer in &inner.arena[index].referrers {
                    debug_assert!(
                        inner.arena[*referrer].graph_status < BLOCK_GRAPH_READY
                    );
                    queue.push_back(*referrer);
                }
            } else {
                trace!("Block index {:?} not block_graph_ready, current frontier: {:?}", index, inner.not_ready_blocks_frontier.get_frontier());
            }
        }

        invalid_set
    }

    pub fn insert_block(
        &self, block: Block, need_to_verify: bool, persistent: bool,
        recover_from_db: bool,
    ) -> BlockInsertionResult {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::SyncInsertBlock,
        );
        let _timer = MeterTimer::time_func(SYNC_INSERT_BLOCK.as_ref());
        let hash = block.hash();

        debug!("insert_block {:?}", hash);

        // Quick read check so we avoid verification/serialization work for
        // ignored or duplicate blocks, and keep CPU-heavy tx-root / compact /
        // RLP encoding outside the global write lock.
        {
            let inner = self.inner.read();
            match inner.hash_to_arena_indices.get(&hash) {
                Some(index) => {
                    if inner.arena[*index].block_ready {
                        return BlockInsertionResult::AlreadyProcessed;
                    }
                }
                None => return BlockInsertionResult::Ignored,
            }
        }

        let pre_verify_res = if need_to_verify {
            Some(self.verification_config.verify_sync_graph_block_basic(
                &block,
                self.consensus.best_chain_id(),
            ))
        } else {
            None
        };
        let pre_encoded = if !recover_from_db
            && pre_verify_res.as_ref().is_none_or(|r| r.is_ok())
        {
            Some((
                block.to_compact(),
                if persistent {
                    Some(block.encode_body_with_tx_public())
                } else {
                    None
                },
            ))
        } else {
            None
        };

        let inner = &mut *self.inner.write();

        let contains_block =
            if let Some(index) = inner.hash_to_arena_indices.get(&hash) {
                inner.arena[*index].block_ready
            } else {
                // Sync graph is cleaned after inserting the header, so we can
                // ignore the block body
                return BlockInsertionResult::Ignored;
            };

        if contains_block {
            return BlockInsertionResult::AlreadyProcessed;
        }

        // We only insert the body after a valid header is inserted, so this has
        // been checked when we insert the header.
        debug_assert!(!self.data_man.verified_invalid(&hash).0);

        self.statistics.inc_sync_graph_inserted_block_count();

        let me = *inner.hash_to_arena_indices.get(&hash).unwrap();

        debug_assert!(hash == inner.arena[me].block_header.hash());
        debug_assert!(!inner.arena[me].block_ready);
        inner.arena[me].block_ready = true;

        if let Some(r) = pre_verify_res {
            match r {
                Err(
                    e @ Error::Block(
                        BlockError::InvalidTransactionsRoot(_)
                        | BlockError::AmbiguousTransactionSize,
                    ),
                ) => {
                    warn!("Discarding block body for {:?}: {:?}", hash, e);
                    // A different body or reconstruction can validate against
                    // this header. Leave it eligible for another request.
                    inner.arena[me].block_ready = false;
                    return BlockInsertionResult::RequestAgain;
                }
                Err(e) => {
                    warn!(
                        "Invalid block! inserted_block={:?} err={:?}",
                        block.block_header, e
                    );
                    inner.set_graph_status(me, BLOCK_INVALID);
                }
                _ => {}
            };
        }

        let block = Arc::new(block);
        if inner.arena[me].graph_status != BLOCK_INVALID {
            // If we are rebuilding the graph from db, we do not insert all
            // blocks into memory
            if !recover_from_db {
                if let Some((compact, encoded_body)) = pre_encoded {
                    // Here we always build a new compact block because we
                    // should not reuse the nonce
                    self.data_man.insert_compact_block(compact);
                    // block header was inserted before, only insert block body
                    // here
                    self.data_man.insert_block_body_encoded(
                        block.hash(),
                        block.clone(),
                        encoded_body,
                    );
                } else {
                    self.data_man.insert_compact_block(block.to_compact());
                    self.data_man.insert_block_body(
                        block.hash(),
                        block.clone(),
                        persistent,
                    );
                }
            }
        }

        // If we are locked for catch-up, make sure no new block will enter sync
        // graph.
        if inner.locked_for_catchup {
            if inner.arena[me].graph_status == BLOCK_INVALID {
                let invalid_set = self.propagate_graph_status(inner, vec![me]);
                // Invalid blocks will also be removed from
                // `block_to_fill_set`
                // in `process_invalid_blocks`.
                inner.process_invalid_blocks(&invalid_set);
                return BlockInsertionResult::Invalid;
            } else {
                debug!("Downloaded block body for {:?}", hash);
                inner.block_to_fill_set.remove(&hash);
                return BlockInsertionResult::AlreadyProcessed;
            }
        }

        let invalid_set = self.propagate_graph_status(inner, vec![me]);

        // Post-processing invalid blocks.
        inner.process_invalid_blocks(&invalid_set);

        debug!(
            "new block inserted into graph: block_header={:?}, tx_count={}, block_size={}",
            block.block_header,
            block.transactions.len(),
            block.size(),
        );

        // Note: If `me` is invalid, it has been removed from `arena` now,
        // so we cannot access its `graph_status`.
        if invalid_set.contains(&me) {
            BlockInsertionResult::Invalid
        } else if inner.arena[me].graph_status >= BLOCK_HEADER_GRAPH_READY {
            BlockInsertionResult::ShouldRelay
        } else {
            BlockInsertionResult::SuccessWithoutRelay
        }
    }

    pub fn get_all_block_hashes_by_epoch(
        &self, epoch_number: u64,
    ) -> Result<Vec<H256>, ProviderBlockError> {
        let mut res = self.consensus.get_skipped_block_hashes_by_epoch(
            EpochNumber::Number(epoch_number.into()),
        )?;
        res.append(&mut self.consensus.get_block_hashes_by_epoch(
            EpochNumber::Number(epoch_number.into()),
        )?);
        Ok(res)
    }

    pub fn log_statistics(&self) { self.statistics.log_statistics(); }

    pub fn update_total_weight_delta_heartbeat(&self) {
        self.consensus.update_total_weight_delta_heartbeat();
    }

    /// Get the current number of blocks in the synchronization graph
    /// This only returns cached block count, and this is enough since this is
    /// only used in test.
    pub fn block_count(&self) -> usize { self.data_man.cached_block_count() }

    /// Remove all blocks which have not been updated for a long time. We
    /// maintain a set `not_ready_blocks_frontier` which is the root nodes in
    /// the parental tree formed by not graph ready blocks. Find all expire
    /// blocks which can be reached by `not_ready_blocks_frontier`.
    pub fn remove_expire_blocks(&self, expire_time: u64) {
        let inner = &mut *self.inner.write();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let frontier = inner.not_ready_blocks_frontier.get_frontier().clone();
        let all_not_ready: HashSet<_> = inner.get_future(frontier);
        let mut expire_set = HashSet::new();
        for index in all_not_ready {
            if inner.arena[index].last_update_timestamp + expire_time < now {
                expire_set.insert(index);
            }
        }

        // find blocks reached by previous found expired blocks
        let all_expire: HashSet<_> = inner.get_future(expire_set);
        debug!("all_expire: {:?}", all_expire);
        inner.remove_blocks(&all_expire);
    }

    /// Remove all blocks in `to_remove_set` and their future set from the
    /// graph.
    pub fn remove_blocks_and_future(&self, to_remove_set: &HashSet<H256>) {
        let mut inner = self.inner.write();
        let mut index_set = Vec::new();
        for block_hash in to_remove_set {
            if let Some(index) = inner.hash_to_arena_indices.get(block_hash) {
                index_set.push(*index);
            }
        }
        let index_set_and_future: HashSet<_> = inner.get_future(index_set);
        inner.remove_blocks(&index_set_and_future);
    }

    pub fn is_consensus_worker_busy(&self) -> bool {
        self.consensus_unprocessed_count.load(Ordering::SeqCst) != 0
    }

    pub fn is_fill_block_completed(&self) -> bool {
        self.inner.read().block_to_fill_set.is_empty()
    }

    /// Construct the states along the pivot chain, set all
    /// `BLOCK_HEADER_GRAPH_READY` blocks as `BLOCK_GRAPH_READY` and remove all
    /// other blocks. All blocks in the future can be processed normally in
    /// sync graph and consensus graph.
    ///
    /// If some blocks become invalid after validating their bodies, we need to
    /// remove them and reconstruct the consensus graph. Return `false` if
    /// there are blocks in the new consensus graph whose bodies are missing.
    /// Return `true` if we do not need to reconstruct consensus, or all blocks
    /// in the new consensus graph already have bodies.
    pub fn complete_filling_block_bodies(&self) -> bool {
        let start = Instant::now();
        {
            let inner = &mut *self.inner.write();

            // Bodies received while locked skipped `propagate_graph_status`,
            // so they have not been checked against their parent headers.
            let received: Vec<usize> = inner
                .hash_to_arena_indices
                .values()
                .copied()
                .filter(|index| {
                    inner.arena[*index].graph_status == BLOCK_HEADER_GRAPH_READY
                        && inner.arena[*index].block_ready
                })
                .collect();
            info!(
                "Block bodies are filled, start verifying {} received block bodies",
                received.len()
            );
            let mut invalid_frontier = Vec::new();
            for index in received {
                if let Err(e) = inner
                    .verify_graph_ready_block(index, &self.verification_config)
                {
                    warn!(
                        "Invalid block! inserted_header={:?} err={:?}",
                        inner.arena[index].block_header, e
                    );
                    inner.set_graph_status(index, BLOCK_INVALID);
                    invalid_frontier.push(index);
                }
            }
            let invalid_set =
                self.propagate_graph_status(inner, invalid_frontier);
            inner.process_invalid_blocks(&invalid_set);
            info!(
                "Finish verifying received block bodies in {:?}, {} invalid blocks",
                start.elapsed(),
                invalid_set.len()
            );

            // Iterating over `hash_to_arena_indices` might be more efficient
            // than iterating over `arena`.
            let mut removed_unready = false;
            let to_remove = {
                let arena = &mut inner.arena;
                let unready_nodes = &mut inner.unready_nodes;
                inner
                    .hash_to_arena_indices
                    .iter()
                    .filter_map(|(_, index)| {
                        let graph_node = &mut arena[*index];
                        if graph_node.graph_status == BLOCK_HEADER_GRAPH_READY {
                            graph_node.block_ready = true;
                            graph_node.graph_status = BLOCK_GRAPH_READY;
                            graph_node.submitted_to_consensus = true;
                            if unready_nodes.remove(index) {
                                removed_unready = true;
                            }
                        }
                        if graph_node.graph_status != BLOCK_GRAPH_READY {
                            Some(*index)
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            if removed_unready {
                inner.gc_delta.note_removed();
            }
            inner.remove_blocks(&to_remove);

            // Check if we skip some block bodies. It's either because they are
            // never retrieved after a long time, or they have invalid
            // bodies. Blocks found invalid above have entered consensus with
            // their bodies persisted, so they are not seen as missing.
            let skipped_body_blocks =
                self.consensus.get_blocks_needing_bodies();
            if !skipped_body_blocks.is_empty() || !invalid_set.is_empty() {
                warn!("Has invalid blocks after downloading block bodies!");
                // Some headers should not enter consensus, so we just
                // reconstruct the consensus graph with the
                // current sync graph.
                self.consensus.reset();

                let all_block_indices: HashSet<_> = inner
                    .hash_to_arena_indices
                    .iter()
                    .map(|(_, i)| *i)
                    .collect();
                // Send blocks in topological order.
                let sorted_blocks = inner.topological_sort(all_block_indices);
                for i in sorted_blocks {
                    self.consensus
                        .on_new_block(&inner.arena[i].block_header.hash());
                }
                let new_to_fill_blocks: HashSet<_> =
                    self.consensus.get_blocks_needing_bodies();
                if !new_to_fill_blocks.is_empty() {
                    // This should not happen if stable checkpoint is not
                    // reverted because we have downloaded
                    // all blocks in its subtree.
                    warn!(
                        "{} new block bodies to get",
                        new_to_fill_blocks.len()
                    );
                    inner.block_to_fill_set = new_to_fill_blocks;
                    return false;
                }
            }
        }
        info!(
            "Start constructing pivot chain state. This may execute many \
             epochs and take a long time; see `construct_pivot_state` logs \
             for progress"
        );
        let construct_start = Instant::now();
        self.consensus.construct_pivot_state();
        let buffered_count = {
            let mut inner = self.inner.write();
            inner.locked_for_catchup = false;
            inner.catchup_buffered_headers.len()
        };
        for _ in 0..buffered_count {
            let mut header = {
                let inner = self.inner.read();
                match inner.catchup_buffered_headers.front() {
                    Some(h) => h.clone(),
                    None => break,
                }
            };
            self.insert_block_header(&mut header, true, false, false, true);
            let mut inner = self.inner.write();
            if inner.catchup_buffered_headers.pop_front().is_some() {
                inner.gc_delta.note_removed();
            }
        }
        info!(
            "Finish constructing pivot chain state in {:?}, \
             replayed {} buffered headers, \
             completing block bodies took {:?} in total",
            construct_start.elapsed(),
            buffered_count,
            start.elapsed()
        );
        true
    }

    /// Retry headers and full blocks still waiting for PoS dependencies.
    pub fn check_not_ready_frontier(&self, header_only: bool) {
        debug!("check_not_ready_frontier starts");
        let mut inner = self.inner.write();
        if inner.locked_for_catchup {
            // Do not change sync graph or consensus graph during
            // `CatchUpFillBlockBodyPhase`.
            return;
        }
        for b in inner.pos_not_ready_blocks_frontier.clone() {
            // Propagation from an earlier entry may have removed this one.
            if !inner.pos_not_ready_blocks_frontier.contains(&b) {
                continue;
            }
            debug!(
                "check_not_ready_frontier: check {:?}",
                inner.arena[b].block_header.hash()
            );
            if inner.new_to_be_header_graph_ready(b) {
                let (invalid_set, _) = self.propagate_header_graph_status(
                    &mut inner,
                    b,
                    true, /* need_to_verify */
                    header_only,
                    false, /* header already stored */
                );
                inner.process_invalid_blocks(&invalid_set);
                if invalid_set.contains(&b) {
                    continue;
                }
            }
            if !header_only
                && inner.arena[b].graph_status == BLOCK_HEADER_GRAPH_READY
                && inner.arena[b].block_ready
                && inner.new_to_be_block_graph_ready(b)
            {
                let invalid_set =
                    self.propagate_graph_status(&mut inner, vec![b]);
                inner.process_invalid_blocks(&invalid_set);
            }
        }
    }
}

impl Graph for SynchronizationGraphInner {
    type NodeIndex = usize;
}

impl TreeGraph for SynchronizationGraphInner {
    fn parent(&self, node_index: Self::NodeIndex) -> Option<Self::NodeIndex> {
        if self.arena[node_index].parent != NULL {
            Some(self.arena[node_index].parent)
        } else {
            None
        }
    }

    fn referees(&self, node_index: Self::NodeIndex) -> Vec<Self::NodeIndex> {
        self.arena[node_index].referees.clone()
    }
}

impl RichTreeGraph for SynchronizationGraphInner {
    fn children(&self, node_index: Self::NodeIndex) -> Vec<Self::NodeIndex> {
        self.arena[node_index].children.clone()
    }

    fn referrers(&self, node_index: Self::NodeIndex) -> Vec<Self::NodeIndex> {
        self.arena[node_index].referrers.clone()
    }
}

pub enum BlockInsertionResult {
    // The block is valid and already processed before.
    AlreadyProcessed,
    // The block is valid and is new to be block-graph-ready.
    ShouldRelay,
    // The block is valid but not block-graph-ready.
    SuccessWithoutRelay,
    // The block is definitely invalid. It's not inserted to sync graph
    // and should not be requested again.
    Invalid,
    // The case where transaction root does not match.
    // We should request again to get
    // the correct transactions for full verification.
    RequestAgain,
    // This is only for the case the header is removed, possibly because
    // we switch phases.
    // We ignore the block without verification.
    Ignored,
}

impl BlockInsertionResult {
    pub fn is_valid(&self) -> bool {
        matches!(
            self,
            BlockInsertionResult::AlreadyProcessed
                | BlockInsertionResult::ShouldRelay
                | BlockInsertionResult::SuccessWithoutRelay
        )
    }

    pub fn is_invalid(&self) -> bool {
        matches!(self, BlockInsertionResult::Invalid)
    }

    pub fn should_relay(&self) -> bool {
        matches!(self, BlockInsertionResult::ShouldRelay)
    }

    pub fn request_again(&self) -> bool {
        matches!(self, BlockInsertionResult::RequestAgain)
    }
}

pub enum BlockHeaderInsertionResult {
    // The block is valid and already processed consensus before.
    // We should not process this block again.
    AlreadyProcessedInConsensus,
    // The block header has been inserted into sync graph. We can ingore this
    // header, but we should keep processing its body if needed.
    AlreadyProcessedInSync,
    // The block is valid and is processed for the first time.
    NewValid,
    // The block is definitely invalid. It's not inserted to sync graph
    // and should not be requested again.
    Invalid,
    // The header is received when we have locked sync graph.
    TemporarySkipped,
}

impl BlockHeaderInsertionResult {
    pub fn is_new_valid(&self) -> bool {
        matches!(self, BlockHeaderInsertionResult::NewValid)
    }

    pub fn is_invalid(&self) -> bool {
        matches!(self, BlockHeaderInsertionResult::Invalid)
    }

    pub fn should_process_body(&self) -> bool {
        matches!(
            self,
            BlockHeaderInsertionResult::NewValid
                | BlockHeaderInsertionResult::AlreadyProcessedInSync
        )
    }
}
