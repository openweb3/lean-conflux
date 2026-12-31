// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::{
    block_storage::{BlockRetriever, BlockStore, PeerInFlightTracker},
    error::{error_kind, DbError},
    liveness::{
        proposal_generator::ProposalGenerator,
        proposer_election::ProposerElection,
        rotating_proposer_election::{choose_leader, RotatingProposer},
        round_proposer_election::RoundProposer,
        round_state::{
            ExponentialTimeInterval, RoundState, RoundStateLogSchema,
        },
    },
    logging::{LogEvent, LogSchema},
    network::{
        ConsensusMsg, ConsensusNetworkSender, IncomingBlockRetrievalRequest,
        NetworkReceivers,
    },
    persistent_liveness_storage::{PersistentLivenessStorage, RecoveryData},
    round_manager::{RoundManager, UnverifiedEvent, VerifiedEvent},
    state_replication::{StateComputer, TxnManager},
    util::time_service::TimeService,
};
use crate::pos::{
    consensus::{liveness::vrf_proposer_election::VrfProposer, TestCommand},
    mempool::SubmissionStatus,
    pos::{PosChainParams, PosNodeKeys},
    protocol::network_sender::NetworkSender,
};
use anyhow::{anyhow, bail, ensure, Context};
use cfx_types::{H256, U256};
use consensus_types::{
    block::Block,
    common::{Author, Round},
    epoch_retrieval::EpochRetrievalRequest,
};
use diem_config::{
    config::{ConsensusConfig, ConsensusProposerType, NodeConfig},
    keys::ConfigKey,
};
use diem_crypto::HashValue;
use diem_logger::prelude::*;
use diem_types::{
    account_address::AccountAddress,
    block_info::PivotBlockDecision,
    chain_id::ChainId,
    epoch_change::EpochChangeProof,
    epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures,
    transaction::{SignedTransaction, TransactionPayload},
    validator_config::{ConsensusPrivateKey, ConsensusVRFPrivateKey},
    validator_verifier::ValidatorVerifier,
};
use futures::{
    channel::{mpsc, oneshot},
    select_biased, StreamExt,
};
use parking_lot::RwLock;
use pow_types::PowInterface;
use safety_rules::SafetyRules;
use std::{
    cmp::Ordering,
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering as AtomicOrdering},
        Arc,
    },
    time::Duration,
};

/// Number of upcoming epochs to prefetch concurrently during PoS catch-up.
const EPOCH_PREFETCH_WINDOW: usize = 3;

/// Maximum number of blocks retained per prefetched epoch during catch-up.
const MAX_PREFETCH_BLOCKS_PER_EPOCH: usize = 128;

/// Maximum number of committed PoS epochs allowed to lead PoW header
/// processing before waiting for PoW to catch up.
const POS_CATCHUP_POW_LEAD_EPOCHS: usize = 4;

struct AbortOnDropHandle<T>(tokio::task::JoinHandle<T>);

impl<T> AbortOnDropHandle<T> {
    async fn join(mut self) -> Result<T, tokio::task::JoinError> {
        (&mut self.0).await
    }
}

impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) { self.0.abort(); }
}

#[derive(Default)]
struct PrefetchQueue {
    tasks: VecDeque<(u64, AbortOnDropHandle<anyhow::Result<Vec<Block>>>)>,
}

impl PrefetchQueue {
    fn push(
        &mut self, epoch: u64,
        handle: tokio::task::JoinHandle<anyhow::Result<Vec<Block>>>,
    ) {
        self.tasks.push_back((epoch, AbortOnDropHandle(handle)));
    }

    fn len(&self) -> usize { self.tasks.len() }

    fn pop_for_epoch(
        &mut self, epoch: u64,
    ) -> Option<AbortOnDropHandle<anyhow::Result<Vec<Block>>>> {
        while let Some((front_epoch, _)) = self.tasks.front() {
            if *front_epoch < epoch {
                self.tasks.pop_front();
            } else {
                break;
            }
        }
        if self.tasks.front().map(|(e, _)| *e) == Some(epoch) {
            self.tasks.pop_front().map(|(_, h)| h)
        } else {
            None
        }
    }
}

struct LazyEpochVerifiers {
    expected_epoch: u64,
    next_verifier: Option<ValidatorVerifier>,
}

impl LazyEpochVerifiers {
    fn new(initial_epoch: u64, initial_verifier: ValidatorVerifier) -> Self {
        Self {
            expected_epoch: initial_epoch,
            next_verifier: Some(initial_verifier),
        }
    }

    fn take_for(
        &mut self, li: &LedgerInfoWithSignatures,
    ) -> Option<ValidatorVerifier> {
        if li.ledger_info().epoch() == self.expected_epoch {
            if let Some(v) = self.next_verifier.take() {
                self.next_verifier = li
                    .ledger_info()
                    .next_epoch_state()
                    .map(|es| es.verifier().clone());
                self.expected_epoch += 1;
                return Some(v);
            }
        }
        None
    }
}

async fn reserve_pow_lead_slot(
    pow_handler: &dyn PowInterface, pending: &mut VecDeque<H256>,
    max_lead: usize,
) {
    let max_before_commit = max_lead.saturating_sub(1);
    while pending.len() > max_before_commit {
        let Some(oldest) = pending.front().copied() else {
            break;
        };
        pow_handler.wait_for_initialization(oldest).await;
        pending.pop_front();
    }
}

fn record_failing_epoch_committed_pivot(
    pending: &mut VecDeque<H256>, root_round_before: Round,
    root_round_after: Round, root_pivot: Option<H256>,
) {
    if root_round_after > root_round_before {
        if let Some(pivot) = root_pivot {
            pending.push_back(pivot);
        }
    }
}

async fn drain_latest_pow_decision(
    pow_handler: &dyn PowInterface, pending: &mut VecDeque<H256>,
) {
    if let Some(latest) = pending.back().copied() {
        pow_handler.wait_for_initialization(latest).await;
        pending.clear();
    }
}

fn is_prefetch_complete(
    target_id: HashValue, root_round: Round, prefetched: Option<&[Block]>,
    mut block_exists: impl FnMut(HashValue) -> bool,
) -> bool {
    if block_exists(target_id) {
        return true;
    }
    let Some((tip, ancestors)) = prefetched.and_then(|b| b.split_first())
    else {
        return false;
    };
    if tip.id() != target_id {
        return false;
    }
    let mut expected_qc = tip.quorum_cert();
    for block in ancestors {
        let expected_id = expected_qc.certified_block().id();
        if block_exists(expected_id)
            || block.id() != expected_id
            || block.round() <= root_round
        {
            break;
        }
        expected_qc = block.quorum_cert();
    }
    let tail_certified = expected_qc.certified_block();
    block_exists(tail_certified.id()) || tail_certified.round() <= root_round
}

// Manager the components that shared across epoch and spawn per-epoch
// RoundManager with epoch-specific input.
pub struct EpochManager {
    author: Author,
    config: ConsensusConfig,
    consensus_private_key: ConfigKey<ConsensusPrivateKey>,
    vrf_private_key: ConfigKey<ConsensusVRFPrivateKey>,
    vrf_proposal_threshold: U256,
    chain_id: ChainId,
    time_service: Arc<dyn TimeService>,
    //self_sender: mpsc::Sender<Event<ConsensusMsg>>,
    network_sender: NetworkSender,
    timeout_sender: mpsc::Sender<(u64, Round)>,
    proposal_timeout_sender: mpsc::Sender<(u64, Round)>,
    new_round_timeout_sender: mpsc::Sender<(u64, Round)>,
    txn_manager: Arc<dyn TxnManager>,
    state_computer: Arc<dyn StateComputer>,
    storage: Arc<dyn PersistentLivenessStorage>,
    safety_rules: Arc<RwLock<SafetyRules>>,
    processor: Option<RoundManager>,
    // Conflux PoW handler
    pow_handler: Arc<dyn PowInterface>,
    election_control: Arc<AtomicBool>,
    tx_sender: mpsc::Sender<(
        SignedTransaction,
        oneshot::Sender<anyhow::Result<SubmissionStatus>>,
    )>,
    is_voting: bool,
}

impl EpochManager {
    pub fn new(
        node_config: &NodeConfig,
        time_service: Arc<dyn TimeService>,
        //self_sender: mpsc::Sender<Event<ConsensusMsg>>,
        network_sender: NetworkSender,
        timeout_sender: mpsc::Sender<(u64, Round)>,
        proposal_timeout_sender: mpsc::Sender<(u64, Round)>,
        new_round_timeout_sender: mpsc::Sender<(u64, Round)>,
        txn_manager: Arc<dyn TxnManager>,
        state_computer: Arc<dyn StateComputer>,
        storage: Arc<dyn PersistentLivenessStorage>,
        pow_handler: Arc<dyn PowInterface>,
        node_keys: PosNodeKeys,
        chain_params: PosChainParams,
        tx_sender: mpsc::Sender<(
            SignedTransaction,
            oneshot::Sender<anyhow::Result<SubmissionStatus>>,
        )>,
        started_as_voter: bool,
    ) -> Self {
        let config = node_config.consensus.clone();
        let sr_config = &node_config.consensus.safety_rules;
        let PosNodeKeys {
            author,
            consensus_private_key,
            vrf_private_key,
        } = node_keys;
        let PosChainParams {
            chain_id,
            vrf_proposal_threshold,
        } = chain_params;
        let consensus_private_key = ConfigKey::new(consensus_private_key);
        let vrf_private_key = ConfigKey::new(vrf_private_key);
        let safety_rules = safety_rules::create_safety_rules(
            sr_config,
            author,
            consensus_private_key.private_key(),
            Some(vrf_private_key.private_key()),
            /* export_consensus_key */ true,
        );
        diem_debug!("EpochManager.author={:?}", author);
        Self {
            author,
            config,
            consensus_private_key,
            vrf_private_key,
            vrf_proposal_threshold,
            chain_id,
            time_service,
            //self_sender,
            network_sender,
            timeout_sender,
            proposal_timeout_sender,
            new_round_timeout_sender,
            txn_manager,
            state_computer,
            storage,
            safety_rules: Arc::new(RwLock::new(safety_rules)),
            processor: None,
            pow_handler,
            election_control: Arc::new(AtomicBool::new(true)),
            tx_sender,
            is_voting: started_as_voter,
        }
    }

    fn epoch_state(&self) -> &EpochState {
        self.processor
            .as_ref()
            .expect("EpochManager not started yet")
            .epoch_state()
    }

    fn epoch(&self) -> u64 { self.epoch_state().epoch }

    fn create_round_state(
        &self, time_service: Arc<dyn TimeService>,
        timeout_sender: mpsc::Sender<(u64, Round)>,
        proposal_timeout_sender: mpsc::Sender<(u64, Round)>,
        new_round_timeout_sender: mpsc::Sender<(u64, Round)>, epoch: u64,
    ) -> RoundState {
        // 1.5^6 ~= 11
        // Timeout goes from initial_timeout to initial_timeout*11 in 6 steps
        let base_interval = Duration::from_millis(
            if epoch < self.config.cip113_transition_epoch {
                self.config.round_initial_timeout_ms
            } else {
                self.config.cip113_round_initial_timeout_ms
            },
        );
        let time_interval =
            Box::new(ExponentialTimeInterval::new(base_interval, 1.2, 6));
        RoundState::new(
            time_interval,
            time_service,
            timeout_sender,
            proposal_timeout_sender,
            new_round_timeout_sender,
        )
    }

    /// Create a proposer election handler based on proposers
    fn create_proposer_election(
        &self, epoch_state: &EpochState,
    ) -> Box<dyn ProposerElection + Send + Sync> {
        let proposers = epoch_state
            .verifier()
            .get_ordered_account_addresses_iter()
            .collect::<Vec<_>>();
        match &self.config.proposer_type {
            ConsensusProposerType::RotatingProposer => Box::new(
                RotatingProposer::new(proposers, self.config.contiguous_rounds),
            ),
            // We don't really have a fixed proposer!
            ConsensusProposerType::FixedProposer => {
                let proposer = choose_leader(proposers);
                Box::new(RotatingProposer::new(
                    vec![proposer],
                    self.config.contiguous_rounds,
                ))
            }
            ConsensusProposerType::RoundProposer(round_proposers) => {
                // Hardcoded to the first proposer
                let default_proposer = proposers.get(0).unwrap();
                Box::new(RoundProposer::new(
                    round_proposers.clone(),
                    *default_proposer,
                ))
            }
            ConsensusProposerType::VrfProposer => Box::new(VrfProposer::new(
                self.author,
                self.vrf_private_key.private_key(),
                self.vrf_proposal_threshold,
                epoch_state.clone(),
            )),
        }
    }

    async fn process_epoch_retrieval(
        &mut self, request: EpochRetrievalRequest, peer_id: AccountAddress,
    ) -> anyhow::Result<()> {
        diem_debug!(
            LogSchema::new(LogEvent::ReceiveEpochRetrieval)
                .remote_peer(peer_id)
                .epoch(self.epoch()),
            "[EpochManager] receive {}",
            request,
        );
        let proof = self
            .storage
            .pos_ledger_db()
            .get_epoch_ending_ledger_infos(
                request.start_epoch,
                request.end_epoch,
            )
            .map_err(DbError::from)
            .context("[EpochManager] Failed to get epoch proof")?;
        let msg = ConsensusMsg::EpochChangeProof(Box::new(proof));
        self.network_sender.send_to(peer_id, &msg).context(format!(
            "[EpochManager] Failed to send epoch proof to {}",
            peer_id
        ))
    }

    async fn process_different_epoch(
        &mut self, different_epoch: u64, peer_id: AccountAddress,
    ) -> anyhow::Result<()> {
        diem_debug!(
            LogSchema::new(LogEvent::ReceiveMessageFromDifferentEpoch)
                .remote_peer(peer_id)
                .epoch(self.epoch()),
            remote_epoch = different_epoch,
        );
        match different_epoch.cmp(&self.epoch()) {
            // We try to help nodes that have lower epoch than us
            Ordering::Less => {
                self.process_epoch_retrieval(
                    EpochRetrievalRequest {
                        start_epoch: different_epoch,
                        end_epoch: self.epoch(),
                    },
                    peer_id,
                )
                .await
            }
            // We request proof to join higher epoch
            Ordering::Greater => {
                let request = EpochRetrievalRequest {
                    start_epoch: self.epoch(),
                    end_epoch: different_epoch,
                };
                let msg =
                    ConsensusMsg::EpochRetrievalRequest(Box::new(request));
                self.network_sender.send_to(peer_id, &msg).context(format!(
                    "[EpochManager] Failed to send epoch retrieval to {}",
                    peer_id
                ))
            }
            Ordering::Equal => {
                bail!("[EpochManager] Same epoch should not come to process_different_epoch");
            }
        }
    }

    async fn start_new_epoch(
        &mut self, proof: EpochChangeProof, peer_id: AccountAddress,
    ) -> anyhow::Result<()> {
        let ledger_info = proof
            .verify(self.epoch_state())
            .context("[EpochManager] Invalid EpochChangeProof")?;
        diem_debug!(
            LogSchema::new(LogEvent::NewEpoch)
                .epoch(ledger_info.ledger_info().next_block_epoch()),
            "Received verified epoch change",
        );
        // Use the `log` crate so PoS catch-up progress also appears in the
        // main node log, not only in the PoS log.
        log::info!(
            "PoS catch-up: received epoch change proof from peer {}, \
             local epoch {}, target epoch {}",
            peer_id,
            self.epoch(),
            ledger_info.ledger_info().next_block_epoch(),
        );

        let ledger_infos = proof.ledger_info_with_sigs();
        let mut epoch_verifiers = LazyEpochVerifiers::new(
            self.epoch(),
            self.epoch_state().verifier().clone(),
        );

        let in_flight_peers =
            PeerInFlightTracker::with_preferred_peer(self.epoch(), peer_id);
        let mut prefetch_queue = PrefetchQueue::default();
        let mut next_prefetch_idx = 0usize;
        let mut pending_pow_decisions: VecDeque<H256> = VecDeque::new();

        for (idx, ledger_info) in ledger_infos.iter().enumerate() {
            in_flight_peers.set_current_epoch(self.epoch(), false);
            while next_prefetch_idx < ledger_infos.len()
                && next_prefetch_idx <= idx + EPOCH_PREFETCH_WINDOW
                && prefetch_queue.len() <= EPOCH_PREFETCH_WINDOW
            {
                let prefetch_idx = next_prefetch_idx;
                next_prefetch_idx += 1;
                let li = &ledger_infos[prefetch_idx];
                let Some(verifier) = epoch_verifiers.take_for(li) else {
                    continue;
                };
                if prefetch_idx < idx {
                    continue;
                }
                if prefetch_idx == idx
                    && self
                        .processor_mut()
                        .block_exists(li.ledger_info().consensus_block_id())
                {
                    continue;
                }
                let stop_round = if prefetch_idx == idx {
                    self.processor_mut().block_store_root_round()
                } else {
                    0
                };
                let epoch = li.ledger_info().epoch();
                let li_owned = li.clone();
                let network_sender = ConsensusNetworkSender::new(
                    self.author,
                    self.network_sender.clone(),
                    verifier,
                );
                let tracker = in_flight_peers.clone();
                let handle = tokio::spawn(async move {
                    let mut retriever =
                        BlockRetriever::with_in_flight_tracker_for_epoch(
                            network_sender,
                            peer_id,
                            tracker,
                            epoch,
                        );
                    retriever
                        .retrieve_blocks_for_ledger_info(
                            &li_owned,
                            stop_round,
                            MAX_PREFETCH_BLOCKS_PER_EPOCH,
                        )
                        .await
                });
                prefetch_queue.push(epoch, handle);
            }

            let target_epoch = ledger_info.ledger_info().epoch();
            let prefetched = match prefetch_queue.pop_for_epoch(target_epoch) {
                Some(handle) => match handle.join().await {
                    Ok(Ok(blocks)) => Some(blocks),
                    Ok(Err(e)) => {
                        diem_debug!(
                            epoch = target_epoch,
                            error = ?e,
                            "PoS catch-up prefetch failed; falling back to foreground fetch"
                        );
                        None
                    }
                    Err(e) => {
                        diem_debug!(
                            epoch = target_epoch,
                            error = ?e,
                            "PoS catch-up prefetch task aborted; falling back to foreground fetch"
                        );
                        None
                    }
                },
                None => None,
            };

            let current_epoch = self.processor_mut().epoch_state().epoch;
            if target_epoch == current_epoch {
                let target_id = ledger_info.ledger_info().consensus_block_id();
                let root_round_before =
                    self.processor_mut().block_store_root_round();
                let has_complete_prefetch = is_prefetch_complete(
                    target_id,
                    root_round_before,
                    prefetched.as_deref(),
                    |id| self.processor_mut().block_exists(id),
                );
                if has_complete_prefetch {
                    in_flight_peers.set_current_epoch_fetched(true);
                }
                reserve_pow_lead_slot(
                    self.pow_handler.as_ref(),
                    &mut pending_pow_decisions,
                    POS_CATCHUP_POW_LEAD_EPOCHS,
                )
                .await;
                let sync_result = self
                    .processor_mut()
                    .sync_to_ledger_info_with_prefetched(
                        ledger_info,
                        peer_id,
                        prefetched,
                        Some(in_flight_peers.clone()),
                        false,
                    )
                    .await;
                if let Err(e) = sync_result {
                    drop(prefetch_queue);
                    let root_round_after =
                        self.processor_mut().block_store_root_round();
                    let root_pivot = self
                        .processor_mut()
                        .block_store_root_pivot_decision()
                        .map(|d| d.block_hash);
                    record_failing_epoch_committed_pivot(
                        &mut pending_pow_decisions,
                        root_round_before,
                        root_round_after,
                        root_pivot,
                    );
                    drain_latest_pow_decision(
                        self.pow_handler.as_ref(),
                        &mut pending_pow_decisions,
                    )
                    .await;
                    return Err(e);
                }
                let epoch_state = self.latest_epoch_state();
                self.start_processor_with_epoch_state(epoch_state).await;
                log::info!(
                    "PoS catch-up: synced to epoch {} (committed round {})",
                    self.epoch(),
                    ledger_info.ledger_info().round(),
                );
                if let Some(pivot) = ledger_info.ledger_info().pivot_decision()
                {
                    pending_pow_decisions.push_back(pivot.block_hash);
                }
            } else {
                diem_error!(
                    "Unexpected epoch change: me={} get={}",
                    current_epoch,
                    target_epoch
                );
            }
        }

        drain_latest_pow_decision(
            self.pow_handler.as_ref(),
            &mut pending_pow_decisions,
        )
        .await;

        Ok(())
    }

    /// Load the newest `EpochState` from the persisted PoS state.
    ///
    /// Must only be called after a commit has returned. Relies on
    /// `LedgerStore::put_pos_state` having refreshed the `latest_pos_state`
    /// cache for the just-committed block — see its invariant comment for
    /// why that refresh is guaranteed (BFT commit serialisation + strict
    /// monotonicity of `current_view`).
    fn latest_epoch_state(&self) -> EpochState {
        self.storage
            .pos_ledger_db()
            .get_latest_pos_state()
            .epoch_state()
            .clone()
    }

    async fn start_round_manager(
        &mut self, recovery_data: RecoveryData, epoch_state: EpochState,
    ) {
        // Release the previous RoundManager, especially the SafetyRule client
        self.processor = None;
        let epoch = epoch_state.epoch;
        diem_info!(
            epoch = epoch_state.epoch,
            validators = epoch_state.verifier().to_string(),
            root_block = recovery_data.root_block(),
            "Starting new epoch",
        );
        let last_vote = recovery_data.last_vote();

        diem_info!(epoch = epoch, "Create BlockStore");
        let block_store = Arc::new(BlockStore::new(
            Arc::clone(&self.storage),
            recovery_data,
            Arc::clone(&self.state_computer),
            self.config.max_pruned_blocks_in_mem,
            Arc::clone(&self.time_service),
            self.pow_handler.clone(),
        ));

        diem_info!(epoch = epoch, "Initialize SafetyRules");
        if let Err(error) = self.safety_rules.write().initialize(&epoch_state) {
            diem_error!(
                epoch = epoch,
                error = error,
                "Unable to initialize safety rules.",
            );
        }

        diem_info!(epoch = epoch, "Create ProposalGenerator");
        // TODO(lpl): Decide key management.
        // txn manager is required both by proposal generator (to pull the
        // proposers) and by event processor (to update their status).
        let proposal_generator =
            match epoch_state.verifier().get_public_key(&self.author) {
                Some(_public_key) => Some(ProposalGenerator::new(
                    self.author,
                    block_store.clone(),
                    self.txn_manager.clone(),
                    self.time_service.clone(),
                    self.config.max_block_size,
                    self.pow_handler.clone(),
                    self.consensus_private_key.private_key(),
                )),
                None => None,
            };

        diem_info!(epoch = epoch, "Create RoundState");
        let round_state = self.create_round_state(
            self.time_service.clone(),
            self.timeout_sender.clone(),
            self.proposal_timeout_sender.clone(),
            self.new_round_timeout_sender.clone(),
            epoch,
        );

        diem_info!(epoch = epoch, "Create ProposerElection");
        let proposer_election = self.create_proposer_election(&epoch_state);
        let network_sender = ConsensusNetworkSender::new(
            self.author,
            self.network_sender.clone(),
            //self.self_sender.clone(),
            epoch_state.verifier().clone(),
        );

        let mut processor = RoundManager::new(
            epoch_state,
            block_store,
            round_state,
            proposer_election,
            proposal_generator,
            self.safety_rules.clone(),
            network_sender,
            self.storage.clone(),
            self.config.sync_only,
            self.tx_sender.clone(),
            self.chain_id,
            self.is_voting,
            self.election_control.clone(),
            Some(self.consensus_private_key.clone()),
            Some(self.vrf_private_key.clone()),
        );
        processor.start(last_vote).await;
        self.processor = Some(processor);
        diem_info!(epoch = epoch, "RoundManager started");
    }

    async fn start_processor_with_epoch_state(
        &mut self, epoch_state: EpochState,
    ) {
        diem_debug!(
            "start_processor_with_epoch_state: epoch_state={:?}",
            epoch_state
        );
        let initial_data = self.storage.start();
        self.start_round_manager(initial_data, epoch_state).await;
    }

    async fn process_message(
        &mut self, peer_id: AccountAddress, consensus_msg: ConsensusMsg,
    ) -> anyhow::Result<()> {
        // we can't verify signatures from a different epoch
        let maybe_unverified_event =
            self.process_epoch(peer_id, consensus_msg).await?;

        // This msg is duplicate or unuseful, so we do not need to verify it.
        if !self.filter_unverified_event(&maybe_unverified_event) {
            return Ok(());
        }

        if let Some(unverified_event) = maybe_unverified_event {
            // same epoch -> run well-formedness + signature check
            let verified_event = unverified_event
                .clone()
                .verify(
                    &self.epoch_state().verifier(),
                    self.epoch_state().vrf_seed.as_slice(),
                )
                .context("[EpochManager] Verify event")
                .map_err(|err| {
                    diem_error!(
                        SecurityEvent::ConsensusInvalidMessage,
                        remote_peer = peer_id,
                        error = ?err,
                        unverified_event = unverified_event
                    );
                    err
                })?;

            // process the verified event
            self.process_event(peer_id, verified_event).await?;
        }
        Ok(())
    }

    async fn process_epoch(
        &mut self, peer_id: AccountAddress, msg: ConsensusMsg,
    ) -> anyhow::Result<Option<UnverifiedEvent>> {
        match msg {
            ConsensusMsg::ProposalMsg(_)
            | ConsensusMsg::SyncInfo(_)
            | ConsensusMsg::VoteMsg(_) => {
                let event: UnverifiedEvent = msg.into();
                if event.epoch() == self.epoch() {
                    return Ok(Some(event));
                } else {
                    self.process_different_epoch(event.epoch(), peer_id)
                        .await?;
                }
            }
            ConsensusMsg::EpochChangeProof(proof) => {
                let msg_epoch = proof.epoch()?;
                diem_debug!(
                    LogSchema::new(LogEvent::ReceiveEpochChangeProof)
                        .remote_peer(peer_id)
                        .epoch(self.epoch()),
                    "Proof from epoch {}",
                    msg_epoch,
                );
                if msg_epoch == self.epoch() {
                    self.start_new_epoch(*proof, peer_id).await?;
                } else {
                    debug!(
                        "[EpochManager] Unexpected epoch proof from epoch {}, local epoch {}",
                        msg_epoch,
                        self.epoch()
                    );
                }
            }
            ConsensusMsg::EpochRetrievalRequest(request) => {
                ensure!(
                    request.end_epoch <= self.epoch(),
                    "[EpochManager] Received EpochRetrievalRequest beyond what we have locally"
                );
                self.process_epoch_retrieval(*request, peer_id).await?;
            }
            _ => {
                bail!("[EpochManager] Unexpected messages: {:?}", msg);
            }
        }
        Ok(None)
    }

    async fn process_event(
        &mut self, peer_id: AccountAddress, event: VerifiedEvent,
    ) -> anyhow::Result<()> {
        let p = self.processor_mut();
        match event {
            VerifiedEvent::ProposalMsg(proposal) => {
                p.process_proposal_msg(*proposal).await
            }
            VerifiedEvent::VoteMsg(vote) => p.process_vote_msg(*vote).await,
            VerifiedEvent::SyncInfo(sync_info) => {
                p.process_sync_info_msg(*sync_info, peer_id).await
            }
        }
    }

    /// Return true for events that we need to process.
    fn filter_unverified_event(
        &mut self, maybe_event: &Option<UnverifiedEvent>,
    ) -> bool {
        let event = match maybe_event {
            Some(event) => event,
            None => return false,
        };
        let processor = self.processor_mut();
        match event {
            UnverifiedEvent::ProposalMsg(p) => {
                processor.filter_proposal(p.as_ref())
            }
            UnverifiedEvent::VoteMsg(v) => processor.filter_vote(v.as_ref()),
            _ => true,
        }
    }

    fn processor_mut(&mut self) -> &mut RoundManager {
        self.processor
            .as_mut()
            .expect("[EpochManager] not started yet")
    }

    async fn process_block_retrieval(
        &mut self, request: IncomingBlockRetrievalRequest,
    ) -> anyhow::Result<()> {
        self.processor_mut().process_block_retrieval(request).await
    }

    async fn process_local_timeout(
        &mut self, epoch_round: (u64, Round),
    ) -> anyhow::Result<()> {
        self.processor_mut()
            .process_local_timeout(epoch_round)
            .await
    }

    async fn process_proposal_timeout(
        &mut self, epoch_round: (u64, Round),
    ) -> anyhow::Result<()> {
        self.processor_mut()
            .process_proposal_timeout(epoch_round)
            .await
    }

    async fn process_new_round_timeout(
        &mut self, epoch_round: (u64, Round),
    ) -> anyhow::Result<()> {
        self.processor_mut()
            .process_new_round_timeout(epoch_round)
            .await
    }

    pub async fn start(
        mut self, mut round_timeout_sender_rx: mpsc::Receiver<(u64, Round)>,
        mut proposal_timeout_sender_rx: mpsc::Receiver<(u64, Round)>,
        mut new_round_timeout_sender_rx: mpsc::Receiver<(u64, Round)>,
        mut network_receivers: NetworkReceivers,
        mut test_command_receiver: mpsc::Receiver<TestCommand>,
        stopped: Arc<AtomicBool>,
    ) {
        self.start_processor_with_epoch_state(self.latest_epoch_state())
            .await;
        diem_debug!("EpochManager main_loop starts");
        loop {
            if stopped.load(AtomicOrdering::SeqCst) {
                break;
            }
            let result = select_biased! {
                command = test_command_receiver.select_next_some() => {
                    self.process_test_command(command).await
                }
                round = round_timeout_sender_rx.select_next_some() => {
                    self.process_local_timeout(round).await
                }
                round = proposal_timeout_sender_rx.select_next_some() => {
                    self.process_proposal_timeout(round).await
                }
                round = new_round_timeout_sender_rx.select_next_some() => {
                    self.process_new_round_timeout(round).await
                }
                msg = network_receivers.consensus_messages.select_next_some() => {
                    let (peer, msg) = (msg.0, msg.1);
                    self.process_message(peer, msg).await.with_context(|| format!("from peer: {}", peer))
                }
                block_retrieval = network_receivers.block_retrieval.select_next_some() => {
                    self.process_block_retrieval(block_retrieval).await
                }
            };
            let round_state = self.processor.as_mut().map(|p| p.round_state());
            match result {
                Ok(_) => diem_trace!(RoundStateLogSchema::new(round_state)),
                Err(e) => {
                    diem_error!(error = ?e, kind = error_kind(&e), RoundStateLogSchema::new(round_state));
                }
            }
        }
    }
}

/// The functions used in tests to construct attack cases
impl EpochManager {
    async fn process_test_command(
        &mut self, command: TestCommand,
    ) -> anyhow::Result<()> {
        diem_info!("process_test_command, command={:?}", command);
        match command {
            TestCommand::ForceVoteProposal(block_id) => {
                self.force_vote_proposal(block_id).await
            }
            TestCommand::ForcePropose {
                round,
                parent_id,
                payload,
            } => self.force_propose(round, parent_id, payload).await,
            TestCommand::ProposalTimeOut => {
                let p = self.processor_mut();
                let round =
                    (p.epoch_state().epoch, p.round_state().current_round());
                diem_debug!("TestCommand::ProposalTimeOut, round={:?}", round);
                self.process_proposal_timeout(round).await
            }
            TestCommand::LocalTimeout => {
                let p = self.processor_mut();
                let round =
                    (p.epoch_state().epoch, p.round_state().current_round());
                diem_debug!("TestCommand::LocalTimeout, round={:?}", round);
                self.process_local_timeout(round).await
            }
            TestCommand::NewRoundTimeout => {
                let p = self.processor_mut();
                let round =
                    (p.epoch_state().epoch, p.round_state().current_round());
                diem_debug!("TestCommand::NewRoundTimeout, round={:?}", round);
                self.process_new_round_timeout(round).await
            }
            TestCommand::BroadcastPivotDecision(decision) => {
                self.force_sign_pivot_decision(decision).await
            }
            TestCommand::BroadcastElection(_) => todo!(),
            TestCommand::StopElection(tx) => {
                self.election_control.store(false, AtomicOrdering::Relaxed);
                let pos_state =
                    self.storage.pos_ledger_db().get_latest_pos_state();
                let final_serving_round =
                    pos_state.final_serving_view(&self.author);
                tx.send(final_serving_round)
                    .map_err(|e| anyhow!("send: err={:?}", e))
            }
            TestCommand::GetChosenProposal(tx) => {
                let chosen = self.processor_mut().get_chosen_proposal()?;
                tx.send(chosen).map_err(|e| anyhow!("send: err={:?}", e))
            }
            TestCommand::StartVoting((initialize, tx)) => {
                let r = self.start_voting(initialize).await;
                tx.send(r).map_err(|e| anyhow!("send: err={:?}", e))
            }
            TestCommand::StopVoting(tx) => {
                let r = self.stop_voting().await;
                tx.send(r).map_err(|e| anyhow!("send: err={:?}", e))
            }
            TestCommand::GetVotingStatus(tx) => {
                let r = self.voting_status().await;
                tx.send(r).map_err(|e| anyhow!("send: err={:?}", e))
            }
        }
    }

    async fn force_vote_proposal(
        &mut self, block_id: HashValue,
    ) -> anyhow::Result<()> {
        diem_debug!("force_vote_proposal: {:?}", block_id);
        let bls_key = self.consensus_private_key.private_key();
        let author = self.author;
        self.processor_mut()
            .force_vote_proposal(block_id, author, &bls_key)
            .await
    }

    async fn force_propose(
        &mut self, round: Round, parent_block_id: HashValue,
        payload: Vec<TransactionPayload>,
    ) -> anyhow::Result<()> {
        let bls_key = self.consensus_private_key.private_key();
        self.processor_mut()
            .force_propose(round, parent_block_id, payload, &bls_key)
            .await
    }

    async fn force_sign_pivot_decision(
        &mut self, pivot_decision: PivotBlockDecision,
    ) -> anyhow::Result<()> {
        self.processor_mut()
            .force_sign_pivot_decision(pivot_decision)
            .await
    }

    async fn start_voting(&mut self, initialize: bool) -> anyhow::Result<()> {
        self.processor_mut().start_voting(initialize)?;
        self.is_voting = true;
        Ok(())
    }

    async fn stop_voting(&mut self) -> anyhow::Result<()> {
        self.processor_mut().stop_voting()?;
        self.is_voting = false;
        Ok(())
    }

    async fn voting_status(&self) -> bool { self.is_voting }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    struct RecordingPowHandler {
        waited: Mutex<Vec<H256>>,
    }

    impl RecordingPowHandler {
        fn new() -> Self {
            Self {
                waited: Mutex::new(Vec::new()),
            }
        }

        fn waited(&self) -> Vec<H256> { self.waited.lock().clone() }
    }

    #[async_trait::async_trait]
    impl PowInterface for RecordingPowHandler {
        async fn next_pivot_decision(
            &self, _parent_decision: H256,
        ) -> Option<(u64, H256)> {
            None
        }

        fn validate_proposal_pivot_decision(
            &self, _parent_decision: H256, _me_decision: H256,
        ) -> bool {
            true
        }

        fn get_staking_events(
            &self, _parent_height: u64, _me_height: u64,
            _parent_decision: H256, _me_decision: H256,
        ) -> anyhow::Result<Vec<pow_types::StakingEvent>> {
            Ok(vec![])
        }

        async fn wait_for_initialization(&self, last_decision: H256) {
            self.waited.lock().push(last_decision);
        }

        fn is_normal_phase(&self) -> bool { false }
    }

    #[tokio::test]
    async fn bounded_pow_lead_window_drains_correctly() {
        let pow = RecordingPowHandler::new();
        let mut pending = VecDeque::new();
        let hashes: Vec<H256> =
            (1u64..=7).map(H256::from_low_u64_be).collect();

        // Single-epoch batch does not wait mid-loop; tail drain waits on latest.
        reserve_pow_lead_slot(&pow, &mut pending, POS_CATCHUP_POW_LEAD_EPOCHS)
            .await;
        pending.push_back(hashes[0]);
        assert!(pow.waited().is_empty());
        assert_eq!(pending.len(), 1);
        drain_latest_pow_decision(&pow, &mut pending).await;
        assert_eq!(pow.waited(), vec![hashes[0]]);
        assert!(pending.is_empty());

        // Multi-epoch batch reserves a slot before each commit so pending lead
        // never exceeds POS_CATCHUP_POW_LEAD_EPOCHS.
        let pow = RecordingPowHandler::new();
        let mut pending = VecDeque::new();
        for (i, h) in hashes.iter().enumerate() {
            reserve_pow_lead_slot(
                &pow,
                &mut pending,
                POS_CATCHUP_POW_LEAD_EPOCHS,
            )
            .await;
            if i < POS_CATCHUP_POW_LEAD_EPOCHS {
                assert!(pow.waited().is_empty());
            } else {
                assert_eq!(
                    pow.waited().len(),
                    i + 1 - POS_CATCHUP_POW_LEAD_EPOCHS
                );
            }
            pending.push_back(*h);
            assert!(pending.len() <= POS_CATCHUP_POW_LEAD_EPOCHS);
        }
        assert_eq!(pow.waited(), vec![hashes[0], hashes[1], hashes[2]]);
        drain_latest_pow_decision(&pow, &mut pending).await;
        assert_eq!(
            pow.waited(),
            vec![hashes[0], hashes[1], hashes[2], hashes[6]]
        );
        assert!(pending.is_empty());
    }

    #[tokio::test]
    async fn pow_lead_window_blocks_before_fifth_commit() {
        use std::sync::atomic::AtomicUsize;

        struct GatingPowHandler {
            waited: Mutex<Vec<H256>>,
            wait_started: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }

        #[async_trait::async_trait]
        impl PowInterface for GatingPowHandler {
            async fn next_pivot_decision(
                &self, _parent_decision: H256,
            ) -> Option<(u64, H256)> {
                None
            }

            fn validate_proposal_pivot_decision(
                &self, _parent_decision: H256, _me_decision: H256,
            ) -> bool {
                true
            }

            fn get_staking_events(
                &self, _parent_height: u64, _me_height: u64,
                _parent_decision: H256, _me_decision: H256,
            ) -> anyhow::Result<Vec<pow_types::StakingEvent>> {
                Ok(vec![])
            }

            async fn wait_for_initialization(&self, last_decision: H256) {
                self.waited.lock().push(last_decision);
                self.wait_started.notify_one();
                self.release.notified().await;
            }

            fn is_normal_phase(&self) -> bool { false }
        }

        let pow = Arc::new(GatingPowHandler {
            waited: Mutex::new(Vec::new()),
            wait_started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let committed = Arc::new(AtomicUsize::new(0));
        let hashes: Vec<H256> =
            (1u64..=5).map(H256::from_low_u64_be).collect();

        let pow_task = Arc::clone(&pow);
        let committed_task = Arc::clone(&committed);
        let hashes_task = hashes.clone();
        let task = tokio::spawn(async move {
            let mut pending = VecDeque::new();
            for h in hashes_task {
                reserve_pow_lead_slot(
                    pow_task.as_ref(),
                    &mut pending,
                    POS_CATCHUP_POW_LEAD_EPOCHS,
                )
                .await;
                committed_task.fetch_add(1, AtomicOrdering::SeqCst);
                pending.push_back(h);
            }
            drain_latest_pow_decision(pow_task.as_ref(), &mut pending).await;
            pending
        });

        pow.wait_started.notified().await;
        assert_eq!(
            committed.load(AtomicOrdering::SeqCst),
            POS_CATCHUP_POW_LEAD_EPOCHS
        );
        assert_eq!(*pow.waited.lock(), vec![hashes[0]]);

        // Release wait for hashes[0] so epoch 5 commits, then wait for tail drain.
        pow.release.notify_one();
        pow.wait_started.notified().await;
        assert_eq!(committed.load(AtomicOrdering::SeqCst), 5);
        assert_eq!(*pow.waited.lock(), vec![hashes[0], hashes[4]]);

        pow.release.notify_one();
        let remaining = task.await.expect("task should complete");
        assert!(remaining.is_empty());
    }

    #[tokio::test]
    async fn mid_batch_error_drains_latest_pending_pow_decision() {
        let pow = RecordingPowHandler::new();
        let mut pending = VecDeque::new();
        let hashes: Vec<H256> =
            (1u64..=4).map(H256::from_low_u64_be).collect();

        // Simulate 3 committed epochs (< POS_CATCHUP_POW_LEAD_EPOCHS), then a
        // mid-batch sync failure on epoch 4.
        for h in &hashes[..3] {
            reserve_pow_lead_slot(
                &pow,
                &mut pending,
                POS_CATCHUP_POW_LEAD_EPOCHS,
            )
            .await;
            pending.push_back(*h);
        }
        assert!(pow.waited().is_empty());

        reserve_pow_lead_slot(&pow, &mut pending, POS_CATCHUP_POW_LEAD_EPOCHS)
            .await;
        drain_latest_pow_decision(&pow, &mut pending).await;
        assert_eq!(pow.waited(), vec![hashes[2]]);
        assert!(pending.is_empty());
    }

    #[tokio::test]
    async fn failing_epoch_committed_pivot_is_drained_on_error() {
        let hashes: Vec<H256> =
            (1u64..=4).map(H256::from_low_u64_be).collect();

        // Case 1: First epoch (pending empty) fails after committing a QC.
        let pow = RecordingPowHandler::new();
        let mut pending = VecDeque::new();
        record_failing_epoch_committed_pivot(&mut pending, 0, 5, Some(hashes[0]));
        drain_latest_pow_decision(&pow, &mut pending).await;
        assert_eq!(pow.waited(), vec![hashes[0]]);
        assert!(pending.is_empty());

        // Case 2: Later epoch fails after committing a QC with earlier epochs pending.
        let pow = RecordingPowHandler::new();
        let mut pending = VecDeque::from(vec![hashes[0], hashes[1]]);
        record_failing_epoch_committed_pivot(
            &mut pending,
            5,
            10,
            Some(hashes[2]),
        );
        drain_latest_pow_decision(&pow, &mut pending).await;
        assert_eq!(pow.waited(), vec![hashes[2]]);
        assert!(pending.is_empty());

        // Case 3a: First epoch fails before any commit.
        let pow = RecordingPowHandler::new();
        let mut pending = VecDeque::new();
        record_failing_epoch_committed_pivot(&mut pending, 10, 10, Some(hashes[3]));
        drain_latest_pow_decision(&pow, &mut pending).await;
        assert!(pow.waited().is_empty());
        assert!(pending.is_empty());

        // Case 3b: Later epoch fails before any commit; drain latest earlier epoch.
        let pow = RecordingPowHandler::new();
        let mut pending = VecDeque::from(vec![hashes[0], hashes[1]]);
        record_failing_epoch_committed_pivot(&mut pending, 10, 10, Some(hashes[3]));
        drain_latest_pow_decision(&pow, &mut pending).await;
        assert_eq!(pow.waited(), vec![hashes[1]]);
        assert!(pending.is_empty());
    }

    #[test]
    fn lazy_epoch_verifiers_advance_on_demand() {
        use diem_crypto::{PrivateKey, Uniform};
        use diem_types::{block_info::BlockInfo, ledger_info::LedgerInfo};
        use std::collections::BTreeMap;

        let make_verifier = |id: u8| {
            let key = ConsensusPrivateKey::generate_for_testing();
            let addr = AccountAddress::new([id; AccountAddress::LENGTH]);
            (
                addr,
                ValidatorVerifier::new_single(addr, key.public_key(), None),
            )
        };
        let make_li = |epoch: u64, next_epoch_state: Option<EpochState>| {
            let block_info = BlockInfo::new(
                epoch,
                1,
                HashValue::zero(),
                HashValue::zero(),
                0,
                0,
                next_epoch_state,
                None,
            );
            LedgerInfoWithSignatures::new(
                LedgerInfo::new(block_info, HashValue::zero()),
                BTreeMap::new(),
            )
        };

        let (addr10, v10) = make_verifier(10);
        let (addr11, v11) = make_verifier(11);
        let (addr12, v12) = make_verifier(12);
        let (_, v13) = make_verifier(13);

        let mut lazy = LazyEpochVerifiers::new(10, v10);

        // Stale prefix does not advance expected epoch.
        let stale = make_li(9, Some(EpochState::new(10, v11.clone(), vec![])));
        assert!(lazy.take_for(&stale).is_none());

        // Epoch 10 yields v10 and advances to 11.
        let li10 = make_li(10, Some(EpochState::new(11, v11, vec![])));
        let got10 = lazy.take_for(&li10).expect("epoch 10 verifier");
        assert_eq!(
            got10.get_ordered_account_addresses_iter().collect::<Vec<_>>(),
            vec![addr10]
        );

        // Dropping epoch 11's verifier still advances to epoch 12.
        let li11 = make_li(11, Some(EpochState::new(12, v12, vec![])));
        let got11 = lazy.take_for(&li11).expect("epoch 11 verifier");
        assert_eq!(
            got11.get_ordered_account_addresses_iter().collect::<Vec<_>>(),
            vec![addr11]
        );
        drop(got11);

        // Gap epoch 13 returns None without advancing past 12.
        let li13 = make_li(13, Some(EpochState::new(14, v13.clone(), vec![])));
        assert!(lazy.take_for(&li13).is_none());

        // Epoch 12 still yields v12.
        let li12 = make_li(12, Some(EpochState::new(13, v13, vec![])));
        let got12 = lazy.take_for(&li12).expect("epoch 12 verifier");
        assert_eq!(
            got12.get_ordered_account_addresses_iter().collect::<Vec<_>>(),
            vec![addr12]
        );
    }

    #[tokio::test]
    async fn prefetch_queue_aborts_remaining_tasks_on_drop() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let mut queue = PrefetchQueue::default();
        let handle = tokio::spawn(async move {
            let _sig = DropSignal(Some(tx));
            let _ = started_tx.send(());
            std::future::pending::<anyhow::Result<Vec<Block>>>().await
        });
        queue.push(10, handle);
        started_rx.await.expect("task should start before drop");
        drop(queue);

        tokio::time::timeout(Duration::from_secs(1), &mut rx)
            .await
            .expect("aborted task should drop signal promptly")
            .expect("drop signal sent");
    }

    #[tokio::test]
    async fn popped_prefetch_handle_aborts_task_when_cancelled() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let mut queue = PrefetchQueue::default();
        let handle = tokio::spawn(async move {
            let _sig = DropSignal(Some(tx));
            let _ = started_tx.send(());
            std::future::pending::<anyhow::Result<Vec<Block>>>().await
        });
        queue.push(10, handle);
        started_rx.await.expect("task should start before pop");

        let popped = queue.pop_for_epoch(10).expect("handle for epoch 10");
        {
            let join_fut = popped.join();
            tokio::pin!(join_fut);
            let poll = futures::poll!(&mut join_fut);
            assert!(poll.is_pending());
        }

        tokio::time::timeout(Duration::from_secs(1), &mut rx)
            .await
            .expect("cancelled await should abort task promptly")
            .expect("drop signal sent");
    }

    #[test]
    fn is_prefetch_complete_requires_tail_at_root_or_local() {
        use consensus_types::{
            quorum_cert::QuorumCert, vote_data::VoteData,
        };
        use diem_crypto::{hash::CryptoHash, Uniform};
        use diem_types::{
            block_info::BlockInfo, ledger_info::LedgerInfo,
            validator_signer::ValidatorSigner,
        };
        use std::collections::{BTreeMap, HashSet};

        let key = ConsensusPrivateKey::generate_for_testing();
        let signer = ValidatorSigner::new(AccountAddress::new([1u8; 32]), key, None);
        let make_qc = |round: Round, id: HashValue, parent_id: HashValue| {
            let info = BlockInfo::new(1, round, id, HashValue::zero(), 0, round, None, None);
            let parent = BlockInfo::new(
                1,
                round.saturating_sub(1),
                parent_id,
                HashValue::zero(),
                0,
                round.saturating_sub(1),
                None,
                None,
            );
            let data = VoteData::new(info, parent);
            let li = LedgerInfo::new(data.proposed().clone(), data.hash());
            QuorumCert::new(data, LedgerInfoWithSignatures::new(li, BTreeMap::new()))
        };

        let id0 = HashValue::zero();
        let qc0 = make_qc(0, id0, id0);
        let b1 = Block::new_proposal(vec![], 1, 1, qc0, &signer);
        let qc1 = make_qc(1, b1.id(), id0);
        let b2 = Block::new_proposal(vec![], 2, 2, qc1, &signer);
        let qc2 = make_qc(2, b2.id(), b1.id());
        let b3 = Block::new_proposal(vec![], 3, 3, qc2, &signer);
        let qc3 = make_qc(3, b3.id(), b2.id());
        let b4 = Block::new_proposal(vec![], 4, 4, qc3, &signer);

        let empty: HashSet<HashValue> = HashSet::new();

        // 1. Local target is complete even with None prefetch.
        let mut local = HashSet::new();
        local.insert(b4.id());
        assert!(is_prefetch_complete(b4.id(), 0, None, |id| local.contains(&id)));

        // 2. Tip-only prefetch whose QC is above root and not local -> false.
        assert!(!is_prefetch_complete(
            b4.id(),
            0,
            Some(&[b4.clone()]),
            |id| empty.contains(&id),
        ));

        // 3. Partial chain ending above root -> false.
        assert!(!is_prefetch_complete(
            b4.id(),
            0,
            Some(&[b4.clone(), b3.clone()]),
            |id| empty.contains(&id),
        ));

        // 4. Non-contiguous chain (gap missing b3) -> false.
        assert!(!is_prefetch_complete(
            b4.id(),
            0,
            Some(&[b4.clone(), b2.clone(), b1.clone()]),
            |id| empty.contains(&id),
        ));

        // 5. Full chain reaching root round -> true.
        assert!(is_prefetch_complete(
            b4.id(),
            0,
            Some(&[b4.clone(), b3.clone(), b2.clone(), b1.clone()]),
            |id| empty.contains(&id),
        ));

        // 6. Partial chain whose tail's QC is already local -> true.
        let mut local_b2 = HashSet::new();
        local_b2.insert(b2.id());
        assert!(is_prefetch_complete(
            b4.id(),
            0,
            Some(&[b4.clone(), b3.clone()]),
            |id| local_b2.contains(&id),
        ));
    }
}
