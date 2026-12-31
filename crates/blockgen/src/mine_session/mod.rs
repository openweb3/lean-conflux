mod state;

use crate::{
    assembler::AssembleBlockErrorKind,
    miner::{has_zero_high_nonce, stratum::IN_FLIGHT_SOLUTION_GRACE_PERIOD},
    BlockGenerator, MineWorker, SolutionReceiver,
};
use cfxcore::pow::ProofOfWorkProblem;
use log::{debug, trace, warn};
use std::{
    ops::Deref,
    thread,
    time::{self, Duration, Instant},
};

pub(crate) use state::DISPLACED_JOB_GRACE_PERIOD;
use state::{AssembleFailureMeta, MineState};

// A maximum interval to update the mining block
const BLOCK_FORCE_UPDATE_INTERVAL: Duration = Duration::from_secs(10);
// Throttle missing-difficulty readiness probes during assembly backoff.
const DIFFICULTY_PROBE_INTERVAL: Duration = Duration::from_secs(1);
// Avoid busy loop: sleep for 30ms if the current loop iteration does nothing
const BLOCKGEN_LOOP_SLEEP_DURATION: Duration = time::Duration::from_millis(30);

pub(crate) struct MiningSession<'a> {
    bg: &'a BlockGenerator,
    miner: &'a dyn MineWorker,
    solution_rx: SolutionReceiver,
    state: MineState,
    worker_has_problem: bool,
}

impl<'a> MiningSession<'a> {
    pub fn new(
        bg: &'a BlockGenerator, miner: &'a dyn MineWorker,
        solution_rx: SolutionReceiver,
    ) -> Self {
        let state =
            MineState::with_capacity(bg.pow_config.pow_problem_window_size);

        MiningSession {
            bg,
            miner,
            solution_rx,
            state,
            worker_has_problem: false,
        }
    }

    pub fn run(mut self) {
        while self.bg.is_running() {
            // TODO: #transations TBD
            if !self.should_mine() {
                self.enter_catch_up_pause();
                thread::sleep(BLOCKGEN_LOOP_SLEEP_DURATION);
                continue;
            }

            if self.drain_pending_solutions() {
                continue;
            }
            if self.is_mining_block_outdated() {
                // Compute new mining task and send to workers
                self.update_mining_task();
            }
            // Pull the mining solution
            self.process_pending_solutions();
        }
    }

    fn enter_catch_up_pause(&mut self) {
        Self::pause_and_retire_presync_work(
            &mut self.state,
            &mut self.worker_has_problem,
            self.miner,
            &self.solution_rx,
        );
    }

    fn pause_and_retire_presync_work(
        state: &mut MineState, worker_has_problem: &mut bool,
        miner: &dyn MineWorker, solution_rx: &SolutionReceiver,
    ) {
        if *worker_has_problem {
            miner.clear_problem();
            *worker_has_problem = false;
        }
        state.retire_all_jobs();
        while solution_rx.try_recv().is_ok() {}
    }

    fn should_mine(&self) -> bool {
        self.pow_config.test_mode || !self.sync.catch_up_mode()
    }

    /// Check if we need to mine on a new block
    fn is_mining_block_outdated(&mut self) -> bool {
        // TODO: update the logic here.

        let consensus_tip = self.consensus.best_block_hash();
        let consensus_state_tip =
            self.consensus.inner.read_recursive().try_best_state_block_hash();
        if consensus_state_tip.is_none() {
            Self::sync_worker_during_backoff(
                &mut self.state,
                &mut self.worker_has_problem,
                self.miner,
                consensus_tip,
            );
            return false;
        }
        let txpool_tip = self.assembler.txpool_best_block_hash();
        let consensus = &self.bg.consensus;
        if Self::should_backoff_failed_assemble(
            &mut self.state,
            txpool_tip,
            consensus_tip,
            consensus_state_tip,
            Instant::now(),
            |parent| consensus.try_expected_difficulty(&parent).is_some(),
        ) {
            Self::sync_worker_during_backoff(
                &mut self.state,
                &mut self.worker_has_problem,
                self.miner,
                consensus_tip,
            );
            return false;
        }

        let Some(block) = self.state.mining_block() else {
            return true;
        };

        // 1st Check: if the parent block changed
        if consensus_tip != *block.block_header.parent_hash() {
            return true;
        }

        // 2nd Check: if the last block is too old, we will generate a new
        // block. Checking transaction updates and referees might be
        // costly and the trade-off is unclear here. It is simple to
        // just enforce a time here.

        self.state.last_assemble_elapsed() > BLOCK_FORCE_UPDATE_INTERVAL
    }

    fn sync_worker_during_backoff(
        state: &mut MineState, worker_has_problem: &mut bool,
        miner: &dyn MineWorker, consensus_tip: cfx_types::H256,
    ) {
        state.invalidate_stale_job(consensus_tip);
        if state.mining_block().is_none() && *worker_has_problem {
            miner.clear_problem();
            state.mark_active_jobs_for_grace(IN_FLIGHT_SOLUTION_GRACE_PERIOD);
            *worker_has_problem = false;
        }
    }

    fn clear_miner_problem(&mut self) {
        if self.worker_has_problem {
            self.miner.clear_problem();
            self.state
                .mark_active_jobs_for_grace(IN_FLIGHT_SOLUTION_GRACE_PERIOD);
            self.worker_has_problem = false;
        }
    }

    fn should_backoff_failed_assemble<F>(
        state: &mut MineState, txpool_tip: cfx_types::H256,
        consensus_tip: cfx_types::H256,
        consensus_state_tip: Option<cfx_types::H256>, now: Instant,
        is_difficulty_ready: F,
    ) -> bool
    where
        F: FnOnce(cfx_types::H256) -> bool,
    {
        if let Some((failed, failed_at)) = state.last_failed_assemble() {
            if failed.txpool_tip == txpool_tip
                && failed.consensus_tip == consensus_tip
                && failed.consensus_state_tip == consensus_state_tip
                && now.saturating_duration_since(failed_at)
                    < BLOCK_FORCE_UPDATE_INTERVAL
            {
                if failed.missing_difficulty_history
                    && state.should_probe_difficulty(
                        now,
                        DIFFICULTY_PROBE_INTERVAL,
                    )
                    && is_difficulty_ready(failed.difficulty_parent)
                {
                    return false;
                }
                return true;
            }
        }
        false
    }

    fn update_mining_task(&mut self) {
        let next_mining_block = match self
            .assembler
            .try_assemble_new_mining_block(None)
        {
            Ok(block) => block,
            Err(e) => {
                warn!("Deferring mining task assembly: {}", e);
                let consensus_tip = self.consensus.best_block_hash();
                let consensus_state_tip = self
                    .consensus
                    .inner
                    .read_recursive()
                    .try_best_state_block_hash();
                self.state.record_failed_assemble(AssembleFailureMeta {
                    txpool_tip: e.txpool_tip,
                    difficulty_parent: e.best_block_hash,
                    consensus_tip,
                    consensus_state_tip,
                    missing_difficulty_history: e.kind
                        == AssembleBlockErrorKind::MissingDifficultyHistory,
                });
                if self.state.mining_block().is_none() {
                    self.clear_miner_problem();
                }
                return;
            }
        };
        if self.drain_pending_solutions() {
            return;
        }
        self.state.touch_last_assemble();

        let problem = ProofOfWorkProblem::from_block_header(
            &next_mining_block.block_header,
        );

        if self.state.update_job(next_mining_block, problem) {
            self.send_problem(problem);
        }
    }

    fn drain_pending_solutions(&mut self) -> bool {
        let pow = &self.bg.pow;
        let sync = &self.bg.sync;
        let bg = self.bg;
        Self::drain_pending_solutions_with(
            &mut self.state,
            &self.solution_rx,
            |p, s| has_zero_high_nonce(s) && pow.validate(p, s),
            |parent| {
                sync.get_synchronization_graph()
                    .contains_block_header(parent)
            },
            |block| bg.on_mined_block(block),
        )
    }

    fn drain_pending_solutions_with<V, P, O>(
        state: &mut MineState, solution_rx: &SolutionReceiver, validate_pow: V,
        parent_in_sync_graph: P, mut on_mined: O,
    ) -> bool
    where
        V: Fn(&ProofOfWorkProblem, &cfxcore::pow::ProofOfWorkSolution) -> bool,
        P: Fn(&cfx_types::H256) -> bool,
        O: FnMut(primitives::Block),
    {
        while let Ok(submitted) = solution_rx.try_recv() {
            debug!("new solution: {:?}", submitted);

            if let Some(mut mined_block) =
                state.validate_and_claim_solution(&submitted, &validate_pow)
            {
                let parent_hash = *mined_block.block_header.parent_hash();
                if !parent_in_sync_graph(&parent_hash) {
                    warn!(
                        "Discarding mined solution whose parent {:?} is no longer in sync graph",
                        parent_hash
                    );
                    continue;
                }
                mined_block.block_header.set_nonce(submitted.solution.nonce);
                mined_block.block_header.compute_hash();

                on_mined(mined_block);
                return true;
            } else {
                warn!(
                    "Received invalid solution from miner: nonce = {}!",
                    &submitted.solution.nonce
                );
            }
        }
        state.prune_expired_grace_jobs(Instant::now());
        false
    }

    /// Pull mining solution from the workers
    fn process_pending_solutions(&mut self) {
        if self.drain_pending_solutions() {
            return;
        }

        // The solution channel is empty, or all pending solutions were invalid.
        // We should ensure if the miner has current job.
        self.ensure_miner_has_current_work();
        // Avoid busy-waiting
        thread::sleep(BLOCKGEN_LOOP_SLEEP_DURATION);
    }

    /// We will send out heartbeat because newcomers or
    /// disconnected people may lose the previous message
    fn ensure_miner_has_current_work(&mut self) {
        if !self.pow_config.use_stratum() {
            return;
        }

        if let Some(problem) = self.state.check_for_renotification() {
            self.send_problem(problem);
        }
    }

    fn send_problem(&mut self, problem: ProofOfWorkProblem) {
        self.miner.receive_problem(problem);
        self.worker_has_problem = true;

        trace!("send problem: {:?}", problem);
        self.state.touch_last_notify();
    }
}

impl<'a> Deref for MiningSession<'a> {
    type Target = BlockGenerator;

    fn deref(&self) -> &Self::Target { self.bg }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::miner::SubmittedSolution;
    use cfx_types::H256;
    use std::time::Instant;

    #[test]
    fn test_failed_assemble_backoff_respects_tip_and_interval() {
        let mut state = MineState::with_capacity(4);
        let tip_a = H256::from_low_u64_be(1);
        let tip_b = H256::from_low_u64_be(2);
        let state_a = Some(H256::from_low_u64_be(10));
        let state_b = Some(H256::from_low_u64_be(20));
        let now = Instant::now();

        assert!(!MiningSession::should_backoff_failed_assemble(
            &mut state,
            tip_a,
            tip_b,
            state_a,
            now,
            |_| false,
        ));

        let meta = AssembleFailureMeta {
            txpool_tip: tip_a,
            difficulty_parent: H256::from_low_u64_be(99),
            consensus_tip: tip_b,
            consensus_state_tip: state_a,
            missing_difficulty_history: true,
        };
        // Failure backs off while txpool, consensus tip, consensus state tip,
        // and missing difficulty prerequisite are unchanged.
        state.record_failed_assemble_at(meta, now);
        assert!(MiningSession::should_backoff_failed_assemble(
            &mut state,
            tip_a,
            tip_b,
            state_a,
            now + Duration::from_millis(30),
            |_| panic!("should not probe difficulty within throttle interval"),
        ));
        // Stops backing off immediately when txpool, consensus tip, or state
        // tip advances.
        assert!(!MiningSession::should_backoff_failed_assemble(
            &mut state,
            tip_b,
            tip_b,
            state_a,
            now + Duration::from_millis(60),
            |_| false,
        ));
        assert!(!MiningSession::should_backoff_failed_assemble(
            &mut state,
            tip_a,
            tip_a,
            state_a,
            now + Duration::from_millis(60),
            |_| false,
        ));
        assert!(!MiningSession::should_backoff_failed_assemble(
            &mut state,
            tip_a,
            tip_b,
            state_b,
            now + Duration::from_millis(60),
            |_| false,
        ));
        // Once the probe throttle interval elapses, missing difficulty history
        // is probed on `difficulty_parent` (not `txpool_tip`) and clears
        // backoff immediately when ready.
        let mut probed = Vec::new();
        assert!(!MiningSession::should_backoff_failed_assemble(
            &mut state,
            tip_a,
            tip_b,
            state_a,
            now + DIFFICULTY_PROBE_INTERVAL,
            |parent| {
                probed.push(parent);
                true
            },
        ));
        assert_eq!(probed, vec![H256::from_low_u64_be(99)]);

        // After backoff interval elapses, retry is allowed on the same tips.
        assert!(!MiningSession::should_backoff_failed_assemble(
            &mut state,
            tip_a,
            tip_b,
            state_a,
            now + BLOCK_FORCE_UPDATE_INTERVAL + Duration::from_secs(1),
            |_| false,
        ));
    }

    #[test]
    fn test_grace_template_preserved_for_late_solution_with_capacity_one() {
        let mut state = MineState::with_capacity(1);
        let parent_a = H256::from_low_u64_be(1);
        let parent_b = H256::from_low_u64_be(2);
        let block_a = primitives::Block::new(
            primitives::BlockHeaderBuilder::new()
                .with_parent_hash(parent_a)
                .with_height(1)
                .with_difficulty(1.into())
                .build(),
            vec![],
        );
        let block_b = primitives::Block::new(
            primitives::BlockHeaderBuilder::new()
                .with_parent_hash(parent_b)
                .with_height(2)
                .with_difficulty(1.into())
                .build(),
            vec![],
        );
        let problem_a =
            ProofOfWorkProblem::from_block_header(&block_a.block_header);
        let problem_b =
            ProofOfWorkProblem::from_block_header(&block_b.block_header);

        state.update_job(block_a, problem_a);
        state.mark_active_jobs_for_grace(IN_FLIGHT_SOLUTION_GRACE_PERIOD);
        state.update_job(block_b, problem_b);

        // Claiming a late solution for job A returns A's template and leaves
        // active job B untouched.
        let claimed_a = state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(problem_a.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution {
                        nonce: 1.into(),
                    },
                    submitted_at: Instant::now(),
                },
                |p, _| p.block_hash == problem_a.block_hash,
            )
            .expect("grace template A must remain claimable");
        assert_eq!(claimed_a.block_header.height(), 1);
        assert_eq!(
            state
                .mining_block()
                .expect("active job B must stay intact")
                .block_header
                .height(),
            2
        );
        // Second valid share for already-claimed template A must be rejected.
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(problem_a.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution {
                        nonce: 3.into(),
                    },
                    submitted_at: Instant::now(),
                },
                |p, _| p.block_hash == problem_a.block_hash,
            )
            .is_none());
        // Mismatched job_hash must not match job B.
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(H256::from_low_u64_be(0x9999)),
                    solution: cfxcore::pow::ProofOfWorkSolution {
                        nonce: 2.into(),
                    },
                    submitted_at: Instant::now(),
                },
                |_, _| true,
            )
            .is_none());
    }

    #[test]
    fn test_failed_assemble_invalidates_stale_job_without_resetting_age() {
        let mut state = MineState::with_capacity(4);
        let tip_a = H256::from_low_u64_be(1);
        let tip_b = H256::from_low_u64_be(2);
        let state_a = Some(H256::from_low_u64_be(10));
        let block_a = primitives::Block::new(
            primitives::BlockHeaderBuilder::new()
                .with_parent_hash(tip_a)
                .with_height(1)
                .with_difficulty(1.into())
                .build(),
            vec![],
        );
        let problem_a = ProofOfWorkProblem::from_block_header(&block_a.block_header);
        state.update_job(block_a, problem_a);

        let old_assemble = Instant::now() - Duration::from_secs(30);
        let old_notify = Instant::now() - Duration::from_secs(120);
        state.set_last_assemble_at_for_test(old_assemble);
        state.set_last_notify_at_for_test(old_notify);

        // Failure on a lagging txpool tip B while live consensus is still A
        // keeps the valid job on A intact without resetting its age.
        assert!(!state.record_failed_assemble(AssembleFailureMeta {
            txpool_tip: tip_b,
            difficulty_parent: tip_b,
            consensus_tip: tip_a,
            consensus_state_tip: state_a,
            missing_difficulty_history: false,
        }));
        assert!(state.mining_block().is_some());
        assert!(state.last_assemble_elapsed() >= Duration::from_secs(30));

        // Failure when live consensus has moved to B invalidates stale job A
        // (even if the failed txpool snapshot was still A) and stops heartbeat
        // re-broadcast, while preserving job_history for in-flight solutions.
        assert!(state.record_failed_assemble(AssembleFailureMeta {
            txpool_tip: tip_a,
            difficulty_parent: tip_a,
            consensus_tip: tip_b,
            consensus_state_tip: state_a,
            missing_difficulty_history: false,
        }));
        assert!(state.mining_block().is_none());
        assert!(!state.invalidate_stale_job(tip_b));
        assert!(state.check_for_renotification().is_none());
        assert!(state.last_assemble_elapsed() >= Duration::from_secs(30));
        let claimed = state.validate_and_claim_solution(
            &SubmittedSolution {
                job_hash: Some(problem_a.block_hash),
                solution: cfxcore::pow::ProofOfWorkSolution {
                    nonce: 0.into(),
                },
                submitted_at: Instant::now(),
            },
            |p, _| p.block_hash == problem_a.block_hash,
        );
        assert!(claimed.is_some());
    }

    #[test]
    fn test_backoff_clears_worker_once_after_solution_consumes_retained_job() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingMiner {
            clears: AtomicUsize,
        }

        impl MineWorker for CountingMiner {
            fn receive_problem(&self, _problem: ProofOfWorkProblem) {}
            fn clear_problem(&self) {
                self.clears.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mut state = MineState::with_capacity(4);
        let tip_a = H256::from_low_u64_be(1);
        let tip_b = H256::from_low_u64_be(2);
        let state_a = Some(H256::from_low_u64_be(10));
        let block_a = primitives::Block::new(
            primitives::BlockHeaderBuilder::new()
                .with_parent_hash(tip_a)
                .with_height(1)
                .with_difficulty(1.into())
                .build(),
            vec![],
        );
        let problem_a =
            ProofOfWorkProblem::from_block_header(&block_a.block_header);
        state.update_job(block_a, problem_a);
        let mut worker_has_problem = true;
        let miner = CountingMiner {
            clears: AtomicUsize::new(0),
        };

        // Failed assemble on lagging txpool tip B keeps active job A intact.
        assert!(!state.record_failed_assemble(AssembleFailureMeta {
            txpool_tip: tip_b,
            difficulty_parent: tip_b,
            consensus_tip: tip_a,
            consensus_state_tip: state_a,
            missing_difficulty_history: false,
        }));
        assert!(state.mining_block().is_some());

        // A valid solution consumes job A while backoff stays active.
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(problem_a.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution {
                        nonce: 0.into()
                    },
                    submitted_at: Instant::now(),
                },
                |p, _| p.block_hash == problem_a.block_hash,
            )
            .is_some());
        assert!(state.mining_block().is_none());

        // Next backoff tick pauses the worker once even though
        // `invalidate_stale_job` returns false, and subsequent ticks do not
        // send redundant clears.
        MiningSession::sync_worker_during_backoff(
            &mut state,
            &mut worker_has_problem,
            &miner,
            tip_a,
        );
        assert_eq!(miner.clears.load(Ordering::SeqCst), 1);
        assert!(!worker_has_problem);

        MiningSession::sync_worker_during_backoff(
            &mut state,
            &mut worker_has_problem,
            &miner,
            tip_b,
        );
        assert_eq!(miner.clears.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_zero_capacity_normalizes_to_one_and_checks_submitted_at_deadline() {
        let mut state = MineState::with_capacity(0);
        let make_block = |h: u64| {
            let block = primitives::Block::new(
                primitives::BlockHeaderBuilder::new()
                    .with_parent_hash(H256::from_low_u64_be(h))
                    .with_height(h)
                    .with_difficulty(1.into())
                    .build(),
                vec![],
            );
            let prob = ProofOfWorkProblem::from_block_header(&block.block_header);
            (block, prob)
        };

        let (b0, p0) = make_block(1);
        state.update_job(b0, p0);
        let submitted_before = Instant::now();
        state.mark_active_jobs_for_grace(Duration::from_millis(2));
        // Sleep past the grace deadline before dequeueing.
        std::thread::sleep(Duration::from_millis(5));
        let submitted_after = Instant::now();

        // A share accepted after the deadline must be rejected.
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(p0.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution { nonce: 1.into() },
                    submitted_at: submitted_after,
                },
                |p, _| p.block_hash == p0.block_hash,
            )
            .is_none());

        // A share accepted before the deadline must still be claimed.
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(p0.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution { nonce: 2.into() },
                    submitted_at: submitted_before,
                },
                |p, _| p.block_hash == p0.block_hash,
            )
            .is_some());

        // >8 rapid grace transitions preserve all unexpired grace templates.
        let jobs: Vec<_> = (10..22).map(make_block).collect();
        for (b, p) in &jobs {
            state.update_job(b.clone(), *p);
            state.mark_active_jobs_for_grace(Duration::from_secs(5));
        }
        let earliest = jobs[0].1;
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(earliest.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution { nonce: 9.into() },
                    submitted_at: Instant::now(),
                },
                |p, _| p.block_hash == earliest.block_hash,
            )
            .is_some());
    }

    #[test]
    fn test_displaced_active_job_retained_for_inflight_submission_with_capacity_one(
    ) {
        let mut state = MineState::with_capacity(1);
        let make_block = |id: u64| {
            let block = primitives::Block::new(
                primitives::BlockHeaderBuilder::new()
                    .with_parent_hash(H256::from_low_u64_be(id))
                    .with_height(id)
                    .with_difficulty(1.into())
                    .build(),
                vec![],
            );
            let prob = ProofOfWorkProblem::from_block_header(&block.block_header);
            (block, prob)
        };
        let (b1, p1) = make_block(100);
        let (b2, p2) = make_block(101);

        let before_replace = Instant::now();
        state.update_job(b1, p1);
        state.update_job(b2, p2);

        // Displaced job A must still be claimable for an in-flight share while
        // active job B stays intact.
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(p1.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution { nonce: 1.into() },
                    submitted_at: before_replace,
                },
                |p, _| p.block_hash == p1.block_hash,
            )
            .is_some());
        assert_eq!(
            state.mining_block().map(|b| b.block_header.height()),
            Some(101)
        );
        // Second share for already-claimed job A must be rejected.
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(p1.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution { nonce: 2.into() },
                    submitted_at: before_replace,
                },
                |p, _| p.block_hash == p1.block_hash,
            )
            .is_none());

        // Another displaced job is pruned once DISPLACED_JOB_GRACE_PERIOD +
        // GRACE_RETENTION_SLACK elapses.
        let (b3, p3) = make_block(102);
        state.update_job(b3, p3);
        let past_retention = Instant::now() + Duration::from_secs(10);
        state.prune_expired_grace_jobs(past_retention);
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(p2.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution { nonce: 3.into() },
                    submitted_at: before_replace,
                },
                |p, _| p.block_hash == p2.block_hash,
            )
            .is_none());
    }

    #[test]
    fn test_claimed_job_hash_is_not_republished_on_identical_reassembly() {
        let mut state = MineState::with_capacity(2);
        let make_block = |id: u64| {
            let block = primitives::Block::new(
                primitives::BlockHeaderBuilder::new()
                    .with_parent_hash(H256::from_low_u64_be(id))
                    .with_height(id)
                    .with_difficulty(1.into())
                    .build(),
                vec![],
            );
            let prob = ProofOfWorkProblem::from_block_header(&block.block_header);
            (block, prob)
        };
        let (b1, p1) = make_block(200);
        let (b2, p2) = make_block(201);

        assert!(state.update_job(b1.clone(), p1));
        assert!(state
            .validate_and_claim_solution(
                &SubmittedSolution {
                    job_hash: Some(p1.block_hash),
                    solution: cfxcore::pow::ProofOfWorkSolution { nonce: 7.into() },
                    submitted_at: Instant::now(),
                },
                |p, _| p.block_hash == p1.block_hash,
            )
            .is_some());
        assert!(state.mining_block().is_none());

        // Reassembling the identical template hash before async consensus
        // processing completes must be skipped.
        assert!(!state.update_job(b1, p1));
        assert!(state.mining_block().is_none());

        // A distinct template hash is accepted normally.
        assert!(state.update_job(b2, p2));
        assert_eq!(
            state.mining_block().map(|b| b.block_header.height()),
            Some(201)
        );
    }

    #[test]
    fn test_catch_up_pause_clears_worker_and_retires_presync_jobs() {
        struct RecordingWorker {
            cleared: std::sync::atomic::AtomicUsize,
        }
        impl MineWorker for RecordingWorker {
            fn receive_problem(&self, _prob: ProofOfWorkProblem) {}
            fn clear_problem(&self) {
                self.cleared
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let mut state = MineState::with_capacity(2);
        let block = primitives::Block::new(
            primitives::BlockHeaderBuilder::new()
                .with_parent_hash(H256::from_low_u64_be(300))
                .with_height(300)
                .with_difficulty(1.into())
                .build(),
            vec![],
        );
        let prob = ProofOfWorkProblem::from_block_header(&block.block_header);
        assert!(state.update_job(block, prob));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(SubmittedSolution {
            job_hash: Some(prob.block_hash),
            solution: cfxcore::pow::ProofOfWorkSolution { nonce: 1.into() },
            submitted_at: Instant::now(),
        })
        .unwrap();

        let worker = RecordingWorker {
            cleared: std::sync::atomic::AtomicUsize::new(0),
        };
        let mut worker_has_problem = true;
        MiningSession::pause_and_retire_presync_work(
            &mut state,
            &mut worker_has_problem,
            &worker,
            &rx,
        );
        assert_eq!(
            worker.cleared.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(!worker_has_problem);
        assert!(state.mining_block().is_none());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_drain_discards_solution_when_parent_missing_from_sync_graph() {
        let mut state = MineState::with_capacity(2);
        let missing_parent = H256::from_low_u64_be(400);
        let block = primitives::Block::new(
            primitives::BlockHeaderBuilder::new()
                .with_parent_hash(missing_parent)
                .with_height(401)
                .with_difficulty(1.into())
                .build(),
            vec![],
        );
        let prob = ProofOfWorkProblem::from_block_header(&block.block_header);
        assert!(state.update_job(block, prob));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(SubmittedSolution {
            job_hash: Some(prob.block_hash),
            solution: cfxcore::pow::ProofOfWorkSolution { nonce: 9.into() },
            submitted_at: Instant::now(),
        })
        .unwrap();

        let mut submitted_count = 0usize;
        let accepted = MiningSession::drain_pending_solutions_with(
            &mut state,
            &rx,
            |p, _| p.block_hash == prob.block_hash,
            |parent| *parent != missing_parent,
            |_| submitted_count += 1,
        );
        assert!(!accepted);
        assert_eq!(submitted_count, 0);
        assert!(state.mining_block().is_none());
    }
}
