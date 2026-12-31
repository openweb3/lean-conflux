use cfx_types::H256;
use cfxcore::pow::{ProofOfWorkProblem, ProofOfWorkSolution};
use primitives::Block;
use std::{
    collections::VecDeque,
    time::{self, Instant},
};
use time::Duration;

#[derive(Clone, Debug)]
pub(crate) struct MineJob {
    block: Block,
    problem: ProofOfWorkProblem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AssembleFailureMeta {
    pub txpool_tip: H256,
    pub consensus_tip: H256,
    pub consensus_state_tip: H256,
    pub missing_difficulty_history: bool,
}

pub(crate) struct MineState {
    job_history: VecDeque<MineJob>,
    mining_job: Option<MineJob>,
    last_notify_at: Instant,
    last_assemble_at: Instant,
    last_failed_assemble: Option<(AssembleFailureMeta, Instant)>,
    history_capacity: usize,
}

impl MineState {
    /// Creates a new job cache with the specified history capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        MineState {
            job_history: VecDeque::with_capacity(capacity),
            mining_job: None,
            last_notify_at: Instant::now(),
            last_assemble_at: Instant::now(),
            last_failed_assemble: None,
            history_capacity: capacity,
        }
    }

    pub fn mining_block(&self) -> Option<&Block> {
        self.mining_job.as_ref().map(|job| &job.block)
    }

    pub fn last_assemble_elapsed(&self) -> Duration {
        self.last_assemble_at.elapsed()
    }

    pub fn last_failed_assemble(&self) -> Option<(AssembleFailureMeta, Instant)> {
        self.last_failed_assemble
    }

    /// Clear the active mining job if its parent differs from the live
    /// consensus tip, keeping `job_history` intact for in-flight solutions and
    /// leaving `last_assemble_at` unchanged.
    ///
    /// Returns `true` if an active job was cleared.
    pub fn invalidate_stale_job(&mut self, current_consensus_tip: H256) -> bool {
        if self
            .mining_job
            .as_ref()
            .is_some_and(|job| {
                *job.block.block_header.parent_hash() != current_consensus_tip
            })
        {
            self.mining_job = None;
            return true;
        }
        false
    }

    pub fn record_failed_assemble(&mut self, meta: AssembleFailureMeta) -> bool {
        let current_consensus_tip = meta.consensus_tip;
        self.last_failed_assemble = Some((meta, Instant::now()));
        // Invalidate the active job against the live consensus tip rather than
        // a potentially lagging txpool snapshot, keeping `job_history` intact
        // for in-flight solutions and leaving `last_assemble_at` unchanged.
        self.invalidate_stale_job(current_consensus_tip)
    }

    #[cfg(test)]
    pub fn set_last_notify_at_for_test(&mut self, at: Instant) {
        self.last_notify_at = at;
    }

    #[cfg(test)]
    pub fn set_last_assemble_at_for_test(&mut self, at: Instant) {
        self.last_assemble_at = at;
    }

    #[cfg(test)]
    pub fn record_failed_assemble_at(
        &mut self, meta: AssembleFailureMeta, at: Instant,
    ) {
        self.last_failed_assemble = Some((meta, at));
    }

    pub fn touch_last_assemble(&mut self) {
        self.last_assemble_at = Instant::now();
    }

    pub fn touch_last_notify(&mut self) {
        self.last_notify_at = Instant::now();
    }

    /// Sets a new mining job as the current one and adds it to the history.
    ///
    /// This should be called whenever a new block template is created.
    pub fn update_job(&mut self, block: Block, problem: ProofOfWorkProblem) {
        if self.job_history.len() == self.history_capacity {
            self.job_history.pop_front();
        }
        let new_job = MineJob { block, problem };
        self.job_history.push_back(new_job.clone());
        self.mining_job = Some(new_job);
        self.last_failed_assemble = None;
        self.last_assemble_at = Instant::now();
    }

    /// Validates a proof-of-work solution against the job history.
    ///
    /// If the solution is valid for any recent job, this method returns the
    /// corresponding block and clears the current job.
    pub fn validate_and_claim_solution(
        &mut self, solution: &ProofOfWorkSolution,
        validate: impl Fn(&ProofOfWorkProblem, &ProofOfWorkSolution) -> bool,
    ) -> Option<Block> {
        let result = self
            .job_history
            .iter()
            .find(|job| validate(&job.problem, solution))
            .map(|job| job.block.clone());

        if result.is_some() {
            // Clear current mining info after a solution is found
            self.mining_job = None;
        }
        result
    }

    /// Checks if it's time to re-notify miners of the current proof-of-work
    /// problem.
    ///
    /// This is a heartbeat mechanism to ensure that new or temporarily
    /// disconnected miners receive the current job.
    pub fn check_for_renotification(&self) -> Option<ProofOfWorkProblem> {
        let MineJob { problem, .. } = self.mining_job.as_ref()?;
        if self.last_notify_at.elapsed() > Duration::from_secs(60) {
            Some(*problem)
        } else {
            None
        }
    }
}
