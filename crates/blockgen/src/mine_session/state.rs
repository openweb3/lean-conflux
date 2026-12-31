use crate::miner::SubmittedSolution;
use cfx_types::H256;
use cfxcore::pow::{ProofOfWorkProblem, ProofOfWorkSolution};
use primitives::Block;
use std::{
    collections::{HashSet, VecDeque},
    time::{self, Instant},
};
use time::Duration;

const GRACE_RETENTION_SLACK: Duration = Duration::from_secs(5);
pub(crate) const DISPLACED_JOB_GRACE_PERIOD: Duration = Duration::from_secs(2);
const RECENTLY_CLAIMED_CAPACITY: usize = 64;
const MAX_GRACE_JOBS: usize = 64;

#[derive(Clone, Debug)]
pub(crate) struct MineJob {
    block: Block,
    problem: ProofOfWorkProblem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AssembleFailureMeta {
    pub txpool_tip: H256,
    pub difficulty_parent: H256,
    pub consensus_tip: H256,
    pub consensus_state_tip: Option<H256>,
    pub missing_difficulty_history: bool,
}

pub(crate) struct MineState {
    job_history: VecDeque<(MineJob, Option<Instant>)>,
    recently_claimed: VecDeque<H256>,
    recently_claimed_set: HashSet<H256>,
    mining_job: Option<MineJob>,
    last_notify_at: Instant,
    last_assemble_at: Instant,
    last_failed_assemble: Option<(AssembleFailureMeta, Instant)>,
    last_difficulty_probe_at: Option<Instant>,
    history_capacity: usize,
}

impl MineState {
    /// Creates a new job cache with the specified history capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        MineState {
            job_history: VecDeque::with_capacity(capacity),
            recently_claimed: VecDeque::with_capacity(
                RECENTLY_CLAIMED_CAPACITY,
            ),
            recently_claimed_set: HashSet::with_capacity(
                RECENTLY_CLAIMED_CAPACITY,
            ),
            mining_job: None,
            last_notify_at: Instant::now(),
            last_assemble_at: Instant::now(),
            last_failed_assemble: None,
            last_difficulty_probe_at: None,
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

    pub fn should_probe_difficulty(
        &mut self, now: Instant, interval: Duration,
    ) -> bool {
        let should_probe = self
            .last_difficulty_probe_at
            .is_none_or(|t| now.saturating_duration_since(t) >= interval);
        if should_probe {
            self.last_difficulty_probe_at = Some(now);
        }
        should_probe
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

    fn cap_grace_jobs(&mut self) {
        let mut grace_count = self
            .job_history
            .iter()
            .filter(|(_, exp)| exp.is_some())
            .count();
        while grace_count > MAX_GRACE_JOBS {
            if let Some(pos) =
                self.job_history.iter().position(|(_, exp)| exp.is_some())
            {
                self.job_history.remove(pos);
                grace_count -= 1;
            } else {
                break;
            }
        }
    }

    pub fn mark_active_jobs_for_grace(&mut self, grace: Duration) {
        let deadline = Instant::now() + grace;
        for (_, expires_at) in self.job_history.iter_mut() {
            if expires_at.is_none() {
                *expires_at = Some(deadline);
            }
        }
        self.cap_grace_jobs();
    }

    /// Drop the active mining template and all retained job history (e.g. when
    /// entering catch-up mode where pre-sync parents may be cleared).
    pub fn retire_all_jobs(&mut self) {
        self.mining_job = None;
        self.job_history.clear();
    }

    pub fn prune_expired_grace_jobs(&mut self, now: Instant) {
        self.job_history.retain(|(_, expires_at)| {
            expires_at.is_none_or(|deadline| now < deadline + GRACE_RETENTION_SLACK)
        });
    }

    pub fn record_failed_assemble(&mut self, meta: AssembleFailureMeta) -> bool {
        let now = Instant::now();
        let current_consensus_tip = meta.consensus_tip;
        self.last_failed_assemble = Some((meta, now));
        self.last_difficulty_probe_at = Some(now);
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
        self.last_difficulty_probe_at = Some(at);
    }

    pub fn touch_last_assemble(&mut self) {
        self.last_assemble_at = Instant::now();
    }

    pub fn touch_last_notify(&mut self) {
        self.last_notify_at = Instant::now();
    }

    /// Sets a new mining job as the current one and adds it to the history.
    ///
    /// Returns `false` and skips installing the job when `problem.block_hash`
    /// was already claimed recently (e.g. reassembled from an unchanged txpool
    /// snapshot before `on_mined_block` is processed asynchronously).
    pub fn update_job(
        &mut self, block: Block, problem: ProofOfWorkProblem,
    ) -> bool {
        let now = Instant::now();
        if self.recently_claimed_set.contains(&problem.block_hash) {
            self.last_assemble_at = now;
            return false;
        }
        // Coalesce duplicate problem hashes so active updates don't leave
        // duplicate templates behind.
        if let Some(pos) = self
            .job_history
            .iter()
            .position(|(j, _)| j.problem.block_hash == problem.block_hash)
        {
            self.job_history.remove(pos);
        }
        // Only count active (non-grace) entries against `history_capacity`;
        // transition displaced active templates into a short-lived grace window
        // instead of dropping them immediately so in-flight Stratum shares
        // accepted before worker notification still match on the next drain.
        let mut active_count = self
            .job_history
            .iter()
            .filter(|(_, exp)| exp.is_none())
            .count();
        while active_count >= self.history_capacity {
            if let Some((_, exp)) =
                self.job_history.iter_mut().find(|(_, exp)| exp.is_none())
            {
                *exp = Some(now + DISPLACED_JOB_GRACE_PERIOD);
                active_count -= 1;
            } else {
                break;
            }
        }
        self.cap_grace_jobs();
        let new_job = MineJob { block, problem };
        self.job_history.push_back((new_job.clone(), None));
        self.mining_job = Some(new_job);
        self.last_failed_assemble = None;
        self.last_difficulty_probe_at = None;
        self.last_assemble_at = now;
        true
    }

    /// Validates a proof-of-work solution against job history using the
    /// solution's submission timestamp (`submitted.submitted_at`) so solutions
    /// accepted before a grace deadline are never dropped by dequeue latency.
    ///
    /// Removes the matched template from `job_history` so distinct shares for
    /// the same template cannot submit the same block repeatedly. If the
    /// claimed job is the current `mining_job`, clears `mining_job`; claiming
    /// a late grace template leaves any newer active job intact.
    pub fn validate_and_claim_solution(
        &mut self, submitted: &SubmittedSolution,
        validate: impl Fn(&ProofOfWorkProblem, &ProofOfWorkSolution) -> bool,
    ) -> Option<Block> {
        let pos = self.job_history.iter().position(|(job, expires_at)| {
            expires_at.is_none_or(|deadline| submitted.submitted_at < deadline)
                && submitted
                    .job_hash
                    .is_none_or(|h| job.problem.block_hash == h)
                && validate(&job.problem, &submitted.solution)
        })?;
        let (job, _) = self.job_history.remove(pos)?;
        let claimed_hash = job.problem.block_hash;
        if self.recently_claimed_set.insert(claimed_hash) {
            self.recently_claimed.push_back(claimed_hash);
            while self.recently_claimed.len() > RECENTLY_CLAIMED_CAPACITY {
                if let Some(evicted) = self.recently_claimed.pop_front() {
                    self.recently_claimed_set.remove(&evicted);
                }
            }
        }
        if self
            .mining_job
            .as_ref()
            .is_some_and(|active| active.problem.block_hash == claimed_hash)
        {
            self.mining_job = None;
        }
        Some(job.block)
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
