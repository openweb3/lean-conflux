use cfx_types::U256;
use cfxcore::pow::{PowComputer, ProofOfWorkProblem, ProofOfWorkSolution};
use log::{trace, warn};
use std::{
    sync::{
        mpsc::{self, TryRecvError},
        Arc,
    },
    thread,
    time::Duration,
};

/// This determined the frequency of checking a new PoW problem.
/// And the current mining speed in the Rust implementation is about 2 ms per
/// nonce.
const NONCES_PER_ATTEMPT: u64 = 20;
const FETCH_PROBLEM_INTERVAL: Duration = Duration::from_millis(100);

use crate::{BlockGenerator, SolutionReceiver};

use super::{MineWorker, SubmittedSolution};

pub struct CpuMinerCoordinator {
    problem_txs: Vec<mpsc::Sender<Option<ProofOfWorkProblem>>>,
}

impl CpuMinerCoordinator {
    /// Creates a new worker manager.
    pub fn spawn(
        bg: Arc<BlockGenerator>, num_worker: usize,
    ) -> (Self, SolutionReceiver) {
        let (solution_tx, solution_rx) = mpsc::channel();
        let mut problem_txs = vec![];
        for _ in 0..num_worker {
            let (problem_tx, problem_rx) = mpsc::channel();
            CpuMiner::spawn(bg.clone(), solution_tx.clone(), problem_rx);
            problem_txs.push(problem_tx);
        }

        (Self { problem_txs }, solution_rx)
    }
}

impl MineWorker for CpuMinerCoordinator {
    /// Receives a new problem and sends it to all workers.
    fn receive_problem(&self, problem: ProofOfWorkProblem) {
        for sender in &self.problem_txs {
            sender
                .send(Some(problem))
                .expect("Failed to send the PoW problem.");
        }
    }

    fn clear_problem(&self) {
        for sender in &self.problem_txs {
            let _ = sender.send(None);
        }
    }
}

pub struct CpuMiner {
    bg: Arc<BlockGenerator>,
    solution_tx: mpsc::Sender<SubmittedSolution>,
    problem_rx: mpsc::Receiver<Option<ProofOfWorkProblem>>,
}

impl CpuMiner {
    pub fn spawn(
        bg: Arc<BlockGenerator>,
        solution_tx: mpsc::Sender<SubmittedSolution>,
        problem_rx: mpsc::Receiver<Option<ProofOfWorkProblem>>,
    ) {
        let worker = CpuMiner {
            bg,
            solution_tx,
            problem_rx,
        };
        thread::Builder::new()
            .name("blockgen".into())
            .spawn(move || worker.run())
            .expect("only one blockgen thread, so it should not fail");
    }

    pub fn run(self) {
        use TryRecvError::*;

        let bg = &self.bg;
        let bg_pow = PowComputer::new(bg.pow_config.use_octopus());
        let mut maybe_problem = None;

        while bg.is_running() {
            match self.try_fetch_latest_problem() {
                Err(Disconnected) => return,
                Err(Empty) => {}
                Ok(new_problem) => maybe_problem = new_problem,
            };

            let Some(problem) = maybe_problem else {
                thread::sleep(FETCH_PROBLEM_INTERVAL);
                continue;
            };
            trace!("problem is {:?}", problem);
            let boundary = problem.boundary;
            let block_hash = problem.block_hash;
            let block_height = problem.block_height;

            let start_nonce: u64 = rand::random();
            let maybe_solution = (0..NONCES_PER_ATTEMPT)
                .filter_map(|offset| {
                    let nonce: U256 = start_nonce.wrapping_add(offset).into();
                    let hash =
                        bg_pow.compute(&nonce, &block_hash, block_height);
                    ProofOfWorkProblem::validate_hash_against_boundary(
                        &hash, &nonce, &boundary,
                    )
                    .then_some(nonce)
                })
                .next();

            if let Some(nonce) = maybe_solution {
                let send_res = self.solution_tx.send(SubmittedSolution {
                    job_hash: Some(block_hash),
                    solution: ProofOfWorkSolution { nonce },
                    submitted_at: std::time::Instant::now(),
                });
                if let Err(e) = send_res {
                    warn!("Proof of work send error {}", e);
                } else {
                    maybe_problem = None;
                }
            }
        }
    }

    /// Drain the channel to check the latest problem update.
    /// `Ok(None)` clears/pauses the current problem.
    fn try_fetch_latest_problem(
        &self,
    ) -> Result<Option<ProofOfWorkProblem>, TryRecvError> {
        try_fetch_latest_problem_from(&self.problem_rx)
    }
}

fn try_fetch_latest_problem_from(
    rx: &mpsc::Receiver<Option<ProofOfWorkProblem>>,
) -> Result<Option<ProofOfWorkProblem>, TryRecvError> {
    use TryRecvError::*;

    let mut latest: Option<Option<ProofOfWorkProblem>> = None;
    loop {
        let maybe_new_problem = rx.try_recv();
        trace!("new problem: {:?}", latest);
        match maybe_new_problem {
            Err(Empty) => break,
            Err(Disconnected) => {
                return Err(Disconnected);
            }
            Ok(new_problem) => {
                latest = Some(new_problem);
            }
        }
    }
    latest.ok_or(Empty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfx_types::H256;

    fn sample_problem(id: u64) -> ProofOfWorkProblem {
        ProofOfWorkProblem {
            block_height: id,
            block_hash: H256::from_low_u64_be(id),
            difficulty: U256::one(),
            boundary: U256::one(),
        }
    }

    #[test]
    fn try_fetch_latest_problem_handles_pause_and_resume() {
        let (tx, rx) = mpsc::channel();
        assert_eq!(try_fetch_latest_problem_from(&rx), Err(TryRecvError::Empty));

        let p1 = sample_problem(1);
        tx.send(Some(p1)).unwrap();
        tx.send(None).unwrap();
        assert_eq!(try_fetch_latest_problem_from(&rx), Ok(None));

        let p2 = sample_problem(2);
        tx.send(None).unwrap();
        tx.send(Some(p2)).unwrap();
        assert_eq!(try_fetch_latest_problem_from(&rx), Ok(Some(p2)));
        assert_eq!(try_fetch_latest_problem_from(&rx), Err(TryRecvError::Empty));
    }

    #[test]
    fn coordinator_clear_problem_notifies_all_workers() {
        let (tx1, rx1) = mpsc::channel();
        let (tx2, rx2) = mpsc::channel();
        let coordinator = CpuMinerCoordinator {
            problem_txs: vec![tx1, tx2],
        };

        let p = sample_problem(7);
        coordinator.receive_problem(p);
        coordinator.clear_problem();

        assert_eq!(try_fetch_latest_problem_from(&rx1), Ok(None));
        assert_eq!(try_fetch_latest_problem_from(&rx2), Ok(None));
    }
}
