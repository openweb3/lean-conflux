// Copyright 2019-2020 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

// Copyright 2015-2019 Parity Technologies (UK) Ltd.
// This file is part of Parity Ethereum.

// Parity Ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Parity Ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with Parity Ethereum.  If not, see <http://www.gnu.org/licenses/>.

// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Client-side stratum job dispatcher and mining notifier handler

use crate::{BlockGenerator, SolutionReceiver};

use super::{has_zero_high_nonce, MineWorker, SubmittedSolution};
use cfx_stratum::{
    Error as StratumServiceError, JobDispatcher, PushWorkHandler,
    Stratum as StratumService,
};
use cfx_types::{H256, U256};
use cfxcore::pow::{PowComputer, ProofOfWorkProblem, ProofOfWorkSolution};
use log::{info, trace, warn};
use parking_lot::Mutex;
use std::{
    fmt,
    net::{AddrParseError, SocketAddr},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

pub(crate) const IN_FLIGHT_SOLUTION_GRACE_PERIOD: Duration =
    Duration::from_secs(2);

/// Configures stratum server options.
#[derive(Debug, PartialEq, Clone)]
pub struct Options {
    /// Network address
    pub listen_addr: String,
    /// Port
    pub port: u16,
    /// Secret for peers
    pub secret: Option<H256>,
}

fn clean_0x(s: &str) -> &str { s.strip_prefix("0x").unwrap_or(s) }

struct SubmitPayload {
    worker_id: String,
    nonce: U256,
    pow_hash: H256,
}

impl SubmitPayload {
    fn from_args(payload: Vec<String>) -> Result<Self, PayloadError> {
        if payload.len() != 4 {
            return Err(PayloadError::ArgumentsAmountUnexpected(payload.len()));
        }

        let worker_id = payload[0].clone();

        let nonce = match clean_0x(&payload[2]).parse::<U256>() {
            Ok(nonce) => nonce,
            Err(e) => {
                warn!(target: "stratum", "submit_work ({}): invalid nonce ({:?})", &payload[0], e);
                return Err(PayloadError::InvalidNonce(payload[0].clone()));
            }
        };

        let pow_hash = match clean_0x(&payload[3]).parse::<H256>() {
            Ok(pow_hash) => pow_hash,
            Err(e) => {
                warn!(target: "stratum", "submit_work ({}): invalid hash ({:?})", &payload[1], e);
                return Err(PayloadError::InvalidPowHash(payload[1].clone()));
            }
        };

        Ok(SubmitPayload {
            worker_id,
            nonce,
            pow_hash,
        })
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub enum PayloadError {
    ArgumentsAmountUnexpected(usize),
    InvalidNonce(String),
    InvalidPowHash(String),
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(&self, f)
    }
}

/// Job dispatcher for stratum service
pub struct StratumJobDispatcher {
    recent_problems: Mutex<Vec<(ProofOfWorkProblem, bool, Option<Instant>)>>,
    solution_sender: Mutex<mpsc::Sender<SubmittedSolution>>,
    pow: Arc<PowComputer>,
    window_size: usize,
}

impl JobDispatcher for StratumJobDispatcher {
    fn submit(&self, payload: Vec<String>) -> Result<(), StratumServiceError> {
        let payload = SubmitPayload::from_args(payload)
            .map_err(|e| StratumServiceError::Dispatch(e.to_string()))?;

        trace!(
            target: "stratum",
            "submit_work: Decoded: nonce={}, pow_hash={}, worker_id={}",
            payload.nonce,
            payload.pow_hash,
            payload.worker_id,
        );

        let sol = ProofOfWorkSolution {
            nonce: payload.nonce,
        };
        if !has_zero_high_nonce(&sol) {
            return Err(StratumServiceError::InvalidSolution(format!(
                "Nonce high 128 bits must be zero! worker_id = {}!",
                payload.worker_id
            )));
        }
        {
            let mut probs = self.recent_problems.lock();
            let now = Instant::now();
            prune_and_cap_grace_entries(
                &mut probs,
                now,
                MAX_RETAINED_GRACE_PROBLEMS,
            );
            if let Some((pow_prob, claimed, _)) = probs
                .iter_mut()
                .find(|(p, _, _)| p.block_hash == payload.pow_hash)
            {
                if *claimed {
                    return Err(StratumServiceError::InvalidSolution(format!(
                        "Problem already solved! worker_id = {}",
                        payload.worker_id
                    )));
                } else if self.pow.validate(pow_prob, &sol) {
                    match self.solution_sender.lock().send(SubmittedSolution {
                        job_hash: Some(payload.pow_hash),
                        solution: sol,
                        submitted_at: now,
                    }) {
                        Ok(_) => {
                            *claimed = true;
                            info!(
                                "Stratum worker {} mined a block!",
                                payload.worker_id
                            );
                        }
                        Err(e) => {
                            warn!("{}", e);
                            return Err(StratumServiceError::Dispatch(format!(
                                "Failed to enqueue solution: {}",
                                e
                            )));
                        }
                    }
                } else {
                    return Err(StratumServiceError::InvalidSolution(format!(
                        "Incorrect Nonce! worker_id = {}!",
                        payload.worker_id
                    )));
                }
            } else {
                return Err(StratumServiceError::InvalidSolution(format!(
                    "Solution for a stale job! worker_id = {}",
                    payload.worker_id
                )));
            }
        }

        Ok(())
    }
}

const MAX_RETAINED_GRACE_PROBLEMS: usize = 64;

fn prune_and_cap_grace_entries(
    probs: &mut Vec<(ProofOfWorkProblem, bool, Option<Instant>)>,
    now: Instant, max_grace: usize,
) {
    probs.retain(|(_, _, expires_at)| {
        expires_at.is_none_or(|deadline| now < deadline)
    });
    let mut grace_count = probs.iter().filter(|(_, _, exp)| exp.is_some()).count();
    while grace_count > max_grace {
        if let Some(pos) = probs.iter().position(|(_, _, exp)| exp.is_some()) {
            probs.remove(pos);
            grace_count -= 1;
        } else {
            break;
        }
    }
}

impl StratumJobDispatcher {
    /// New stratum job dispatcher given the miner and client
    fn new(
        solution_sender: mpsc::Sender<SubmittedSolution>,
        pow: Arc<PowComputer>, pow_window_size: usize,
    ) -> StratumJobDispatcher {
        StratumJobDispatcher {
            recent_problems: Mutex::new(vec![]),
            solution_sender: Mutex::new(solution_sender),
            pow,
            window_size: pow_window_size.max(1),
        }
    }

    fn notify_new_problem(&self, current_problem: &ProofOfWorkProblem) {
        let mut probs = self.recent_problems.lock();
        let now = Instant::now();
        prune_and_cap_grace_entries(
            &mut probs,
            now,
            MAX_RETAINED_GRACE_PROBLEMS,
        );

        // Coalesce duplicate block hashes (e.g. heartbeat re-notification or
        // resuming a cleared problem), preserving `claimed` state so neither a
        // first valid submission nor a one-claim rejection is lost.
        let existing_claimed = probs
            .iter()
            .position(|(p, _, _)| p.block_hash == current_problem.block_hash)
            .map(|idx| probs.remove(idx).1)
            .unwrap_or(false);

        // Only count active (non-grace) entries against `window_size`; move
        // displaced active entries into bounded grace using the same deadline
        // as `MineState::update_job` so in-flight shares arriving while workers
        // receive the replacement job are still accepted.
        let mut active_count =
            probs.iter().filter(|(_, _, exp)| exp.is_none()).count();
        while active_count >= self.window_size {
            if let Some((_, _, exp)) =
                probs.iter_mut().find(|(_, _, exp)| exp.is_none())
            {
                *exp = Some(now + crate::mine_session::DISPLACED_JOB_GRACE_PERIOD);
                active_count -= 1;
            } else {
                break;
            }
        }
        prune_and_cap_grace_entries(
            &mut probs,
            now,
            MAX_RETAINED_GRACE_PROBLEMS,
        );

        probs.push((*current_problem, existing_claimed, None));
    }

    fn clear_active_problem(&self) {
        self.clear_active_problem_with_grace(IN_FLIGHT_SOLUTION_GRACE_PERIOD);
    }

    fn clear_active_problem_with_grace(&self, grace: Duration) {
        let mut probs = self.recent_problems.lock();
        let now = Instant::now();
        let deadline = now + grace;
        for (_, _, expires_at) in probs.iter_mut() {
            if expires_at.is_none() {
                *expires_at = Some(deadline);
            }
        }
        prune_and_cap_grace_entries(
            &mut probs,
            now,
            MAX_RETAINED_GRACE_PROBLEMS,
        );
    }

    /// Serializes payload for stratum service
    fn payload(
        &self, block_height: u64, pow_hash: H256, boundary: U256,
    ) -> String {
        // Now we just fill the job_id as pow_hash. This will be more consistent
        // with the convention.
        format!(
            r#"["0x{:x}", "{}", "0x{:x}","0x{:x}"]"#,
            pow_hash, block_height, pow_hash, boundary
        )
    }
}

/// Wrapper for dedicated stratum service
pub struct Stratum {
    dispatcher: Arc<StratumJobDispatcher>,
    service: Arc<StratumService>,
}

#[derive(Debug)]
/// Stratum error
pub enum Error {
    #[allow(unused)]
    /// IPC sockets error
    Service(StratumServiceError),
    #[allow(unused)]
    /// Invalid network address
    Address(AddrParseError),
}

impl From<StratumServiceError> for Error {
    fn from(service_err: StratumServiceError) -> Error {
        Error::Service(service_err)
    }
}

impl From<AddrParseError> for Error {
    fn from(err: AddrParseError) -> Error { Error::Address(err) }
}

impl MineWorker for Stratum {
    fn receive_problem(&self, prob: ProofOfWorkProblem) {
        trace!(target: "stratum", "Notify work");

        self.dispatcher.notify_new_problem(&prob);
        self.service.push_work_all(
            self.dispatcher.payload(prob.block_height, prob.block_hash, prob.boundary)
        ).unwrap_or_else(
            |e| warn!(target: "stratum", "Error while pushing work: {:?}", e)
        );
    }

    fn clear_problem(&self) {
        trace!(target: "stratum", "Pause/cancel work");
        self.dispatcher.clear_active_problem();
        self.service.pause_work_all().unwrap_or_else(|e| {
            warn!(target: "stratum", "Error while pausing stratum work: {:?}", e)
        });
    }
}

impl Stratum {
    pub fn spawn(bg: &BlockGenerator) -> (Self, SolutionReceiver) {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let cfg = Options {
            listen_addr: bg.pow_config.stratum_listen_addr.clone(),
            port: bg.pow_config.stratum_port,
            secret: bg.pow_config.stratum_secret,
        };
        let stratum = Stratum::start(
            &cfg,
            bg.pow.clone(),
            bg.pow_config.pow_problem_window_size,
            solution_sender,
        )
        .expect("Failed to start Stratum service.");

        (stratum, solution_receiver)
    }

    /// New stratum job dispatcher, given the miner, client and dedicated
    /// stratum service
    pub fn start(
        options: &Options, pow: Arc<PowComputer>, pow_window_size: usize,
        solution_sender: mpsc::Sender<SubmittedSolution>,
    ) -> Result<Stratum, Error> {
        use std::net::IpAddr;

        let dispatcher = Arc::new(StratumJobDispatcher::new(
            solution_sender,
            pow,
            pow_window_size,
        ));

        let stratum_svc = StratumService::start(
            &SocketAddr::new(
                options.listen_addr.parse::<IpAddr>()?,
                options.port,
            ),
            dispatcher.clone(),
            options.secret,
        )?;

        Ok(Stratum {
            dispatcher,
            service: stratum_svc,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submit_rejects_nonzero_high_nonce_before_pow_validation() {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(false)),
            1,
        );
        let high_nonce = U256::one() << 128;
        let payload = vec![
            "worker".into(),
            String::new(),
            format!("0x{:x}", high_nonce),
            format!("0x{:x}", H256::zero()),
        ];

        let error = dispatcher.submit(payload).unwrap_err();
        match error {
            StratumServiceError::InvalidSolution(message) => {
                assert!(message.contains("high 128 bits must be zero"));
            }
            other => panic!("unexpected error: {:?}", other),
        }
        assert!(solution_receiver.try_recv().is_err());
    }

    #[test]
    fn clear_problem_keeps_grace_window_then_expires_stale_jobs() {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(false)),
            4,
        );
        let prob = ProofOfWorkProblem {
            block_height: 10,
            block_hash: H256::from_low_u64_be(0x1234),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        dispatcher.notify_new_problem(&prob);

        // Within the grace window, an in-flight solution is still accepted.
        dispatcher.clear_active_problem_with_grace(Duration::from_secs(5));
        let valid_payload = |nonce: u64, hash: H256| {
            vec![
                "worker".into(),
                String::new(),
                format!("0x{:x}", nonce),
                format!("0x{:x}", hash),
            ]
        };
        dispatcher
            .submit(valid_payload(1, prob.block_hash))
            .expect("in-flight solution should be accepted during grace");
        assert!(solution_receiver.try_recv().is_ok());

        // Zero-hash pause payload is never accepted.
        let pause_err = dispatcher
            .submit(valid_payload(2, H256::zero()))
            .unwrap_err();
        match pause_err {
            StratumServiceError::InvalidSolution(msg) => {
                assert!(msg.contains("stale job"), "unexpected: {}", msg);
            }
            other => panic!("unexpected error: {:?}", other),
        }

        // Once grace expires, the cleared job is pruned and rejected.
        let prob2 = ProofOfWorkProblem {
            block_height: 11,
            block_hash: H256::from_low_u64_be(0x5678),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        dispatcher.notify_new_problem(&prob2);
        dispatcher.clear_active_problem_with_grace(Duration::ZERO);
        let expired_err = dispatcher
            .submit(valid_payload(3, prob2.block_hash))
            .unwrap_err();
        match expired_err {
            StratumServiceError::InvalidSolution(msg) => {
                assert!(msg.contains("stale job"), "unexpected: {}", msg);
            }
            other => panic!("unexpected error: {:?}", other),
        }
        assert!(dispatcher
            .recent_problems
            .lock()
            .iter()
            .all(|(p, _, _)| p.block_hash != prob2.block_hash));
    }

    #[test]
    fn clear_problem_pauses_capable_worker_without_zero_boundary_notify() {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpStream,
        };

        let (solution_sender, _solution_receiver) = mpsc::channel();
        static PORT_BIND_LOCK: parking_lot::Mutex<()> =
            parking_lot::Mutex::new(());
        let (stratum, addr) = {
            let _guard = PORT_BIND_LOCK.lock();
            let mut started = None;
            let mut last_err = None;
            for _ in 0..32 {
                let port = std::net::TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                let options = Options {
                    listen_addr: "127.0.0.1".into(),
                    port,
                    secret: None,
                };
                match Stratum::start(
                    &options,
                    Arc::new(PowComputer::new(false)),
                    4,
                    solution_sender.clone(),
                ) {
                    Ok(stratum) => {
                        let addr: SocketAddr =
                            format!("127.0.0.1:{}", port).parse().unwrap();
                        started = Some((stratum, addr));
                        break;
                    }
                    Err(err @ Error::Service(StratumServiceError::Io(_))) => {
                        last_err = Some(err);
                    }
                    Err(err) => panic!("start stratum: {:?}", err),
                }
            }
            started.unwrap_or_else(|| {
                panic!(
                    "failed to start stratum on ephemeral port after retries: {:?}",
                    last_err
                )
            })
        };

        let legacy_stream = TcpStream::connect(addr).unwrap();
        let capable_stream = TcpStream::connect(addr).unwrap();
        legacy_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        capable_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut legacy = BufReader::new(legacy_stream);
        let mut capable = BufReader::new(capable_stream);
        legacy
            .get_mut()
            .write_all(
                br#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["legacy", ""], "id": 1}
"#,
            )
            .unwrap();
        capable
            .get_mut()
            .write_all(
                br#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["capable", "", ["mining.pause"]], "id": 2}
"#,
            )
            .unwrap();

        let mut ack_line = String::new();
        let n1 = legacy.read_line(&mut ack_line).unwrap();
        assert!(n1 > 0 && ack_line.contains("\"result\":true"), "legacy ack: {}", ack_line);
        ack_line.clear();
        let n2 = capable.read_line(&mut ack_line).unwrap();
        assert!(n2 > 0 && ack_line.contains("\"result\":true"), "capable ack: {}", ack_line);

        let prob1 = ProofOfWorkProblem {
            block_height: 10,
            block_hash: H256::from_low_u64_be(0x1111),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        let prob2 = ProofOfWorkProblem {
            block_height: 11,
            block_hash: H256::from_low_u64_be(0x2222),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        stratum.receive_problem(prob1);
        stratum.clear_problem();
        stratum.receive_problem(prob2);

        let read_until_marker = |reader: &mut BufReader<TcpStream>, marker: &str| {
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0, "unexpected EOF before observing {}: {:?}", marker, lines);
                let found = line.contains(marker);
                lines.push(line);
                if found {
                    return lines.join("");
                }
            }
        };

        let legacy_text = read_until_marker(&mut legacy, "2222");
        assert!(!legacy_text.contains("\"0x0\""));
        assert!(!legacy_text.contains("mining.pause"));
        assert!(legacy_text.contains("1111"));
        assert!(legacy_text.contains("2222"));

        let capable_text = read_until_marker(&mut capable, "2222");
        assert!(!capable_text.contains("\"0x0\""));
        assert!(capable_text.contains("mining.pause"));
        let pause_pos = capable_text.find("mining.pause").unwrap();
        let resume_pos = capable_text.find("2222").unwrap();
        assert!(pause_pos < resume_pos);
    }

    #[test]
    fn notify_new_problem_coalesces_duplicate_hash_and_accepts_first_submit() {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(false)),
            4,
        );
        let prob = ProofOfWorkProblem {
            block_height: 10,
            block_hash: H256::from_low_u64_be(0xabcd),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        dispatcher.notify_new_problem(&prob);
        dispatcher.notify_new_problem(&prob);
        dispatcher.clear_active_problem_with_grace(Duration::from_secs(5));
        dispatcher.notify_new_problem(&prob);

        assert_eq!(dispatcher.recent_problems.lock().len(), 1);
        assert!(dispatcher.recent_problems.lock()[0].2.is_none());

        let payload = |nonce: u64| {
            vec![
                "worker".into(),
                String::new(),
                format!("0x{:x}", nonce),
                format!("0x{:x}", prob.block_hash),
            ]
        };
        dispatcher
            .submit(payload(7))
            .expect("first valid submit must succeed");
        assert!(solution_receiver.try_recv().is_ok());

        let dup_err = dispatcher.submit(payload(7)).unwrap_err();
        match dup_err {
            StratumServiceError::InvalidSolution(msg) => {
                assert!(msg.contains("already solved"), "unexpected: {}", msg);
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn notify_new_problem_preserves_unexpired_grace_entry_with_window_size_one()
    {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(false)),
            1,
        );
        let prob1 = ProofOfWorkProblem {
            block_height: 10,
            block_hash: H256::from_low_u64_be(0x1111),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        let prob2 = ProofOfWorkProblem {
            block_height: 11,
            block_hash: H256::from_low_u64_be(0x2222),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        let payload = |nonce: u64, hash: H256| {
            vec![
                "worker".into(),
                String::new(),
                format!("0x{:x}", nonce),
                format!("0x{:x}", hash),
            ]
        };

        dispatcher.notify_new_problem(&prob1);
        dispatcher.clear_active_problem_with_grace(Duration::from_secs(2));
        dispatcher.notify_new_problem(&prob2);

        dispatcher
            .submit(payload(1, prob1.block_hash))
            .expect("unexpired grace job must remain submittable");
        dispatcher
            .submit(payload(2, prob2.block_hash))
            .expect("new active job must be submittable");
        assert!(solution_receiver.try_recv().is_ok());
        assert!(solution_receiver.try_recv().is_ok());

        // After the grace deadline expires, prob1 is rejected as stale.
        {
            let mut probs = dispatcher.recent_problems.lock();
            for (p, _, exp) in probs.iter_mut() {
                if p.block_hash == prob1.block_hash {
                    *exp = Some(Instant::now() - Duration::from_millis(1));
                }
            }
        }
        let stale_err = dispatcher.submit(payload(3, prob1.block_hash)).unwrap_err();
        match stale_err {
            StratumServiceError::InvalidSolution(msg) => {
                assert!(msg.contains("stale job"), "unexpected: {}", msg);
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn zero_window_normalizes_to_one_and_preserves_all_unexpired_grace_jobs() {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(false)),
            0,
        );
        let make_prob = |id: u64| ProofOfWorkProblem {
            block_height: id,
            block_hash: H256::from_low_u64_be(0x5000 + id),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        let payload = |nonce: u64, hash: H256| {
            vec![
                "worker".into(),
                String::new(),
                format!("0x{:x}", nonce),
                format!("0x{:x}", hash),
            ]
        };

        // Even with >8 rapid pause/resume cycles, every unexpired grace job
        // remains accepted.
        let probs: Vec<_> = (1..=12).map(make_prob).collect();
        for p in &probs {
            dispatcher.notify_new_problem(p);
            dispatcher.clear_active_problem_with_grace(Duration::from_secs(5));
        }
        let first = probs[0];
        dispatcher
            .submit(payload(1, first.block_hash))
            .expect("earliest unexpired grace job must not be evicted");
        let received = solution_receiver
            .try_recv()
            .expect("submitted solution must be forwarded");
        assert_eq!(received.job_hash, Some(first.block_hash));
    }

    #[test]
    fn submit_rejects_second_distinct_valid_nonce_across_heartbeat_and_grace() {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(false)),
            2,
        );
        let prob = ProofOfWorkProblem {
            block_height: 42,
            block_hash: H256::from_low_u64_be(0x4242),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        let payload = |nonce: u64| {
            vec![
                "worker".into(),
                String::new(),
                format!("0x{:x}", nonce),
                format!("0x{:x}", prob.block_hash),
            ]
        };

        dispatcher.notify_new_problem(&prob);
        dispatcher
            .submit(payload(1))
            .expect("first valid nonce must succeed");
        assert!(solution_receiver.try_recv().is_ok());

        // Second distinct valid nonce while active must be rejected.
        let err_active = dispatcher.submit(payload(2)).unwrap_err();
        assert!(matches!(
            err_active,
            StratumServiceError::InvalidSolution(msg) if msg.contains("already solved")
        ));

        // Heartbeat re-notification must preserve the claimed flag.
        dispatcher.notify_new_problem(&prob);
        let err_heartbeat = dispatcher.submit(payload(3)).unwrap_err();
        assert!(matches!(
            err_heartbeat,
            StratumServiceError::InvalidSolution(msg) if msg.contains("already solved")
        ));

        // Transitioning into grace must still preserve the claimed flag.
        dispatcher.clear_active_problem_with_grace(Duration::from_secs(5));
        let err_grace = dispatcher.submit(payload(4)).unwrap_err();
        assert!(matches!(
            err_grace,
            StratumServiceError::InvalidSolution(msg) if msg.contains("already solved")
        ));
        assert!(solution_receiver.try_recv().is_err());
    }

    #[test]
    fn grace_entries_are_bounded_under_rapid_pause_resume_cycles() {
        let (solution_sender, _solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(true)),
            1,
        );
        let total = MAX_RETAINED_GRACE_PROBLEMS + 20;
        for i in 1..=total {
            let prob = ProofOfWorkProblem {
                block_height: i as u64,
                block_hash: H256::from_low_u64_be(i as u64),
                difficulty: U256::one(),
                boundary: U256::MAX,
            };
            dispatcher.notify_new_problem(&prob);
            dispatcher.clear_active_problem_with_grace(Duration::from_secs(5));
        }
        let probs = dispatcher.recent_problems.lock();
        let grace_count =
            probs.iter().filter(|(_, _, exp)| exp.is_some()).count();
        assert_eq!(grace_count, MAX_RETAINED_GRACE_PROBLEMS);
        assert!(
            probs
                .iter()
                .all(|(p, _, _)| p.block_hash != H256::from_low_u64_be(1)),
            "oldest grace entry should be evicted once cap is exceeded"
        );
        assert!(
            probs.iter().any(|(p, _, _)| p.block_hash
                == H256::from_low_u64_be(total as u64)),
            "newest grace entry should be retained"
        );
    }

    #[test]
    fn notify_new_problem_moves_displaced_job_to_grace_for_inflight_submit() {
        let (solution_sender, solution_receiver) = mpsc::channel();
        let dispatcher = StratumJobDispatcher::new(
            solution_sender,
            Arc::new(PowComputer::new(false)),
            1,
        );
        let prob_a = ProofOfWorkProblem {
            block_height: 10,
            block_hash: H256::from_low_u64_be(0xA),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        let prob_b = ProofOfWorkProblem {
            block_height: 11,
            block_hash: H256::from_low_u64_be(0xB),
            difficulty: U256::one(),
            boundary: U256::MAX,
        };
        let payload = |nonce: u64, job_hash: H256| {
            vec![
                "worker".into(),
                String::new(),
                format!("0x{:x}", nonce),
                format!("0x{:x}", job_hash),
            ]
        };

        dispatcher.notify_new_problem(&prob_a);
        // Replace A with B without calling clear_active_problem first.
        dispatcher.notify_new_problem(&prob_b);
        dispatcher
            .submit(payload(1, prob_a.block_hash))
            .expect("displaced job A must stay valid during grace window");
        assert!(solution_receiver.try_recv().is_ok());

        let err = dispatcher
            .submit(payload(2, prob_a.block_hash))
            .expect_err("second share for displaced job A must be rejected");
        assert!(matches!(
            err,
            StratumServiceError::InvalidSolution(msg) if msg.contains("already solved")
        ));
    }
}
