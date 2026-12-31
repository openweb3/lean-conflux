use std::{
    sync::{Arc, Weak},
    thread,
    time::{Duration, Instant},
};

use ctrlc::CtrlC;
use log::{debug, warn};
use parking_lot::{Condvar, Mutex};

use super::ClientTrait;

pub struct ShutdownOutcome {
    pub graceful: bool,
    pub fatal_error: Option<String>,
}

pub fn run(
    this: Box<dyn ClientTrait>, exit_cond_var: Arc<(Mutex<bool>, Condvar)>,
) -> ShutdownOutcome {
    CtrlC::set_handler({
        let e = exit_cond_var.clone();
        move || {
            *e.0.lock() = true;
            e.1.notify_all();
        }
    });

    run_without_ctrlc(this, exit_cond_var)
}

fn run_without_ctrlc(
    this: Box<dyn ClientTrait>, exit_cond_var: Arc<(Mutex<bool>, Condvar)>,
) -> ShutdownOutcome {
    let mut lock = exit_cond_var.0.lock();
    while !*lock {
        exit_cond_var.1.wait(&mut lock);
    }
    drop(lock);

    let fatal_error = this.fatal_shutdown_error();
    let graceful = shutdown(this);
    ShutdownOutcome {
        graceful,
        fatal_error,
    }
}

/// Returns whether the shutdown is considered clean.
pub fn shutdown(this: Box<dyn ClientTrait>) -> bool {
    // Signal metrics reporter threads to stop before dropping components.
    metrics::stop();

    let (ledger_db, maybe_pos_handler, maybe_blockgen) =
        this.take_out_components_for_shutdown();
    drop(this);
    if let Some(blockgen) = maybe_blockgen {
        blockgen.stop();
        drop(blockgen);
    }
    let maybe_pos_db = if let Some(pos_handler) = maybe_pos_handler {
        let maybe_pos_db = pos_handler.stop();
        drop(pos_handler);
        maybe_pos_db
    } else {
        None
    };

    // Make sure ledger_db is properly dropped, so rocksdb can be closed
    // cleanly
    let mut graceful = true;
    graceful &= check_graceful_shutdown(ledger_db);
    debug!("ledger_db drop: graceful = {}", graceful);
    if let Some((pos_ledger_db, consensus_db)) = maybe_pos_db {
        graceful &= check_graceful_shutdown(pos_ledger_db);
        debug!("pos_ledger_db drop: graceful = {}", graceful);
        graceful &= check_graceful_shutdown(consensus_db);
        debug!("consensus_db drop: graceful = {}", graceful);
    }
    graceful
}

/// Most Conflux components references block data manager.
/// When block data manager is freed, all background threads must have
/// already stopped.
fn check_graceful_shutdown<T>(blockdata_manager_weak_ptr: Weak<T>) -> bool {
    let sleep_duration = Duration::from_secs(1);
    let warn_timeout = Duration::from_secs(5);
    let max_timeout = Duration::from_secs(1200);
    let instant = Instant::now();
    let mut warned = false;
    while instant.elapsed() < max_timeout {
        if blockdata_manager_weak_ptr.upgrade().is_none() {
            return true;
        }
        if !warned && instant.elapsed() > warn_timeout {
            warned = true;
            warn!("Shutdown is taking longer than expected.");
        }
        thread::sleep(sleep_duration);
    }
    eprintln!("Shutdown timeout reached, exiting uncleanly.");
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfxcore::{consensus::pos_handler::PosVerifier, Stopable};

    struct MockClient {
        fatal_error: Option<String>,
    }

    impl ClientTrait for MockClient {
        fn take_out_components_for_shutdown(
            &self,
        ) -> (
            Weak<cfxcore::block_data_manager::BlockDataManager>,
            Option<Arc<PosVerifier>>,
            Option<Arc<dyn Stopable>>,
        ) {
            (Weak::new(), None, None)
        }

        fn fatal_shutdown_error(&self) -> Option<String> {
            self.fatal_error.clone()
        }
    }

    #[test]
    fn shutdown_outcome_preserves_fatal_error_after_graceful_shutdown() {
        let exit_fatal = Arc::new((Mutex::new(true), Condvar::new()));
        let outcome = run_without_ctrlc(
            Box::new(MockClient {
                fatal_error: Some("fatal catch-up error".into()),
            }),
            exit_fatal,
        );
        assert!(outcome.graceful);
        assert_eq!(
            outcome.fatal_error.as_deref(),
            Some("fatal catch-up error")
        );

        let exit_clean = Arc::new((Mutex::new(true), Condvar::new()));
        let outcome_clean = run_without_ctrlc(
            Box::new(MockClient { fatal_error: None }),
            exit_clean,
        );
        assert!(outcome_clean.graceful);
        assert_eq!(outcome_clean.fatal_error, None);
    }
}
