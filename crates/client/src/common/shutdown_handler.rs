use std::{
    io,
    sync::{Arc, Weak},
    thread,
    time::{Duration, Instant},
};

use log::{debug, error, warn};
use parking_lot::{Condvar, Mutex};

use super::ClientTrait;

#[cfg(unix)]
mod signals {
    use std::io;
    use tokio::signal::unix::{signal, Signal, SignalKind};

    /// SIGHUP is deliberately left out, so that nodes started with `nohup`
    /// survive a closed terminal.
    pub struct ShutdownSignals {
        interrupt: Signal,
        terminate: Signal,
    }

    impl ShutdownSignals {
        pub fn register() -> io::Result<Self> {
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }

        pub async fn recv(&mut self) {
            tokio::select! {
                _ = self.interrupt.recv() => {}
                _ = self.terminate.recv() => {}
            }
        }
    }
}

#[cfg(windows)]
mod signals {
    use std::io;
    use tokio::signal::windows::*;

    pub struct ShutdownSignals {
        c: CtrlC,
        r#break: CtrlBreak,
        close: CtrlClose,
        logoff: CtrlLogoff,
        shutdown: CtrlShutdown,
    }

    impl ShutdownSignals {
        pub fn register() -> io::Result<Self> {
            Ok(Self {
                c: ctrl_c()?,
                r#break: ctrl_break()?,
                close: ctrl_close()?,
                logoff: ctrl_logoff()?,
                shutdown: ctrl_shutdown()?,
            })
        }

        pub async fn recv(&mut self) {
            tokio::select! {
                _ = self.c.recv() => {}
                _ = self.r#break.recv() => {}
                _ = self.close.recv() => {}
                _ = self.logoff.recv() => {}
                _ = self.shutdown.recv() => {}
            }
        }
    }
}

/// Sets the exit flag on every shutdown signal. The handlers stay installed, so
/// a repeated signal does not kill the process while it is shutting down.
fn register_signal_handler(
    exit_cond_var: Arc<(Mutex<bool>, Condvar)>,
) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut signals = {
        let _guard = runtime.enter();
        signals::ShutdownSignals::register()?
    };
    thread::Builder::new()
        .name("signal-handler".into())
        .spawn(move || {
            runtime.block_on(async move {
                loop {
                    signals.recv().await;
                    *exit_cond_var.0.lock() = true;
                    exit_cond_var.1.notify_all();
                }
            })
        })?;
    Ok(())
}

pub fn run(
    this: Box<dyn ClientTrait>, exit_cond_var: Arc<(Mutex<bool>, Condvar)>,
) -> bool {
    if let Err(e) = register_signal_handler(exit_cond_var.clone()) {
        error!("Failed to listen for shutdown signals, stopping: {}", e);
        shutdown(this);
        return false;
    }

    let mut lock = exit_cond_var.0.lock();
    if !*lock {
        exit_cond_var.1.wait(&mut lock);
    }

    shutdown(this)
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Command;

    fn send_signal(sig: &str) {
        let status = Command::new("kill")
            .args(["-s", sig, &std::process::id().to_string()])
            .status()
            .expect("failed to invoke kill");
        assert!(status.success(), "kill -s {sig} failed: {status}");
    }

    fn wait_for_signal_notification(
        exit_cond_var: &Arc<(Mutex<bool>, Condvar)>, timeout: Duration,
    ) {
        let mut lock = exit_cond_var.0.lock();
        let deadline = Instant::now() + timeout;
        while !*lock {
            if exit_cond_var.1.wait_until(&mut lock, deadline).timed_out()
                && !*lock
            {
                panic!("timed out waiting for shutdown signal notification");
            }
        }
        *lock = false;
    }

    #[test]
    fn shutdown_signal_handler_notifies_on_sigterm_and_sigint() {
        // The handlers stay for the life of the process, so run in a child to
        // keep Ctrl-C working for the test runner.
        const CHILD: &str = "CFX_SIGNAL_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .arg("shutdown_signal_handler_notifies_on_sigterm_and_sigint")
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let exit_cond_var = Arc::new((Mutex::new(false), Condvar::new()));
        register_signal_handler(exit_cond_var.clone()).unwrap();

        send_signal("TERM");
        wait_for_signal_notification(&exit_cond_var, Duration::from_secs(5));

        send_signal("INT");
        wait_for_signal_notification(&exit_cond_var, Duration::from_secs(5));
    }
}
