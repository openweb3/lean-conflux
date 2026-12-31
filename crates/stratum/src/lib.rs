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

//! Stratum protocol implementation for Conflux clients

use keccak_hash as hash;
use log::{debug, trace, warn};

mod traits;

pub use traits::{Error, JobDispatcher, PushWorkHandler, ServiceConfiguration};

use jsonrpc_core::{
    to_value, Compatibility, IoDelegate, MetaIoHandler, Metadata, Params, Value,
};
use jsonrpc_tcp_server::{
    Dispatcher, MetaExtractor, PushMessageError, RequestContext,
    Server as JsonRpcServer, ServerBuilder as JsonRpcServerBuilder,
};
use std::sync::Arc;

use crate::traits::Error::InvalidSolution;
use cfx_types::H256;
use hash::keccak;
use parking_lot::{Condvar, Mutex, RwLock};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Duration,
};

type RpcResult = Result<jsonrpc_core::Value, jsonrpc_core::Error>;

const NOTIFY_COUNTER_INITIAL: u32 = 16;

/// Capability advertised in `mining.subscribe` params `[worker, secret, caps]`
/// indicating that the worker understands `mining.pause` notifications.
pub const PAUSE_CAPABILITY: &str = "mining.pause";

struct WorkerInfo {
    worker_id: String,
    supports_pause: bool,
}

/// Container which owns rpc server and stratum implementation
pub struct Stratum {
    /// RPC server
    ///
    /// It is an `Option` so it can be easily closed and released during `drop`
    /// phase
    rpc_server: Option<JsonRpcServer>,
    /// stratum protocol implementation
    ///
    /// It is owned by a container and rpc server
    implementation: Arc<StratumImpl>,
    /// Message dispatcher (tcp/ip service)
    ///
    /// Used to push messages to peers
    tcp_dispatcher: Dispatcher,
    pause_retry_thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl Stratum {
    pub fn start(
        addr: &SocketAddr, dispatcher: Arc<dyn JobDispatcher>,
        secret: Option<H256>,
    ) -> Result<Arc<Stratum>, Error> {
        let implementation = Arc::new(StratumImpl {
            dispatcher,
            workers: Arc::new(RwLock::default()),
            pending_pause_peers: RwLock::default(),
            pause_generation: AtomicU64::new(0),
            pause_retry_signal: Arc::new((Mutex::new(false), Condvar::new())),
            secret,
            notify_counter: RwLock::new(NOTIFY_COUNTER_INITIAL),
        });

        let mut delegate = IoDelegate::<StratumImpl, SocketMetadata>::new(
            implementation.clone(),
        );
        delegate.add_method_with_meta("mining.subscribe", {
            let implementation = implementation.clone();
            move |_, params, meta| {
                let implementation = implementation.clone();
                async move { implementation.subscribe(params, meta).await }
            }
        });

        delegate.add_method_with_meta("mining.submit", {
            let implementation = implementation.clone();
            move |_, params, meta| {
                let implementation = implementation.clone();
                async move { implementation.submit(params, meta).await }
            }
        });
        let mut handler = MetaIoHandler::<SocketMetadata>::with_compatibility(
            Compatibility::Both,
        );
        handler.extend_with(delegate);

        let server_builder = JsonRpcServerBuilder::new(handler);
        let tcp_dispatcher = server_builder.dispatcher();
        let server_builder = server_builder.session_meta_extractor(
            PeerMetaExtractor::new(tcp_dispatcher.clone()),
        );
        let server = server_builder.start(addr)?;

        let stratum = Arc::new(Stratum {
            rpc_server: Some(server),
            implementation,
            tcp_dispatcher,
            pause_retry_thread: Mutex::new(None),
        });

        Ok(stratum)
    }

    fn ensure_pause_retry_worker(&self, generation: u64) {
        let mut handle_slot = self.pause_retry_thread.lock();
        if let Some(handle) = handle_slot.take() {
            if !handle.is_finished() {
                *handle_slot = Some(handle);
                self.implementation.pause_retry_signal.1.notify_all();
                return;
            }
            let _ = handle.join();
        }
        let implementation = self.implementation.clone();
        let tcp_dispatcher = self.tcp_dispatcher.clone();
        let handle = thread::Builder::new()
            .name("stratum-pause-retry".into())
            .spawn(move || {
                let mut backoff = Duration::from_millis(50);
                let mut target_gen = generation;
                loop {
                    let should_wait = {
                        let (lock, cvar) = &*implementation.pause_retry_signal;
                        let mut shutdown = lock.lock();
                        if *shutdown {
                            return;
                        }
                        let _ = cvar.wait_for(&mut shutdown, backoff);
                        !*shutdown
                    };
                    if !should_wait {
                        return;
                    }
                    let current_gen =
                        implementation.pause_generation.load(Ordering::Acquire);
                    if current_gen != target_gen {
                        target_gen = current_gen;
                    }
                    if implementation.pending_pause_peers.read().is_empty() {
                        return;
                    }
                    let still_pending = implementation
                        .retry_pending_pauses_once_with(
                            target_gen,
                            |addr, msg| tcp_dispatcher.push_message(addr, msg),
                        );
                    if !still_pending {
                        return;
                    }
                    backoff = (backoff * 2).min(Duration::from_millis(500));
                }
            })
            .expect("spawn stratum pause retry thread");
        *handle_slot = Some(handle);
    }
}

impl PushWorkHandler for Stratum {
    fn push_work_all(&self, payload: String) -> Result<(), Error> {
        debug!("Pushing job {} to miners", payload);

        self.implementation
            .push_work_all(payload, &self.tcp_dispatcher)
    }

    fn pause_work_all(&self) -> Result<(), Error> {
        debug!("Pausing pause-capable miners");

        if let Some(generation) = self
            .implementation
            .pause_work_all(&self.tcp_dispatcher)?
        {
            self.ensure_pause_retry_worker(generation);
        }
        Ok(())
    }
}

impl Drop for Stratum {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.implementation.pause_retry_signal;
            *lock.lock() = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.pause_retry_thread.lock().take() {
            let _ = handle.join();
        }
        // shut down rpc server
        if let Some(server) = self.rpc_server.take() {
            server.close()
        }
    }
}

struct StratumImpl {
    /// Payload manager
    dispatcher: Arc<dyn JobDispatcher>,
    /// Authorized workers (socket - worker metadata)
    workers: Arc<RwLock<HashMap<SocketAddr, WorkerInfo>>>,
    /// Pause-capable peers whose last `mining.pause` delivery hit a transient
    /// send error and should be retried while paused.
    pending_pause_peers: RwLock<HashSet<SocketAddr>>,
    /// Generation bumped on every `push_work_all` and `pause_work_all` so
    /// superseded pause retries are canceled cleanly.
    pause_generation: AtomicU64,
    /// Shutdown/cancel wakeup signal for the background pause retry worker.
    pause_retry_signal: Arc<(Mutex<bool>, Condvar)>,
    /// Secret if any
    secret: Option<H256>,
    /// Dispatch notify couinter
    notify_counter: RwLock<u32>,
}

impl StratumImpl {
    /// rpc method `mining.subscribe`
    async fn subscribe(
        &self, params: Params, meta: SocketMetadata,
    ) -> RpcResult {
        let (worker_id, secret, supports_pause) = match params
            .clone()
            .parse::<(String, String, Vec<String>)>()
        {
            Ok((worker_id, secret, caps)) => (
                worker_id,
                secret,
                caps.iter().any(|c| c == PAUSE_CAPABILITY),
            ),
            Err(_) => {
                let (worker_id, secret) =
                    params.parse::<(String, String)>()?;
                (worker_id, secret, false)
            }
        };
        if let Some(valid_secret) = self.secret {
            let hash = keccak(secret);
            if hash != valid_secret {
                return Ok(to_value(false).expect(
                    "Only true/false is returned and it's always serializable; qed",
                ));
            }
        }
        debug!(
            target: "stratum",
            "New worker #{} registered (supports_pause={})",
            worker_id, supports_pause
        );
        self.pending_pause_peers.write().remove(meta.addr());
        self.workers.write().insert(
            *meta.addr(),
            WorkerInfo {
                worker_id,
                supports_pause,
            },
        );
        Ok(to_value(true).expect(
            "Only true/false is returned and it's always serializable; qed",
        ))
    }

    /// rpc method `mining.submit`
    async fn submit(&self, params: Params, _meta: SocketMetadata) -> RpcResult {
        Ok(Value::Array(match params {
            Params::Array(vals) => {
                // first two elements are service messages (worker_id & job_id)
                match self.dispatcher.submit(
                    vals.iter()
                        .filter_map(|val| match *val {
                            Value::String(ref s) => Some(s.to_owned()),
                            _ => None,
                        })
                        .collect::<Vec<String>>(),
                ) {
                    Ok(()) => vec![to_value(true).expect("serializable")],
                    Err(InvalidSolution(msg)) => {
                        // When we have invalid solution, we propagate the
                        // reason to the client
                        warn!("Error because of invalid solution: {:?}", msg);
                        vec![
                            to_value(false).expect("serializable"),
                            to_value(msg).expect("serializable"),
                        ]
                    }
                    Err(submit_err) => {
                        warn!("Error while submitting share: {:?}", submit_err);
                        vec![to_value(false).expect("serializable")]
                    }
                }
            }
            _ => {
                trace!(target: "stratum", "Invalid submit work format {:?}", params);
                vec![to_value(false).expect("serializable")]
            }
        }))
    }

    fn next_notify_id(&self) -> u32 {
        let mut counter = self.notify_counter.write();
        if *counter == u32::MAX {
            *counter = NOTIFY_COUNTER_INITIAL;
        } else {
            *counter += 1
        }
        *counter
    }

    fn push_work_all(
        &self, payload: String, tcp_dispatcher: &Dispatcher,
    ) -> Result<(), Error> {
        // Cancel any outstanding pause retries before publishing new work.
        self.pause_generation.fetch_add(1, Ordering::AcqRel);
        self.pending_pause_peers.write().clear();
        self.pause_retry_signal.1.notify_all();

        let next_request_id = self.next_notify_id();
        let workers_msg = format!(
            "{{ \"id\": {}, \"method\": \"mining.notify\", \"params\": {} }}",
            next_request_id, payload
        );
        // Snapshot worker entries and drop the read lock before synchronous
        // transport dispatch so slow peers cannot block subscribe/cleanup writes.
        let targets: Vec<(SocketAddr, String)> = {
            let workers = self.workers.read();
            trace!(target: "stratum", "Pushing work for {} workers (payload: '{}')", workers.len(), &workers_msg);
            workers
                .iter()
                .map(|(addr, worker)| (*addr, worker.worker_id.clone()))
                .collect()
        };

        let mut hup_peers = HashSet::with_capacity(0); // most of the cases won't be needed, hence avoid allocation
        for (addr, worker_id) in targets {
            trace!(target: "stratum", "Pushing work to {} at addr {}", &worker_id, &addr);
            match tcp_dispatcher.push_message(&addr, workers_msg.clone()) {
                Err(PushMessageError::NoSuchPeer) => {
                    debug!(target: "stratum", "Worker no longer connected: {} addr {}", &worker_id, &addr);
                    hup_peers.insert(addr);
                }
                Err(PushMessageError::Send(e)) => {
                    warn!(target: "stratum", "Unexpected transport error: {:?}", e);
                    if e.is_disconnected() {
                        hup_peers.insert(addr);
                    }
                }
                Ok(_) => {}
            }
        }

        if !hup_peers.is_empty() {
            let mut workers = self.workers.write();
            for hup_peer in hup_peers {
                workers.remove(&hup_peer);
            }
        }

        Ok(())
    }

    fn pause_work_all(
        &self, tcp_dispatcher: &Dispatcher,
    ) -> Result<Option<u64>, Error> {
        let generation =
            self.pause_generation.fetch_add(1, Ordering::AcqRel) + 1;
        let next_request_id = self.next_notify_id();
        let pause_msg = format!(
            "{{ \"id\": {}, \"method\": \"mining.pause\", \"params\": [] }}",
            next_request_id
        );
        let targets: Vec<(SocketAddr, String)> = {
            let workers = self.workers.read();
            workers
                .iter()
                .filter(|(_, worker)| worker.supports_pause)
                .map(|(addr, worker)| (*addr, worker.worker_id.clone()))
                .collect()
        };

        let mut hup_peers = HashSet::with_capacity(0);
        let mut retry_peers = HashSet::with_capacity(0);
        for (addr, worker_id) in targets {
            trace!(target: "stratum", "Pausing worker {} at addr {}", &worker_id, &addr);
            match tcp_dispatcher.push_message(&addr, pause_msg.clone()) {
                Err(PushMessageError::NoSuchPeer) => {
                    debug!(target: "stratum", "Worker no longer connected: {} addr {}", &worker_id, &addr);
                    hup_peers.insert(addr);
                }
                Err(PushMessageError::Send(e)) => {
                    warn!(target: "stratum", "Unexpected transport error: {:?}", e);
                    if e.is_disconnected() {
                        hup_peers.insert(addr);
                    } else {
                        retry_peers.insert(addr);
                    }
                }
                Ok(_) => {}
            }
        }

        if !hup_peers.is_empty() {
            let mut workers = self.workers.write();
            for hup_peer in &hup_peers {
                workers.remove(hup_peer);
            }
        }

        if self.pause_generation.load(Ordering::Acquire) == generation {
            let mut pending = self.pending_pause_peers.write();
            *pending = retry_peers;
            if !pending.is_empty() {
                return Ok(Some(generation));
            }
        }

        Ok(None)
    }

    fn retry_pending_pauses_once_with<F>(
        &self, expected_generation: u64, mut push_fn: F,
    ) -> bool
    where F: FnMut(&SocketAddr, String) -> Result<(), PushMessageError> {
        if self.pause_generation.load(Ordering::Acquire) != expected_generation
        {
            return false;
        }
        let targets: Vec<(SocketAddr, String)> = {
            let pending = self.pending_pause_peers.read();
            if pending.is_empty() {
                return false;
            }
            let workers = self.workers.read();
            pending
                .iter()
                .filter_map(|addr| {
                    workers
                        .get(addr)
                        .filter(|w| w.supports_pause)
                        .map(|w| (*addr, w.worker_id.clone()))
                })
                .collect()
        };
        let next_request_id = self.next_notify_id();
        let pause_msg = format!(
            "{{ \"id\": {}, \"method\": \"mining.pause\", \"params\": [] }}",
            next_request_id
        );
        let mut hup_peers = HashSet::new();
        let mut still_failing = HashSet::new();
        for (addr, worker_id) in targets {
            match push_fn(&addr, pause_msg.clone()) {
                Ok(_) => {}
                Err(PushMessageError::NoSuchPeer) => {
                    debug!(target: "stratum", "Worker no longer connected during pause retry: {} addr {}", &worker_id, &addr);
                    hup_peers.insert(addr);
                }
                Err(PushMessageError::Send(e)) => {
                    warn!(target: "stratum", "Pause retry transport error for {} at {}: {:?}", &worker_id, &addr, e);
                    if e.is_disconnected() {
                        hup_peers.insert(addr);
                    } else {
                        still_failing.insert(addr);
                    }
                }
            }
        }
        if !hup_peers.is_empty() {
            let mut workers = self.workers.write();
            for addr in &hup_peers {
                workers.remove(addr);
            }
        }
        if self.pause_generation.load(Ordering::Acquire) != expected_generation
        {
            return false;
        }
        let mut pending = self.pending_pause_peers.write();
        *pending = still_failing;
        !pending.is_empty()
    }
}

#[derive(Clone)]
pub struct SocketMetadata {
    addr: SocketAddr,
    // with the new version of jsonrpc-core, SocketMetadata
    // won't have to implement default, so this field will not
    // have to be an Option
    #[allow(dead_code)]
    tcp_dispatcher: Option<Dispatcher>,
}

impl Default for SocketMetadata {
    fn default() -> Self {
        SocketMetadata {
            addr: "0.0.0.0:0".parse().unwrap(),
            tcp_dispatcher: None,
        }
    }
}

impl SocketMetadata {
    pub fn addr(&self) -> &SocketAddr { &self.addr }
}

impl Metadata for SocketMetadata {}

pub struct PeerMetaExtractor {
    tcp_dispatcher: Dispatcher,
}

impl PeerMetaExtractor {
    fn new(tcp_dispatcher: Dispatcher) -> Self {
        PeerMetaExtractor { tcp_dispatcher }
    }
}

impl MetaExtractor<SocketMetadata> for PeerMetaExtractor {
    fn extract(&self, context: &RequestContext) -> SocketMetadata {
        SocketMetadata {
            addr: context.peer_addr,
            tcp_dispatcher: Some(self.tcp_dispatcher.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddr, sync::Arc};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        runtime::Runtime,
        time::sleep,
    };

    pub struct VoidManager;

    impl JobDispatcher for VoidManager {
        fn submit(&self, _payload: Vec<String>) -> Result<(), Error> { Ok(()) }
    }

    fn start_stratum_ephemeral(
        dispatcher: Arc<dyn JobDispatcher>, secret: Option<H256>,
    ) -> (Arc<Stratum>, SocketAddr) {
        static PORT_BIND_LOCK: parking_lot::Mutex<()> =
            parking_lot::Mutex::new(());
        let _guard = PORT_BIND_LOCK.lock();
        let mut last_err = None;
        for _ in 0..32 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .expect("bind ephemeral port")
                .local_addr()
                .expect("local_addr")
                .port();
            let addr: SocketAddr =
                format!("127.0.0.1:{}", port).parse().unwrap();
            match Stratum::start(&addr, dispatcher.clone(), secret) {
                Ok(stratum) => return (stratum, addr),
                Err(err @ Error::Io(_)) => last_err = Some(err),
                Err(err) => panic!("Should start stratum: {:?}", err),
            }
        }
        panic!(
            "Failed to start stratum on ephemeral port after retries: {:?}",
            last_err
        );
    }

    fn dummy_request(addr: &SocketAddr, data: &str) -> Vec<u8> {
        let runtime = Runtime::new()
            .expect("Tokio Runtime should be created with no errors");

        runtime.block_on(async {
            let mut stream = TcpStream::connect(addr)
                .await
                .expect("Should connect to server");

            let mut data_vec = data.as_bytes().to_vec();
            data_vec.extend(b"\n");

            stream
                .write_all(&data_vec)
                .await
                .expect("Should write data to stream");

            stream.shutdown().await.expect("Should shutdown write half");

            let mut read_buf = Vec::with_capacity(2048);
            stream
                .read_to_end(&mut read_buf)
                .await
                .expect("Should read data from stream");

            read_buf
        })
    }

    #[test]
    fn can_be_started() {
        let stratum = Stratum::start(
            &"127.0.0.1:19980".parse().unwrap(),
            Arc::new(VoidManager),
            None,
        );
        assert!(stratum.is_ok());
    }

    struct DummyManager {
        initial_payload: String,
    }

    impl DummyManager {
        fn build() -> DummyManager {
            DummyManager {
                initial_payload: r#"[ "dummy payload" ]"#.to_owned(),
            }
        }

        fn of_initial(mut self, new_initial: &str) -> DummyManager {
            self.initial_payload = new_initial.to_owned();
            self
        }
    }

    impl JobDispatcher for DummyManager {
        fn submit(&self, _payload: Vec<String>) -> Result<(), Error> { Ok(()) }
    }

    fn terminated_str(origin: &'static str) -> String {
        let mut s = String::new();
        s.push_str(origin);
        s.push_str("\n");
        s
    }

    #[test]
    fn can_subscribe() {
        let addr = "127.0.0.1:19970".parse().unwrap();
        let stratum = Stratum::start(
            &addr,
            Arc::new(
                DummyManager::build()
                    .of_initial(r#"["dummy autorize payload"]"#),
            ),
            None,
        )
        .expect("There should be no error starting stratum");

        let request = r#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["miner1", ""], "id": 1}"#;
        let response =
            String::from_utf8(dummy_request(&addr, request)).unwrap();

        assert_eq!(
            terminated_str(r#"{"jsonrpc":"2.0","result":true,"id":1}"#),
            response
        );
        assert_eq!(1, stratum.implementation.workers.read().len());
    }

    #[test]
    fn can_push_work() {
        let _ = ::env_logger::try_init();

        let addr = "127.0.0.1:19995".parse().unwrap();
        let stratum = Stratum::start(
            &addr,
            Arc::new(
                DummyManager::build()
                    .of_initial(r#"["dummy autorize payload"]"#),
            ),
            None,
        )
        .expect("There should be no error starting stratum");

        let mut auth_request =
            r#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["miner1", ""], "id": 1}"#
            .as_bytes()
            .to_vec();
        auth_request.extend(b"\n");

        let auth_response = "{\"jsonrpc\":\"2.0\",\"result\":true,\"id\":1}\n";

        let runtime = Runtime::new()
            .expect("Tokio Runtime should be created with no errors");

        let response = runtime.block_on(async {
            let mut stream = TcpStream::connect(&addr)
                .await
                .expect("Should connect to server");

            // Write auth request
            stream
                .write_all(&auth_request)
                .await
                .expect("Should write auth request");

            // Read auth response
            let mut read_buf0 = vec![0u8; auth_response.len()];
            stream
                .read_exact(&mut read_buf0)
                .await
                .expect("Should read auth response");

            assert_eq!(String::from_utf8(read_buf0).unwrap(), auth_response);
            trace!(target: "stratum", "Received authorization confirmation");

            // Wait a bit
            sleep(std::time::Duration::from_millis(100)).await;

            // Push work
            trace!(target: "stratum", "Pusing work to peers");
            stratum
                .push_work_all(r#"{ "00040008", "100500" }"#.to_owned())
                .expect("Pushing work should produce no errors");

            // Wait a bit
            sleep(std::time::Duration::from_millis(100)).await;

            trace!(target: "stratum", "Ready to read work from server");
            sleep(std::time::Duration::from_millis(100)).await;

            stream.shutdown().await.expect("Should shutdown write half");

            // Read work response
            let mut read_buf1 = Vec::with_capacity(2048);
            stream
                .read_to_end(&mut read_buf1)
                .await
                .expect("Should read work response");

            trace!(target: "stratum", "Received work from server");
            read_buf1
        });

        let response =
            String::from_utf8(response).expect("Response should be utf-8");

        assert_eq!(
            "{ \"id\": 17, \"method\": \"mining.notify\", \"params\": { \"00040008\", \"100500\" } }\n",
            response
        );
    }

    #[test]
    fn test_can_subscribe_with_secret() {
        let addr = "127.0.0.1:19971".parse().unwrap();
        let secret_str = "test_secret";
        let secret_hash = keccak(secret_str);

        let stratum =
            Stratum::start(&addr, Arc::new(VoidManager), Some(secret_hash))
                .expect("Should start stratum with secret");

        let request = format!(
            r#"{{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["miner1", "{}"], "id": 1}}"#,
            secret_str
        );

        let response =
            String::from_utf8(dummy_request(&addr, &request)).unwrap();

        assert_eq!(
            terminated_str(r#"{"jsonrpc":"2.0","result":true,"id":1}"#),
            response
        );
        assert_eq!(1, stratum.implementation.workers.read().len());
    }

    #[test]
    fn test_can_subscribe_with_invalid_secret() {
        let addr = "127.0.0.1:19972".parse().unwrap();
        let secret_str = "test_secret";
        let secret_hash = keccak(secret_str);
        let stratum =
            Stratum::start(&addr, Arc::new(VoidManager), Some(secret_hash))
                .expect("Should start stratum with secret");

        let request = r#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["miner1", "wrong_secret"], "id": 2}"#;
        let response =
            String::from_utf8(dummy_request(&addr, request)).unwrap();

        assert_eq!(
            terminated_str(r#"{"jsonrpc":"2.0","result":false,"id":2}"#),
            response
        );
        assert_eq!(0, stratum.implementation.workers.read().len());
    }

    #[test]
    fn test_can_submit() {
        let addr = "127.0.0.1:19973".parse().unwrap();

        struct TestDispatcher {
            submissions: Arc<RwLock<Vec<Vec<String>>>>,
        }

        impl JobDispatcher for TestDispatcher {
            fn submit(&self, payload: Vec<String>) -> Result<(), Error> {
                self.submissions.write().push(payload);
                Ok(())
            }
        }

        let test_dispatcher = TestDispatcher {
            submissions: Arc::new(RwLock::new(Vec::new())),
        };
        let submissions = test_dispatcher.submissions.clone();

        let stratum = Stratum::start(&addr, Arc::new(test_dispatcher), None)
            .expect("Should start stratum");

        // subscribe
        let subscribe_request = r#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["miner1", ""], "id": 1}"#;
        let subscribe_response =
            String::from_utf8(dummy_request(&addr, subscribe_request)).unwrap();

        assert_eq!(
            terminated_str(r#"{"jsonrpc":"2.0","result":true,"id":1}"#),
            subscribe_response
        );

        // submit

        let submit_request = r#"{"jsonrpc": "2.0", "method": "mining.submit", "params": ["test_miner", "job_id", "0x1", "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"], "id": 2}"#;

        let submit_response =
            String::from_utf8(dummy_request(&addr, submit_request)).unwrap();

        assert_eq!(
            terminated_str(r#"{"jsonrpc":"2.0","result":[true],"id":2}"#),
            submit_response
        );

        assert_eq!(1, submissions.read().len());
        assert_eq!(
            vec![
            "test_miner",
            "job_id",
            "0x1",
            "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        ],
            submissions.read()[0]
        );

        assert_eq!(1, stratum.implementation.workers.read().len());
    }

    #[test]
    fn test_pause_work_all_only_notifies_pause_capable_workers() {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let (stratum, addr) =
            start_stratum_ephemeral(Arc::new(VoidManager), None);

        let runtime = Runtime::new().expect("tokio runtime");
        runtime.block_on(async {
            let mut legacy =
                BufReader::new(TcpStream::connect(addr).await.unwrap());
            let mut capable =
                BufReader::new(TcpStream::connect(addr).await.unwrap());

            legacy
                .get_mut()
                .write_all(
                    br#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["legacy", ""], "id": 1}
"#,
                )
                .await
                .unwrap();
            capable
                .get_mut()
                .write_all(
                    br#"{"jsonrpc": "2.0", "method": "mining.subscribe", "params": ["capable", "", ["mining.pause"]], "id": 2}
"#,
                )
                .await
                .unwrap();

            let mut ack_line = String::new();
            let n1 = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                legacy.read_line(&mut ack_line),
            )
            .await
            .expect("legacy subscribe ack timeout")
            .unwrap();
            assert!(
                n1 > 0 && ack_line.contains("\"result\":true"),
                "legacy ack: {}",
                ack_line
            );
            ack_line.clear();
            let n2 = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                capable.read_line(&mut ack_line),
            )
            .await
            .expect("capable subscribe ack timeout")
            .unwrap();
            assert!(
                n2 > 0 && ack_line.contains("\"result\":true"),
                "capable ack: {}",
                ack_line
            );

            assert_eq!(2, stratum.implementation.workers.read().len());
            stratum
                .push_work_all(r#"["0x1", "1", "0x1", "0xff"]"#.to_owned())
                .unwrap();
            stratum.pause_work_all().unwrap();
            stratum
                .push_work_all(r#"["0x2", "2", "0x2", "0xff"]"#.to_owned())
                .unwrap();

            async fn read_until_marker(
                reader: &mut BufReader<TcpStream>, marker: &str,
            ) -> String {
                let mut lines = Vec::new();
                loop {
                    let mut line = String::new();
                    let n = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        reader.read_line(&mut line),
                    )
                    .await
                    .expect("read_line timeout")
                    .unwrap();
                    assert!(
                        n > 0,
                        "unexpected EOF before observing {}: {:?}",
                        marker,
                        lines
                    );
                    let found = line.contains(marker);
                    lines.push(line);
                    if found {
                        return lines.join("");
                    }
                }
            }

            let legacy_text = read_until_marker(&mut legacy, "\"0x2\"").await;
            assert!(legacy_text.contains("\"0x1\""));
            assert!(legacy_text.contains("\"0x2\""));
            assert!(!legacy_text.contains("mining.pause"));

            let capable_text = read_until_marker(&mut capable, "\"0x2\"").await;
            assert!(capable_text.contains("\"0x1\""));
            assert!(capable_text.contains("\"method\": \"mining.pause\""));
            assert!(capable_text.contains("\"0x2\""));
            let pause_pos = capable_text.find("mining.pause").unwrap();
            let resume_pos = capable_text.find("\"0x2\"").unwrap();
            assert!(pause_pos < resume_pos);
        });
    }

    #[test]
    fn test_pause_retry_succeeds_and_is_canceled_by_new_work() {
        let impl_ = StratumImpl {
            dispatcher: Arc::new(VoidManager),
            workers: Arc::new(RwLock::default()),
            pending_pause_peers: RwLock::default(),
            pause_generation: AtomicU64::new(1),
            pause_retry_signal: Arc::new((Mutex::new(false), Condvar::new())),
            secret: None,
            notify_counter: RwLock::new(NOTIFY_COUNTER_INITIAL),
        };
        let addr: SocketAddr = "127.0.0.1:45001".parse().unwrap();
        impl_.workers.write().insert(
            addr,
            WorkerInfo {
                worker_id: "w1".into(),
                supports_pause: true,
            },
        );
        impl_.pending_pause_peers.write().insert(addr);

        let mut attempts = 0usize;
        let still_pending = impl_.retry_pending_pauses_once_with(1, |a, msg| {
            assert_eq!(*a, addr);
            assert!(msg.contains("mining.pause"));
            attempts += 1;
            if attempts == 1 {
                let (mut tx, _rx) =
                    jsonrpc_core::futures::channel::mpsc::channel::<String>(0);
                tx.try_send("first".into()).unwrap();
                let err = tx.try_send("second".into()).unwrap_err();
                Err(PushMessageError::Send(err))
            } else {
                Ok(())
            }
        });
        assert!(still_pending, "transient send error must remain queued");
        assert!(impl_.pending_pause_peers.read().contains(&addr));

        let still_pending =
            impl_.retry_pending_pauses_once_with(1, |_, _| Ok(()));
        assert!(!still_pending, "delivered pause must clear retry queue");
        assert!(impl_.pending_pause_peers.read().is_empty());

        // Bumping pause_generation (as push_work_all does) cancels pending retries.
        impl_.pending_pause_peers.write().insert(addr);
        impl_.pause_generation.fetch_add(1, Ordering::AcqRel);
        let mut called = false;
        let still_pending = impl_.retry_pending_pauses_once_with(1, |_, _| {
            called = true;
            Ok(())
        });
        assert!(!still_pending);
        assert!(!called, "superseded pause retry must not send");
    }
}
