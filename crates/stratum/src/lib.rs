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

mod tcp_server;
mod traits;

pub use traits::{Error, JobDispatcher, PushWorkHandler, ServiceConfiguration};

use crate::tcp_server::{
    Dispatcher, PushMessageError, Server as JsonRpcServer,
};
use jsonrpc_core::{
    to_value, Compatibility, IoDelegate, MetaIoHandler, Metadata, Params, Value,
};
use std::sync::Arc;

use crate::traits::Error::InvalidSolution;
use cfx_types::H256;
use hash::keccak;
use parking_lot::RwLock;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
};
use tokio::sync::Semaphore;

type RpcResult = Result<jsonrpc_core::Value, jsonrpc_core::Error>;

const NOTIFY_COUNTER_INITIAL: u32 = 16;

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
}

impl Stratum {
    pub fn start(
        addr: &SocketAddr, dispatcher: Arc<dyn JobDispatcher>,
        secret: Option<H256>,
    ) -> Result<Arc<Stratum>, Error> {
        let implementation = Arc::new(StratumImpl {
            dispatcher,
            workers: Arc::new(RwLock::default()),
            secret,
            notify_counter: RwLock::new(NOTIFY_COUNTER_INITIAL),
            submit_semaphore: Arc::new(Semaphore::new(1)),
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

        let (server, tcp_dispatcher) = JsonRpcServer::start(
            addr,
            handler,
            |peer_addr, tcp_dispatcher| SocketMetadata {
                addr: peer_addr,
                tcp_dispatcher: Some(tcp_dispatcher.clone()),
            },
        )?;

        let stratum = Arc::new(Stratum {
            rpc_server: Some(server),
            implementation,
            tcp_dispatcher,
        });

        Ok(stratum)
    }
}

impl PushWorkHandler for Stratum {
    fn push_work_all(&self, payload: String) -> Result<(), Error> {
        debug!("Pushing job {} to miners", payload);

        self.implementation
            .push_work_all(payload, &self.tcp_dispatcher)
    }
}

impl Drop for Stratum {
    fn drop(&mut self) {
        // shut down rpc server
        if let Some(server) = self.rpc_server.take() {
            server.close()
        }
    }
}

struct StratumImpl {
    /// Payload manager
    dispatcher: Arc<dyn JobDispatcher>,
    /// Authorized workers (socket - worker_id)
    workers: Arc<RwLock<HashMap<SocketAddr, String>>>,
    /// Secret if any
    secret: Option<H256>,
    /// Dispatch notify couinter
    notify_counter: RwLock<u32>,
    /// Serializes `dispatcher.submit` before `spawn_blocking`.
    /// Validation is serial anyway, so acquiring this permit first keeps at
    /// most one submit in the blocking pool. Waiting runs in an independent
    /// task so a connection stalled on socket writes cannot hold the permit,
    /// and queued tasks are aborted if the request future is dropped.
    submit_semaphore: Arc<Semaphore>,
}

impl StratumImpl {
    /// rpc method `mining.subscribe`
    async fn subscribe(
        &self, params: Params, meta: SocketMetadata,
    ) -> RpcResult {
        params.parse::<(String, String)>().map(|(worker_id, secret)|{
            if let Some(valid_secret) = self.secret {
                let hash = keccak(secret);
                if hash != valid_secret {
                    return to_value(false);
                }
            }
            debug!(target: "stratum", "New worker #{} registered", worker_id);
            self.workers.write().insert(*meta.addr(), worker_id);
            to_value(true)
        }).map(|v| v.expect("Only true/false is returned and it's always serializable; qed"))
    }

    /// rpc method `mining.submit`
    async fn submit(&self, params: Params, _meta: SocketMetadata) -> RpcResult {
        let Params::Array(vals) = params else {
            trace!(
                target: "stratum",
                "Invalid submit work format {:?}",
                params
            );
            return Ok(Value::Array(vec![
                to_value(false).expect("serializable"),
            ]));
        };

        // first two elements are service messages (worker_id & job_id)
        let payload = vals
            .into_iter()
            .filter_map(|val| match val {
                Value::String(s) => Some(s),
                _ => None,
            })
            .collect::<Vec<String>>();

        let semaphore = self.submit_semaphore.clone();
        let dispatcher = self.dispatcher.clone();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let permit = semaphore
                .acquire_owned()
                .await
                .map_err(|err| format!("semaphore closed: {:?}", err))?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                dispatcher.submit(payload)
            })
            .await
            .map_err(|err| format!("blocking task failed: {:?}", err))
        });

        let submit_res = match tasks.join_next().await {
            Some(Ok(Ok(res))) => res,
            other => {
                warn!("Submit task failed: {:?}", other);
                return Err(jsonrpc_core::Error::internal_error());
            }
        };

        Ok(Value::Array(match submit_res {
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
        }))
    }

    fn push_work_all(
        &self, payload: String, tcp_dispatcher: &Dispatcher,
    ) -> Result<(), Error> {
        let hup_peers = {
            let workers = self.workers.read();
            let next_request_id = {
                let mut counter = self.notify_counter.write();
                if *counter == u32::MAX {
                    *counter = NOTIFY_COUNTER_INITIAL;
                } else {
                    *counter += 1
                }
                *counter
            };

            let mut hup_peers = HashSet::with_capacity(0); // most of the cases won't be needed, hence avoid allocation
            let workers_msg = format!("{{ \"id\": {}, \"method\": \"mining.notify\", \"params\": {} }}", next_request_id, payload);
            trace!(target: "stratum", "Pushing work for {} workers (payload: '{}')", workers.len(), &workers_msg);
            for (ref addr, worker_id) in workers.iter() {
                trace!(target: "stratum", "Pushing work to {} at addr {}", &worker_id, &addr);
                match tcp_dispatcher.push_message(addr, workers_msg.clone()) {
                    Err(PushMessageError::NoSuchPeer) => {
                        debug!(target: "stratum", "Worker no longer connected: {} addr {}", &worker_id, &addr);
                        hup_peers.insert(**addr);
                    }
                    Err(PushMessageError::Send(e)) => {
                        warn!(target: "stratum", "Unexpected transport error: {:?}", e);
                        if e.is_disconnected() {
                            hup_peers.insert(**addr);
                        }
                    }
                    Ok(_) => {}
                }
            }
            hup_peers
        };

        if !hup_peers.is_empty() {
            let mut workers = self.workers.write();
            for hup_peer in hup_peers {
                workers.remove(&hup_peer);
            }
        }

        Ok(())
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
    fn test_blocking_submit_does_not_block_subscribe_and_push_work() {
        use parking_lot::Mutex;
        use std::{
            io::{BufRead, BufReader, Write},
            sync::mpsc as std_mpsc,
            time::Duration,
        };

        struct BlockingDispatcher {
            entered_tx: Mutex<Option<std_mpsc::Sender<()>>>,
            release_rx: Mutex<Option<std_mpsc::Receiver<()>>>,
        }

        impl JobDispatcher for BlockingDispatcher {
            fn submit(&self, _payload: Vec<String>) -> Result<(), Error> {
                if let Some(tx) = self.entered_tx.lock().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().take() {
                    let _ = rx.recv();
                }
                Ok(())
            }
        }

        struct ReleaseGuard(Option<std_mpsc::Sender<()>>);

        impl ReleaseGuard {
            fn release(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        impl Drop for ReleaseGuard {
            fn drop(&mut self) { self.release(); }
        }

        let (entered_tx, entered_rx) = std_mpsc::channel();
        let (release_tx, release_rx) = std_mpsc::channel();
        let dispatcher = Arc::new(BlockingDispatcher {
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });

        let stratum = Stratum::start(
            &"127.0.0.1:0".parse().unwrap(),
            dispatcher,
            None,
        )
        .expect("Should start stratum");
        // Declared after `stratum` so drop releases the blocked submit before
        // `Stratum::drop` shuts down the runtime.
        let mut release_guard = ReleaseGuard(Some(release_tx));

        let addr = stratum.rpc_server.as_ref().unwrap().local_addr();
        let timeout = Duration::from_secs(5);

        // Connection 1 sends mining.submit, which blocks inside the dispatcher.
        let mut submit_conn = std::net::TcpStream::connect(addr).unwrap();
        submit_conn.set_read_timeout(Some(timeout)).unwrap();
        submit_conn.set_write_timeout(Some(timeout)).unwrap();
        let submit_req = concat!(
            r#"{"jsonrpc":"2.0","method":"mining.submit","#,
            r#""params":["m1","j1","0x1","0x2"],"id":1}"#,
            "\n"
        );
        submit_conn.write_all(submit_req.as_bytes()).unwrap();

        entered_rx
            .recv_timeout(timeout)
            .expect("submit should enter dispatcher");

        // While submit is blocked, connection 2 must still complete subscribe
        // and receive push_work_all notifications.
        let mut sub_conn = std::net::TcpStream::connect(addr).unwrap();
        sub_conn.set_read_timeout(Some(timeout)).unwrap();
        sub_conn.set_write_timeout(Some(timeout)).unwrap();
        let sub_req = concat!(
            r#"{"jsonrpc":"2.0","method":"mining.subscribe","#,
            r#""params":["miner2",""],"id":2}"#,
            "\n"
        );
        sub_conn.write_all(sub_req.as_bytes()).unwrap();

        let mut sub_reader = BufReader::new(sub_conn);
        let mut sub_resp = String::new();
        sub_reader.read_line(&mut sub_resp).unwrap();
        assert_eq!(
            sub_resp,
            "{\"jsonrpc\":\"2.0\",\"result\":true,\"id\":2}\n"
        );

        stratum
            .push_work_all(r#"["job_1"]"#.to_owned())
            .expect("push_work_all should succeed");

        let mut push_line = String::new();
        sub_reader.read_line(&mut push_line).unwrap();
        assert_eq!(
            push_line,
            "{ \"id\": 17, \"method\": \"mining.notify\", \
             \"params\": [\"job_1\"] }\n"
        );

        // Release blocked submit and verify connection 1 gets its response.
        release_guard.release();

        let mut submit_reader = BufReader::new(submit_conn);
        let mut submit_resp = String::new();
        submit_reader.read_line(&mut submit_resp).unwrap();
        assert_eq!(
            submit_resp,
            "{\"jsonrpc\":\"2.0\",\"result\":[true],\"id\":1}\n"
        );
    }

    #[test]
    fn test_submit_panic_returns_internal_error_and_releases_permit() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct PanicOnceDispatcher(AtomicBool);

        impl JobDispatcher for PanicOnceDispatcher {
            fn submit(&self, _payload: Vec<String>) -> Result<(), Error> {
                if self.0.swap(false, Ordering::SeqCst) {
                    panic!("simulated dispatcher panic");
                }
                Ok(())
            }
        }

        let implementation = StratumImpl {
            dispatcher: Arc::new(PanicOnceDispatcher(AtomicBool::new(true))),
            workers: Arc::new(RwLock::default()),
            secret: None,
            notify_counter: RwLock::new(NOTIFY_COUNTER_INITIAL),
            submit_semaphore: Arc::new(Semaphore::new(1)),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let params = Params::Array(vec![Value::String("m".to_owned())]);
            let err = implementation
                .submit(params.clone(), SocketMetadata::default())
                .await
                .unwrap_err();
            assert_eq!(err, jsonrpc_core::Error::internal_error());

            // Permit must be released on panic so subsequent submits succeed.
            let ok = implementation
                .submit(params, SocketMetadata::default())
                .await
                .unwrap();
            assert_eq!(ok, Value::Array(vec![Value::Bool(true)]));
        });
    }

    struct GateDispatcher {
        entered_tx:
            parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release_rx: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        calls: parking_lot::Mutex<Vec<String>>,
    }

    impl JobDispatcher for GateDispatcher {
        fn submit(&self, payload: Vec<String>) -> Result<(), Error> {
            let tag = payload.first().cloned().unwrap_or_default();
            self.calls.lock().push(tag);
            if let Some(tx) = self.entered_tx.lock().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().take() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
            }
            Ok(())
        }
    }

    struct GateRelease(Option<std::sync::mpsc::Sender<()>>);

    impl GateRelease {
        fn release(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    impl Drop for GateRelease {
        fn drop(&mut self) { self.release(); }
    }

    fn make_gate_stratum() -> (
        Arc<StratumImpl>,
        Arc<GateDispatcher>,
        tokio::sync::oneshot::Receiver<()>,
        GateRelease,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let dispatcher = Arc::new(GateDispatcher {
            entered_tx: parking_lot::Mutex::new(Some(entered_tx)),
            release_rx: parking_lot::Mutex::new(Some(release_rx)),
            calls: parking_lot::Mutex::new(Vec::new()),
        });
        let implementation = Arc::new(StratumImpl {
            dispatcher: dispatcher.clone(),
            workers: Arc::new(RwLock::default()),
            secret: None,
            notify_counter: RwLock::new(NOTIFY_COUNTER_INITIAL),
            submit_semaphore: Arc::new(Semaphore::new(1)),
        });
        (implementation, dispatcher, entered_rx, GateRelease(Some(release_tx)))
    }

    fn submit_params(tag: &str) -> Params {
        Params::Array(vec![Value::String(tag.to_owned())])
    }

    #[test]
    fn test_submit_unpolled_waiter_does_not_stall_later_submit() {
        use std::{
            future::Future,
            task::{Context, Waker},
            time::Duration,
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (imp, dispatcher, entered_rx, mut release) = make_gate_stratum();

        rt.block_on(async {
            let timeout = Duration::from_secs(5);

            // A enters dispatcher.submit and holds the semaphore permit.
            let imp_a = imp.clone();
            let a_task = tokio::spawn(async move {
                imp_a
                    .submit(submit_params("A"), SocketMetadata::default())
                    .await
            });
            tokio::time::timeout(timeout, entered_rx)
                .await
                .expect("A should enter dispatcher")
                .unwrap();

            // Poll B once so its independent task queues on the semaphore,
            // then stop polling B (simulating a stalled push write).
            let mut b_fut = Box::pin(
                imp.submit(submit_params("B"), SocketMetadata::default()),
            );
            let mut cx = Context::from_waker(Waker::noop());
            assert!(b_fut.as_mut().poll(&mut cx).is_pending());
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;

            // C queues behind B.
            let imp_c = imp.clone();
            let c_task = tokio::spawn(async move {
                imp_c
                    .submit(submit_params("C"), SocketMetadata::default())
                    .await
            });
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;

            // Release A; C must finish without B ever being polled again.
            release.release();

            let a_res = tokio::time::timeout(timeout, a_task)
                .await
                .expect("A should finish")
                .unwrap()
                .unwrap();
            let c_res = tokio::time::timeout(timeout, c_task)
                .await
                .expect("C should finish without polling B")
                .unwrap()
                .unwrap();
            assert_eq!(a_res, Value::Array(vec![Value::Bool(true)]));
            assert_eq!(c_res, Value::Array(vec![Value::Bool(true)]));
            assert_eq!(*dispatcher.calls.lock(), vec!["A", "B", "C"]);
            drop(b_fut);
        });
    }

    #[test]
    fn test_submit_dropped_waiter_is_cancelled_before_dispatcher() {
        use std::{
            future::Future,
            task::{Context, Waker},
            time::Duration,
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (imp, dispatcher, entered_rx, mut release) = make_gate_stratum();

        rt.block_on(async {
            let timeout = Duration::from_secs(5);

            // A enters dispatcher.submit and holds the semaphore permit.
            let imp_a = imp.clone();
            let a_task = tokio::spawn(async move {
                imp_a
                    .submit(submit_params("A"), SocketMetadata::default())
                    .await
            });
            tokio::time::timeout(timeout, entered_rx)
                .await
                .expect("A should enter dispatcher")
                .unwrap();

            // Queue B on the semaphore, then drop B's future.
            let mut b_fut = Box::pin(
                imp.submit(submit_params("B"), SocketMetadata::default()),
            );
            let mut cx = Context::from_waker(Waker::noop());
            assert!(b_fut.as_mut().poll(&mut cx).is_pending());
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            drop(b_fut);
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;

            // Release A, then submit C; dispatcher must only see A and C.
            release.release();

            let a_res = tokio::time::timeout(timeout, a_task)
                .await
                .expect("A should finish")
                .unwrap()
                .unwrap();
            let c_res = tokio::time::timeout(
                timeout,
                imp.submit(submit_params("C"), SocketMetadata::default()),
            )
            .await
            .expect("C should finish")
            .unwrap();
            assert_eq!(a_res, Value::Array(vec![Value::Bool(true)]));
            assert_eq!(c_res, Value::Array(vec![Value::Bool(true)]));
            assert_eq!(*dispatcher.calls.lock(), vec!["A", "C"]);
        });
    }
}
