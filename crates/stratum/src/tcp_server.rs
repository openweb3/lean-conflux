// Copyright 2019-2020 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use jsonrpc_core::{MetaIoHandler, Metadata};
use log::{debug, trace, warn};
use parking_lot::Mutex;
use tokio::{
    io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::{TcpListener, TcpStream},
    runtime::{Builder as RuntimeBuilder, Handle, Runtime},
    sync::{mpsc, watch, Semaphore},
};

const MAX_CONNECTIONS: usize = 1024;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_QUEUED_PUSHES: usize = 1024;
const MAX_REQUESTS_BEFORE_PUSH: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const INITIAL_ACCEPT_BACKOFF: Duration = Duration::from_millis(20);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(crate) struct SendError(
    #[allow(dead_code)] mpsc::error::TrySendError<String>,
);

impl SendError {
    /// Both `Closed` and `Full` disconnect the peer: on `Full`, `push_message`
    /// removes the peer so `push_work_all` evicts the worker and the connection
    /// closes after draining queued pushes.
    pub(crate) fn is_disconnected(&self) -> bool { true }
}

/// Push Message Error
#[derive(Debug)]
pub(crate) enum PushMessageError {
    /// Invalid peer
    NoSuchPeer,
    /// Send error
    Send(SendError),
}

impl From<mpsc::error::TrySendError<String>> for PushMessageError {
    fn from(err: mpsc::error::TrySendError<String>) -> Self {
        PushMessageError::Send(SendError(err))
    }
}

struct PeerEntry {
    id: u64,
    sender: mpsc::Sender<String>,
}

type SenderChannels = Mutex<HashMap<SocketAddr, PeerEntry>>;

/// Peer-messages dispatcher.
#[derive(Clone)]
pub(crate) struct Dispatcher {
    channels: Arc<SenderChannels>,
}

impl Dispatcher {
    pub(crate) fn new() -> Self {
        Dispatcher {
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Pushes message to given peer without blocking the caller.
    pub(crate) fn push_message(
        &self, peer_addr: &SocketAddr, msg: String,
    ) -> Result<(), PushMessageError> {
        let mut channels = self.channels.lock();
        match channels.get(peer_addr) {
            Some(entry) => match entry.sender.try_send(msg) {
                Ok(()) => Ok(()),
                Err(err) => {
                    channels.remove(peer_addr);
                    Err(PushMessageError::from(err))
                }
            },
            None => Err(PushMessageError::NoSuchPeer),
        }
    }

    fn insert(
        &self, peer_addr: SocketAddr, conn_id: u64,
        sender: mpsc::Sender<String>,
    ) {
        self.channels
            .lock()
            .insert(peer_addr, PeerEntry { id: conn_id, sender });
    }

    fn remove_if_match(&self, peer_addr: &SocketAddr, conn_id: u64) {
        let mut channels = self.channels.lock();
        if let Some(entry) = channels.get(peer_addr) {
            if entry.id == conn_id {
                channels.remove(peer_addr);
            }
        }
    }
}

struct PeerGuard {
    dispatcher: Dispatcher,
    peer_addr: SocketAddr,
    conn_id: u64,
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        self.dispatcher
            .remove_if_match(&self.peer_addr, self.conn_id);
    }
}

/// TCP Server handle backed by an isolated single-worker Tokio runtime.
pub(crate) struct Server {
    runtime: Option<Runtime>,
    shutdown: Option<watch::Sender<bool>>,
    #[cfg(test)]
    local_addr: SocketAddr,
}

impl Server {
    pub(crate) fn start<M, F>(
        addr: &SocketAddr, handler: MetaIoHandler<M>, meta_extractor: F,
    ) -> io::Result<(Self, Dispatcher)>
    where
        M: Metadata + 'static,
        F: Fn(SocketAddr, &Dispatcher) -> M + Send + Sync + 'static,
    {
        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .thread_name("stratum-tcp")
            .build()?;

        let dispatcher = Dispatcher::new();
        let (bind_tx, bind_rx) = std::sync::mpsc::channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let address = *addr;
        let handler = Arc::new(handler);
        let meta_extractor = Arc::new(meta_extractor);
        let accept_dispatcher = dispatcher.clone();

        runtime.spawn(async move {
            let bind_result = TcpListener::bind(&address).await.and_then(
                |listener| {
                    let local_addr = listener.local_addr()?;
                    Ok((listener, local_addr))
                },
            );

            match bind_result {
                Ok((listener, local_addr)) => {
                    if bind_tx.send(Ok(local_addr)).is_err() {
                        return;
                    }
                    accept_loop(
                        listener,
                        handler,
                        meta_extractor,
                        accept_dispatcher,
                        shutdown_rx,
                    )
                    .await;
                }
                Err(err) => {
                    let _ = bind_tx.send(Err(err));
                }
            }
        });

        let bind_res = bind_rx
            .recv()
            .expect("Response is always sent before tx is dropped.");

        match bind_res {
            Ok(_local_addr) => Ok((
                Server {
                    runtime: Some(runtime),
                    shutdown: Some(shutdown_tx),
                    #[cfg(test)]
                    local_addr: _local_addr,
                },
                dispatcher,
            )),
            Err(err) => {
                shutdown_runtime(runtime);
                Err(err)
            }
        }
    }

    pub(crate) fn close(mut self) { self.shutdown_inner(); }

    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> SocketAddr { self.local_addr }

    fn shutdown_inner(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        if let Some(runtime) = self.runtime.take() {
            shutdown_runtime(runtime);
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) { self.shutdown_inner(); }
}

fn shutdown_runtime(runtime: Runtime) {
    if Handle::try_current().is_ok() {
        let _ = std::thread::spawn(move || drop(runtime)).join();
    } else {
        drop(runtime);
    }
}

fn is_connection_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

async fn wait_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    let _ = shutdown_rx.changed().await;
}

async fn accept_loop<M, F>(
    listener: TcpListener, handler: Arc<MetaIoHandler<M>>,
    meta_extractor: Arc<F>, dispatcher: Dispatcher,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    M: Metadata + 'static,
    F: Fn(SocketAddr, &Dispatcher) -> M + Send + Sync + 'static,
{
    let semaphore = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let next_conn_id = AtomicU64::new(1);
    let mut backoff = INITIAL_ACCEPT_BACKOFF;

    loop {
        let permit = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => break,
            permit = semaphore.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };

        let (socket, peer_addr) = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => break,
            res = listener.accept() => match res {
                Ok(accepted) => {
                    backoff = INITIAL_ACCEPT_BACKOFF;
                    accepted
                }
                Err(err) => {
                    drop(permit);
                    if is_connection_error(&err) {
                        warn!(target: "tcp", "Connection Error: {:?}", err);
                        continue;
                    }
                    debug!(target: "tcp", "Error accepting connection: {}", err);
                    debug!(
                        target: "tcp",
                        "The server will stop accepting connections for {:?}",
                        backoff
                    );
                    let delay = backoff;
                    backoff = backoff.saturating_mul(2).min(MAX_ACCEPT_BACKOFF);
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => break,
                        _ = tokio::time::sleep(delay) => continue,
                    }
                }
            },
        };

        trace!(
            target: "tcp",
            "Accepted incoming connection from {}",
            &peer_addr
        );
        let (push_tx, push_rx) = mpsc::channel(MAX_QUEUED_PUSHES);
        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
        dispatcher.insert(peer_addr, conn_id, push_tx);
        let peer_guard = PeerGuard {
            dispatcher: dispatcher.clone(),
            peer_addr,
            conn_id,
        };
        let meta = meta_extractor(peer_addr, &dispatcher);
        let handler = handler.clone();
        let conn_shutdown_rx = shutdown_rx.clone();

        tokio::spawn(async move {
            let _permit = permit;
            run_connection(
                socket,
                peer_addr,
                handler,
                meta,
                push_rx,
                peer_guard,
                conn_shutdown_rx,
            )
            .await;
        });
    }
}

async fn run_connection<M: Metadata>(
    mut socket: TcpStream, peer_addr: SocketAddr,
    handler: Arc<MetaIoHandler<M>>, meta: M,
    mut push_rx: mpsc::Receiver<String>, peer_guard: PeerGuard,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let res = {
        let (read_half, writer) = socket.split();
        handle_connection(
            read_half,
            writer,
            peer_addr,
            &handler,
            meta,
            &mut push_rx,
            Some(peer_guard),
            &mut shutdown_rx,
        )
        .await
    };

    // `peer_guard` has already been dropped inside `handle_connection`, so the
    // peer is guaranteed to be removed from `Dispatcher` before `socket` closes.
    match res {
        Ok(()) => {
            trace!(target: "tcp", "Peer {}: service finished", peer_addr);
        }
        Err(err) => {
            debug!(
                target: "tcp",
                "Peer {}: connection closed with error: {}",
                peer_addr, err
            );
        }
    }

    drop(socket);
}

async fn write_line<W: AsyncWrite + Unpin>(
    writer: &mut W, mut msg: String,
) -> io::Result<()> {
    msg.push('\n');
    writer.write_all(msg.as_bytes()).await
}

async fn write_line_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W, msg: String,
) -> io::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, write_line(writer, msg))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "write timed out")
        })?
}

async fn handle_connection<R, W, M>(
    read_half: R, mut writer: W, peer_addr: SocketAddr,
    handler: &MetaIoHandler<M>, meta: M,
    push_rx: &mut mpsc::Receiver<String>,
    mut peer_guard: Option<PeerGuard>, shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    M: Metadata,
{
    let mut reader = BufReader::new(read_half);
    let mut line_buf = Vec::new();
    let mut push_open = true;
    let mut requests_since_push: usize = 0;
    let mut request_deadline =
        Some(tokio::time::Instant::now() + REQUEST_TIMEOUT);

    loop {
        if requests_since_push >= MAX_REQUESTS_BEFORE_PUSH {
            match push_rx.try_recv() {
                Ok(msg) => {
                    write_line_timeout(&mut writer, msg).await?;
                    requests_since_push = 0;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }

        let deadline = match request_deadline {
            Some(deadline) => deadline,
            None => {
                // Idle connection after the first request: wait without a
                // timeout until the first byte of the next line arrives.
                tokio::select! {
                    biased;
                    _ = wait_shutdown(shutdown_rx) => return Ok(()),
                    res = reader.fill_buf() => {
                        let buf = res?;
                        if buf.is_empty() {
                            break;
                        }
                        let deadline =
                            tokio::time::Instant::now() + REQUEST_TIMEOUT;
                        request_deadline = Some(deadline);
                        deadline
                    }
                    msg = push_rx.recv() => {
                        match msg {
                            Some(msg) => {
                                write_line_timeout(&mut writer, msg).await?;
                                requests_since_push = 0;
                            }
                            None => break,
                        }
                        continue;
                    }
                }
            }
        };

        let remaining =
            (MAX_REQUEST_BYTES + 1).saturating_sub(line_buf.len()) as u64;
        let mut limited_reader = (&mut reader).take(remaining);
        let timeout = tokio::time::sleep_until(deadline);
        tokio::pin!(timeout);

        let line = tokio::select! {
            biased;
            _ = wait_shutdown(shutdown_rx) => return Ok(()),
            res = limited_reader.read_until(b'\n', &mut line_buf) => {
                res?;
                if line_buf.last() == Some(&b'\n') {
                    line_buf.pop();
                    request_deadline = None;
                    let raw = std::mem::take(&mut line_buf);
                    String::from_utf8(raw).map_err(|_| {
                        io::Error::new(io::ErrorKind::Other, "invalid UTF-8")
                    })?
                } else if line_buf.len() > MAX_REQUEST_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request exceeds maximum size",
                    ));
                } else if line_buf.is_empty() {
                    // Clean EOF from client: stop accepting new pushes for this
                    // connection, drain already-queued push messages, and close.
                    break;
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        "bytes remaining on stream",
                    ));
                }
            }
            _ = &mut timeout => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request timed out",
                ));
            }
            msg = push_rx.recv() => {
                match msg {
                    Some(msg) => {
                        write_line_timeout(&mut writer, msg).await?;
                        requests_since_push = 0;
                    }
                    None => {
                        break;
                    }
                }
                continue;
            }
        };

        trace!(
            target: "tcp",
            "Accepted request from peer {} ({} bytes)",
            &peer_addr,
            line.len()
        );

        let fut = handler.handle_request(&line, meta.clone());
        tokio::pin!(fut);

        let response = loop {
            tokio::select! {
                biased;
                _ = wait_shutdown(shutdown_rx) => return Ok(()),
                resp = &mut fut => break resp,
                msg = push_rx.recv(), if push_open => {
                    match msg {
                        Some(msg) => {
                            write_line_timeout(&mut writer, msg).await?;
                            requests_since_push = 0;
                        }
                        None => push_open = false,
                    }
                }
            }
        };

        match response {
            Some(data) => {
                trace!(target: "tcp", "Sent response: {}", &data);
                write_line_timeout(&mut writer, data).await?;
            }
            None => {
                trace!(
                    target: "tcp",
                    "JSON RPC request produced no response"
                );
            }
        }
        requests_since_push = requests_since_push.saturating_add(1);

        if !push_open {
            break;
        }
    }

    // Remove peer before draining so no new pushes race past EOF and any caller
    // observing EOF on the socket immediately sees `NoSuchPeer`.
    drop(peer_guard.take());

    tokio::time::timeout(WRITE_TIMEOUT, async {
        while let Ok(msg) = push_rx.try_recv() {
            write_line(&mut writer, msg).await?;
        }
        writer.flush().await?;
        let _ = writer.shutdown().await;
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| {
        io::Error::new(io::ErrorKind::TimedOut, "connection teardown timed out")
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, JobDispatcher, Stratum};
    use jsonrpc_core::{Compatibility, Params, Value};
    use std::{
        io::{Read, Write},
        sync::atomic::AtomicUsize,
    };
    use tokio::sync::Notify;

    #[derive(Clone)]
    struct TestMeta {
        #[allow(dead_code)]
        addr: SocketAddr,
    }

    impl Metadata for TestMeta {}

    fn test_meta_extractor(addr: SocketAddr, _: &Dispatcher) -> TestMeta {
        TestMeta { addr }
    }

    #[test]
    fn server_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Server>();
        assert_send_sync::<Dispatcher>();
    }

    /// Requirement 1: `\n` delimiter is stripped, `\r` is passed verbatim to
    /// jsonrpc-core, and trailing bytes without `\n` at EOF fail like
    /// `tokio_util::codec::Decoder::decode_eof` without invoking the handler.
    #[test]
    fn line_framing_preserves_cr_and_rejects_trailing_bytes_on_eof() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handler =
            MetaIoHandler::<TestMeta>::with_compatibility(Compatibility::Both);
        {
            let calls = calls.clone();
            handler.add_method_with_meta(
                "echo",
                move |params: Params, _meta: TestMeta| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async move { Ok(params.into()) }
                },
            );
        }

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, _dispatcher) =
            Server::start(&addr, handler, test_meta_extractor).unwrap();
        let bound = server.local_addr();

        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            // 1a. `\r\n` works (JSON whitespace), while raw `\r` inside a JSON
            // string is NOT stripped and therefore triggers a JSON parse error.
            let mut stream = TcpStream::connect(bound).await.unwrap();
            stream
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"ok\"],\"id\":1}\r\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"a\rb\"],\"id\":2}\n",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            let lines: Vec<&str> = out.split('\n').collect();
            assert_eq!(lines.len(), 3);
            assert_eq!(lines[0], r#"{"jsonrpc":"2.0","result":["ok"],"id":1}"#);
            assert!(
                lines[1].contains("-32700"),
                "expected JSON parse error for unescaped \\r, got: {}",
                lines[1]
            );
            assert_eq!(lines[2], "");
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // 1b. Complete line followed by trailing bytes without `\n` at EOF:
            // first line is handled, trailing fragment is NOT handled.
            let mut stream = TcpStream::connect(bound).await.unwrap();
            stream
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"first\"],\"id\":3}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"partial\"],\"id\":4}",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            assert_eq!(
                out,
                "{\"jsonrpc\":\"2.0\",\"result\":[\"first\"],\"id\":3}\n"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 2);

            // 1c. Only trailing bytes without `\n` at EOF: nothing handled, empty response.
            let mut stream = TcpStream::connect(bound).await.unwrap();
            stream
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"only_partial\"],\"id\":5}",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            assert_eq!(out, "");
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        });
    }

    /// Requirement 2: every response is terminated by `\n`, and a request that
    /// produces no response (e.g. a notification) writes nothing.
    #[test]
    fn response_ends_with_newline_and_notification_writes_nothing() {
        let notified = Arc::new(AtomicUsize::new(0));
        let mut handler =
            MetaIoHandler::<TestMeta>::with_compatibility(Compatibility::Both);
        {
            let notified = notified.clone();
            handler.add_notification_with_meta(
                "notify_me",
                move |_params: Params, _meta: TestMeta| {
                    notified.fetch_add(1, Ordering::SeqCst);
                },
            );
        }
        handler.add_method_with_meta(
            "ping",
            |_params: Params, _meta: TestMeta| async {
                Ok(Value::String("pong".to_owned()))
            },
        );

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, _dispatcher) =
            Server::start(&addr, handler, test_meta_extractor).unwrap();
        let bound = server.local_addr();

        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let mut stream = TcpStream::connect(bound).await.unwrap();
            stream
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"notify_me\"}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            assert_eq!(
                out,
                "{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n"
            );
            assert_eq!(notified.load(Ordering::SeqCst), 1);
        });
    }

    /// Requirement 3: receiving a non-UTF-8 line closes the connection with an
    /// error and cleans up the peer from `Dispatcher`.
    #[test]
    fn invalid_utf8_closes_connection() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handler =
            MetaIoHandler::<TestMeta>::with_compatibility(Compatibility::Both);
        {
            let calls = calls.clone();
            handler.add_method_with_meta(
                "ping",
                move |_params: Params, _meta: TestMeta| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async { Ok(Value::String("pong".to_owned())) }
                },
            );
        }

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, dispatcher) =
            Server::start(&addr, handler, test_meta_extractor).unwrap();
        let bound = server.local_addr();

        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let mut stream = TcpStream::connect(bound).await.unwrap();
            let client_addr = stream.local_addr().unwrap();

            stream
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n")
                .await
                .unwrap();

            let expected = b"{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n";
            let mut buf = vec![0u8; expected.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf.as_slice(), expected);

            // Send invalid UTF-8 line followed by another valid request.
            stream
                .write_all(b"\xff\xfe\n{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":2}\n")
                .await
                .unwrap();

            let mut rest = Vec::new();
            match stream.read_to_end(&mut rest).await {
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) => {}
                Err(e) => panic!("unexpected read error: {:?}", e),
            }
            assert!(rest.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(matches!(
                dispatcher.push_message(&client_addr, "after-err".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });
    }

    /// Requirement 5: after client half-close, finish already-received
    /// requests, drain queued push messages, and then close the connection.
    #[test]
    fn half_close_finishes_requests_and_drains_pushed_messages() {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut handler =
            MetaIoHandler::<TestMeta>::with_compatibility(Compatibility::Both);
        {
            let entered = entered.clone();
            let release = release.clone();
            handler.add_method_with_meta(
                "slow",
                move |params: Params, _meta: TestMeta| {
                    let entered = entered.clone();
                    let release = release.clone();
                    async move {
                        entered.notify_one();
                        release.notified().await;
                        Ok(params.into())
                    }
                },
            );
        }
        handler.add_method_with_meta(
            "fast",
            |params: Params, _meta: TestMeta| async move { Ok(params.into()) },
        );

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, dispatcher) =
            Server::start(&addr, handler, test_meta_extractor).unwrap();
        let bound = server.local_addr();

        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            // 5a. Push messages queued while a request is in flight and client
            // has already half-closed with a second pipelined request.
            let mut stream = TcpStream::connect(bound).await.unwrap();
            let client_addr = stream.local_addr().unwrap();

            stream
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"slow\",\"params\":[\"r1\"],\"id\":1}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"fast\",\"params\":[\"r2\"],\"id\":2}\n",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            entered.notified().await;
            dispatcher
                .push_message(&client_addr, "push_1".to_owned())
                .unwrap();
            dispatcher
                .push_message(&client_addr, "push_2".to_owned())
                .unwrap();
            release.notify_one();

            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            let lines: Vec<&str> = out.lines().collect();
            assert_eq!(lines.len(), 4, "got lines: {:?}", lines);
            assert!(lines.contains(&r#"{"jsonrpc":"2.0","result":["r1"],"id":1}"#));
            assert!(lines.contains(&r#"{"jsonrpc":"2.0","result":["r2"],"id":2}"#));
            assert!(lines.contains(&"push_1"));
            assert!(lines.contains(&"push_2"));
            assert!(matches!(
                dispatcher.push_message(&client_addr, "late".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));

            // 5b. Push messages already queued before half-close with a final
            // request: request response and queued pushes are all delivered.
            let mut stream = TcpStream::connect(bound).await.unwrap();
            let client_addr = stream.local_addr().unwrap();
            stream
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"fast\",\"params\":[\"init\"],\"id\":10}\n",
                )
                .await
                .unwrap();
            let init_resp = b"{\"jsonrpc\":\"2.0\",\"result\":[\"init\"],\"id\":10}\n";
            let mut buf = vec![0u8; init_resp.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf.as_slice(), init_resp);

            dispatcher
                .push_message(&client_addr, "queued_job".to_owned())
                .unwrap();
            stream
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"fast\",\"params\":[\"last\"],\"id\":11}\n",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            let lines: Vec<&str> = out.lines().collect();
            assert_eq!(lines.len(), 2, "got lines: {:?}", lines);
            assert!(lines.contains(&r#"{"jsonrpc":"2.0","result":["last"],"id":11}"#));
            assert!(lines.contains(&"queued_job"));
        });
    }

    /// Requirement 6: disconnecting removes the peer so subsequent pushes
    /// return `NoSuchPeer`, and an old connection's cleanup cannot clobber a
    /// newer connection registered under the same `SocketAddr`.
    #[test]
    fn disconnect_removes_peer_and_same_addr_reconnect_is_not_clobbered() {
        // 6a. End-to-end disconnect -> NoSuchPeer.
        let mut handler =
            MetaIoHandler::<TestMeta>::with_compatibility(Compatibility::Both);
        handler.add_method_with_meta(
            "ping",
            |_params: Params, _meta: TestMeta| async {
                Ok(Value::String("pong".to_owned()))
            },
        );

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, dispatcher) =
            Server::start(&addr, handler, test_meta_extractor).unwrap();
        let bound = server.local_addr();

        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let mut stream = TcpStream::connect(bound).await.unwrap();
            let client_addr = stream.local_addr().unwrap();

            stream
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();

            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            assert_eq!(out, "{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n");

            assert!(matches!(
                dispatcher.push_message(&client_addr, "after-close".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });

        // 6b. Same-address reconnect: dropping the old connection's PeerGuard
        // must not remove the new connection's entry.
        let peer_addr: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        let d = Dispatcher::new();
        let (tx1, _rx1) = mpsc::channel(MAX_QUEUED_PUSHES);
        let (tx2, mut rx2) = mpsc::channel(MAX_QUEUED_PUSHES);

        d.insert(peer_addr, 1, tx1);
        let guard1 = PeerGuard {
            dispatcher: d.clone(),
            peer_addr,
            conn_id: 1,
        };

        d.insert(peer_addr, 2, tx2);
        let guard2 = PeerGuard {
            dispatcher: d.clone(),
            peer_addr,
            conn_id: 2,
        };

        drop(guard1);

        d.push_message(&peer_addr, "to-new-conn".to_owned())
            .expect("new connection must still be registered");
        assert_eq!(rx2.try_recv().unwrap(), "to-new-conn");

        drop(guard2);
        assert!(matches!(
            d.push_message(&peer_addr, "after-new-close".to_owned()),
            Err(PushMessageError::NoSuchPeer)
        ));
    }

    /// Requirement 9: runs on its own single-worker runtime (callable outside
    /// any Tokio runtime), bind failure returns synchronously as `io::Error`,
    /// and dropping `Server` stops accepting, disconnects active clients, and
    /// releases the listening port.
    #[test]
    fn standalone_runtime_bind_error_and_drop_releases_port() {
        // Confirm this test thread has no Tokio runtime.
        assert!(Handle::try_current().is_err());

        let make_handler = || {
            let mut h = MetaIoHandler::<TestMeta>::with_compatibility(
                Compatibility::Both,
            );
            h.add_method_with_meta(
                "ping",
                |_params: Params, _meta: TestMeta| async {
                    Ok(Value::String("pong".to_owned()))
                },
            );
            h
        };

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, _dispatcher) =
            Server::start(&addr, make_handler(), test_meta_extractor).unwrap();
        let bound = server.local_addr();

        // Binding the same port again must fail synchronously with io::Error,
        // and Stratum::start must map it to Err(Error::Io(..)).
        let bind_err =
            Server::start(&bound, make_handler(), test_meta_extractor)
                .err()
                .expect("binding an already-bound port must fail");
        assert_eq!(bind_err.kind(), io::ErrorKind::AddrInUse);

        struct NoopDispatcher;
        impl JobDispatcher for NoopDispatcher {
            fn submit(&self, _payload: Vec<String>) -> Result<(), Error> {
                Ok(())
            }
        }
        let stratum_err = Stratum::start(&bound, Arc::new(NoopDispatcher), None)
            .err()
            .expect("Stratum::start on already-bound port must fail");
        assert!(
            matches!(stratum_err, Error::Io(_)),
            "expected Error::Io, got: {:?}",
            stratum_err
        );

        // Open an active blocking TCP connection and keep it idle.
        let mut client = std::net::TcpStream::connect(bound).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n")
            .unwrap();
        let expected = b"{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n";
        let mut buf = vec![0u8; expected.len()];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(buf.as_slice(), expected);

        // Dropping server stops it, disconnects the idle client, and frees the port.
        drop(server);

        let mut eof_buf = [0u8; 16];
        match client.read(&mut eof_buf) {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                ) => {}
            other => {
                panic!("expected client disconnect after drop, got: {:?}", other)
            }
        }

        // The port must be immediately re-bindable.
        drop(client);
        let rebind = std::net::TcpListener::bind(bound);
        assert!(
            rebind.is_ok(),
            "expected port {} to be released after server drop, err={:?}",
            bound,
            rebind.err()
        );
    }

    /// In-memory test of `handle_connection` and `Dispatcher` (no sockets
    /// required) covering requirements 1, 2, 3, 4, 5, and 6.
    #[test]
    fn in_memory_connection_framing_priority_half_close_and_cleanup() {
        // Single-threaded, so the connection task cannot run before the client
        // has written its requests.
        let rt = RuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let notified = Arc::new(AtomicUsize::new(0));
            let mut handler = MetaIoHandler::<TestMeta>::with_compatibility(
                Compatibility::Both,
            );
            {
                let calls = calls.clone();
                handler.add_method_with_meta(
                    "echo",
                    move |params: Params, _meta: TestMeta| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        async move { Ok(params.into()) }
                    },
                );
            }
            {
                let notified = notified.clone();
                handler.add_notification_with_meta(
                    "notify_me",
                    move |_params: Params, _meta: TestMeta| {
                        notified.fetch_add(1, Ordering::SeqCst);
                    },
                );
            }
            let handler = Arc::new(handler);

            let run_duplex = |handler: Arc<MetaIoHandler<TestMeta>>,
                              dispatcher: Dispatcher,
                              peer_addr: SocketAddr,
                              conn_id: u64| {
                let (client, server) = tokio::io::duplex(4096);
                let (push_tx, mut push_rx) = mpsc::channel(MAX_QUEUED_PUSHES);
                dispatcher.insert(peer_addr, conn_id, push_tx);
                let peer_guard = PeerGuard {
                    dispatcher,
                    peer_addr,
                    conn_id,
                };
                let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let task = tokio::spawn(async move {
                    let _keep_shutdown = _shutdown_tx;
                    let (r, w) = tokio::io::split(server);
                    handle_connection(
                        r,
                        w,
                        peer_addr,
                        &handler,
                        TestMeta { addr: peer_addr },
                        &mut push_rx,
                        Some(peer_guard),
                        &mut shutdown_rx,
                    )
                    .await
                });
                (client, task)
            };

            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();

            // 1, 2, 4, 5, 6: `\r\n`, unescaped `\r`, notification writes
            // nothing, response priority over already-queued push, half-close
            // drains push, and peer is removed afterwards.
            let (mut client, task) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 1);
            dispatcher
                .push_message(&peer, "queued_push".to_owned())
                .unwrap();
            client
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"notify_me\"}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"ok\"],\"id\":1}\r\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"a\rb\"],\"id\":2}\n",
                )
                .await
                .unwrap();
            client.shutdown().await.unwrap();

            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            task.await.unwrap().unwrap();

            let lines: Vec<&str> = out.split('\n').collect();
            assert_eq!(lines.len(), 4, "unexpected output: {:?}", out);
            // Response priority: request responses come before the queued push,
            // and notifications produce no output line.
            assert_eq!(lines[0], r#"{"jsonrpc":"2.0","result":["ok"],"id":1}"#);
            assert!(lines[1].contains("-32700"));
            assert_eq!(lines[2], "queued_push");
            assert_eq!(lines[3], "");
            assert_eq!(notified.load(Ordering::SeqCst), 1);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));

            // 1 (trailing bytes on EOF): returns error, does not invoke handler.
            let (mut client, task) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 2);
            client
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"x\"],\"id\":3}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"partial\"],\"id\":4}",
                )
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.to_string(), "bytes remaining on stream");
            assert_eq!(
                out,
                "{\"jsonrpc\":\"2.0\",\"result\":[\"x\"],\"id\":3}\n"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));

            // 3 (invalid UTF-8): returns error and removes peer.
            let (mut client, task) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 3);
            client
                .write_all(b"\xff\xfe\n{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":[\"y\"],\"id\":5}\n")
                .await
                .unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.to_string(), "invalid UTF-8");
            assert!(out.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));

            // 6 (same-addr reconnect guard): old PeerGuard drop does not clobber new entry.
            let (tx_old, _rx_old) = mpsc::channel(MAX_QUEUED_PUSHES);
            let (tx_new, mut rx_new) = mpsc::channel(MAX_QUEUED_PUSHES);
            dispatcher.insert(peer, 10, tx_old);
            let old_guard = PeerGuard {
                dispatcher: dispatcher.clone(),
                peer_addr: peer,
                conn_id: 10,
            };
            dispatcher.insert(peer, 11, tx_new);
            let new_guard = PeerGuard {
                dispatcher: dispatcher.clone(),
                peer_addr: peer,
                conn_id: 11,
            };
            drop(old_guard);
            dispatcher.push_message(&peer, "ok".to_owned()).unwrap();
            assert_eq!(rx_new.try_recv().unwrap(), "ok");
            drop(new_guard);
            assert!(matches!(
                dispatcher.push_message(&peer, "gone".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });
    }

    #[test]
    fn in_memory_request_size_limit() {
        let rt = RuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let mut handler = MetaIoHandler::<TestMeta>::with_compatibility(
                Compatibility::Both,
            );
            {
                let calls = calls.clone();
                handler.add_method_with_meta(
                    "echo",
                    move |params: Params, _meta: TestMeta| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        async move { Ok(params.into()) }
                    },
                );
            }
            let handler = Arc::new(handler);

            let run_duplex = |handler: Arc<MetaIoHandler<TestMeta>>,
                              dispatcher: Dispatcher,
                              peer_addr: SocketAddr,
                              conn_id: u64| {
                let (client, server) = tokio::io::duplex(64 * 1024);
                let (push_tx, mut push_rx) = mpsc::channel(MAX_QUEUED_PUSHES);
                dispatcher.insert(peer_addr, conn_id, push_tx);
                let peer_guard = PeerGuard {
                    dispatcher,
                    peer_addr,
                    conn_id,
                };
                let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let task = tokio::spawn(async move {
                    let _keep_shutdown = _shutdown_tx;
                    let (r, w) = tokio::io::split(server);
                    handle_connection(
                        r,
                        w,
                        peer_addr,
                        &handler,
                        TestMeta { addr: peer_addr },
                        &mut push_rx,
                        Some(peer_guard),
                        &mut shutdown_rx,
                    )
                    .await
                });
                (client, task)
            };

            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:40002".parse().unwrap();

            // 1. Exactly MAX_REQUEST_BYTES (excluding `\n`) is accepted, even
            // when `read_until` is cancelled mid-line in `select!` to write a
            // push message and then resumed.
            let body = r#"{"jsonrpc":"2.0","method":"echo","params":["ok"],"id":1}"#;
            let mut exact_req = vec![b' '; MAX_REQUEST_BYTES - body.len()];
            exact_req.extend_from_slice(body.as_bytes());
            assert_eq!(exact_req.len(), MAX_REQUEST_BYTES);
            exact_req.push(b'\n');

            let (mut client, task) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 1);
            let split_at = MAX_REQUEST_BYTES / 2;
            client.write_all(&exact_req[..split_at]).await.unwrap();
            dispatcher
                .push_message(&peer, "mid_line_push".to_owned())
                .unwrap();
            let mut push_buf = vec![0u8; "mid_line_push\n".len()];
            client.read_exact(&mut push_buf).await.unwrap();
            assert_eq!(push_buf.as_slice(), b"mid_line_push\n");

            client.write_all(&exact_req[split_at..]).await.unwrap();
            client.shutdown().await.unwrap();

            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(out, "{\"jsonrpc\":\"2.0\",\"result\":[\"ok\"],\"id\":1}\n");
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // 2. MAX_REQUEST_BYTES + 1 bytes split across `select!` cancellation
            // (with neither `\n` nor EOF) fails immediately and closes the
            // connection without invoking jsonrpc-core.
            let (mut client, task) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 2);
            let first_half = vec![b' '; split_at];
            client.write_all(&first_half).await.unwrap();
            dispatcher
                .push_message(&peer, "mid_oversize_push".to_owned())
                .unwrap();
            let mut push_buf = vec![0u8; "mid_oversize_push\n".len()];
            client.read_exact(&mut push_buf).await.unwrap();
            assert_eq!(push_buf.as_slice(), b"mid_oversize_push\n");

            let second_half = vec![b' '; MAX_REQUEST_BYTES - split_at + 1];
            client.write_all(&second_half).await.unwrap();

            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(rest.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));

            // 3. Oversized valid JSON line (MAX_REQUEST_BYTES + 1 + `\n`) is
            // rejected while reading and never reaches jsonrpc-core.
            let mut over_req = vec![b' '; MAX_REQUEST_BYTES + 1 - body.len()];
            over_req.extend_from_slice(body.as_bytes());
            over_req.push(b'\n');

            let (mut client, task) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 3);
            let _ = client.write_all(&over_req).await;
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(rest.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn in_memory_bounded_push_queue_overflow_drains_and_closes() {
        let rt = RuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let handler = Arc::new(
                MetaIoHandler::<TestMeta>::with_compatibility(
                    Compatibility::Both,
                ),
            );

            let run_duplex = |handler: Arc<MetaIoHandler<TestMeta>>,
                              dispatcher: Dispatcher,
                              peer_addr: SocketAddr,
                              conn_id: u64| {
                let (client, server) = tokio::io::duplex(4096);
                let (push_tx, mut push_rx) = mpsc::channel(MAX_QUEUED_PUSHES);
                dispatcher.insert(peer_addr, conn_id, push_tx);
                let peer_guard = PeerGuard {
                    dispatcher,
                    peer_addr,
                    conn_id,
                };
                let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let task = tokio::spawn(async move {
                    let _keep_shutdown = _shutdown_tx;
                    let (r, w) = tokio::io::split(server);
                    handle_connection(
                        r,
                        w,
                        peer_addr,
                        &handler,
                        TestMeta { addr: peer_addr },
                        &mut push_rx,
                        Some(peer_guard),
                        &mut shutdown_rx,
                    )
                    .await
                });
                (client, task)
            };

            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:40003".parse().unwrap();

            let (mut client1, task1) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 1);

            // Fill the bounded push queue without yielding so the connection
            // task has not drained yet.
            for i in 0..MAX_QUEUED_PUSHES {
                dispatcher
                    .push_message(&peer, format!("job_{}", i))
                    .unwrap();
            }

            // Overflowing push must not block, must remove the peer from
            // Dispatcher, and must return Send(e) with e.is_disconnected() == true.
            match dispatcher.push_message(&peer, "job_overflow".to_owned()) {
                Err(PushMessageError::Send(err)) => {
                    assert!(err.is_disconnected());
                }
                other => {
                    panic!("expected PushMessageError::Send, got: {:?}", other)
                }
            }
            assert!(matches!(
                dispatcher.push_message(&peer, "after_overflow".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));

            // Reconnect from the same address before the old connection drains
            // and drops its PeerGuard.
            let (mut client2, task2) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 2);

            // Old connection must drain all queued pushes and then close cleanly
            // without waiting for client1 EOF.
            let mut out1 = String::new();
            client1.read_to_string(&mut out1).await.unwrap();
            task1.await.unwrap().unwrap();
            let lines1: Vec<&str> = out1.lines().collect();
            assert_eq!(lines1.len(), MAX_QUEUED_PUSHES);
            assert_eq!(lines1[0], "job_0");
            assert_eq!(
                lines1[MAX_QUEUED_PUSHES - 1],
                format!("job_{}", MAX_QUEUED_PUSHES - 1)
            );

            // Reconnected peer must remain registered and functional.
            dispatcher
                .push_message(&peer, "to_reconnected".to_owned())
                .unwrap();
            let mut buf2 = vec![0u8; "to_reconnected\n".len()];
            client2.read_exact(&mut buf2).await.unwrap();
            assert_eq!(buf2.as_slice(), b"to_reconnected\n");

            // Normal same-address reconnect (replacing an active connection):
            // conn 2 drains its queued push and closes, while conn 3 stays live.
            dispatcher
                .push_message(&peer, "before_replace".to_owned())
                .unwrap();
            let (mut client3, task3) =
                run_duplex(handler.clone(), dispatcher.clone(), peer, 3);

            let mut out2 = String::new();
            client2.read_to_string(&mut out2).await.unwrap();
            task2.await.unwrap().unwrap();
            assert_eq!(out2, "before_replace\n");

            dispatcher
                .push_message(&peer, "to_conn3".to_owned())
                .unwrap();
            client3.shutdown().await.unwrap();
            let mut out3 = String::new();
            client3.read_to_string(&mut out3).await.unwrap();
            task3.await.unwrap().unwrap();
            assert_eq!(out3, "to_conn3\n");
            assert!(matches!(
                dispatcher.push_message(&peer, "after_conn3".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });
    }

    fn paused_runtime() -> Runtime {
        RuntimeBuilder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
    }

    fn spawn_duplex_conn(
        handler: Arc<MetaIoHandler<TestMeta>>, dispatcher: Dispatcher,
        peer_addr: SocketAddr, conn_id: u64, buf_size: usize,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let (client, server) = tokio::io::duplex(buf_size);
        let (push_tx, mut push_rx) = mpsc::channel(MAX_QUEUED_PUSHES);
        dispatcher.insert(peer_addr, conn_id, push_tx);
        let peer_guard = PeerGuard {
            dispatcher,
            peer_addr,
            conn_id,
        };
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _keep_shutdown = _shutdown_tx;
            let (r, w) = tokio::io::split(server);
            handle_connection(
                r,
                w,
                peer_addr,
                &handler,
                TestMeta { addr: peer_addr },
                &mut push_rx,
                Some(peer_guard),
                &mut shutdown_rx,
            )
            .await
        });
        (client, task)
    }

    fn ping_handler() -> Arc<MetaIoHandler<TestMeta>> {
        let mut handler =
            MetaIoHandler::<TestMeta>::with_compatibility(Compatibility::Both);
        handler.add_method_with_meta(
            "ping",
            |_params: Params, _meta: TestMeta| async {
                Ok(Value::String("pong".to_owned()))
            },
        );
        Arc::new(handler)
    }

    #[test]
    fn in_memory_first_request_timeout_no_data() {
        paused_runtime().block_on(async {
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41001".parse().unwrap();
            let start = tokio::time::Instant::now();
            let (mut client, task) = spawn_duplex_conn(
                ping_handler(),
                dispatcher.clone(),
                peer,
                1,
                4096,
            );

            tokio::task::yield_now().await;
            tokio::time::advance(REQUEST_TIMEOUT - Duration::from_secs(1))
                .await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());

            tokio::time::advance(Duration::from_secs(1)).await;
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(start.elapsed(), REQUEST_TIMEOUT);

            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            assert!(out.is_empty());
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });
    }

    #[test]
    fn in_memory_first_request_slow_bytes_and_pushes_do_not_reset_deadline() {
        paused_runtime().block_on(async {
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41002".parse().unwrap();
            let start = tokio::time::Instant::now();
            let (mut client, task) = spawn_duplex_conn(
                ping_handler(),
                dispatcher.clone(),
                peer,
                1,
                4096,
            );

            tokio::task::yield_now().await;

            // Send one byte every 5s and interleave pushes; deadline must stay
            // anchored at connection start (30s total).
            let partial = b"{\"json";
            for (idx, &byte) in partial.iter().take(5).enumerate() {
                tokio::time::advance(Duration::from_secs(5)).await;
                client.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
                assert!(!task.is_finished());

                if idx == 1 || idx == 3 {
                    let msg = format!("push_{}", idx);
                    dispatcher.push_message(&peer, msg.clone()).unwrap();
                    let expected = format!("{}\n", msg);
                    let mut buf = vec![0u8; expected.len()];
                    client.read_exact(&mut buf).await.unwrap();
                    assert_eq!(buf, expected.as_bytes());
                }
            }

            // t = 29s: send one more byte without '\n', still not timed out.
            tokio::time::advance(Duration::from_secs(4)).await;
            client.write_all(&[partial[5]]).await.unwrap();
            tokio::task::yield_now().await;
            assert!(!task.is_finished());

            // t = 30s: must time out even though bytes and pushes arrived.
            tokio::time::advance(Duration::from_secs(1)).await;
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(start.elapsed(), REQUEST_TIMEOUT);
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });
    }

    #[test]
    fn in_memory_request_prefers_data_when_ready_with_timeout() {
        paused_runtime().block_on(async {
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41003".parse().unwrap();
            let (mut client, task) = spawn_duplex_conn(
                ping_handler(),
                dispatcher.clone(),
                peer,
                1,
                64,
            );

            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(20)).await;

            // Block the server in a push write while the request deadline
            // (30s) expires at t = 31s.
            let big_push = "x".repeat(100);
            dispatcher.push_message(&peer, big_push.clone()).unwrap();
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(11)).await;
            assert!(!task.is_finished());

            // Make a complete request ready before unblocking the push write so
            // read_until and timeout are both ready at the next select!.
            let req = b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n";
            client.write_all(req).await.unwrap();

            let expected_push = format!("{}\n", big_push);
            let mut push_buf = vec![0u8; expected_push.len()];
            client.read_exact(&mut push_buf).await.unwrap();
            assert_eq!(push_buf, expected_push.as_bytes());

            let expected_resp =
                b"{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n";
            let mut resp_buf = vec![0u8; expected_resp.len()];
            client.read_exact(&mut resp_buf).await.unwrap();
            assert_eq!(resp_buf.as_slice(), expected_resp);

            client.shutdown().await.unwrap();
            task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn in_memory_idle_after_first_request_and_subsequent_partial_timeout() {
        paused_runtime().block_on(async {
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41004".parse().unwrap();
            let (mut client, task) = spawn_duplex_conn(
                ping_handler(),
                dispatcher.clone(),
                peer,
                1,
                4096,
            );

            // Complete first request.
            let req = b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n";
            client.write_all(req).await.unwrap();
            let expected =
                b"{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n";
            let mut resp_buf = vec![0u8; expected.len()];
            client.read_exact(&mut resp_buf).await.unwrap();
            assert_eq!(resp_buf.as_slice(), expected);

            // Stay idle much longer than REQUEST_TIMEOUT and receive pushes.
            tokio::time::advance(REQUEST_TIMEOUT * 10).await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());

            dispatcher
                .push_message(&peer, "idle_push".to_owned())
                .unwrap();
            let mut push_buf = vec![0u8; "idle_push\n".len()];
            client.read_exact(&mut push_buf).await.unwrap();
            assert_eq!(push_buf.as_slice(), b"idle_push\n");

            tokio::time::advance(REQUEST_TIMEOUT * 10).await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());

            // Once the first byte of a subsequent line arrives, the 30s
            // deadline begins and is not refreshed by pushes or slow bytes.
            let partial_start = tokio::time::Instant::now();
            client.write_all(b"{").await.unwrap();
            tokio::task::yield_now().await;

            tokio::time::advance(Duration::from_secs(10)).await;
            client.write_all(b"\"id\"").await.unwrap();
            dispatcher
                .push_message(&peer, "mid_partial_push".to_owned())
                .unwrap();
            let mut mid_buf = vec![0u8; "mid_partial_push\n".len()];
            client.read_exact(&mut mid_buf).await.unwrap();
            assert_eq!(mid_buf.as_slice(), b"mid_partial_push\n");

            tokio::time::advance(Duration::from_secs(19)).await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());

            tokio::time::advance(Duration::from_secs(1)).await;
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(partial_start.elapsed(), REQUEST_TIMEOUT);
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });
    }

    #[test]
    fn in_memory_write_timeout_removes_peer() {
        paused_runtime().block_on(async {
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41005".parse().unwrap();
            let (mut client, task) = spawn_duplex_conn(
                ping_handler(),
                dispatcher.clone(),
                peer,
                1,
                64,
            );

            // Finish the first request so the connection is idle (no request
            // timeout active).
            let req = b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n";
            client.write_all(req).await.unwrap();
            let expected =
                b"{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n";
            let mut resp_buf = vec![0u8; expected.len()];
            client.read_exact(&mut resp_buf).await.unwrap();
            assert_eq!(resp_buf.as_slice(), expected);

            // Push larger than duplex capacity while client does not read.
            let write_start = tokio::time::Instant::now();
            dispatcher
                .push_message(&peer, "w".repeat(256))
                .unwrap();
            tokio::task::yield_now().await;

            tokio::time::advance(WRITE_TIMEOUT - Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());

            tokio::time::advance(Duration::from_secs(1)).await;
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(write_start.elapsed(), WRITE_TIMEOUT);
            assert!(matches!(
                dispatcher.push_message(&peer, "after".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));
        });
    }

    #[test]
    fn in_memory_teardown_shares_single_write_timeout() {
        paused_runtime().block_on(async {
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41006".parse().unwrap();

            // Case 1: peer reads two pushes slowly during teardown then stops;
            // total teardown timeout must still be one WRITE_TIMEOUT.
            let (mut client, task) = spawn_duplex_conn(
                ping_handler(),
                dispatcher.clone(),
                peer,
                1,
                64,
            );

            let req = b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n";
            client.write_all(req).await.unwrap();
            let expected =
                b"{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n";
            let mut resp_buf = vec![0u8; expected.len()];
            client.read_exact(&mut resp_buf).await.unwrap();
            assert_eq!(resp_buf.as_slice(), expected);
            tokio::task::yield_now().await;

            let push_msg = "p".repeat(128);
            for _ in 0..10 {
                dispatcher.push_message(&peer, push_msg.clone()).unwrap();
            }
            client.shutdown().await.unwrap();

            let teardown_start = tokio::time::Instant::now();
            tokio::task::yield_now().await;
            assert!(matches!(
                dispatcher.push_message(&peer, "during_teardown".to_owned()),
                Err(PushMessageError::NoSuchPeer)
            ));

            let mut one_push = vec![0u8; push_msg.len() + 1];
            tokio::time::advance(Duration::from_secs(10)).await;
            assert!(!task.is_finished());
            client.read_exact(&mut one_push).await.unwrap();

            tokio::time::advance(Duration::from_secs(10)).await;
            assert!(!task.is_finished());
            client.read_exact(&mut one_push).await.unwrap();

            // Stop reading; remaining budget is only 10s (not 30s).
            tokio::time::advance(Duration::from_secs(9)).await;
            tokio::task::yield_now().await;
            assert!(!task.is_finished());

            tokio::time::advance(Duration::from_secs(1)).await;
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(teardown_start.elapsed(), WRITE_TIMEOUT);

            // Case 2: peer never reads during teardown with multiple pushes.
            let (mut client2, task2) = spawn_duplex_conn(
                ping_handler(),
                dispatcher.clone(),
                peer,
                2,
                64,
            );
            for _ in 0..5 {
                dispatcher.push_message(&peer, push_msg.clone()).unwrap();
            }
            client2.shutdown().await.unwrap();
            let start2 = tokio::time::Instant::now();
            tokio::task::yield_now().await;

            tokio::time::advance(WRITE_TIMEOUT - Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert!(!task2.is_finished());

            tokio::time::advance(Duration::from_secs(1)).await;
            let err2 = task2.await.unwrap().unwrap_err();
            assert_eq!(err2.kind(), io::ErrorKind::TimedOut);
            assert_eq!(start2.elapsed(), WRITE_TIMEOUT);
        });
    }

    #[test]
    fn in_memory_push_interleaved_after_max_requests() {
        paused_runtime().block_on(async {
            let notified = Arc::new(AtomicUsize::new(0));
            let mut handler = MetaIoHandler::<TestMeta>::with_compatibility(
                Compatibility::Both,
            );
            handler.add_method_with_meta(
                "ping",
                |_params: Params, _meta: TestMeta| async {
                    Ok(Value::String("pong".to_owned()))
                },
            );
            {
                let notified = notified.clone();
                handler.add_notification_with_meta(
                    "notify_me",
                    move |_params: Params, _meta: TestMeta| {
                        notified.fetch_add(1, Ordering::SeqCst);
                    },
                );
            }
            let handler = Arc::new(handler);
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41007".parse().unwrap();

            // 40 consecutive requests with 2 queued pushes: pushes must be
            // written after the 16th and 32nd responses.
            let (mut client, task) = spawn_duplex_conn(
                handler.clone(),
                dispatcher.clone(),
                peer,
                1,
                64 * 1024,
            );
            dispatcher.push_message(&peer, "push_1".to_owned()).unwrap();
            dispatcher.push_message(&peer, "push_2".to_owned()).unwrap();

            let mut batch = String::new();
            for id in 1..=40 {
                batch.push_str(&format!(
                    "{{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":{}}}\n",
                    id
                ));
            }
            client.write_all(batch.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();

            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            task.await.unwrap().unwrap();

            let lines: Vec<&str> = out.lines().collect();
            assert_eq!(lines.len(), 42);
            for i in 0..MAX_REQUESTS_BEFORE_PUSH {
                assert_eq!(
                    lines[i],
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":{}}}",
                        i + 1
                    )
                );
            }
            assert_eq!(lines[MAX_REQUESTS_BEFORE_PUSH], "push_1");
            for i in 0..MAX_REQUESTS_BEFORE_PUSH {
                assert_eq!(
                    lines[MAX_REQUESTS_BEFORE_PUSH + 1 + i],
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":{}}}",
                        MAX_REQUESTS_BEFORE_PUSH + 1 + i
                    )
                );
            }
            assert_eq!(lines[MAX_REQUESTS_BEFORE_PUSH * 2 + 1], "push_2");
            for i in (MAX_REQUESTS_BEFORE_PUSH * 2)..40 {
                assert_eq!(
                    lines[i + 2],
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":{}}}",
                        i + 1
                    )
                );
            }

            // Notifications also count toward MAX_REQUESTS_BEFORE_PUSH even
            // though they write no response.
            let (mut client2, task2) = spawn_duplex_conn(
                handler,
                dispatcher.clone(),
                peer,
                2,
                64 * 1024,
            );
            dispatcher
                .push_message(&peer, "push_after_notifs".to_owned())
                .unwrap();

            let mut notif_batch = String::new();
            for _ in 0..MAX_REQUESTS_BEFORE_PUSH {
                notif_batch.push_str(
                    "{\"jsonrpc\":\"2.0\",\"method\":\"notify_me\"}\n",
                );
            }
            notif_batch.push_str(
                "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n",
            );
            client2.write_all(notif_batch.as_bytes()).await.unwrap();
            client2.shutdown().await.unwrap();

            let mut out2 = String::new();
            client2.read_to_string(&mut out2).await.unwrap();
            task2.await.unwrap().unwrap();
            assert_eq!(
                out2,
                "push_after_notifs\n\
                 {\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":1}\n"
            );
            assert_eq!(
                notified.load(Ordering::SeqCst),
                MAX_REQUESTS_BEFORE_PUSH
            );
        });
    }

    #[test]
    fn in_memory_notification_produces_no_output() {
        paused_runtime().block_on(async {
            let notified = Arc::new(AtomicUsize::new(0));
            let mut handler = MetaIoHandler::<TestMeta>::with_compatibility(
                Compatibility::Both,
            );
            handler.add_method_with_meta(
                "ping",
                |_params: Params, _meta: TestMeta| async {
                    Ok(Value::String("pong".to_owned()))
                },
            );
            {
                let notified = notified.clone();
                handler.add_notification_with_meta(
                    "notify_me",
                    move |_params: Params, _meta: TestMeta| {
                        notified.fetch_add(1, Ordering::SeqCst);
                    },
                );
            }
            let handler = Arc::new(handler);
            let dispatcher = Dispatcher::new();
            let peer: SocketAddr = "127.0.0.1:41008".parse().unwrap();

            // Pure notifications produce zero bytes.
            let (mut client, task) = spawn_duplex_conn(
                handler.clone(),
                dispatcher.clone(),
                peer,
                1,
                4096,
            );
            client
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"notify_me\"}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"notify_me\"}\n",
                )
                .await
                .unwrap();
            client.shutdown().await.unwrap();

            let mut out = String::new();
            client.read_to_string(&mut out).await.unwrap();
            task.await.unwrap().unwrap();
            assert!(out.is_empty(), "expected no output, got: {:?}", out);
            assert_eq!(notified.load(Ordering::SeqCst), 2);

            // Notifications around a normal request emit no blank lines.
            let (mut client2, task2) = spawn_duplex_conn(
                handler,
                dispatcher,
                peer,
                2,
                4096,
            );
            client2
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"method\":\"notify_me\"}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":7}\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"notify_me\"}\n",
                )
                .await
                .unwrap();
            client2.shutdown().await.unwrap();

            let mut out2 = String::new();
            client2.read_to_string(&mut out2).await.unwrap();
            task2.await.unwrap().unwrap();
            assert_eq!(
                out2,
                "{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":7}\n"
            );
            assert_eq!(notified.load(Ordering::SeqCst), 4);
        });
    }
}
