// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Controlled loopback micro-benchmarks for the Tokio P2P backend.
//!
//! Run in release mode (ignored by default so normal `cargo test` stays fast):
//!   cargo test --release -p network --test p2p_bench -- --ignored --nocapture

use cfxkey::{Generator, KeyPair, Random};
use diem_crypto::{PrivateKey, Uniform};
use diem_types::validator_config::{
    ConsensusPrivateKey, ConsensusPublicKey, ConsensusVRFPrivateKey,
    ConsensusVRFPublicKey,
};
use network::{
    node_table::{NodeEndpoint, NodeEntry, NodeId},
    service::ProtocolVersion,
    throttling::THROTTLING_SERVICE,
    DiscoveryConfiguration, HandlerWorkType, NetworkConfiguration,
    NetworkContext, NetworkProtocolHandler, NetworkService, ProtocolId,
    SessionIpLimitConfig, TimerToken,
};
use parking_lot::Mutex;
use priority_send_queue::SendQueuePriority;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Condvar, Mutex as StdMutex,
    },
    time::{Duration, Instant},
};

const PROTO_CFX: ProtocolId = *b"cfx";
const TAG_BURST: u8 = 1;
const TAG_BULK: u8 = 2;
const TAG_PROBE: u8 = 3;

#[derive(Default)]
struct BenchStats {
    burst_count: AtomicUsize,
    bulk_count: AtomicUsize,
    bulk_bytes: AtomicUsize,
    probe_count: AtomicUsize,
    burst_lat_us: Mutex<Vec<u64>>,
    probe_lat_us: Mutex<Vec<u64>>,
    connected_count: AtomicUsize,
    start_instant: Mutex<Option<Instant>>,
    done_lock: StdMutex<bool>,
    done_cv: Condvar,
    target_burst: AtomicUsize,
    target_bulk: AtomicUsize,
    target_probe: AtomicUsize,
    epoch_ns: AtomicU64,
}

impl BenchStats {
    fn reset(&self, target_burst: usize, target_bulk: usize, target_probe: usize) {
        self.burst_count.store(0, Ordering::Release);
        self.bulk_count.store(0, Ordering::Release);
        self.bulk_bytes.store(0, Ordering::Release);
        self.probe_count.store(0, Ordering::Release);
        self.burst_lat_us.lock().clear();
        self.probe_lat_us.lock().clear();
        self.target_burst.store(target_burst, Ordering::Release);
        self.target_bulk.store(target_bulk, Ordering::Release);
        self.target_probe.store(target_probe, Ordering::Release);
        *self.done_lock.lock().unwrap() = false;
        let now = Instant::now();
        *self.start_instant.lock() = Some(now);
        self.epoch_ns.store(0, Ordering::Release);
    }

    fn elapsed_ns(&self) -> u64 {
        self.start_instant
            .lock()
            .map(|s| s.elapsed().as_nanos() as u64)
            .unwrap_or(0)
    }

    fn maybe_notify(&self) {
        let tb = self.target_burst.load(Ordering::Acquire);
        let tk = self.target_bulk.load(Ordering::Acquire);
        let tp = self.target_probe.load(Ordering::Acquire);
        if self.burst_count.load(Ordering::Acquire) >= tb
            && self.bulk_count.load(Ordering::Acquire) >= tk
            && self.probe_count.load(Ordering::Acquire) >= tp
        {
            let mut g = self.done_lock.lock().unwrap();
            *g = true;
            self.done_cv.notify_all();
        }
    }

    fn wait_done(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut g = self.done_lock.lock().unwrap();
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                panic!(
                    "bench wait timed out: burst={}/{} bulk={}/{} probe={}/{}",
                    self.burst_count.load(Ordering::Relaxed),
                    self.target_burst.load(Ordering::Relaxed),
                    self.bulk_count.load(Ordering::Relaxed),
                    self.target_bulk.load(Ordering::Relaxed),
                    self.probe_count.load(Ordering::Relaxed),
                    self.target_probe.load(Ordering::Relaxed),
                );
            }
            let (ng, _) = self.done_cv.wait_timeout(g, rem).unwrap();
            g = ng;
        }
    }
}

struct BenchHandler {
    stats: Arc<BenchStats>,
}

impl BenchHandler {
    fn new(stats: Arc<BenchStats>) -> Arc<Self> {
        Arc::new(Self { stats })
    }
}

impl NetworkProtocolHandler for BenchHandler {
    fn minimum_supported_version(&self) -> ProtocolVersion {
        ProtocolVersion(1)
    }

    fn initialize(&self, _io: &dyn NetworkContext) {}

    fn on_message(
        &self, _io: &dyn NetworkContext, _node_id: &NodeId, data: &[u8],
    ) {
        if data.is_empty() {
            return;
        }
        let tag = data[data.len() - 1];
        match tag {
            TAG_BURST => {
                if data.len() >= 9 {
                    let sent_ns = u64::from_le_bytes(data[0..8].try_into().unwrap());
                    let now_ns = self.stats.elapsed_ns();
                    let lat_us = now_ns.saturating_sub(sent_ns) / 1000;
                    let c = self.stats.burst_count.fetch_add(1, Ordering::AcqRel) + 1;
                    // Sample every message for exact p50/p95/p99
                    if c <= 25_000 {
                        self.stats.burst_lat_us.lock().push(lat_us);
                    }
                    if c >= self.stats.target_burst.load(Ordering::Acquire) {
                        self.stats.maybe_notify();
                    }
                }
            }
            TAG_BULK => {
                self.stats
                    .bulk_bytes
                    .fetch_add(data.len(), Ordering::Relaxed);
                let c = self.stats.bulk_count.fetch_add(1, Ordering::AcqRel) + 1;
                if c >= self.stats.target_bulk.load(Ordering::Acquire) {
                    self.stats.maybe_notify();
                }
            }
            TAG_PROBE => {
                if data.len() >= 9 {
                    let sent_ns = u64::from_le_bytes(data[0..8].try_into().unwrap());
                    let now_ns = self.stats.elapsed_ns();
                    let lat_us = now_ns.saturating_sub(sent_ns) / 1000;
                    self.stats.probe_lat_us.lock().push(lat_us);
                    let c = self.stats.probe_count.fetch_add(1, Ordering::AcqRel) + 1;
                    if c >= self.stats.target_probe.load(Ordering::Acquire) {
                        self.stats.maybe_notify();
                    }
                }
            }
            _ => {}
        }
    }

    fn on_peer_connected(
        &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        _peer_protocol_version: ProtocolVersion,
        _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) {
        self.stats.connected_count.fetch_add(1, Ordering::AcqRel);
    }

    fn on_peer_disconnected(&self, _io: &dyn NetworkContext, _node_id: &NodeId) {}

    fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}

    fn send_local_message(&self, _io: &dyn NetworkContext, _message: Vec<u8>) {}

    fn on_work_dispatch(
        &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
    ) {}
}

fn free_tcp_udp_port() -> u16 {
    for _ in 0..64 {
        let tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(_udp) = UdpSocket::bind(("127.0.0.1", port)) {
            return port;
        }
    }
    panic!("could not reserve a free TCP+UDP port");
}

fn pos_keys(seed: u64) -> (ConsensusPublicKey, ConsensusVRFPublicKey) {
    let mut rng = <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(seed);
    let bls = ConsensusPrivateKey::generate(&mut rng);
    let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
    (bls.public_key(), vrf.public_key())
}

fn make_config(keys: &KeyPair, port: u16) -> NetworkConfiguration {
    let disc_cfg = DiscoveryConfiguration {
        discover_node_count: 16,
        expire_time: Duration::from_secs(20),
        find_node_timeout: Duration::from_secs(2),
        max_nodes_ping: 16,
        ping_timeout: Duration::from_secs(2),
        throttling_interval: Duration::from_secs(1),
        throttling_limit_ping: 64,
        throttling_limit_find_nodes: 64,
    };
    let mut cfg = NetworkConfiguration::new(1029, disc_cfg);
    cfg.config_path = None;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    cfg.listen_address = Some(addr);
    cfg.public_address = Some(addr);
    cfg.udp_port = Some(port);
    cfg.nat_enabled = false;
    cfg.discovery_enabled = false;
    cfg.use_secret = Some(keys.secret().clone());
    cfg.max_outgoing_peers = 16;
    cfg.max_outgoing_peers_archive = 0;
    cfg.max_incoming_peers = 16;
    cfg.max_handshakes = 16;
    cfg.housekeeping_timeout = Duration::from_millis(50);
    cfg.node_table_timeout = Duration::from_secs(60);
    cfg.test_mode = false;
    cfg.session_ip_limit_config =
        SessionIpLimitConfig::try_from("16,16,16,16".to_string()).unwrap();
    cfg
}

fn entry(id: NodeId, addr: SocketAddr) -> NodeEntry {
    NodeEntry {
        id,
        endpoint: NodeEndpoint {
            address: addr,
            udp_port: addr.port(),
        },
    }
}

fn start_node(
    seed: u64,
) -> (NetworkService, Arc<BenchHandler>, Arc<BenchStats>, NodeId, SocketAddr) {
    let keys = Random.generate().unwrap();
    let id = *keys.public();
    let port = free_tcp_udp_port();
    let cfg = make_config(&keys, port);
    let pk = pos_keys(seed);
    let stats = Arc::new(BenchStats::default());
    let handler = BenchHandler::new(stats.clone());
    let mut svc = NetworkService::new(cfg);
    svc.initialize(pk).unwrap();
    svc.register_protocol(handler.clone(), PROTO_CFX, ProtocolVersion(1))
        .unwrap();
    svc.start();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    (svc, handler, stats, id, addr)
}

fn wait_until<F: Fn() -> bool>(timeout: Duration, desc: &str, pred: F) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for: {desc}");
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct / 100.0).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn cur_throttle_queue_size() -> usize {
    let v = serde_json::to_value(&*THROTTLING_SERVICE.read()).unwrap();
    v["curQueueSize"].as_u64().unwrap() as usize
}

fn run_burst_bench() {
    let label = "Tokio";
    let (recv_svc, _recv_h, recv_stats, recv_id, recv_addr) = start_node(1);

    const NUM_SENDERS: usize = 3;
    const MSGS_PER_SENDER: usize = 6_000;
    const PAYLOAD_LEN: usize = 512;
    let total_msgs = NUM_SENDERS * MSGS_PER_SENDER;

    let mut senders = Vec::new();
    for s in 0..NUM_SENDERS {
        let (svc, h, st, _id, _addr) = start_node(10 + s as u64);
        svc.add_peer(entry(recv_id, recv_addr)).unwrap();
        senders.push((svc, h, st));
    }

    wait_until(Duration::from_secs(10), "all senders connected", || {
        recv_stats.connected_count.load(Ordering::Acquire) == NUM_SENDERS
            && senders
                .iter()
                .all(|(_, _, st)| st.connected_count.load(Ordering::Acquire) == 1)
    });

    recv_stats.reset(total_msgs, 0, 0);
    let t0 = Instant::now();
    std::thread::scope(|scope| {
        for (svc, h, _) in &senders {
            let rs = recv_stats.clone();
            scope.spawn(move || {
                let mut buf = vec![0xABu8; PAYLOAD_LEN];
                buf[PAYLOAD_LEN - 1] = TAG_BURST;
                svc.with_context(h.clone(), PROTO_CFX, |ctx| {
                    for _ in 0..MSGS_PER_SENDER {
                        let ns = rs.elapsed_ns();
                        buf[0..8].copy_from_slice(&ns.to_le_bytes());
                        loop {
                            match ctx.send(
                                &recv_id,
                                None,
                                buf.clone(),
                                ProtocolVersion(1),
                                ProtocolVersion(1),
                                SendQueuePriority::Normal,
                            ) {
                                Ok(()) => break,
                                Err(_) => std::thread::yield_now(),
                            }
                        }
                    }
                })
                .unwrap();
            });
        }
    });

    recv_stats.wait_done(Duration::from_secs(30));
    let elapsed = t0.elapsed();
    let msg_per_s = total_msgs as f64 / elapsed.as_secs_f64();
    let mb_per_s =
        (total_msgs * PAYLOAD_LEN) as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    let mut lats = recv_stats.burst_lat_us.lock().clone();
    lats.sort_unstable();
    println!(
        "[BURST {:<6}] msgs={} payload={}B time={:.3}s throughput={:.0} msg/s ({:.2} MB/s) p50={}us p95={}us p99={}us throttle_q={}",
        label,
        total_msgs,
        PAYLOAD_LEN,
        elapsed.as_secs_f64(),
        msg_per_s,
        mb_per_s,
        percentile(&lats, 50.0),
        percentile(&lats, 95.0),
        percentile(&lats, 99.0),
        cur_throttle_queue_size()
    );

    drop(senders);
    drop(recv_svc);
    std::thread::sleep(Duration::from_millis(100));
}

fn run_bulk_and_priority_bench() {
    let label = "Tokio";
    let (recv_svc, _recv_h, recv_stats, recv_id, recv_addr) = start_node(100);
    let (send_svc, send_h, send_stats, _send_id, _send_addr) = start_node(101);

    send_svc.add_peer(entry(recv_id, recv_addr)).unwrap();
    wait_until(Duration::from_secs(10), "bulk pair connected", || {
        recv_stats.connected_count.load(Ordering::Acquire) == 1
            && send_stats.connected_count.load(Ordering::Acquire) == 1
    });

    const BULK_FRAMES: usize = 64;
    const BULK_SIZE: usize = 1024 * 1024; // 1 MiB each = 64 MiB
    const PROBE_COUNT: usize = 50;
    const PROBE_SIZE: usize = 256;

    recv_stats.reset(0, BULK_FRAMES, PROBE_COUNT);
    let t0 = Instant::now();
    let rs_probe = recv_stats.clone();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut buf = vec![0xCDu8; BULK_SIZE];
            buf[BULK_SIZE - 1] = TAG_BULK;
            send_svc.with_context(send_h.clone(), PROTO_CFX, |ctx| {
                for _ in 0..BULK_FRAMES {
                    loop {
                        match ctx.send(
                            &recv_id,
                            None,
                            buf.clone(),
                            ProtocolVersion(1),
                            ProtocolVersion(1),
                            SendQueuePriority::Normal,
                        ) {
                            Ok(()) => break,
                            Err(_) => std::thread::sleep(Duration::from_millis(1)),
                        }
                    }
                }
            })
            .unwrap();
        });

        scope.spawn(|| {
            let mut probe = vec![0xEEu8; PROBE_SIZE];
            probe[PROBE_SIZE - 1] = TAG_PROBE;
            send_svc.with_context(send_h.clone(), PROTO_CFX, |ctx| {
                for _ in 0..PROBE_COUNT {
                    std::thread::sleep(Duration::from_millis(5));
                    let ns = rs_probe.elapsed_ns();
                    probe[0..8].copy_from_slice(&ns.to_le_bytes());
                    let _ = ctx.send(
                        &recv_id,
                        None,
                        probe.clone(),
                        ProtocolVersion(1),
                        ProtocolVersion(1),
                        SendQueuePriority::High,
                    );
                }
            })
            .unwrap();
        });
    });

    recv_stats.wait_done(Duration::from_secs(30));
    let elapsed = t0.elapsed();
    let total_mb =
        recv_stats.bulk_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
    let mb_per_s = total_mb / elapsed.as_secs_f64();
    let mut plats = recv_stats.probe_lat_us.lock().clone();
    plats.sort_unstable();
    println!(
        "[BULK  {:<6}] bulk={:.1}MiB time={:.3}s throughput={:.2} MB/s high_probe_p50={}us high_probe_p99={}us throttle_q={}",
        label,
        total_mb,
        elapsed.as_secs_f64(),
        mb_per_s,
        percentile(&plats, 50.0),
        percentile(&plats, 99.0),
        cur_throttle_queue_size()
    );

    drop(send_svc);
    drop(recv_svc);
    std::thread::sleep(Duration::from_millis(100));
}

fn run_churn_bench() {
    let label = "Tokio";
    let (server_svc, _sh, s_stats, server_id, server_addr) = start_node(200);
    const CYCLES: usize = 20;
    let t0 = Instant::now();
    for i in 0..CYCLES {
        let (c_svc, c_h, c_stats, _cid, _caddr) = start_node(300 + i as u64);
        c_svc.add_peer(entry(server_id, server_addr)).unwrap();
        let before = s_stats.connected_count.load(Ordering::Acquire);
        wait_until(Duration::from_secs(5), "churn connect", || {
            c_stats.connected_count.load(Ordering::Acquire) == 1
                && s_stats.connected_count.load(Ordering::Acquire) > before
        });
        c_svc.with_context(c_h.clone(), PROTO_CFX, |ctx| {
            let mut msg = vec![1u8; 1024];
            msg[1023] = TAG_BURST;
            let _ = ctx.send(
                &server_id,
                None,
                msg,
                ProtocolVersion(1),
                ProtocolVersion(1),
                SendQueuePriority::High,
            );
        })
        .unwrap();
        drop(c_svc);
    }
    let elapsed = t0.elapsed();
    // Allow final disconnects / drop guards to drain
    wait_until(Duration::from_secs(5), "throttle queue drained to 0", || {
        cur_throttle_queue_size() == 0
    });
    println!(
        "[CHURN {:<6}] cycles={} time={:.3}s ({:.1} ms/cycle) throttle_q={}",
        label,
        CYCLES,
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1000.0 / CYCLES as f64,
        cur_throttle_queue_size()
    );
    drop(server_svc);
    std::thread::sleep(Duration::from_millis(100));
}

#[test]
#[ignore]
fn bench_tokio_p2p() {
    THROTTLING_SERVICE.write().initialize(256, 10, 64);
    println!("=== P2P Benchmark: Tokio (release) ===");
    run_burst_bench();
    run_bulk_and_priority_bench();
    run_churn_bench();
    assert_eq!(
        cur_throttle_queue_size(),
        0,
        "throttle queue leaked bytes after benchmarks!"
    );
}
