# Conflux P2P 网络层 Tokio / Actor 现代化详细技术设计

> **基线**：`lean-conflux` `master` (`85ea2c430a`)  
> **状态**：**Phase 0–4（遗留 Mio 后端、`crates/util/io`、`mio-timer`、`mio-misc` 移除与全仓回归）已完成**；上层 `cfx` / `hsb` / `clp` 原生异步化作为后续可选演进。  
> **前置调研**：[p2p-modernization-survey.md](../research/p2p-modernization-survey.md)  
> **参考架构**：Reth `crates/net/network`（`Swarm` / `SessionManager` / `ActiveSession` / `PeersManager`）、仓库已有 `cfx-tasks`（[crates/tasks/src/lib.rs](../../crates/tasks/src/lib.rs)）  
> **核心约束**：**100% 保持现网线协议位级兼容**；Phase 0–3 阶段对上层 `cfx` / `hsb` / `clp` 与 RPC 零破坏

---

## 一、设计目标、非目标与核心原则

### 1.1 设计目标
1. **100% 现网协议兼容**：完整保留 UDP Discovery（`0x01` 前缀、tag 采样、chunk 响应）、TCP 帧封装（3B LE + 换位）、3-way ECIES 握手（raw X-coordinate ECDH）、明文 `SessionPacket`（尾置 header + extensions）、HELLO（3/4 项 RLP + PoS BLS/VRF）及 simultaneous-dial 决胜规则，能直接接入现网 Conflux Mainnet / Testnet 并正常下载与 serve 数据。
2. **彻底消灭遗留并发包袱**：移除 `crates/util/io`（`mio`、`mio-timer`、`mio-misc`、手工 `EventLoop` + `Worker` / `SocketWorker`）与跨线程争抢的 `Arc<RwLock<Session>>` 模型。
3. **吸收 Reth 成熟异步架构**：采用单 Owner `Swarm` 协调器 + Per-session 独立 Tokio Task + 读预算（`RECEIVE_MESSAGE_BUDGET`）+ 数据/控制双通道 + 64KB 写缓冲聚合 + 无锁原子节流。
4. **双后端平滑切换**：过渡期内保留 `Legacy` 与 `Tokio` 两套后端，可通过配置开关随时回滚，确保灰度上线与全量回归测试零风险。

### 1.2 非目标（Phase 0–3 范围内）
- 不修改任何现网线协议魔数、字段顺序、加密方式或握手流程。
- 不要求同步重构 `SynchronizationProtocolHandler`、`HotStuffSynchronizationProtocol`、`LightProvider` 的内部同步状态机（通过兼容层保持 `NetworkProtocolHandler` / `NetworkContext` / `NetworkService` 签名不变；上层异步化留待 Phase 4 与 [fast-sync-architecture.md](./fast-sync-architecture.md) 协同推进）。
- 不在本设计中实现新的网络协议（如 Discv5 / RLPx / QUIC），仅通过清晰分层为未来双栈演进预留扩展点。

---

## 二、总体架构与线程 / Runtime 隔离设计

上层 `cfx` 的 `on_message` 目前会同步获取 `sync_graph.inner.write()`、执行 PoW 校验与 RocksDB 写操作（详见 [fast-sync-architecture.md](./fast-sync-architecture.md)）。因此，**绝不能在 Tokio 网络 IO worker 线程上直接同步调用 `NetworkProtocolHandler::on_message` / `on_timeout` / `on_work_dispatch`**，否则单个慢块处理会拖垮全节点 socket 收发。

本设计采用**三层线程域隔离**架构：

```mermaid
flowchart TD
    subgraph UPPER["上层业务层 (Phase 0-3 零改动)"]
        CFX["cfx (SynchronizationProtocolHandler)"]
        HSB["hsb (HotStuffSynchronizationProtocol)"]
        CLP["clp (LightProvider / QueryService)"]
        RPC["CFX / Debug / Test RPC"]
    end

    subgraph COMPAT["兼容接口层 (NetworkService / TokioNetworkContext)"]
        ROUTER["SessionRouter (热路径直投 sender + protocol 版本校验)"]
        CMD["SwarmCommand Channel (低频控制/查询)"]
        THROTTLE["Lock-Free ThrottlingService (AtomicUsize + ThrottleGuard)"]
    end

    subgraph IO_RT["专用 Tokio 网络 IO Runtime (p2p-io, 2-4 线程)"]
        SWARM["Swarm Coordinator Task (单 Owner: NodeDB / SessionManager / Sim-Dial)"]
        LISTEN["TcpListener Task"]
        PEND["PendingSession Tasks (3-way ECIES + HELLO, 5s/300s 超时)"]
        ACT["ActiveSession Tasks (每连接独占 Framed<TcpStream, ConfluxFrameCodec>)"]
        DISC["DiscoveryService Task (独立 UdpSocket + Ping/FindNode + 限流)"]
        TIMER["Protocol Timer Tasks (tokio::time::interval)"]
    end

    subgraph DISPATCH["业务回调执行域 (专用阻塞线程池)"]
        ORD["Ordered Dispatch Pool (同 session_id 严格串行, 有界队列反压)"]
        WORK["General Worker Pool (on_timeout / on_work_dispatch)"]
    end

    RPC --> CMD
    CFX --> ROUTER
    HSB --> ROUTER
    CLP --> ROUTER
    ROUTER --> THROTTLE
    ROUTER --> ACT
    CMD --> SWARM
    LISTEN --> PEND --> SWARM
    SWARM --> ACT
    SWARM <--> DISC
    ACT --> ORD
    TIMER --> WORK
    SWARM --> WORK
    ORD --> CFX
    ORD --> HSB
    ORD --> CLP
    WORK --> CFX
    WORK --> HSB
    WORK --> CLP
```

### 运行时边界决策
1. **专用 `p2p-io` Tokio Runtime（默认 2–4 线程）**：与主业务/RPC `tokio_runtime` 隔离，防止 RPC 重查询或 PoS 共识异步阻塞任务抖动 P2P 心跳与握手延迟。优雅停机统一接入 `cfx-tasks::TaskManager` / `Shutdown` 信号。
2. **Ordered Dispatch Pool（有界队列 + 同会话保序）**：
   - 将每个 `(protocol, session_id)` 映射到一个固定分片槽位（如 `session_id.0 % num_dispatch_workers`）或每会话串行队列，保证同一连接上 **`on_peer_connected` → `on_message(1..N)` → `on_peer_disconnected` 严格有序**。
   - **关键背压机制**：队列采用有界容量（如按消息数 + 字节数双重上限）；当某 peer 的待处理消息队列满时，`ActiveSession` 暂停从 `TcpStream` 继续 `poll_next`，利用 TCP 接收窗口自然反压对端，彻底替代原有无界 `crossbeam_channel`。
3. **General Worker Pool**：承载 `on_timeout` 与 `on_work_dispatch`，不与 socket IO 抢线程，也不阻塞 `Swarm` 单线程协调器。

---

## 三、目标目录与模块结构

在 `crates/network/` 内按职责切分为 `wire/`（纯编解码）、`runtime/`（Tokio 异步引擎）、`peer_store/`（节点库与配额）、`compat/`（对外兼容层）和过渡期的 `legacy/`：

```text
crates/network/src/
├── lib.rs                      # 公开 API、NetworkConfiguration、NetworkProtocolHandler、NetworkContext、SessionId
├── error.rs                    # Error、DisconnectReason、ThrottlingReason（保持兼容）
├── throttling.rs               # 无锁 AtomicUsize + ThrottleGuard，兼容 THROTTLING_SERVICE 全局静态入口
├── wire/                       # Layer 1：纯线协议编解码（无 IO，支持 golden vector 单测与 fuzz）
│   ├── mod.rs
│   ├── frame.rs                # ConfluxFrameCodec (3B LE 长度 + 前 3B 尾置交换 + 防 OOM 校验)
│   ├── packet.rs               # SessionPacket (尾置 header + extensions 剥离 + 3B protocol_id)
│   ├── hello.rs                # HelloMessage RLP (兼容 3/4 项、PoS BLS/VRF、校验规则)
│   ├── handshake.rs            # 3-way ECIES 握手状态机 + BYPASS_CRYPTOGRAPHY 测试模式
│   └── discovery.rs            # UDP Discovery 编解码 (0x01 + hash + sig + 4 类消息)
├── runtime/                    # Layer 2：Reth 风格 Tokio 异步引擎
│   ├── mod.rs
│   ├── swarm.rs                # Swarm 单 Owner 事件循环
│   ├── listener.rs             # Tokio TcpListener 接入封装
│   ├── session_manager.rs      # Pending/Active 生命周期、sim-dial 裁决、SessionIpLimit、Tag 统计
│   ├── session_router.rs       # 热路径直投路由表（建连/断连更新，发送无阻塞直达 ActiveSession）
│   ├── session_pending.rs      # 异步 3-way ECIES + HELLO 握手任务（5s / 300s 超时）
│   ├── session_active.rs       # Per-session 独占 Task（读预算、优先级队列、双通道、优雅断连）
│   ├── discovery_service.rs    # 独立 UDP Socket Task（Ping/FindNode 轮次、IP 限流、超时清理）
│   ├── dispatch.rs             # Ordered Dispatch Pool + Timer/Work 调度器
│   ├── delay.rs                # Test mode add_latency 延迟队列（DelayQueue + SessionId 绑定）
│   └── nat.rs                  # 异步 NAT 探测（评估引入 reth-net-nat 或 spawn_blocking 封装现有 igd/natpmp）
├── peer_store/                 # 复用并收口现有节点库与 IP/Tag 策略
│   ├── mod.rs                  # NodeDatabase（Trusted / Untrusted / Blacklisted）
│   ├── node_table.rs           # Node、NodeEntry、NodeEndpoint、JSON 持久化
│   └── ip/                     # NodeIpLimit、NodeTagIndex、SessionIpLimit、IpFilter
├── compat/                     # Layer 3：对外兼容适配层
│   ├── mod.rs
│   ├── network_service.rs      # NetworkService 外壳（Legacy / Tokio 双后端分发）
│   └── context.rs              # TokioNetworkContext 实现 NetworkContext trait
└── legacy/                     # 过渡期保留现有 mio 实现，Phase 4 整体删除
```

---

## 四、Layer 1：纯线协议 Codec 与状态机精确设计

`wire/` 层**零 Tokio / 网络 IO 依赖**，可单独进行单元测试、黄金字节向量比对和 `cargo fuzz`。

### 4.1 `ConfluxFrameCodec`（`wire/frame.rs`）

```rust
pub const LEN_BYTES: usize = 3;
pub const MAX_WIRE_PACKET_SIZE: usize = (1 << 24) - 1; // 16_777_215
pub const MAX_FRAME_PAYLOAD_LEN: usize = MAX_WIRE_PACKET_SIZE - LEN_BYTES; // 16_777_212
pub const DEFAULT_BACKPRESSURE_BOUNDARY: usize = 64 * 1024; // 借鉴 Reth ECIESStream

#[derive(Debug, Default)]
pub struct ConfluxFrameCodec {
    max_data_len: usize,
}
```

- **Encode**：严格保持 [PacketWithLenAssembler::assemble](../../crates/network/src/connection.rs#L534-L556) 语义：
  - 校验 `data.len() <= max_data_len`，否则返回 `Error::OversizedPacket`；
  - 头部写 3 字节小端 `data.len()`；
  - 若 `data.len() >= 3`，输出 `[len_le_3B, data[3..], data[0..3]]`；若 `data.len() < 3`，输出 `[len_le_3B, data[0..len]]`。
- **Decode**：严格保持 [PacketWithLenAssembler::load](../../crates/network/src/connection.rs#L558-L585) 语义，**并补齐防 OOM 校验**：
  - 不足 3 字节返回 `Ok(None)`；
  - 解析 3 字节小端 `data_size`；**若 `data_size > self.max_data_len` 立即返回 `Err(Error::OversizedPacket)` 并断连**（现有 `load()` 缺少对恶意超大长度头的拒收检查）；
  - 预留缓冲空间 `src.reserve(...)`，若 `src.len() < 3 + data_size` 返回 `Ok(None)`；
  - 切出完整包；若 `data_size >= 3`，将末 3 字节拷回前 3 字节并截断末 3 字节；若 `data_size < 3`，直接丢弃前 3 字节长度头。
- **写批处理边界**：构建 `Framed<TcpStream, ConfluxFrameCodec>` 时借鉴 Reth `reth/crates/net/ecies/src/stream.rs:37` 将 `set_backpressure_boundary(64 * 1024)`，降低高频交易广播时的 `write` syscall 次数。

### 4.2 `SessionPacket`（`wire/packet.rs`）

完全兼容 [session.rs](../../crates/network/src/session.rs#L822-L925)：

```rust
pub const PACKET_HELLO: u8 = 0x80;
pub const PACKET_DISCONNECT: u8 = 0x01;
pub const PACKET_USER: u8 = 0x10;
pub const PACKET_HEADER_VERSION: u8 = 0;

pub struct SessionPacket {
    pub id: u8,
    pub protocol: Option<ProtocolId>,
    pub data: Bytes,
    pub header_version: u8,
}
```

- 线格式：`[data || extensions || protocol_3B? || header_byte || packet_id]`。
- `decode` 完整保留 `strip_extensions` 链式剥离逻辑，并严格拒绝：
  - `header_version > 0`
  - `protocol_flag == 0 && packet_id == PACKET_USER`
  - `protocol_flag == 1 && packet_id != PACKET_USER`
  - 截断的 `protocol_id` 或 `extensions`。

### 4.3 `ConfluxHandshake` 异步 3-way ECIES 状态机（`wire/handshake.rs`）

```rust
pub const AUTH_PACKET_SIZE: usize = 209;
pub const ACK_OF_AUTH_PACKET_SIZE: usize = 177;
pub const ACK_OF_ACK_PACKET_SIZE: usize = 145;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(300);
```

- **Outbound**：`send AUTH(209B)` → `recv ACK_OF_AUTH(177B)`（校验 `self_nonce`）→ `send ACK_OF_ACK(145B)`。
- **Inbound**：`recv AUTH(209B)`（或 `test_mode && BYPASS_CRYPTOGRAPHY` 时接受 64B 明文 `NodeId` 并回发本端 64B 公钥直接完成）→ `send ACK_OF_AUTH(177B)` → `recv ACK_OF_ACK(145B)`（校验 `self_nonce`）。
- **加密原语红线**：必须直接调用 [cfx_crypto::crypto::ecies](../../crates/cfx_crypto/src/crypto.rs#L49-L195)（保留 `ecdh::agree` 取原始 X 坐标语义）。
- **HELLO 阶段**：握手完成后立即发出 4 项 RLP `PACKET_HELLO`，并在 `HELLO_TIMEOUT`（300s，保持现网兼容）内等待对端 `PACKET_HELLO`；接收端兼容 3 项（无 PoS key）和 4 项（带 BLS + VRF 公钥）两种格式。

### 4.4 `HelloMessage` 校验（`wire/hello.rs`）

保持 [validate_hello](../../crates/network/src/session.rs#L433-L562) 全部校验逻辑：
- `remote_network_id == local_network_id`；
- 协议列表长度 `<= MAX_PEER_PROTOCOLS_IN_HELLO (64)`（O(1) 边界检查防 O(n²) DoS）；
- 协议列表中无重复 `ProtocolId`；
- 与本端 `minimum_peer_protocol_version` 取交集后非空（否则发 `DisconnectReason::UselessPeer`）；
- **防 DDoS 反射**：忽略 HELLO 中声明的 IP，强制用 TCP socket 对端 IP 覆盖 `hello_from.address.set_ip(remote_addr.ip())`；
- 校验 `NodeEndpoint::is_valid()`、`IpFilter`、以及 `remote_id != self_id`；
- 解析可选第 4 项 `pos_public_key_bytes`（BLS + VRF 公钥）。

### 4.5 `ConfluxDiscoveryCodec`（`wire/discovery.rs`）

完整保留 [discovery.rs](../../crates/network/src/discovery.rs#L638-L767) 线格式：
- 外层：`[0x01 || hash(32) || signature(65) || packet_id(1) || rlp]`；
- 校验最小长度 `>= 32 + 65 + 4 + 1`、校验 `keccak(&packet[32..]) == packet[0..32]`、通过 secp256k1 恢复发送方 `NodeId`；
- 定义 `DiscoveryPacket` 枚举：`Ping` / `Pong` / `FindNode { tag_key, tag_value, expire_timestamp }` / `Neighbours { neighbors, num_chunks, chunk_index }`；
- 保留 `PONG` 回复 `ping_to` 的旧 Parity 兼容行为与时间戳过期校验。

---

## 五、Layer 2：异步运行时核心组件详细设计

### 5.1 单调递增 `SessionId`（消除 Token 复用问题）

将现有的 `SessionId(Arc<()>)` 替换为全局 `AtomicU64` 递增生成的 **`SessionId(u64)`**（或保持对外 `Clone + PartialEq + Eq + Debug + Default`）：
- 永不复用，天然杜绝旧连接回调误伤同 `NodeId` 新连接或同 slab 槽位新连接；
- 可直接用作 `Ordered Dispatch Pool` 的分片键（`Hash` + `Copy`），消除 `Arc` 原子引用计数开销。

### 5.2 `Swarm`（单 Owner 协调器，`runtime/swarm.rs`）

`Swarm` 是整个网络状态（`SessionManagerState`、`NodeDatabase`、`reserved_nodes`、`dropped_nodes`）的**唯一写所有者**，在单个 Tokio task 内通过 `tokio::select!` 驱动：

```rust
pub enum SwarmCommand {
    RegisterProtocol {
        protocol: ProtocolId,
        version: ProtocolVersion,
        min_supported_version: ProtocolVersion,
        handler: Arc<dyn NetworkProtocolHandler + Sync>,
        ack: oneshot::Sender<()>,
    },
    DisconnectPeer { node_id: NodeId, op: Option<UpdateNodeOperation>, reason: String },
    DisconnectSession { node_id: NodeId, session_id: SessionId, op: Option<UpdateNodeOperation>, reason: String },
    AddPeer { entry: NodeEntry, ack: oneshot::Sender<Result<(), Error>> },
    DropPeer { entry: NodeEntry, ack: oneshot::Sender<Result<(), Error>> },
    InsertNodeTag { node_id: NodeId, key: String, value: String },
    AddLatency { node_id: NodeId, latency: Duration, ack: oneshot::Sender<Result<(), Error>> },
    GetNode { node_id: NodeId, reply: oneshot::Sender<Option<(bool, Node)>> },
    GetPeerInfo { reply: oneshot::Sender<Vec<PeerInfo>> },
    GetDetailedSessions { node_id: Option<NodeId>, reply: oneshot::Sender<Vec<SessionDetails>> },
    SaveNodeDb { ack: oneshot::Sender<()> },
    Shutdown,
}
```

事件源与周期定时器：
- `listener_rx`：新入站 TCP 连接（检查 `max_incoming_peers`、`SessionIpLimit`、`max_handshakes` 后 `spawn` `PendingSession` 任务）；
- `pending_rx`：`PendingSessionEvent::HelloValidated` / `Failed`；
- `active_rx`：`ActiveSessionEvent::Closed`（移除索引、更新 `SessionRouter`、**恰好一次**执行断连声誉结算 `UpdateNodeOperation` 并向各协议派发 `on_peer_disconnected`）；
- `discovery_rx`：`DiscoveryEvent::PongReceived` / `RequestExpired` / `SampleTrustedRequest` / `SampleTaggedRequest`；
- 周期定时器：`HOUSEKEEPING (2s)`（发起出站建连 & 处理 `dropped_nodes`）、`NODE_TABLE (300s)`（执行 `try_promote_untrusted` + `save()`）。

> **说明**：由于 `ActiveSession` 内部自带 5s 握手超时、300s HELLO 超时和 5s 优雅断连超时，不再需要全局轮询所有会话的 `CHECK_SESSIONS (10s)` 扫描锁。

### 5.3 Simultaneous-Dial 裁决与状态一致性

```mermaid
sequenceDiagram
    participant P as PendingSession Task (新入站)
    participant S as Swarm Coordinator (单 Owner)
    participant R as SessionRouter
    participant Old as 旧 ActiveSession Task

    P->>P: 完成 3-way ECIES + HELLO 校验 (未修改任何共享索引)
    P->>S: PendingSessionEvent::HelloValidated { session_id, peer_id, entry, caps, pos_keys, framed }
    S->>S: 检查 blacklisted & IpFilter
    S->>S: 查询 active_sessions[peer_id]
    alt 无旧连接
        S->>S: 注册新 session, 更新 node_db
        S->>R: insert(peer_id, new_handle)
        S-->>P: Accept (升级为 ActiveSession Task)
    else 存在旧连接，调用 simultaneous_dial_outcome
        alt 新连接胜出 (KeepNew)
            S->>Old: SessionControl::Disconnect(reason, record_failure=false)
            S->>S: 原子替换 active_sessions[peer_id]
            S->>R: insert(peer_id, new_handle)
            S-->>P: Accept (升级为 ActiveSession Task)
        else 旧连接胜出 (KeepExisting)
            S-->>P: Reject(Custom("simultaneous dial: drop new connection"))
            Note over P: 发送 DISCONNECT 后关闭, 绝不调用 note_failure
        end
    end
```

这从结构上保证了：
- 不会出现“HELLO 校验失败却先污染 `node_id_index`”（原 commit `7140cfbbf3`）；
- 不会对 simultaneous-dial 淘汰的正常对端误调 `note_failure`（原 commit `bcdec2dc7e`）；
- 断连声誉只在 `Swarm` 确认该 `session_id` 仍是当前活跃连接时结算**恰好一次**（原 commit `05bbba268a`）；
- 已进入 `ActiveSession` 的连接若再收到 `PACKET_HELLO`，直接判定 `Error::BadProtocol` 断连（原 commit `e3b70dfa43`）。

### 5.4 `SessionRouter`（高 TPS 热路径直投优化）

如果每次 `NetworkContext::send`（例如广播交易或回传 4MB 区块）都经过单线程 `Swarm` 转发，会引入额外的队列跳跃和单点瓶颈。因此设计轻量 `SessionRouter`：

```rust
#[derive(Clone)]
pub struct ActiveSessionHandle {
    pub session_id: SessionId,
    pub originated: bool,
    pub peer_header_version: u8,
    pub peer_protocols: Arc<[ProtocolInfo]>,
    pub data_tx: mpsc::Sender<OutgoingMessage>,
    pub ctrl_tx: mpsc::UnboundedSender<SessionControl>,
    pub metrics: Arc<SessionSnapshotMetrics>, // 原子记录 last_read/last_write/queue_len
}
```

- `SessionRouter` 内部为 `Arc<RwLock<HashMap<NodeId, ActiveSessionHandle>>>`——**仅在建连/断连时持写锁**，热路径发送只持瞬时读锁克隆 `Arc`/句柄，完成 `check_message_protocol_version` 与 `ThrottleGuard` 预扣后直接投递至目标 `ActiveSession` 的 `data_tx`（零 `Swarm` 转发）。
- 若调用方指定了 `session: Some(expected_id)`（如 PoS `hsb` 的 RPC 回包和共识消息），则强制校验 `handle.session_id == expected_id`，否则立即返回 `Err(Error::Expired)`，完整保留会话绑定语义。

### 5.5 `ActiveSession`（Per-session 独占 Task，`runtime/session_active.rs`）

每个活跃连接是一个独立的 `tokio::spawn` 任务，独占 `Framed<TcpStream, ConfluxFrameCodec>`（`TCP_NODELAY = true`）：

- **双通道 + 优先级发送队列**：
  - 数据通道 `data_rx: mpsc::Receiver<OutgoingMessage>`：读取待发消息后按 `SendQueuePriority`（`High` / `Normal` / `Low`）压入连接本地 `PrioritySendQueue<OutgoingFrame>`（无需锁，因为只属于当前 task！）；
  - 控制通道 `ctrl_rx: mpsc::UnboundedReceiver<SessionControl>`：承载 `Disconnect(reason)` 与 `QueryDetails(oneshot)`，确保数据队列拥塞时断连指令绝不丢失。
- **公平读预算与背压**：
  - 参考 Reth `reth/crates/net/network/src/session/active.rs:80-100`，每次 poll 最多读取 `RECEIVE_MESSAGE_BUDGET`（默认 `16`～`32`）帧后主动让出执行权给写路径与其它连接任务；
  - 若目标协议在 `Ordered Dispatch Pool` 的有界队列已满，暂停对该连接的 `framed.poll_next`，避免内存无上限增长。
- **优雅断连**：
  - 收到 `Disconnect` 或检测到本地读错误时，尝试发送并 `flush` `PACKET_DISCONNECT` 帧，设 5 秒超时（对齐现有 [check_timeout](../../crates/network/src/session.rs#L731-L746) 的 expired 兜底），超时强制关闭 socket 并上报 `ActiveSessionEvent::Closed`。

### 5.6 无锁 `ThrottlingService`（`throttling.rs`）

将现有 [THROTTLING_SERVICE](../../crates/network/src/throttling.rs#L17) 的全局 `RwLock` 热点彻底无锁化：

```rust
pub struct AtomicThrottlingState {
    queue_capacity: AtomicUsize,
    min_throttle_queue_size: AtomicUsize,
    max_throttle_queue_size: AtomicUsize,
    cur_queue_size: AtomicUsize,
    high_queue_size: AtomicUsize,
    low_queue_size: AtomicUsize,
}

pub struct ThrottleGuard {
    size: usize,
    is_high: bool,
}

impl Drop for ThrottleGuard {
    fn drop(&mut self) {
        // 无论消息成功写入 socket、队列丢弃还是连接异常终止，都精确归还字节配额
        THROTTLING_SERVICE.on_dequeue(self.size, self.is_high);
    }
}
```

- 入队时通过 `cur_queue_size.fetch_update(AcqRel, Acquire, ...)` 原子校验 `<= queue_capacity - data_size`；
- 对外保留 `check_throttling()`、`get_throttling_ratio()`、`initialize()` 以及 RPC 所需的快照序列化（返回原 `Service` 结构体字段），上层同步代码零改动。

### 5.7 `DiscoveryService`（独立 UDP Task，`runtime/discovery_service.rs`）

- 独占 `tokio::net::UdpSocket`，彻底去掉原有 `UdpChannel` 与 `mio` `Interest::WRITABLE` 反复切换的复杂性；
- 保留全部现有常量与行为：`FAST_DISCOVERY_REFRESH (10s)`、`DISCOVERY_REFRESH (120s)`、`DISCOVERY_ROUND (500ms)`、`DISCOVERY_MAX_STEPS (4)`、`in_flight_pings` / `in_flight_find_nodes` 超时清理、IP 级 `TimeWindowBucket` 限流；
- 通过轻量消息向 `Swarm` 请求采样 trusted 节点与 `node_type = "archive"` 标签节点，并将 Pong 晋升与超时失败事件上报 `Swarm` 统一入账。

### 5.8 Test Mode 与 NAT
- **`BYPASS_CRYPTOGRAPHY`**：仅在 `config.test_mode == true` 时生效，保留 64B 明文 `NodeId` 握手路径。
- **`add_latency`**：在 `runtime/delay.rs` 中基于 `tokio_util::time::DelayQueue` 实现延迟发送队列；每条延迟条目必须携带 `(NodeId, SessionId, OutgoingMessage)`，到期投递时通过 `SessionRouter` 校验 `SessionId`，防止连接重建后向新连接错发旧消息。
- **NAT**：启动时在异步任务中探测外部地址（支持 `NatType::Any`/`UPnP`/`NatPMP`），Phase 1 可先用 `spawn_blocking` 隔离现有阻塞式 `igd`/`natpmp`，后续评估替换为协议无关的 `reth-net-nat` 模式。

---

## 六、Layer 3：对外兼容接口与调用点映射

过渡期内 `NetworkService` 封装双后端枚举：

```rust
enum NetworkBackend {
    Legacy(LegacyNetworkBackend), // 原 crates/util/io + NetworkServiceInner
    Tokio(TokioNetworkBackend),   // 新 Swarm + SessionRouter + p2p-io runtime
}
```

### 6.1 `NetworkService` 全量公开方法映射

| 公开方法 | 主要调用点 | Tokio 后端实现 |
| :--- | :--- | :--- |
| `new(config)` | `client/src/common/mod.rs` | 初始化配置与后端枚举 |
| `initialize(pos_pub_keys)` | `client/src/common/mod.rs` | 创建 `p2p-io` runtime、绑定 TCP/UDP socket、启动 `Swarm` / `DiscoveryService` / `OrderedDispatch` |
| `start()` | `client/src/common/mod.rs`, `light.rs` | 打开 `TcpListener` accept 与 `DiscoveryService` 轮次（确保所有子协议已注册） |
| `register_protocol(handler, proto, ver)` | `sync`, `hsb`, `clp` | 向 `Swarm` 发送 `RegisterProtocol` 并等待 `oneshot` ack，启动该协议的 timer 转发 |
| `with_context(handler, proto, f)` | `sync`, `hsb`, `clp` | 构造轻量 `TokioNetworkContext` 同步执行 `f(&ctx)` |
| `add_peer` / `drop_peer` | `rpc-cfx-impl/src/common.rs` | `SwarmCommand::AddPeer` / `DropPeer`（同步等待 `oneshot`） |
| `local_addr` | 初始化与测试 | 读取启动时缓存的本地监听 `SocketAddr`（无锁） |
| `get_peer_info` | `rpc-cfx-impl/src/common.rs` | 从 `SessionRouter` 读快照或 `SwarmCommand::GetPeerInfo` |
| `get_detailed_sessions(node_id)` | `rpc-cfx-impl/src/common.rs` | 汇总 `SessionSnapshotMetrics` + 必要时 `QueryDetails`（保持 `SessionDetails` JSON 字段不变） |
| `get_node(id)` | `rpc-cfx-impl/src/common.rs` | `SwarmCommand::GetNode` |
| `disconnect_node(id, op)` | `rpc-cfx-impl/src/common.rs` | `SwarmCommand::DisconnectPeer` |
| `save_node_db()` | `rpc-cfx-impl/src/common.rs` | `SwarmCommand::SaveNodeDb`（同步等待落盘完成） |
| `sign_challenge(bytes)` | `rpc-cfx-impl/src/common.rs` | 直接用不可变 `keys.secret()` 计算 keccak + sign（无锁） |
| `net_key_pair()` / `pos_public_key()` | `client/src/common/mod.rs` | 读取初始化后不可变字段（无锁） |
| `add_latency(id, ms)` | `rpc-cfx-impl/src/common.rs` | 仅 `test_mode` 生效，更新 `DelayQueue` 路由配置 |
| `is_consortium` / `get_network_type` / `network_id` / `is_test_mode` | `rpc`, `client` | 读取不可变配置字段 |

### 6.2 `NetworkContext` Trait 方法映射

- `get_protocol` / `session_id` / `is_peer_self` / `self_node_id`：直接读上下文与不可变 `self_node_id`。
- `is_current_session(node_id)`：查询 `SessionRouter` 中 `node_id` 当前句柄的 `session_id` 是否匹配。
- `get_peer_connection_origin(node_id)`：从 `SessionRouter` 读取 `originated`。
- `send(node_id, expected_session, msg, min_ver, valid_till, priority)`：校验 `valid_till >= min_supported_version` → 本机 loopback 调 `handler.send_local_message` → 查 `SessionRouter` 并校验 `expected_session` 与 `min_ver` → 申请 `ThrottleGuard` → 若开启 `add_latency` 投递 `DelayQueue`，否则直接 `try_send` 到 `data_tx`。
- `disconnect_peer` / `disconnect_session`：投递 `SwarmCommand::DisconnectPeer` / `DisconnectSession`（异步不阻塞回调线程）。
- `register_timer(token, delay)`：在 `p2p-io` runtime 启动 `tokio::time::interval` 任务，每次 tick 向 `General Worker Pool` 投递 `on_timeout`。
- `dispatch_work(work_type)`：直接投递到 `General Worker Pool` 触发 `on_work_dispatch`。
- `insert_peer_node_tag(peer, key, value)`：投递 `SwarmCommand::InsertNodeTag`。

### 6.3 指标兼容
保持现有 Prometheus / metrics 组名与指标名不变（`network_system_data` 下的 `read`、`write`、`send`、`send_low`、`send_normal`、`send_high`、`high_packet_wait_time`、`low_packet_wait_time`、`send_queue_size`、`network_throttling_queue_size` 等），确保灰度期可直接对比监控大盘。

---

## 七、分阶段实施路线图与验收门禁

| 阶段 | 核心工作内容 | 验证门禁 |
| :--- | :--- | :--- |
| **Phase 0：协议抽离与黄金向量测试** | 从现有 `crates/network` 抽离无 IO 的 `wire/`（`frame` / `packet` / `hello` / `handshake` / `discovery`）；用现有实现生成全套 golden byte vectors（覆盖 `len = 0/1/2/3/5/MAX`、`extensions = 0/1/2`、3-way ECIES 全流程、HELLO 3/4 项、Discovery 4 类包）及 `proptest` / fuzz 用例。 | 所有 golden vectors 双向编解码 100% 字节级一致；畸形/超大长度头测试均安全返回错误不 panic/OOM。 |
| **Phase 1：Tokio 核心实现 + 双后端开关** | 实现 `runtime/`、`compat/` 与无锁 `throttling.rs`；在配置中引入后端切换开关（默认仍为 `legacy`）。 | 通过全量 `crates/network` 单测；本地 loopback 压测验证 simultaneous-dial 收敛、duplicate HELLO 拒绝、IP/子网配额、archive tag 采样、断连声誉只结算一次、慢消费端背压不 OOM。 |
| **Phase 2：互通验证与全仓集成测试** | 1) 本地混网：`tokio` 与 `legacy` 节点双向建连（inbound/outbound），跑通 `cfx` 区块/交易/快照、`hsb` PoS 投票与 RPC、`clp` 轻节点查询；<br>2) 开启 `tokio` 后端跑通 `tests/` 全套 Python 集成测试（重点关注 `add_latency`、断连重连、PoS 场景）；<br>3) 接入真实 Conflux Testnet / Mainnet 长时间运行。 | 混网与全量 Python 集成测试全绿；现网可正常发现节点（含 archive）、完整同步区块与快照、稳定对外 serve 且无泄漏。 |
| **Phase 3：性能基准对比与默认切换** | 对比 `legacy` vs `tokio` 在高 TPS 交易广播、满载同步、高连接数下的 CPU 占用、尾延迟、吞吐、内存与锁竞争（pprof / tracy）。 | 核心指标不劣于且吞吐/尾延迟/锁竞争显著优于 `legacy`；切换默认后端为 `tokio` 并完成灰度观察。 |
| **Phase 4：清理遗留与上层异步化（可选）** | ✅ 已完成遗留清理：删除 legacy Mio 后端、`crates/util/io`、`mio`、`mio-timer`、`mio-misc` 与 `p2p_backend` 双后端开关，保留 `network_system_data` 指标与 `SessionDetails` 兼容，并将黄金向量测试独立化；结合 [fast-sync-architecture.md](./fast-sync-architecture.md) 逐步将 `cfx`/`hsb`/`clp` 迁至原生异步接口留作后续可选演进。 | `Cargo.lock` 中已无 `mio-timer` / `mio-misc` / `crates/util/io`；全仓编译与回归测试通过。 |

---

## 八、兼容性红线与风险应对矩阵

| # | 风险 / 兼容性红线 | 后果 | 应对措施 |
| :-: | :--- | :--- | :--- |
| 1 | **ECDH 误用标准 SHA-256 共享密钥** | 无法与任何现网节点完成 ECIES 握手 | 强制复用 `cfx_crypto::crypto::ecies`（原始 X 坐标）；用现网/legacy 抓包向量做黄金测试。 |
| 2 | **`PacketWithLenAssembler` `len < 3` 边界与大包 OOM** | 小包字节错位；恶意 16MB+ 长度头触发 OOM | Codec 严格复刻 `len < 3` 规则并在 `decode` 增加 `data_size > max_data_len` 即时拒收。 |
| 3 | **`SessionPacket` 尾置扩展链与尾部 LEB128 `msg_id`** | 协议消息解析失败或版本检查错位 | 原样保留 `strip_extensions` 与 `parse_msg_id_leb128_2_bytes_at_most` 并覆盖测试。 |
| 4 | **上层同步回调阻塞 Tokio 网络 runtime** | 单块 PoW/DB 写拖垮全节点网络收发 | 独立 `p2p-io` runtime + 独立 `Ordered Dispatch Pool`（有界队列反压），严禁在 IO 线程直调 handler。 |
| 5 | **热路径发送经单线程 `Swarm` 转发成瓶颈** | 高 TPS 下吞吐受限、尾延迟飙升 | 通过 `SessionRouter` 实现建连/断连外无阻塞直投各 `ActiveSession::data_tx`。 |
| 6 | **无锁 `ThrottlingService` 字节计数泄漏** | 异常断连/队列丢弃后永久误触发节流 | 所有已计账帧强制持有 RAII `ThrottleGuard`，Drop 时精确 `fetch_sub`。 |
| 7 | **测试与运维钩子不兼容** | Python 集成测试与运维诊断脚本大面积回归 | 保留 `BYPASS_CRYPTOGRAPHY`、`add_latency`（携带 `SessionId`）、`SessionDetails` JSON 字段及 `save_node_db` RPC。 |
| 8 | **NAT 探测阻塞启动线程** | 启动阶段偶发卡顿数秒 | 放入异步任务/`spawn_blocking` 执行，后续评估切换为 `reth-net-nat` 风格异步实现。 |
