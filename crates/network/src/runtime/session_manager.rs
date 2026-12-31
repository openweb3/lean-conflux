// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    ip::{new_session_ip_limit, SessionIpLimit, SessionIpLimitConfig},
    node_table::NodeId,
    runtime::session_router::ActiveSessionHandle,
    service::{ConnectionDetails, SessionDetails},
    SessionId, UpdateNodeOperation,
};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// Outcome of the simultaneous-dial tie-breaker for a (existing, new-ingress)
/// pair sharing the same remote `NodeId`.
#[derive(Debug, PartialEq, Eq)]
pub enum SimDialOutcome {
    KeepNew,
    KeepExisting,
}

/// Deterministically resolve a simultaneous dial: keep the connection where
/// the higher-`NodeId` peer is the dialer. Both sides compute the same
/// comparison over the same two `NodeId`s and converge on the same surviving
/// TCP connection.
pub fn simultaneous_dial_outcome(
    own_node_id: &NodeId, remote_node_id: &NodeId, existing_originated: bool,
) -> SimDialOutcome {
    if !existing_originated {
        // Existing is also an ingress (an older inbound from the same peer):
        // the fresher inbound replaces it.
        return SimDialOutcome::KeepNew;
    }
    if own_node_id < remote_node_id {
        SimDialOutcome::KeepNew
    } else {
        SimDialOutcome::KeepExisting
    }
}

pub struct PendingProgress {
    pub started_at: Instant,
    pub last_read_ms: AtomicU64,
    pub last_write_ms: AtomicU64,
    remote_id: std::sync::OnceLock<NodeId>,
}

impl Default for PendingProgress {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            last_read_ms: AtomicU64::new(0),
            last_write_ms: AtomicU64::new(0),
            remote_id: std::sync::OnceLock::new(),
        }
    }
}

impl PendingProgress {
    pub fn record_read(&self) {
        self.last_read_ms
            .store(self.started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    pub fn record_write(&self) {
        self.last_write_ms
            .store(self.started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    pub fn set_remote_id(&self, id: NodeId) {
        let _ = self.remote_id.set(id);
    }

    pub fn remote_id(&self) -> Option<NodeId> { self.remote_id.get().copied() }
}

pub struct PendingRecord {
    pub remote_id: Option<NodeId>,
    pub remote_addr: SocketAddr,
    pub originated: bool,
    pub is_archive_dial: bool,
    pub holds_ip_slot: bool,
    pub accept_drop_seq: u64,
    pub cancel_tx: watch::Sender<bool>,
    pub progress: Arc<PendingProgress>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AppliedPenalty {
    None = 0,
    Failure = 1,
    Demotion = 2,
    Remove = 3,
}

impl AppliedPenalty {
    fn from_op(op: Option<UpdateNodeOperation>) -> Self {
        match op {
            None => AppliedPenalty::None,
            Some(UpdateNodeOperation::Failure) => AppliedPenalty::Failure,
            Some(UpdateNodeOperation::Demotion) => AppliedPenalty::Demotion,
            Some(UpdateNodeOperation::Remove) => AppliedPenalty::Remove,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReputationState {
    Pending,
    Settled(AppliedPenalty),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveConfirmState {
    AwaitingConnected,
    AwaitingTag(tokio::time::Instant),
}

pub struct ActiveRecord {
    pub node_id: NodeId,
    pub remote_addr: SocketAddr,
    pub originated: bool,
    pub holds_ip_slot: bool,
    pub holds_ingress_slot: bool,
    pub handle: Arc<ActiveSessionHandle>,
    pub reputation_state: ReputationState,
    pub provisional_archive: Option<ArchiveConfirmState>,
    pub unconfirmed_archive: Option<ArchiveConfirmState>,
    pub drop_seq: u64,
}

impl ActiveRecord {
    pub fn is_provisional_archive(&self) -> bool {
        self.provisional_archive.is_some()
    }
}

pub enum IngressAdmission {
    Insert,
    ReplaceActive {
        old_peer_id: usize,
        old_handle: Arc<ActiveSessionHandle>,
    },
    ReplacePendingOutbound {
        old_conn_id: usize,
    },
    DropNew,
}

/// Single-owner session admission and lifecycle table owned exclusively by the
/// Swarm actor task.
pub struct RuntimeSessionManager {
    own_node_id: NodeId,
    max_ingress: usize,
    cur_ingress: usize,
    max_handshakes: usize,
    next_conn_id: usize,
    pending_by_conn: HashMap<usize, PendingRecord>,
    pending_outbound_by_node: HashMap<NodeId, usize>,
    active_by_peer: HashMap<usize, ActiveRecord>,
    active_node_to_peer: HashMap<NodeId, usize>,
    ip_limit: Box<dyn SessionIpLimit>,
    tag_index: SessionTagIndex,
}

impl RuntimeSessionManager {
    pub fn new(
        own_node_id: NodeId, max_ingress: usize, max_handshakes: usize,
        ip_limit_config: &SessionIpLimitConfig,
    ) -> Self {
        Self {
            own_node_id,
            max_ingress,
            cur_ingress: 0,
            max_handshakes,
            next_conn_id: 0,
            pending_by_conn: HashMap::new(),
            pending_outbound_by_node: HashMap::new(),
            active_by_peer: HashMap::new(),
            active_node_to_peer: HashMap::new(),
            ip_limit: new_session_ip_limit(ip_limit_config),
            tag_index: SessionTagIndex::default(),
        }
    }

    pub fn is_ip_allowed(&self, ip: &IpAddr) -> bool {
        self.ip_limit.is_allowed(ip)
    }

    pub fn contains_node(&self, node_id: &NodeId) -> bool {
        self.active_node_to_peer.contains_key(node_id)
            || self.pending_outbound_by_node.contains_key(node_id)
    }

    pub fn pending_count(&self) -> usize { self.pending_by_conn.len() }

    pub fn pending_session_details(
        &self, node_id: Option<NodeId>,
    ) -> Vec<SessionDetails> {
        self.pending_by_conn
            .iter()
            .filter_map(|(conn_id, rec)| {
                let effective_id =
                    rec.remote_id.or_else(|| rec.progress.remote_id());
                if node_id.is_some() && effective_id != node_id {
                    return None;
                }
                let elapsed = rec.progress.started_at.elapsed();
                let last_read = Duration::from_millis(
                    rec.progress.last_read_ms.load(Ordering::Relaxed),
                );
                let last_write = Duration::from_millis(
                    rec.progress.last_write_ms.load(Ordering::Relaxed),
                );
                Some(SessionDetails {
                    originated: rec.originated,
                    node_id: effective_id,
                    address: rec.remote_addr,
                    connection: ConnectionDetails {
                        token: *conn_id,
                        recv_buf: 0,
                        sending_buf: 0,
                        priority_queue_normal: 0,
                        priority_queue_high: 0,
                        interest: "Tokio".to_string(),
                        registered: true,
                    },
                    status: format!("handshaking ({:?})", elapsed),
                    last_read: format!("{:?}", elapsed.saturating_sub(last_read)),
                    last_write: format!(
                        "{:?}",
                        elapsed.saturating_sub(last_write)
                    ),
                    last_write_status: "Complete".to_string(),
                })
            })
            .collect()
    }

    /// Collect both live active sessions and pending handshake sessions in one
    /// atomic snapshot from the Swarm actor's single-owner table.
    pub fn detailed_sessions(
        &self, node_id: Option<NodeId>,
    ) -> Vec<SessionDetails> {
        let mut details: Vec<SessionDetails> = match node_id {
            None => self
                .active_node_to_peer
                .values()
                .filter_map(|pid| self.active_by_peer.get(pid))
                .filter(|r| !r.handle.is_expired())
                .map(|r| r.handle.details())
                .collect(),
            Some(id) => self
                .active_node_to_peer
                .get(&id)
                .and_then(|pid| self.active_by_peer.get(pid))
                .filter(|r| !r.handle.is_expired())
                .map(|r| vec![r.handle.details()])
                .unwrap_or_default(),
        };
        details.extend(self.pending_session_details(node_id));
        details
    }

    #[cfg(test)]
    pub fn pending_outbound_count(&self) -> usize {
        self.pending_outbound_by_node.len()
    }

    pub fn non_reserved_pending_outbound_count(
        &self, reserved: &HashSet<NodeId>,
    ) -> usize {
        self.pending_outbound_by_node
            .keys()
            .filter(|id| !reserved.contains(*id))
            .count()
    }

    pub fn non_reserved_pending_ordinary_outbound_count(
        &self, reserved: &HashSet<NodeId>,
    ) -> usize {
        self.pending_by_conn
            .values()
            .filter(|r| {
                r.originated
                    && !r.is_archive_dial
                    && r.remote_id.is_some_and(|id| !reserved.contains(&id))
            })
            .count()
    }

    pub fn pending_archive_outbound_count(&self) -> usize {
        self.pending_by_conn
            .values()
            .filter(|r| r.originated && r.is_archive_dial)
            .count()
    }

    pub fn provisional_archive_egress_count(&self) -> usize {
        self.active_node_to_peer
            .values()
            .filter_map(|pid| self.active_by_peer.get(pid))
            .filter(|r| {
                r.originated
                    && !r.handle.is_expired()
                    && r.provisional_archive.is_some()
            })
            .count()
    }

    pub fn unconfirmed_or_provisional_archive_egress_count(&self) -> usize {
        self.active_node_to_peer
            .values()
            .filter_map(|pid| self.active_by_peer.get(pid))
            .filter(|r| {
                r.originated
                    && !r.handle.is_expired()
                    && (r.provisional_archive.is_some()
                        || r.unconfirmed_archive.is_some())
            })
            .count()
    }

    pub fn non_reserved_egress_count(
        &self, reserved: &HashSet<NodeId>,
    ) -> usize {
        self.active_node_to_peer
            .iter()
            .filter(|(id, _)| !reserved.contains(*id))
            .filter_map(|(_, pid)| self.active_by_peer.get(pid))
            .filter(|r| r.originated && !r.handle.is_expired())
            .count()
    }

    pub fn non_reserved_non_provisional_egress_count(
        &self, reserved: &HashSet<NodeId>,
    ) -> usize {
        self.active_node_to_peer
            .iter()
            .filter(|(id, _)| !reserved.contains(*id))
            .filter_map(|(_, pid)| self.active_by_peer.get(pid))
            .filter(|r| {
                r.originated
                    && !r.handle.is_expired()
                    && r.provisional_archive.is_none()
            })
            .count()
    }

    pub fn mark_provisional_archive(&mut self, peer_id: usize) {
        if let Some(rec) = self.active_by_peer.get_mut(&peer_id) {
            rec.provisional_archive =
                Some(ArchiveConfirmState::AwaitingConnected);
        }
    }

    pub fn mark_unconfirmed_archive_dial(&mut self, peer_id: usize) {
        if let Some(rec) = self.active_by_peer.get_mut(&peer_id) {
            rec.unconfirmed_archive =
                Some(ArchiveConfirmState::AwaitingConnected);
        }
    }

    pub fn on_connected_completed(
        &mut self, peer_id: usize, now: tokio::time::Instant,
    ) {
        if let Some(rec) = self.active_by_peer.get_mut(&peer_id) {
            if matches!(
                rec.provisional_archive,
                Some(ArchiveConfirmState::AwaitingConnected)
            ) {
                rec.provisional_archive =
                    Some(ArchiveConfirmState::AwaitingTag(now));
            }
            if matches!(
                rec.unconfirmed_archive,
                Some(ArchiveConfirmState::AwaitingConnected)
            ) {
                rec.unconfirmed_archive =
                    Some(ArchiveConfirmState::AwaitingTag(now));
            }
        }
    }

    pub fn clear_unconfirmed_archive_by_node(&mut self, node_id: &NodeId) {
        if let Some(&peer_id) = self.active_node_to_peer.get(node_id) {
            if let Some(rec) = self.active_by_peer.get_mut(&peer_id) {
                rec.unconfirmed_archive = None;
            }
        }
    }

    pub fn take_provisional_archive_by_node(
        &mut self, node_id: &NodeId,
    ) -> Option<(usize, Arc<ActiveSessionHandle>)> {
        let &peer_id = self.active_node_to_peer.get(node_id)?;
        let rec = self.active_by_peer.get_mut(&peer_id)?;
        rec.provisional_archive.take()?;
        Some((peer_id, rec.handle.clone()))
    }

    pub fn expired_unconfirmed_archive_egress(
        &mut self, cutoff: tokio::time::Instant,
    ) -> Vec<(usize, Arc<ActiveSessionHandle>, bool)> {
        let mut expired = Vec::new();
        for (&peer_id, rec) in self.active_by_peer.iter_mut() {
            let prov_expired = matches!(
                rec.provisional_archive,
                Some(ArchiveConfirmState::AwaitingTag(since)) if since <= cutoff
            );
            let unconf_expired = matches!(
                rec.unconfirmed_archive,
                Some(ArchiveConfirmState::AwaitingTag(since)) if since <= cutoff
            );
            if rec.originated
                && !rec.handle.is_expired()
                && (prov_expired || unconf_expired)
            {
                let was_provisional = rec.provisional_archive.take().is_some();
                rec.unconfirmed_archive = None;
                expired.push((peer_id, rec.handle.clone(), was_provisional));
            }
        }
        expired
    }

    pub fn active_count(&self) -> usize { self.active_by_peer.len() }

    pub fn active_handles(&self) -> Vec<Arc<ActiveSessionHandle>> {
        self.active_by_peer
            .values()
            .map(|r| r.handle.clone())
            .collect()
    }

    pub fn cancel_all_pending(&mut self) {
        for rec in self.pending_by_conn.values() {
            let _ = rec.cancel_tx.send(true);
        }
    }

    pub fn cancel_pending_outbound(&mut self, node_id: &NodeId) -> bool {
        let Some(conn_id) = self.pending_outbound_by_node.remove(node_id) else {
            return false;
        };
        if let Some(rec) = self.pending_by_conn.remove(&conn_id) {
            if rec.holds_ip_slot {
                let _ = self.ip_limit.remove(&rec.remote_addr.ip());
            }
            let _ = rec.cancel_tx.send(true);
            return true;
        }
        false
    }

    pub fn ingress_count(&self) -> usize {
        self.active_node_to_peer
            .values()
            .filter_map(|pid| self.active_by_peer.get(pid))
            .filter(|r| !r.originated && !r.handle.is_expired())
            .count()
    }

    #[cfg(test)]
    pub fn count_with_tag(&self, key: &String, value: &String) -> usize {
        self.tag_index.count_with_tag(key, value)
    }

    pub fn count_egress_with_tag(&self, key: &String, value: &String) -> usize {
        let Some(sessions) = self.tag_index.sessions_with_tag(key, value) else {
            return 0;
        };
        sessions
            .iter()
            .filter(|pid| {
                self.active_by_peer
                    .get(pid)
                    .is_some_and(|r| r.originated && !r.handle.is_expired())
            })
            .count()
    }

    pub fn add_tag_by_node(
        &mut self, node_id: &NodeId, key: String, value: String,
    ) {
        if let Some(&peer_id) = self.active_node_to_peer.get(node_id) {
            self.tag_index.add(peer_id, key, value);
        }
    }

    pub fn add_tag_if_session_matches(
        &mut self, node_id: &NodeId, session_id: &SessionId, key: String,
        value: String,
    ) -> bool {
        let Some(&peer_id) = self.active_node_to_peer.get(node_id) else {
            return false;
        };
        let Some(rec) = self.active_by_peer.get(&peer_id) else {
            return false;
        };
        if rec.handle.session_id == *session_id && !rec.handle.is_expired() {
            self.tag_index.add(peer_id, key, value);
            true
        } else {
            false
        }
    }

    pub fn live_incoming_node_ids(&self) -> Vec<NodeId> {
        self.active_node_to_peer
            .values()
            .filter_map(|pid| self.active_by_peer.get(pid))
            .filter(|r| !r.originated && !r.handle.is_expired())
            .map(|r| r.node_id)
            .collect()
    }

    pub fn find_evictable_ordinary_egress(
        &self, reserved: &HashSet<NodeId>, archive_key: &String,
        archive_value: &String,
    ) -> Option<(usize, Arc<ActiveSessionHandle>)> {
        let archive_sessions =
            self.tag_index.sessions_with_tag(archive_key, archive_value);
        self.active_node_to_peer
            .values()
            .filter_map(|pid| self.active_by_peer.get(pid).map(|r| (*pid, r)))
            .find(|(pid, r)| {
                r.originated
                    && !r.handle.is_expired()
                    && !reserved.contains(&r.node_id)
                    && r.provisional_archive.is_none()
                    && r.unconfirmed_archive.is_none()
                    && archive_sessions.is_none_or(|s| !s.contains(pid))
            })
            .map(|(pid, r)| (pid, r.handle.clone()))
    }

    pub fn count_evictable_ordinary_egress(
        &self, reserved: &HashSet<NodeId>, archive_key: &String,
        archive_value: &String,
    ) -> usize {
        let archive_sessions =
            self.tag_index.sessions_with_tag(archive_key, archive_value);
        self.active_node_to_peer
            .values()
            .filter_map(|pid| self.active_by_peer.get(pid).map(|r| (*pid, r)))
            .filter(|(pid, r)| {
                r.originated
                    && !r.handle.is_expired()
                    && !reserved.contains(&r.node_id)
                    && r.provisional_archive.is_none()
                    && r.unconfirmed_archive.is_none()
                    && archive_sessions.is_none_or(|s| !s.contains(pid))
            })
            .count()
    }

    fn can_admit_provisional_sim_dial_inbound(&self, ip: IpAddr) -> bool {
        let eligible_outbound_for_ip = self
            .pending_by_conn
            .values()
            .filter(|r| {
                r.originated && r.holds_ip_slot && r.remote_addr.ip() == ip
            })
            .count()
            + self
                .active_node_to_peer
                .values()
                .filter_map(|pid| self.active_by_peer.get(pid))
                .filter(|r| {
                    r.originated
                        && r.holds_ip_slot
                        && r.remote_addr.ip() == ip
                })
                .count();
        let provisional_inbound_for_ip = self
            .pending_by_conn
            .values()
            .filter(|r| {
                !r.originated && !r.holds_ip_slot && r.remote_addr.ip() == ip
            })
            .count();
        provisional_inbound_for_ip < eligible_outbound_for_ip
    }

    pub fn pending_outbound_ip(&self, conn_id: usize) -> Option<IpAddr> {
        self.pending_by_conn
            .get(&conn_id)
            .filter(|r| r.holds_ip_slot)
            .map(|r| r.remote_addr.ip())
    }

    pub fn active_peer_ip(&self, peer_id: usize) -> Option<IpAddr> {
        self.active_by_peer
            .get(&peer_id)
            .filter(|r| r.holds_ip_slot)
            .map(|r| r.remote_addr.ip())
    }

    pub fn can_claim_ip_slot_with_release(
        &self, ip: IpAddr, released_ip: Option<IpAddr>,
    ) -> bool {
        released_ip == Some(ip) || self.ip_limit.is_allowed(&ip)
    }

    pub fn try_claim_ip_slot(&mut self, rec: &mut PendingRecord) -> bool {
        if rec.holds_ip_slot {
            return true;
        }
        let ip = rec.remote_addr.ip();
        if self.ip_limit.is_allowed(&ip) {
            assert!(self.ip_limit.add(ip));
            rec.holds_ip_slot = true;
            true
        } else {
            false
        }
    }

    pub fn try_begin_outbound(
        &mut self, remote_id: NodeId, remote_addr: SocketAddr,
        is_archive_dial: bool,
    ) -> Result<(usize, watch::Receiver<bool>, Arc<PendingProgress>), String> {
        if self.contains_node(&remote_id) {
            return Err(format!("session already exists for {:?}", remote_id));
        }
        if self.pending_by_conn.len() >= self.max_handshakes {
            return Err("max handshakes reached".to_string());
        }
        let ip = remote_addr.ip();
        if !self.ip_limit.is_allowed(&ip) {
            return Err(format!("IP policy limited: {:?}", remote_addr));
        }
        let conn_id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.wrapping_add(1);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress = Arc::new(PendingProgress::default());
        assert!(self.ip_limit.add(ip));
        self.pending_outbound_by_node.insert(remote_id, conn_id);
        self.pending_by_conn.insert(
            conn_id,
            PendingRecord {
                remote_id: Some(remote_id),
                remote_addr,
                originated: true,
                is_archive_dial,
                holds_ip_slot: true,
                accept_drop_seq: 0,
                cancel_tx,
                progress: progress.clone(),
            },
        );
        Ok((conn_id, cancel_rx, progress))
    }

    pub fn try_begin_inbound(
        &mut self, remote_addr: SocketAddr, accept_drop_seq: u64,
    ) -> Result<(usize, watch::Receiver<bool>, Arc<PendingProgress>), String> {
        if self.cur_ingress >= self.max_ingress {
            return Err("maximum ingress sessions reached".to_string());
        }
        if self.pending_by_conn.len() >= self.max_handshakes {
            return Err("maximum pending handshakes reached".to_string());
        }
        let ip = remote_addr.ip();
        let holds_ip_slot = if self.ip_limit.is_allowed(&ip) {
            assert!(self.ip_limit.add(ip));
            true
        } else if self.can_admit_provisional_sim_dial_inbound(ip) {
            // Allow bounded inbound handshakes when an outbound session/dial
            // already holds the IP slot so simultaneous-dial tie-breaking can
            // run after HELLO reveals the peer's NodeId.
            false
        } else {
            return Err(format!("IP policy limited: {:?}", remote_addr));
        };
        let conn_id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.wrapping_add(1);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress = Arc::new(PendingProgress::default());
        self.cur_ingress += 1;
        self.pending_by_conn.insert(
            conn_id,
            PendingRecord {
                remote_id: None,
                remote_addr,
                originated: false,
                is_archive_dial: false,
                holds_ip_slot,
                accept_drop_seq,
                cancel_tx,
                progress: progress.clone(),
            },
        );
        Ok((conn_id, cancel_rx, progress))
    }

    pub fn finish_pending_failed(&mut self, conn_id: usize) -> Option<PendingRecord> {
        let rec = self.pending_by_conn.remove(&conn_id)?;
        if rec.originated {
            if let Some(id) = rec.remote_id {
                if self.pending_outbound_by_node.get(&id) == Some(&conn_id) {
                    self.pending_outbound_by_node.remove(&id);
                }
            }
        } else {
            self.cur_ingress = self.cur_ingress.saturating_sub(1);
        }
        if rec.holds_ip_slot {
            let _ = self.ip_limit.remove(&rec.remote_addr.ip());
        }
        Some(rec)
    }

    /// Take a pending record on `PendingReady` without releasing its `ip_limit`
    /// or `cur_ingress` slot (ownership transfers to `ActiveRecord` if
    /// admitted, or caller calls `release_rejected_pending`).
    pub fn take_pending(&mut self, conn_id: usize) -> Option<PendingRecord> {
        let rec = self.pending_by_conn.remove(&conn_id)?;
        if rec.originated {
            if let Some(id) = rec.remote_id {
                if self.pending_outbound_by_node.get(&id) == Some(&conn_id) {
                    self.pending_outbound_by_node.remove(&id);
                }
            }
        }
        Some(rec)
    }

    pub fn release_rejected_pending(&mut self, rec: &PendingRecord) {
        if !rec.originated {
            self.cur_ingress = self.cur_ingress.saturating_sub(1);
        }
        if rec.holds_ip_slot {
            let _ = self.ip_limit.remove(&rec.remote_addr.ip());
        }
    }

    pub fn decide_ingress_admission(&self, remote_id: &NodeId) -> IngressAdmission {
        if let Some(&old_peer_id) = self.active_node_to_peer.get(remote_id) {
            if let Some(old_rec) = self.active_by_peer.get(&old_peer_id) {
                if old_rec.handle.is_expired() {
                    return IngressAdmission::ReplaceActive {
                        old_peer_id,
                        old_handle: old_rec.handle.clone(),
                    };
                }
                match simultaneous_dial_outcome(
                    &self.own_node_id,
                    remote_id,
                    old_rec.originated,
                ) {
                    SimDialOutcome::KeepNew => {
                        return IngressAdmission::ReplaceActive {
                            old_peer_id,
                            old_handle: old_rec.handle.clone(),
                        };
                    }
                    SimDialOutcome::KeepExisting => {
                        return IngressAdmission::DropNew;
                    }
                }
            }
        }

        if let Some(&old_conn_id) = self.pending_outbound_by_node.get(remote_id) {
            if self.pending_by_conn.contains_key(&old_conn_id) {
                match simultaneous_dial_outcome(
                    &self.own_node_id,
                    remote_id,
                    true,
                ) {
                    SimDialOutcome::KeepNew => {
                        return IngressAdmission::ReplacePendingOutbound {
                            old_conn_id,
                        };
                    }
                    SimDialOutcome::KeepExisting => {
                        return IngressAdmission::DropNew;
                    }
                }
            }
        }

        IngressAdmission::Insert
    }

    pub fn has_live_active_node(&self, node_id: &NodeId) -> bool {
        self.active_node_to_peer
            .get(node_id)
            .and_then(|pid| self.active_by_peer.get(pid))
            .is_some_and(|r| !r.handle.is_expired())
    }

    pub fn insert_active(&mut self, handle: Arc<ActiveSessionHandle>) {
        let peer_id = handle.peer_id;
        let node_id = handle.node_id;
        let remote_addr = handle.remote_addr;
        let originated = handle.originated;
        let drop_seq = handle.drop_seq();

        self.active_node_to_peer.insert(node_id, peer_id);
        self.active_by_peer.insert(
            peer_id,
            ActiveRecord {
                node_id,
                remote_addr,
                originated,
                holds_ip_slot: true,
                holds_ingress_slot: !originated,
                handle,
                reputation_state: ReputationState::Pending,
                provisional_archive: None,
                unconfirmed_archive: None,
                drop_seq,
            },
        );
    }

    pub fn mark_reputation_applied(
        &mut self, peer_id: usize, op: Option<UpdateNodeOperation>,
    ) -> Option<UpdateNodeOperation> {
        let rec = self.active_by_peer.get_mut(&peer_id)?;
        let incoming = AppliedPenalty::from_op(op);
        match rec.reputation_state {
            ReputationState::Pending => {
                rec.reputation_state = ReputationState::Settled(incoming);
                op
            }
            ReputationState::Settled(prev) => {
                // Suppress duplicate/automatic Failure once settled, while
                // allowing escalation to stronger explicit penalties
                // (`Demotion` or `Remove`).
                if matches!(
                    op,
                    Some(
                        UpdateNodeOperation::Demotion
                            | UpdateNodeOperation::Remove
                    )
                ) && incoming > prev
                {
                    rec.reputation_state = ReputationState::Settled(incoming);
                    op
                } else {
                    None
                }
            }
        }
    }

    pub fn get_active_by_node(
        &self, node_id: &NodeId,
    ) -> Option<(usize, Arc<ActiveSessionHandle>)> {
        let &peer_id = self.active_node_to_peer.get(node_id)?;
        let rec = self.active_by_peer.get(&peer_id)?;
        Some((peer_id, rec.handle.clone()))
    }

    pub fn get_active_by_peer(
        &self, peer_id: usize,
    ) -> Option<Arc<ActiveSessionHandle>> {
        self.active_by_peer.get(&peer_id).map(|r| r.handle.clone())
    }

    /// Remove an active record on `SessionClosed`. Returns the removed record
    /// so caller can apply `op` if `rec.reputation_state == ReputationState::Pending`.
    pub fn on_session_closed(&mut self, peer_id: usize) -> Option<ActiveRecord> {
        let rec = self.active_by_peer.remove(&peer_id)?;
        if self.active_node_to_peer.get(&rec.node_id) == Some(&peer_id) {
            self.active_node_to_peer.remove(&rec.node_id);
        }
        if rec.holds_ingress_slot {
            self.cur_ingress = self.cur_ingress.saturating_sub(1);
        }
        if rec.holds_ip_slot {
            let _ = self.ip_limit.remove(&rec.remote_addr.ip());
        }
        self.tag_index.remove(peer_id);
        Some(rec)
    }

    pub fn detach_replaced_active(&mut self, old_peer_id: usize) {
        if let Some(rec) = self.active_by_peer.get_mut(&old_peer_id) {
            // Sim-dial replacement suppresses automatic Failure on close while
            // still permitting an explicit Remove/Demotion if needed.
            if rec.reputation_state == ReputationState::Pending {
                rec.reputation_state =
                    ReputationState::Settled(AppliedPenalty::None);
            }
            if self.active_node_to_peer.get(&rec.node_id) == Some(&old_peer_id) {
                self.active_node_to_peer.remove(&rec.node_id);
            }
            if rec.holds_ip_slot {
                let _ = self.ip_limit.remove(&rec.remote_addr.ip());
                rec.holds_ip_slot = false;
            }
            if rec.holds_ingress_slot {
                self.cur_ingress = self.cur_ingress.saturating_sub(1);
                rec.holds_ingress_slot = false;
            }
            self.tag_index.remove(old_peer_id);
        }
    }
}

#[derive(Default)]
struct SessionTagIndex {
    tag_key_to_value_to_sessions:
        HashMap<String, HashMap<String, HashSet<usize>>>,
    session_to_tags: HashMap<usize, HashMap<String, String>>,
}

impl SessionTagIndex {
    fn remove(&mut self, idx: usize) {
        let Some(tags) = self.session_to_tags.remove(&idx) else {
            return;
        };
        for (key, value) in tags {
            self.remove_with_tag(idx, &key, &value);
        }
    }

    fn remove_with_tag(&mut self, idx: usize, key: &String, value: &String) {
        if let Some(value_to_sessions) =
            self.tag_key_to_value_to_sessions.get_mut(key)
        {
            if let Some(sessions) = value_to_sessions.get_mut(value) {
                sessions.remove(&idx);
                if sessions.is_empty() {
                    value_to_sessions.remove(value);
                }
            }
            if value_to_sessions.is_empty() {
                self.tag_key_to_value_to_sessions.remove(key);
            }
        }
    }

    fn add(&mut self, idx: usize, key: String, value: String) {
        let removed_tag_value = self
            .session_to_tags
            .entry(idx)
            .or_default()
            .insert(key.clone(), value.clone());

        if let Some(old_val) = removed_tag_value {
            if old_val == value {
                return;
            }
            self.remove_with_tag(idx, &key, &old_val);
        }

        self.tag_key_to_value_to_sessions
            .entry(key)
            .or_default()
            .entry(value)
            .or_default()
            .insert(idx);
    }

    #[cfg(test)]
    fn count_with_tag(&self, key: &String, value: &String) -> usize {
        self.sessions_with_tag(key, value)
            .map(|s| s.len())
            .unwrap_or(0)
    }

    fn sessions_with_tag(
        &self, key: &String, value: &String,
    ) -> Option<&HashSet<usize>> {
        self.tag_key_to_value_to_sessions
            .get(key)
            .and_then(|m| m.get(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn inbound_enforces_max_handshakes_and_cancel_pending_outbound() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            1,
            &SessionIpLimitConfig::default(),
        );

        let (_conn_id, cancel_rx, _progress) =
            mgr.try_begin_outbound(remote, addr, false).unwrap();
        assert_eq!(mgr.pending_outbound_count(), 1);
        assert_eq!(mgr.pending_archive_outbound_count(), 0);
        assert!(mgr.try_begin_inbound(addr, 0).is_err());

        assert!(mgr.cancel_pending_outbound(&remote));
        assert_eq!(mgr.pending_outbound_count(), 0);
        assert_eq!(mgr.pending_count(), 0);
        assert!(*cancel_rx.borrow());
        assert!(mgr.try_begin_inbound(addr, 0).is_ok());
    }

    #[test]
    fn pending_archive_outbound_count_tracks_lifecycle() {
        let own = NodeId::from_low_u64_be(1);
        let a1 = NodeId::from_low_u64_be(2);
        let a2 = NodeId::from_low_u64_be(3);
        let a3 = NodeId::from_low_u64_be(4);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            8,
            &SessionIpLimitConfig::default(),
        );

        let (c1, _, _) = mgr.try_begin_outbound(a1, addr, true).unwrap();
        let (c2, _, _) = mgr.try_begin_outbound(a2, addr, true).unwrap();
        let (_c3, _, _) = mgr.try_begin_outbound(a3, addr, true).unwrap();
        assert_eq!(mgr.pending_archive_outbound_count(), 3);

        mgr.finish_pending_failed(c1);
        assert_eq!(mgr.pending_archive_outbound_count(), 2);

        assert!(mgr.cancel_pending_outbound(&a3));
        assert_eq!(mgr.pending_archive_outbound_count(), 1);

        let rec = mgr.take_pending(c2).unwrap();
        assert!(rec.originated && rec.is_archive_dial);
        assert_eq!(mgr.pending_archive_outbound_count(), 0);
    }

    #[test]
    fn expired_outbound_is_replaced_and_egress_tag_excludes_inbound() {
        use crate::SessionId;

        // own > remote so a LIVE outbound would win the tie-break with DropNew.
        let own = NodeId::from_low_u64_be(10);
        let remote = NodeId::from_low_u64_be(2);
        let inbound_node = NodeId::from_low_u64_be(3);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            4,
            &SessionIpLimitConfig::default(),
        );

        let (out_handle, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            remote,
            addr,
            true,
            vec![],
            0,
        );
        let (in_handle, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            inbound_node,
            addr,
            false,
            vec![],
            0,
        );

        mgr.insert_active(out_handle.clone());
        mgr.insert_active(in_handle);

        let key = "node_type".to_string();
        let val = "archive".to_string();
        mgr.add_tag_by_node(&remote, key.clone(), val.clone());
        mgr.add_tag_by_node(&inbound_node, key.clone(), val.clone());
        assert_eq!(mgr.count_with_tag(&key, &val), 2);
        assert_eq!(mgr.count_egress_with_tag(&key, &val), 1);

        // Live outbound wins tie-break (own > remote).
        assert!(matches!(
            mgr.decide_ingress_admission(&remote),
            IngressAdmission::DropNew
        ));

        // Once expired, healthy inbound replaces it immediately.
        out_handle.mark_expired();
        assert!(!mgr.has_live_active_node(&remote));
        assert_eq!(mgr.count_egress_with_tag(&key, &val), 0);
        assert!(matches!(
            mgr.decide_ingress_admission(&remote),
            IngressAdmission::ReplaceActive { old_peer_id: 1, .. }
        ));

        // Detaching clears tag index immediately.
        mgr.detach_replaced_active(1);
        assert_eq!(mgr.count_with_tag(&key, &val), 1);
    }

    #[test]
    fn add_tag_if_session_matches_rejects_stale_session() {
        let own = NodeId::from_low_u64_be(100);
        let remote = NodeId::from_low_u64_be(200);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            4,
            &SessionIpLimitConfig::default(),
        );

        let stale_sid = SessionId::default();
        let active_sid = SessionId::default();
        assert_ne!(stale_sid, active_sid);

        let (handle, ..) = ActiveSessionHandle::new(
            1,
            active_sid.clone(),
            remote,
            addr,
            false,
            vec![],
            0,
        );
        mgr.insert_active(handle);

        let key = "node_type".to_string();
        let val = "archive".to_string();
        assert!(!mgr.add_tag_if_session_matches(
            &remote,
            &stale_sid,
            key.clone(),
            val.clone()
        ));
        assert_eq!(mgr.count_with_tag(&key, &val), 0);

        assert!(mgr.add_tag_if_session_matches(
            &remote,
            &active_sid,
            key.clone(),
            val.clone()
        ));
        assert_eq!(mgr.count_with_tag(&key, &val), 1);
    }

    #[test]
    fn disconnect_none_suppresses_auto_close_but_allows_subsequent_remove() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            4,
            &SessionIpLimitConfig::default(),
        );
        let (handle, ..) = ActiveSessionHandle::new(
            7,
            SessionId::default(),
            remote,
            addr,
            true,
            vec![],
            0,
        );
        mgr.insert_active(handle);

        assert!(mgr.mark_reputation_applied(7, None).is_none());
        assert_eq!(
            mgr.active_by_peer.get(&7).unwrap().reputation_state,
            ReputationState::Settled(AppliedPenalty::None)
        );
        // Auto-close Failure must be suppressed.
        assert!(mgr
            .mark_reputation_applied(7, Some(UpdateNodeOperation::Failure))
            .is_none());
        // Explicit Remove must still be applied.
        assert!(matches!(
            mgr.mark_reputation_applied(7, Some(UpdateNodeOperation::Remove)),
            Some(UpdateNodeOperation::Remove)
        ));
        assert_eq!(
            mgr.active_by_peer.get(&7).unwrap().reputation_state,
            ReputationState::Settled(AppliedPenalty::Remove)
        );
        // Subsequent Demotion is ignored once Remove is applied.
        assert!(mgr
            .mark_reputation_applied(7, Some(UpdateNodeOperation::Demotion))
            .is_none());

        // Escalation from Failure -> Demotion -> Remove is honored.
        let r2 = NodeId::from_low_u64_be(3);
        let (h2, ..) = ActiveSessionHandle::new(
            8,
            SessionId::default(),
            r2,
            addr,
            true,
            vec![],
            0,
        );
        mgr.insert_active(h2);
        assert!(matches!(
            mgr.mark_reputation_applied(8, Some(UpdateNodeOperation::Failure)),
            Some(UpdateNodeOperation::Failure)
        ));
        assert!(matches!(
            mgr.mark_reputation_applied(8, Some(UpdateNodeOperation::Demotion)),
            Some(UpdateNodeOperation::Demotion)
        ));
        assert!(matches!(
            mgr.mark_reputation_applied(8, Some(UpdateNodeOperation::Remove)),
            Some(UpdateNodeOperation::Remove)
        ));
        assert!(mgr
            .mark_reputation_applied(8, Some(UpdateNodeOperation::Demotion))
            .is_none());
    }

    #[test]
    fn detailed_sessions_stays_continuous_across_pending_to_active_transition() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            4,
            &SessionIpLimitConfig::default(),
        );
        let (conn_id, _, _) = mgr.try_begin_outbound(remote, addr, false).unwrap();
        assert_eq!(mgr.detailed_sessions(Some(remote)).len(), 1);
        assert!(mgr.detailed_sessions(Some(remote))[0]
            .status
            .starts_with("handshaking ("));

        let rec = mgr.take_pending(conn_id).unwrap();
        let (handle, ..) = ActiveSessionHandle::new(
            42,
            SessionId::default(),
            remote,
            rec.remote_addr,
            rec.originated,
            vec![],
            0,
        );
        mgr.insert_active(handle);
        let active = mgr.detailed_sessions(Some(remote));
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].node_id, Some(remote));
    }

    #[test]
    fn pending_session_details_filters_by_node_id() {
        let own = NodeId::from_low_u64_be(1);
        let r1 = NodeId::from_low_u64_be(2);
        let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32324);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            4,
            &SessionIpLimitConfig::default(),
        );
        mgr.try_begin_outbound(r1, addr1, false).unwrap();
        mgr.try_begin_inbound(addr2, 0).unwrap();

        let all = mgr.pending_session_details(None);
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|d| d.status.starts_with("handshaking (")));

        let filtered = mgr.pending_session_details(Some(r1));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].node_id, Some(r1));
        assert!(filtered[0].originated);
    }

    #[test]
    fn sim_dial_provisional_inbound_works_with_strict_ip_limit() {
        let ip_cfg = SessionIpLimitConfig::try_from("1,8,4,2".to_string())
            .unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let addr_out = SocketAddr::new(ip, 32323);
        let addr_in = SocketAddr::new(ip, 44444);

        // 1. Simultaneous dial where inbound wins (own < remote).
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let mut mgr = RuntimeSessionManager::new(own, 4, 8, &ip_cfg);
        let (out_conn, out_cancel, _) =
            mgr.try_begin_outbound(remote, addr_out, false).unwrap();
        assert!(!mgr.is_ip_allowed(&ip));

        let (in_conn, _, _) = mgr.try_begin_inbound(addr_in, 0).unwrap();
        // Second provisional inbound for the same single pending outbound is rejected.
        assert!(mgr.try_begin_inbound(SocketAddr::new(ip, 44445), 0).is_err());

        let mut in_rec = mgr.take_pending(in_conn).unwrap();
        assert!(!in_rec.holds_ip_slot);
        assert!(matches!(
            mgr.decide_ingress_admission(&remote),
            IngressAdmission::ReplacePendingOutbound { old_conn_id } if old_conn_id == out_conn
        ));
        assert!(mgr.can_claim_ip_slot_with_release(
            in_rec.remote_addr.ip(),
            mgr.pending_outbound_ip(out_conn)
        ));
        assert!(mgr.cancel_pending_outbound(&remote));
        assert!(*out_cancel.borrow());
        assert!(mgr.try_claim_ip_slot(&mut in_rec));
        assert!(in_rec.holds_ip_slot);
        // IP slot remains held (1/1).
        assert!(!mgr.is_ip_allowed(&ip));

        let (in_handle, ..) = ActiveSessionHandle::new(
            in_conn,
            SessionId::default(),
            remote,
            in_rec.remote_addr,
            false,
            vec![],
            0,
        );
        mgr.insert_active(in_handle);
        mgr.on_session_closed(in_conn);
        assert!(mgr.is_ip_allowed(&ip));

        // 2. Simultaneous dial where outbound wins (own > remote).
        let own = NodeId::from_low_u64_be(10);
        let remote = NodeId::from_low_u64_be(2);
        let mut mgr = RuntimeSessionManager::new(own, 4, 8, &ip_cfg);
        let (_out_conn, _, _) =
            mgr.try_begin_outbound(remote, addr_out, false).unwrap();
        let (in_conn, _, _) = mgr.try_begin_inbound(addr_in, 0).unwrap();
        let in_rec = mgr.take_pending(in_conn).unwrap();
        assert!(!in_rec.holds_ip_slot);
        assert!(matches!(
            mgr.decide_ingress_admission(&remote),
            IngressAdmission::DropNew
        ));
        mgr.release_rejected_pending(&in_rec);
        // Outbound's IP slot must remain intact.
        assert!(!mgr.is_ip_allowed(&ip));
        assert!(mgr.cancel_pending_outbound(&remote));
        assert!(mgr.is_ip_allowed(&ip));

        // 3. Different NodeId from same IP fails to claim IP slot after HELLO.
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let other = NodeId::from_low_u64_be(3);
        let mut mgr = RuntimeSessionManager::new(own, 4, 8, &ip_cfg);
        let (_out_conn, _, _) =
            mgr.try_begin_outbound(remote, addr_out, false).unwrap();
        let (in_conn, _, _) = mgr.try_begin_inbound(addr_in, 0).unwrap();
        let mut in_rec = mgr.take_pending(in_conn).unwrap();
        assert!(matches!(
            mgr.decide_ingress_admission(&other),
            IngressAdmission::Insert
        ));
        assert!(!mgr.try_claim_ip_slot(&mut in_rec));
        mgr.release_rejected_pending(&in_rec);
        assert!(!mgr.is_ip_allowed(&ip));
        assert!(mgr.cancel_pending_outbound(&remote));
        assert!(mgr.is_ip_allowed(&ip));

        // 4. Simultaneous dial replacing an active outbound keeps IP count at 1.
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let mut mgr = RuntimeSessionManager::new(own, 4, 8, &ip_cfg);
        let (out_conn, _, _) =
            mgr.try_begin_outbound(remote, addr_out, false).unwrap();
        let _out_rec = mgr.take_pending(out_conn).unwrap();
        let (out_handle, ..) = ActiveSessionHandle::new(
            out_conn,
            SessionId::default(),
            remote,
            addr_out,
            true,
            vec![],
            0,
        );
        mgr.insert_active(out_handle);
        assert!(!mgr.is_ip_allowed(&ip));

        let (in_conn, _, _) = mgr.try_begin_inbound(addr_in, 0).unwrap();
        let mut in_rec = mgr.take_pending(in_conn).unwrap();
        assert!(!in_rec.holds_ip_slot);
        assert!(matches!(
            mgr.decide_ingress_admission(&remote),
            IngressAdmission::ReplaceActive { old_peer_id, .. } if old_peer_id == out_conn
        ));
        assert!(mgr.can_claim_ip_slot_with_release(
            in_rec.remote_addr.ip(),
            mgr.active_peer_ip(out_conn)
        ));
        mgr.detach_replaced_active(out_conn);
        assert!(mgr.try_claim_ip_slot(&mut in_rec));
        let (in_handle, ..) = ActiveSessionHandle::new(
            in_conn,
            SessionId::default(),
            remote,
            in_rec.remote_addr,
            false,
            vec![],
            0,
        );
        mgr.insert_active(in_handle);
        // Closing old replaced session must NOT free the new session's IP slot.
        mgr.on_session_closed(out_conn);
        assert!(!mgr.is_ip_allowed(&ip));
        mgr.on_session_closed(in_conn);
        assert!(mgr.is_ip_allowed(&ip));
    }

    #[test]
    fn inbound_pending_progress_remote_id_visible_in_detailed_sessions() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(42);
        let ip_cfg = SessionIpLimitConfig::default();
        let mut mgr = RuntimeSessionManager::new(own, 4, 8, &ip_cfg);
        let addr: SocketAddr = "10.0.8.1:32323".parse().unwrap();

        let (conn_id, _cancel_rx, progress) =
            mgr.try_begin_inbound(addr, 0).unwrap();
        assert!(mgr.detailed_sessions(Some(remote)).is_empty());
        assert_eq!(mgr.detailed_sessions(None)[0].node_id, None);

        // Once ECIES auth finishes, publish the authenticated NodeId via
        // PendingProgress before HELLO completes.
        progress.set_remote_id(remote);
        let filtered = mgr.detailed_sessions(Some(remote));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].connection.token, conn_id);
        assert_eq!(filtered[0].node_id, Some(remote));

        let all = mgr.detailed_sessions(None);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].node_id, Some(remote));
    }

    #[test]
    fn inbound_replacement_releases_cur_ingress_without_double_decrement() {
        let own = NodeId::from_low_u64_be(1);
        let peer_ab = NodeId::from_low_u64_be(42);
        let peer_c = NodeId::from_low_u64_be(43);
        let ip_cfg = SessionIpLimitConfig::default();
        let mut mgr = RuntimeSessionManager::new(own, 2, 8, &ip_cfg);

        let addr_a: SocketAddr = "10.0.9.1:32323".parse().unwrap();
        let addr_b: SocketAddr = "10.0.9.2:32323".parse().unwrap();
        let addr_c: SocketAddr = "10.0.9.3:32323".parse().unwrap();
        let addr_d: SocketAddr = "10.0.9.4:32323".parse().unwrap();
        let addr_e: SocketAddr = "10.0.9.5:32323".parse().unwrap();

        let (conn_a, ..) = mgr.try_begin_inbound(addr_a, 0).unwrap();
        mgr.take_pending(conn_a).unwrap();
        let (handle_a, ..) = ActiveSessionHandle::new(
            conn_a,
            SessionId::default(),
            peer_ab,
            addr_a,
            false,
            vec![],
            0,
        );
        mgr.insert_active(handle_a);

        // Second inbound for the same node replaces active A.
        let (conn_b, ..) = mgr.try_begin_inbound(addr_b, 0).unwrap();
        mgr.take_pending(conn_b).unwrap();
        mgr.detach_replaced_active(conn_a);
        let (handle_b, ..) = ActiveSessionHandle::new(
            conn_b,
            SessionId::default(),
            peer_ab,
            addr_b,
            false,
            vec![],
            0,
        );
        mgr.insert_active(handle_b);

        // Replacing A must have released its ingress slot so C is admitted.
        let (conn_c, ..) = mgr
            .try_begin_inbound(addr_c, 0)
            .expect("replacement must release old inbound ingress slot");

        // Closing detached A must not double-decrement cur_ingress.
        mgr.on_session_closed(conn_a);
        assert!(
            mgr.try_begin_inbound(addr_d, 0).is_err(),
            "closing detached inbound must not double-decrement cur_ingress"
        );

        mgr.take_pending(conn_c).unwrap();
        let (handle_c, ..) = ActiveSessionHandle::new(
            conn_c,
            SessionId::default(),
            peer_c,
            addr_c,
            false,
            vec![],
            0,
        );
        mgr.insert_active(handle_c);

        // Closing B and C frees both slots for two fresh inbounds.
        mgr.on_session_closed(conn_b);
        mgr.on_session_closed(conn_c);
        assert!(mgr.try_begin_inbound(addr_d, 0).is_ok());
        assert!(mgr.try_begin_inbound(addr_e, 0).is_ok());
        assert!(mgr.try_begin_inbound("10.0.9.6:32323".parse().unwrap(), 0).is_err());
    }

    #[test]
    fn expired_outbound_holding_ip_slot_allows_provisional_inbound() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let ip_cfg = SessionIpLimitConfig::try_from("1,1,1,1".to_string())
            .unwrap();
        let mut mgr = RuntimeSessionManager::new(own, 4, 4, &ip_cfg);
        let addr: SocketAddr = "10.0.10.1:32323".parse().unwrap();

        let (conn_out, ..) = mgr.try_begin_outbound(remote, addr, false).unwrap();
        mgr.take_pending(conn_out).unwrap();
        let (handle_out, ..) = ActiveSessionHandle::new(
            conn_out,
            SessionId::default(),
            remote,
            addr,
            true,
            vec![],
            0,
        );
        mgr.insert_active(handle_out.clone());

        // Mark outbound expired while it still holds its IP slot during teardown.
        handle_out.mark_expired();
        let (conn_in, ..) = mgr
            .try_begin_inbound(addr, 0)
            .expect("expired outbound holding IP slot must allow provisional inbound");
        let rec_in = mgr.pending_by_conn.get(&conn_in).unwrap();
        assert!(!rec_in.holds_ip_slot);
    }
}
