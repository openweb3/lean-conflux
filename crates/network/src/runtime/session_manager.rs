// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    ip::{new_session_ip_limit, SessionIpLimit, SessionIpLimitConfig},
    node_table::NodeId,
    runtime::session_router::ActiveSessionHandle,
    SessionId, UpdateNodeOperation,
};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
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

pub struct PendingRecord {
    pub remote_id: Option<NodeId>,
    pub remote_addr: SocketAddr,
    pub originated: bool,
    pub is_archive_dial: bool,
    pub ip_slot_reserved: bool,
    pub cancel_tx: watch::Sender<bool>,
}

pub struct ActiveRecord {
    pub node_id: NodeId,
    pub remote_addr: SocketAddr,
    pub originated: bool,
    pub handle: Arc<ActiveSessionHandle>,
    pub suppress_close_op: bool,
    pub explicit_op_applied: bool,
    pub accounting_released: bool,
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
    next_peer_id: usize,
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
            next_peer_id: 0,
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

    pub fn pending_outbound_count(&self) -> usize {
        self.pending_outbound_by_node.len()
    }

    pub fn pending_archive_outbound_count(&self) -> usize {
        self.pending_by_conn
            .values()
            .filter(|r| r.originated && r.is_archive_dial)
            .count()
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
            let _ = self.ip_limit.remove(&rec.remote_addr.ip());
            let _ = rec.cancel_tx.send(true);
            return true;
        }
        false
    }

    pub fn egress_count(&self) -> usize {
        self.active_node_to_peer
            .values()
            .filter_map(|pid| self.active_by_peer.get(pid))
            .filter(|r| r.originated && !r.handle.is_expired())
            .count()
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

    pub fn alloc_peer_id(&mut self) -> usize {
        let id = self.next_peer_id;
        self.next_peer_id = self.next_peer_id.wrapping_add(1);
        id
    }

    pub fn try_begin_outbound(
        &mut self, remote_id: NodeId, remote_addr: SocketAddr,
        is_archive_dial: bool,
    ) -> Result<(usize, watch::Receiver<bool>), String> {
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
        assert!(self.ip_limit.add(ip));
        self.pending_outbound_by_node.insert(remote_id, conn_id);
        self.pending_by_conn.insert(
            conn_id,
            PendingRecord {
                remote_id: Some(remote_id),
                remote_addr,
                originated: true,
                is_archive_dial,
                ip_slot_reserved: true,
                cancel_tx,
            },
        );
        Ok((conn_id, cancel_rx))
    }

    fn has_outbound_to_ip(&self, ip: &IpAddr) -> bool {
        self.pending_by_conn
            .values()
            .any(|r| r.originated && r.remote_addr.ip() == *ip)
            || self.active_by_peer.values().any(|r| {
                r.originated
                    && !r.handle.is_expired()
                    && r.remote_addr.ip() == *ip
            })
    }

    fn has_provisional_inbound_for_ip(&self, ip: &IpAddr) -> bool {
        self.pending_by_conn.values().any(|r| {
            !r.originated && !r.ip_slot_reserved && r.remote_addr.ip() == *ip
        })
    }

    pub fn try_claim_ip_slot(&mut self, ip: &IpAddr) -> bool {
        self.ip_limit.add(*ip)
    }

    pub fn pending_addr(&self, conn_id: usize) -> Option<SocketAddr> {
        self.pending_by_conn.get(&conn_id).map(|r| r.remote_addr)
    }

    pub fn try_begin_inbound(
        &mut self, remote_addr: SocketAddr,
    ) -> Result<(usize, watch::Receiver<bool>), String> {
        if self.cur_ingress >= self.max_ingress {
            return Err("maximum ingress sessions reached".to_string());
        }
        if self.pending_by_conn.len() >= self.max_handshakes {
            return Err("maximum pending handshakes reached".to_string());
        }
        let ip = remote_addr.ip();
        let ip_slot_reserved = if self.ip_limit.is_allowed(&ip) {
            assert!(self.ip_limit.add(ip));
            true
        } else if self.has_outbound_to_ip(&ip)
            && !self.has_provisional_inbound_for_ip(&ip)
        {
            // Allow one provisional inbound handshake to resolve simultaneous
            // dial under tight per-IP quotas (e.g. default `1,8,4,2`).
            false
        } else {
            return Err(format!("IP policy limited: {:?}", remote_addr));
        };
        let conn_id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.wrapping_add(1);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.cur_ingress += 1;
        self.pending_by_conn.insert(
            conn_id,
            PendingRecord {
                remote_id: None,
                remote_addr,
                originated: false,
                is_archive_dial: false,
                ip_slot_reserved,
                cancel_tx,
            },
        );
        Ok((conn_id, cancel_rx))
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
        if rec.ip_slot_reserved {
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
        if rec.ip_slot_reserved {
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

        self.active_node_to_peer.insert(node_id, peer_id);
        self.active_by_peer.insert(
            peer_id,
            ActiveRecord {
                node_id,
                remote_addr,
                originated,
                handle,
                suppress_close_op: false,
                explicit_op_applied: false,
                accounting_released: false,
            },
        );
    }

    pub fn mark_reputation_applied(
        &mut self, peer_id: usize, op: Option<UpdateNodeOperation>,
    ) -> Option<UpdateNodeOperation> {
        let rec = self.active_by_peer.get_mut(&peer_id)?;
        rec.suppress_close_op = true;
        let op = op?;
        if rec.explicit_op_applied {
            return None;
        }
        rec.explicit_op_applied = true;
        Some(op)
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
    /// so caller can apply `op` if `!rec.reputation_applied`.
    pub fn on_session_closed(&mut self, peer_id: usize) -> Option<ActiveRecord> {
        let rec = self.active_by_peer.remove(&peer_id)?;
        if self.active_node_to_peer.get(&rec.node_id) == Some(&peer_id) {
            self.active_node_to_peer.remove(&rec.node_id);
        }
        if !rec.accounting_released {
            if !rec.originated {
                self.cur_ingress = self.cur_ingress.saturating_sub(1);
            }
            let _ = self.ip_limit.remove(&rec.remote_addr.ip());
        }
        self.tag_index.remove(peer_id);
        Some(rec)
    }

    pub fn detach_replaced_active(&mut self, old_peer_id: usize) {
        if let Some(rec) = self.active_by_peer.get_mut(&old_peer_id) {
            // Sim-dial replacement must never apply automatic close failure.
            rec.suppress_close_op = true;
            if self.active_node_to_peer.get(&rec.node_id) == Some(&old_peer_id) {
                self.active_node_to_peer.remove(&rec.node_id);
            }
            if !rec.accounting_released {
                rec.accounting_released = true;
                if !rec.originated {
                    self.cur_ingress = self.cur_ingress.saturating_sub(1);
                }
                let _ = self.ip_limit.remove(&rec.remote_addr.ip());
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

        let (_conn_id, cancel_rx) =
            mgr.try_begin_outbound(remote, addr, false).unwrap();
        assert_eq!(mgr.pending_outbound_count(), 1);
        assert_eq!(mgr.pending_archive_outbound_count(), 0);
        assert!(mgr.try_begin_inbound(addr).is_err());

        assert!(mgr.cancel_pending_outbound(&remote));
        assert_eq!(mgr.pending_outbound_count(), 0);
        assert_eq!(mgr.pending_count(), 0);
        assert!(*cancel_rx.borrow());
        assert!(mgr.try_begin_inbound(addr).is_ok());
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

        let (c1, _) = mgr.try_begin_outbound(a1, addr, true).unwrap();
        let (c2, _) = mgr.try_begin_outbound(a2, addr, true).unwrap();
        let (_c3, _) = mgr.try_begin_outbound(a3, addr, true).unwrap();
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
    fn detach_replaced_active_releases_accounting_once() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let ip_cfg = SessionIpLimitConfig::try_from("1,4,4,4".to_string()).unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 32323);
        let mut mgr = RuntimeSessionManager::new(own, 1, 4, &ip_cfg);

        let (conn_id, ..) = mgr.try_begin_inbound(addr).unwrap();
        let _rec = mgr.take_pending(conn_id).unwrap();
        assert!(!mgr.is_ip_allowed(&addr.ip()));
        assert_eq!(mgr.cur_ingress, 1);

        let (h1, ..) = ActiveSessionHandle::new(1, SessionId::default(), remote, addr, false, vec![], 0);
        mgr.insert_active(h1);
        mgr.detach_replaced_active(1);
        assert!(mgr.is_ip_allowed(&addr.ip()));
        assert_eq!(mgr.cur_ingress, 0);

        let (conn2, ..) = mgr.try_begin_inbound(addr).unwrap();
        let _rec2 = mgr.take_pending(conn2).unwrap();
        assert!(!mgr.is_ip_allowed(&addr.ip()));
        assert_eq!(mgr.cur_ingress, 1);

        // Closing the detached session must not release the replacement's slot.
        let closed = mgr.on_session_closed(1).unwrap();
        assert!(closed.accounting_released);
        assert!(!mgr.is_ip_allowed(&addr.ip()));
        assert_eq!(mgr.cur_ingress, 1);
    }

    #[test]
    fn disconnect_with_none_does_not_block_later_explicit_penalty() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut mgr = RuntimeSessionManager::new(
            own,
            4,
            4,
            &SessionIpLimitConfig::default(),
        );
        let (h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            remote,
            addr,
            false,
            vec![],
            0,
        );
        mgr.insert_active(h);
        assert!(mgr.mark_reputation_applied(1, None).is_none());
        assert!(matches!(
            mgr.mark_reputation_applied(1, Some(UpdateNodeOperation::Remove)),
            Some(UpdateNodeOperation::Remove)
        ));
        assert!(mgr
            .mark_reputation_applied(1, Some(UpdateNodeOperation::Demotion))
            .is_none());
        let closed = mgr.on_session_closed(1).unwrap();
        assert!(closed.suppress_close_op);
        assert!(closed.explicit_op_applied);
    }

    #[test]
    fn provisional_inbound_allows_simultaneous_dial_under_1_ip_limit() {
        let own = NodeId::from_low_u64_be(1);
        let remote = NodeId::from_low_u64_be(2);
        let ip_cfg = SessionIpLimitConfig::try_from("1,8,4,2".to_string()).unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 32323);
        let mut mgr = RuntimeSessionManager::new(own, 4, 4, &ip_cfg);

        // Outbound dial takes the single IP quota slot.
        let (out_conn, _out_rx) = mgr.try_begin_outbound(remote, addr, false).unwrap();
        assert!(!mgr.is_ip_allowed(&addr.ip()));

        // One provisional inbound is allowed; a second is rejected.
        let (in_conn, _in_rx) = mgr.try_begin_inbound(addr).unwrap();
        assert!(mgr.try_begin_inbound(addr).is_err());

        // If provisional inbound fails, the outbound IP slot stays intact.
        let failed = mgr.finish_pending_failed(in_conn).unwrap();
        assert!(!failed.ip_slot_reserved);
        assert!(!mgr.is_ip_allowed(&addr.ip()));

        // Re-try provisional inbound, then simulate inbound winning tie-break.
        let (in_conn2, _in_rx2) = mgr.try_begin_inbound(addr).unwrap();
        let _in_rec = mgr.take_pending(in_conn2).unwrap();
        assert!(matches!(
            mgr.decide_ingress_admission(&remote),
            IngressAdmission::ReplacePendingOutbound { old_conn_id } if old_conn_id == out_conn
        ));
        assert!(mgr.cancel_pending_outbound(&remote));
        assert!(mgr.try_claim_ip_slot(&addr.ip()));
        assert!(!mgr.is_ip_allowed(&addr.ip()));
    }
}
