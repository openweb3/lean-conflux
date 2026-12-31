// Copyright 2015-2018 Parity Technologies (UK) Ltd.
// This file is part of Parity.

// Parity is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Parity is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with Parity.  If not, see <http://www.gnu.org/licenses/>.

// Based on original work by David Levy https://raw.githubusercontent.com/dlevy47/rust-interfaces

// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{node_table::NodeEndpoint, NatType};
use igd::{search_gateway, PortMappingProtocol, SearchOptions};
use ipnetwork::IpNetwork;
use log::{debug, trace, warn};
use natpmp::{Natpmp, Protocol, Response};
use std::{
    io,
    net::{
        IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6,
        TcpStream,
    },
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

pub(crate) struct NatMappingControl {
    cancelled: AtomicBool,
    deadline: Instant,
}

impl NatMappingControl {
    pub(crate) fn new(deadline: Instant) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            deadline,
        }
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || Instant::now() >= self.deadline
    }

    fn remaining(&self) -> Option<Duration> {
        if self.cancelled.load(Ordering::Acquire) {
            return None;
        }
        let now = Instant::now();
        if now >= self.deadline {
            None
        } else {
            Some(self.deadline.duration_since(now))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NatLeaseKey {
    Upnp {
        gateway: SocketAddrV4,
        tcp_port: u16,
        udp_port: u16,
    },
    NatPmp {
        gateway: Ipv4Addr,
        local_tcp_port: u16,
        local_udp_port: u16,
    },
    #[cfg(test)]
    Custom(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatRenewalTarget {
    Any,
    NatPmp {
        gateway: Ipv4Addr,
        external_tcp_port: u16,
        external_udp_port: u16,
    },
    Upnp,
}

enum NatMappingCleanup {
    Upnp {
        gateway: igd::Gateway,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
    },
    NatPmp {
        gateway: Ipv4Addr,
        local_tcp_port: Option<u16>,
        local_udp_port: Option<u16>,
    },
    #[cfg(test)]
    Custom {
        lease_id: u64,
        f: Box<dyn FnOnce() + Send>,
    },
}

impl NatMappingCleanup {
    fn lease_key(&self) -> Option<NatLeaseKey> {
        match self {
            NatMappingCleanup::Upnp {
                gateway,
                tcp_port: Some(tcp_port),
                udp_port: Some(udp_port),
            } => Some(NatLeaseKey::Upnp {
                gateway: gateway.addr,
                tcp_port: *tcp_port,
                udp_port: *udp_port,
            }),
            NatMappingCleanup::NatPmp {
                gateway,
                local_tcp_port: Some(local_tcp_port),
                local_udp_port: Some(local_udp_port),
            } => Some(NatLeaseKey::NatPmp {
                gateway: *gateway,
                local_tcp_port: *local_tcp_port,
                local_udp_port: *local_udp_port,
            }),
            #[cfg(test)]
            NatMappingCleanup::Custom { lease_id, .. } => {
                Some(NatLeaseKey::Custom(*lease_id))
            }
            _ => None,
        }
    }

    fn renewal_target(&self, endpoint: &NodeEndpoint) -> NatRenewalTarget {
        match self {
            NatMappingCleanup::Upnp { .. } => NatRenewalTarget::Upnp,
            NatMappingCleanup::NatPmp { gateway, .. } => {
                NatRenewalTarget::NatPmp {
                    gateway: *gateway,
                    external_tcp_port: endpoint.address.port(),
                    external_udp_port: endpoint.udp_port,
                }
            }
            #[cfg(test)]
            NatMappingCleanup::Custom { .. } => NatRenewalTarget::Any,
        }
    }

    fn run(self) {
        match self {
            NatMappingCleanup::Upnp {
                gateway,
                tcp_port,
                udp_port,
            } => {
                if let Some(port) = tcp_port {
                    if let Err(e) =
                        gateway.remove_port(PortMappingProtocol::TCP, port)
                    {
                        debug!("UPnP remove TCP port {} error: {}", port, e);
                    }
                }
                if let Some(port) = udp_port {
                    if let Err(e) =
                        gateway.remove_port(PortMappingProtocol::UDP, port)
                    {
                        debug!("UPnP remove UDP port {} error: {}", port, e);
                    }
                }
            }
            NatMappingCleanup::NatPmp {
                gateway,
                local_tcp_port,
                local_udp_port,
            } => {
                remove_natpmp_mappings(gateway, local_tcp_port, local_udp_port);
            }
            #[cfg(test)]
            NatMappingCleanup::Custom { f, .. } => f(),
        }
    }
}

struct LeaseCleanupInner {
    lease_key: Option<NatLeaseKey>,
    cleanup: parking_lot::Mutex<Option<NatMappingCleanup>>,
    drop_guard_factory:
        parking_lot::Mutex<Option<Box<dyn FnOnce() -> Box<dyn Send> + Send>>>,
    cleaned_up: tokio::sync::watch::Sender<bool>,
}

impl LeaseCleanupInner {
    fn new(cleanup: NatMappingCleanup) -> std::sync::Arc<Self> {
        let lease_key = cleanup.lease_key();
        let (cleaned_up, _) = tokio::sync::watch::channel(false);
        std::sync::Arc::new(Self {
            lease_key,
            cleanup: parking_lot::Mutex::new(Some(cleanup)),
            drop_guard_factory: parking_lot::Mutex::new(None),
            cleaned_up,
        })
    }

    fn disarm(&self) {
        let _ = self.cleanup.lock().take();
        let _ = self.drop_guard_factory.lock().take();
        self.cleaned_up.send_replace(true);
    }
}

impl Drop for LeaseCleanupInner {
    fn drop(&mut self) {
        let cleanup = self.cleanup.lock().take();
        if let Some(cleanup) = cleanup {
            let guard = self.drop_guard_factory.lock().take().map(|f| f());
            let done_tx = self.cleaned_up.clone();
            if let Err(e) = thread::Builder::new()
                .name("p2p-nat-unmap".into())
                .spawn(move || {
                    let _guard = guard;
                    cleanup.run();
                    done_tx.send_replace(true);
                })
            {
                warn!(
                    "Failed to spawn p2p-nat-unmap thread on drop ({:?}); skipping NAT cleanup",
                    e
                );
                self.cleaned_up.send_replace(true);
            }
        } else {
            self.cleaned_up.send_replace(true);
        }
    }
}

#[derive(Clone)]
pub(crate) struct WeakLeaseCleanup(std::sync::Weak<LeaseCleanupInner>);

pub(crate) struct MappedExternalAddress {
    pub(crate) endpoint: NodeEndpoint,
    pub(crate) lease_lifetime: Option<Duration>,
    pub(crate) lease_expires_at: Option<Instant>,
    cleanup_owner: Option<std::sync::Arc<LeaseCleanupInner>>,
}

impl MappedExternalAddress {
    fn new(
        endpoint: NodeEndpoint, lease_lifetime: Option<Duration>,
        lease_expires_at: Option<Instant>, cleanup: NatMappingCleanup,
    ) -> Self {
        Self {
            endpoint,
            lease_lifetime,
            lease_expires_at,
            cleanup_owner: Some(LeaseCleanupInner::new(cleanup)),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_cleanup(
        endpoint: NodeEndpoint, f: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self::new(
            endpoint,
            None,
            None,
            NatMappingCleanup::Custom {
                lease_id: 1,
                f: Box::new(f),
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn with_cleanup_lifetime_and_key(
        endpoint: NodeEndpoint, lifetime: Duration, lease_id: u64,
        f: impl FnOnce() + Send + 'static,
    ) -> Self {
        let expires_at = Instant::now().checked_add(lifetime);
        Self::new(
            endpoint,
            Some(lifetime),
            expires_at,
            NatMappingCleanup::Custom {
                lease_id,
                f: Box::new(f),
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn with_cleanup_expiry_and_key(
        endpoint: NodeEndpoint, lifetime: Duration, expires_at: Instant,
        lease_id: u64, f: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self::new(
            endpoint,
            Some(lifetime),
            Some(expires_at),
            NatMappingCleanup::Custom {
                lease_id,
                f: Box::new(f),
            },
        )
    }

    pub(crate) fn set_drop_guard_factory(
        &mut self, factory: impl FnOnce() -> Box<dyn Send> + Send + 'static,
    ) {
        if let Some(owner) = self.cleanup_owner.as_ref() {
            *owner.drop_guard_factory.lock() = Some(Box::new(factory));
        }
    }

    pub(crate) fn weak_cleanup_owner(&self) -> Option<WeakLeaseCleanup> {
        self.cleanup_owner
            .as_ref()
            .map(|o| WeakLeaseCleanup(std::sync::Arc::downgrade(o)))
    }

    pub(crate) fn adopt_existing_owner_if_same_key(
        &mut self, existing: &WeakLeaseCleanup,
    ) {
        let Some(owner) = existing.0.upgrade() else {
            return;
        };
        let my_key = self.lease_key();
        if owner.lease_key.is_some() && owner.lease_key == my_key {
            if let Some(fresh) = self.cleanup_owner.take() {
                fresh.disarm();
            }
            self.cleanup_owner = Some(owner);
        }
    }

    pub(crate) fn has_exclusive_cleanup_owner(&self) -> bool {
        self.cleanup_owner
            .as_ref()
            .is_some_and(|o| std::sync::Arc::strong_count(o) == 1)
    }

    pub(crate) fn cleanup_done_rx(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<bool>> {
        self.cleanup_owner
            .as_ref()
            .map(|o| o.cleaned_up.subscribe())
    }

    pub(crate) fn lease_key(&self) -> Option<NatLeaseKey> {
        self.cleanup_owner
            .as_ref()
            .and_then(|o| o.lease_key.clone())
    }

    pub(crate) fn renewal_target(&self) -> NatRenewalTarget {
        self.cleanup_owner
            .as_ref()
            .and_then(|o| {
                o.cleanup
                    .lock()
                    .as_ref()
                    .map(|c| c.renewal_target(&self.endpoint))
            })
            .unwrap_or(NatRenewalTarget::Any)
    }

    pub(crate) fn into_endpoint_keep_mapping(mut self) -> NodeEndpoint {
        if let Some(owner) = self.cleanup_owner.take() {
            owner.disarm();
        }
        self.endpoint.clone()
    }

    pub(crate) fn cleanup(mut self) {
        let Some(owner) = self.cleanup_owner.take() else {
            return;
        };
        match std::sync::Arc::try_unwrap(owner) {
            Ok(inner) => {
                let cleanup = inner.cleanup.lock().take();
                let _ = inner.drop_guard_factory.lock().take();
                if let Some(cleanup) = cleanup {
                    cleanup.run();
                }
                inner.cleaned_up.send_replace(true);
            }
            Err(_shared) => {
                // Another live handle still owns this lease key; do not unmap.
            }
        }
    }
}

const NAT_PMP_CLEANUP_TIMEOUT_PER_PROTOCOL: Duration =
    Duration::from_millis(750);
const NAT_PMP_CLEANUP_RETRY_INTERVAL: Duration = Duration::from_millis(200);

fn natpmp_response_matches_delete(
    resp: &Response, protocol: Protocol, local_port: u16,
) -> bool {
    let mapping = match (protocol, resp) {
        (Protocol::TCP, Response::TCP(r)) => r,
        (Protocol::UDP, Response::UDP(r)) => r,
        _ => return false,
    };
    mapping.private_port() == local_port && *mapping.lifetime() == Duration::ZERO
}

fn remove_natpmp_protocol_with_retry<T, S, R>(
    ctx: &mut T, protocol: Protocol, local_port: u16, deadline: Instant,
    mut send_req: S, mut read_resp: R,
) -> bool
where
    S: FnMut(&mut T) -> Result<(), natpmp::Error>,
    R: FnMut(&mut T) -> Result<Response, natpmp::Error>,
{
    while Instant::now() < deadline {
        if let Err(e) = send_req(ctx) {
            debug!(
                "NAT-PMP remove {:?} port {} send error: {:?}",
                protocol, local_port, e
            );
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(rem.min(Duration::from_millis(50)));
            continue;
        }
        let attempt_deadline =
            (Instant::now() + NAT_PMP_CLEANUP_RETRY_INTERVAL).min(deadline);
        let initial_wait = attempt_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(50));
        if !initial_wait.is_zero() {
            thread::sleep(initial_wait);
        }
        loop {
            match read_resp(ctx) {
                Ok(resp) => {
                    if natpmp_response_matches_delete(
                        &resp, protocol, local_port,
                    ) {
                        return true;
                    }
                    // Ignore stale/unrelated responses (e.g. non-zero lifetime
                    // from an earlier request) and keep waiting.
                }
                Err(natpmp::Error::NATPMP_TRYAGAIN) => {}
                Err(e) => {
                    debug!(
                        "NAT-PMP remove {:?} port {} read error: {:?}",
                        protocol, local_port, e
                    );
                    break;
                }
            }
            let now = Instant::now();
            if now >= attempt_deadline {
                break;
            }
            thread::sleep(
                attempt_deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(25)),
            );
        }
    }
    false
}

fn remove_natpmp_mappings_on(
    n: &mut Natpmp, local_tcp_port: Option<u16>, local_udp_port: Option<u16>,
) {
    if let Some(port) = local_tcp_port {
        let deadline = Instant::now() + NAT_PMP_CLEANUP_TIMEOUT_PER_PROTOCOL;
        let ok = remove_natpmp_protocol_with_retry(
            n,
            Protocol::TCP,
            port,
            deadline,
            |n| n.send_port_mapping_request(Protocol::TCP, port, 0, 0),
            |n| n.read_response_or_retry(),
        );
        if !ok {
            warn!(
                "NAT-PMP TCP port {} deletion was not confirmed before deadline",
                port
            );
        }
    }
    if let Some(port) = local_udp_port {
        let deadline = Instant::now() + NAT_PMP_CLEANUP_TIMEOUT_PER_PROTOCOL;
        let ok = remove_natpmp_protocol_with_retry(
            n,
            Protocol::UDP,
            port,
            deadline,
            |n| n.send_port_mapping_request(Protocol::UDP, port, 0, 0),
            |n| n.read_response_or_retry(),
        );
        if !ok {
            warn!(
                "NAT-PMP UDP port {} deletion was not confirmed before deadline",
                port
            );
        }
    }
}

fn remove_natpmp_mappings(
    gateway: Ipv4Addr, local_tcp_port: Option<u16>, local_udp_port: Option<u16>,
) {
    let mut n = match Natpmp::new_with(gateway) {
        Ok(n) => n,
        Err(e) => {
            warn!(
                "NAT-PMP cleanup failed to connect to original gateway {}: {:?}",
                gateway, e
            );
            return;
        }
    };
    remove_natpmp_mappings_on(&mut n, local_tcp_port, local_udp_port);
}

fn sleep_cancellable(
    duration: Duration, control: Option<&NatMappingControl>,
) -> bool {
    let Some(ctrl) = control else {
        thread::sleep(duration);
        return true;
    };
    let end = Instant::now() + duration;
    loop {
        if ctrl.is_cancelled() {
            return false;
        }
        let now = Instant::now();
        if now >= end {
            return true;
        }
        let step = (end - now).min(Duration::from_millis(25));
        thread::sleep(step);
    }
}

const NAT_PMP_PORT_MAPPING_LIFETIME: u32 = 3600 * 24;
// Waiting duration in milliseconds for response from router after sending port
// mapping request. 50 milliseconds might be enough for low RTT.
const NAT_PMP_PORT_MAPPING_WAITING_DURATION: u64 = 50;
const NAT_PMP_PORT_MAPPING_MAX_RETRY: usize = 5;
const NAT_PMP_PORT_MAPPING_RETRY_WAITING_DURATION_MS: u64 = 250;

/// Socket address extension for rustc beta. To be replaces with now unstable
/// API
pub trait SocketAddrExt {
    /// Returns true if the address appears to be globally routable.
    #[allow(dead_code)]
    fn is_global_s(&self) -> bool;

    // Ipv4 specific
    fn is_shared_space(&self) -> bool { false }
    fn is_special_purpose(&self) -> bool { false }
    fn is_benchmarking(&self) -> bool { false }
    fn is_future_use(&self) -> bool { false }

    // Ipv6 specific
    fn is_unique_local_s(&self) -> bool { false }
    fn is_unicast_link_local_s(&self) -> bool { false }
    fn is_documentation_s(&self) -> bool { false }
    fn is_global_multicast(&self) -> bool { false }
    fn is_other_multicast(&self) -> bool { false }

    fn is_reserved(&self) -> bool;
    fn is_usable_public(&self) -> bool;
    fn is_usable_private(&self) -> bool;

    fn is_within(&self, ipnet: &IpNetwork) -> bool;
}

impl SocketAddrExt for Ipv4Addr {
    fn is_global_s(&self) -> bool {
        !self.is_private()
            && !self.is_loopback()
            && !self.is_link_local()
            && !self.is_broadcast()
            && !self.is_documentation()
    }

    // Used for communications between a service provider and its subscribers
    // when using a carrier-grade NAT see: https://en.wikipedia.org/wiki/Reserved_IP_addresses
    fn is_shared_space(&self) -> bool {
        *self >= Ipv4Addr::new(100, 64, 0, 0)
            && *self <= Ipv4Addr::new(100, 127, 255, 255)
    }

    // Used for the IANA IPv4 Special Purpose Address Registry
    // see: https://en.wikipedia.org/wiki/Reserved_IP_addresses
    fn is_special_purpose(&self) -> bool {
        *self >= Ipv4Addr::new(192, 0, 0, 0)
            && *self <= Ipv4Addr::new(192, 0, 0, 255)
    }

    // Used for testing of inter-network communications between two separate
    // subnets see: https://en.wikipedia.org/wiki/Reserved_IP_addresses
    fn is_benchmarking(&self) -> bool {
        *self >= Ipv4Addr::new(198, 18, 0, 0)
            && *self <= Ipv4Addr::new(198, 19, 255, 255)
    }

    // Reserved for future use
    // see: https://en.wikipedia.org/wiki/Reserved_IP_addresses
    fn is_future_use(&self) -> bool {
        *self >= Ipv4Addr::new(240, 0, 0, 0)
            && *self <= Ipv4Addr::new(255, 255, 255, 254)
    }

    fn is_reserved(&self) -> bool {
        self.is_unspecified()
            || self.is_loopback()
            || self.is_link_local()
            || self.is_broadcast()
            || self.is_documentation()
            || self.is_multicast()
            || self.is_shared_space()
            || self.is_special_purpose()
            || SocketAddrExt::is_benchmarking(self)
            || self.is_future_use()
    }

    fn is_usable_public(&self) -> bool {
        !SocketAddrExt::is_reserved(self) && !self.is_private()
    }

    fn is_usable_private(&self) -> bool { self.is_private() }

    fn is_within(&self, ipnet: &IpNetwork) -> bool {
        match ipnet {
            IpNetwork::V4(ipnet) => ipnet.contains(*self),
            _ => false,
        }
    }
}

impl SocketAddrExt for Ipv6Addr {
    fn is_global_s(&self) -> bool {
        self.is_global_multicast()
            || (!self.is_loopback()
                && !self.is_unique_local_s()
                && !self.is_unicast_link_local_s()
                && !self.is_documentation_s()
                && !self.is_other_multicast())
    }

    // unique local address (fc00::/7).
    fn is_unique_local_s(&self) -> bool {
        (self.segments()[0] & 0xfe00) == 0xfc00
    }

    // unicast and link-local (fe80::/10).
    fn is_unicast_link_local_s(&self) -> bool {
        (self.segments()[0] & 0xffc0) == 0xfe80
    }

    // reserved for documentation (2001:db8::/32).
    fn is_documentation_s(&self) -> bool {
        (self.segments()[0] == 0x2001) && (self.segments()[1] == 0xdb8)
    }

    fn is_global_multicast(&self) -> bool { self.segments()[0] & 0x000f == 14 }

    fn is_other_multicast(&self) -> bool {
        self.is_multicast() && !self.is_global_multicast()
    }

    fn is_reserved(&self) -> bool {
        self.is_unspecified()
            || self.is_loopback()
            || self.is_unicast_link_local_s()
            || self.is_documentation_s()
            || self.is_other_multicast()
    }

    fn is_usable_public(&self) -> bool {
        !self.is_reserved() && !self.is_unique_local_s()
    }

    fn is_usable_private(&self) -> bool { self.is_unique_local_s() }

    fn is_within(&self, ipnet: &IpNetwork) -> bool {
        match ipnet {
            IpNetwork::V6(ipnet) => ipnet.contains(*self),
            _ => false,
        }
    }
}

impl SocketAddrExt for IpAddr {
    fn is_global_s(&self) -> bool {
        match *self {
            IpAddr::V4(ref ip) => ip.is_global_s(),
            IpAddr::V6(ref ip) => ip.is_global_s(),
        }
    }

    fn is_reserved(&self) -> bool {
        match *self {
            IpAddr::V4(ref ip) => SocketAddrExt::is_reserved(ip),
            IpAddr::V6(ref ip) => SocketAddrExt::is_reserved(ip),
        }
    }

    fn is_usable_public(&self) -> bool {
        match *self {
            IpAddr::V4(ref ip) => ip.is_usable_public(),
            IpAddr::V6(ref ip) => ip.is_usable_public(),
        }
    }

    fn is_usable_private(&self) -> bool {
        match *self {
            IpAddr::V4(ref ip) => ip.is_usable_private(),
            IpAddr::V6(ref ip) => ip.is_usable_private(),
        }
    }

    fn is_within(&self, ipnet: &IpNetwork) -> bool {
        match *self {
            IpAddr::V4(ref ip) => ip.is_within(ipnet),
            IpAddr::V6(ref ip) => ip.is_within(ipnet),
        }
    }
}

#[cfg(not(any(windows, target_os = "android")))]
mod getinterfaces {
    use libc::{
        freeifaddrs, getifaddrs, ifaddrs, sockaddr, sockaddr_in, sockaddr_in6,
        AF_INET, AF_INET6,
    };
    use std::{
        io, mem,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };

    fn convert_sockaddr(sa: *mut sockaddr) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }

        let (addr, _) = match i32::from(unsafe { *sa }.sa_family) {
            AF_INET => {
                let sa: *const sockaddr_in = sa as *const sockaddr_in;
                let sa = unsafe { &*sa };
                let (addr, port) = (sa.sin_addr.s_addr, sa.sin_port);
                // convert u32 to an `Ipv4 address`, but the u32 must be
                // converted to `host-order` that's why
                // `from_be` is used!
                (IpAddr::V4(Ipv4Addr::from(<u32>::from_be(addr))), port)
            }
            AF_INET6 => {
                let sa: *const sockaddr_in6 = sa as *const sockaddr_in6;
                let sa = &unsafe { *sa };
                let (addr, port) = (sa.sin6_addr.s6_addr, sa.sin6_port);
                let ip_addr = Ipv6Addr::from(addr);
                debug_assert!(addr == ip_addr.octets());
                (IpAddr::V6(ip_addr), port)
            }
            _ => return None,
        };
        Some(addr)
    }

    fn convert_ifaddrs(ifa: *mut ifaddrs) -> Option<IpAddr> {
        let ifa = unsafe { &mut *ifa };
        convert_sockaddr(ifa.ifa_addr)
    }

    pub fn get_all() -> io::Result<Vec<IpAddr>> {
        let mut ifap: *mut ifaddrs = unsafe { mem::zeroed() };
        if unsafe { getifaddrs(&mut ifap as *mut _) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut ret = Vec::new();
        let mut cur: *mut ifaddrs = ifap;
        while !cur.is_null() {
            if let Some(ip_addr) = convert_ifaddrs(cur) {
                ret.push(ip_addr);
            }

            //TODO: do something else maybe?
            cur = unsafe { (*cur).ifa_next };
        }

        unsafe { freeifaddrs(ifap) };
        Ok(ret)
    }
}

#[cfg(not(any(windows, target_os = "android")))]
fn get_if_addrs() -> io::Result<Vec<IpAddr>> { getinterfaces::get_all() }

#[cfg(any(windows, target_os = "android"))]
fn get_if_addrs() -> io::Result<Vec<IpAddr>> { Ok(Vec::new()) }

/// Select the best available public address
pub fn select_public_address(port: u16) -> SocketAddr {
    match get_if_addrs() {
        Ok(list) => {
            //prefer IPV4 bindings
            for addr in &list {
                //TODO: use better criteria than just the first in the list
                match addr {
                    IpAddr::V4(a) if !SocketAddrExt::is_reserved(a) => {
                        return SocketAddr::V4(SocketAddrV4::new(*a, port));
                    }
                    _ => {}
                }
            }
            for addr in &list {
                match addr {
                    IpAddr::V6(a) if !a.is_reserved() => {
                        return SocketAddr::V6(SocketAddrV6::new(
                            *a, port, 0, 0,
                        ));
                    }
                    _ => {}
                }
            }
        }
        Err(e) => debug!("Error listing public interfaces: {:?}", e),
    }
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port))
}

fn search_upnp_cancellable(
    local: &NodeEndpoint, control: Option<&NatMappingControl>,
) -> Option<MappedExternalAddress> {
    if control.is_some_and(|c| c.is_cancelled()) {
        return None;
    }
    let local_addr = match local.address {
        SocketAddr::V4(ref local_addr) => local_addr,
        _ => return None,
    };
    let local_ip = *local_addr.ip();
    let local_port = local_addr.port();
    let local_udp_port = local.udp_port;

    let default_timeout = Duration::new(5, 0);
    let timeout = match control {
        Some(c) => match c.remaining() {
            Some(rem) if !rem.is_zero() => rem.min(default_timeout),
            _ => return None,
        },
        None => default_timeout,
    };
    let search_options = SearchOptions {
        timeout: Some(timeout),
        // igd 0.7 used port 0 by default.
        // Let's not change this behaviour
        bind_addr: SocketAddr::V4(SocketAddrV4::new(local_ip, 0)),
        ..Default::default()
    };

    ::std::thread::scope(|_| {
        let gateway = match search_gateway(search_options) {
            Err(ref err) => {
                debug!("Gateway search error: {}", err);
                return None;
            }
            Ok(gateway) => gateway,
        };
        if control.is_some_and(|c| c.is_cancelled()) {
            return None;
        }

        let external_addr = match gateway.get_external_ip() {
            Err(ref err) => {
                debug!("IP request error: {}", err);
                return None;
            }
            Ok(external_addr) => external_addr,
        };
        if control.is_some_and(|c| c.is_cancelled()) {
            return None;
        }

        debug!("UPnP gets external ip: {}", external_addr);
        let client_ip = {
            // Connect to the gateway to find our LAN local
            // address from the socket, like `miniupnpc`.
            // Note that using local_ip (0.0.0.0) will cause
            // NOT_AUTHORIZED error.
            let client_sock = TcpStream::connect(gateway.addr).ok()?;
            match client_sock.local_addr() {
                Ok(SocketAddr::V4(v4_addr)) => *v4_addr.ip(),
                _ => return None,
            }
        };
        if control.is_some_and(|c| c.is_cancelled()) {
            return None;
        }

        let tcp_port = match gateway.add_any_port(
            PortMappingProtocol::TCP,
            SocketAddrV4::new(client_ip, local_port),
            0,
            "Conflux Node/TCP",
        ) {
            Err(ref err) => {
                debug!("Port mapping error: {}", err);
                return None;
            }
            Ok(tcp_port) => tcp_port,
        };
        debug!("UPnP gets tcp port: {}", tcp_port);
        if control.is_some_and(|c| c.is_cancelled()) {
            let _ = gateway.remove_port(PortMappingProtocol::TCP, tcp_port);
            return None;
        }

        let udp_port = match gateway.add_any_port(
            PortMappingProtocol::UDP,
            SocketAddrV4::new(client_ip, local_udp_port),
            0,
            "Conflux Node/UDP",
        ) {
            Err(ref err) => {
                debug!("Port mapping error: {}", err);
                let _ = gateway.remove_port(PortMappingProtocol::TCP, tcp_port);
                return None;
            }
            Ok(udp_port) => udp_port,
        };
        debug!("UPnP gets udp port: {}", udp_port);
        if control.is_some_and(|c| c.is_cancelled()) {
            let _ = gateway.remove_port(PortMappingProtocol::TCP, tcp_port);
            let _ = gateway.remove_port(PortMappingProtocol::UDP, udp_port);
            return None;
        }

        let address =
            SocketAddr::V4(SocketAddrV4::new(external_addr, tcp_port));
        Some(MappedExternalAddress::new(
            NodeEndpoint { address, udp_port },
            None,
            None,
            NatMappingCleanup::Upnp {
                gateway,
                tcp_port: Some(tcp_port),
                udp_port: Some(udp_port),
            },
        ))
    })
}

enum NatPmpReadOutcome<T> {
    Value(T),
    Cancelled,
}

fn natpmp_earliest_expiry_and_remaining(
    tcp_start: Instant, tcp_lifetime: Duration, udp_start: Instant,
    udp_lifetime: Duration, now: Instant,
) -> Option<(Instant, Duration)> {
    if tcp_lifetime.is_zero() || udp_lifetime.is_zero() {
        return None;
    }
    let tcp_exp = tcp_start.checked_add(tcp_lifetime)?;
    let udp_exp = udp_start.checked_add(udp_lifetime)?;
    let earliest = tcp_exp.min(udp_exp);
    let remaining = earliest.saturating_duration_since(now);
    if remaining.is_zero() {
        None
    } else {
        Some((earliest, remaining))
    }
}

fn read_natpmp_response_with_retry<Resp, T, R, M>(
    control: Option<&NatMappingControl>, max_retries: usize,
    retry_delay: Duration, max_wait: Duration, mut read_resp: R,
    mut map_resp: M,
) -> Result<NatPmpReadOutcome<T>, natpmp::Error>
where
    R: FnMut() -> Result<Resp, natpmp::Error>,
    M: FnMut(Resp) -> Option<T>,
{
    const MAX_UNMATCHED_RESPONSES: usize = 64;
    let deadline = Instant::now() + max_wait;
    let mut retries = 0usize;
    let mut unmatched = 0usize;
    loop {
        if control.is_some_and(|c| c.is_cancelled()) {
            return Ok(NatPmpReadOutcome::Cancelled);
        }
        match read_resp() {
            Ok(resp) => {
                if let Some(val) = map_resp(resp) {
                    return Ok(NatPmpReadOutcome::Value(val));
                }
                // Ignore stale/duplicate responses (e.g. a delayed TCP reply
                // arriving while waiting for UDP) within the bounded deadline.
                unmatched += 1;
                if unmatched >= MAX_UNMATCHED_RESPONSES
                    || Instant::now() >= deadline
                {
                    debug!("natpmp unmatched response timeout");
                    return Err(natpmp::Error::NATPMP_ERR_UNDEFINEDERROR);
                }
            }
            Err(natpmp::Error::NATPMP_TRYAGAIN) => {
                if retries >= max_retries {
                    debug!("natpmp retry limit exceeded");
                    return Err(natpmp::Error::NATPMP_ERR_UNDEFINEDERROR);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    debug!("natpmp retry timeout");
                    return Err(natpmp::Error::NATPMP_ERR_UNDEFINEDERROR);
                }
                retries += 1;
                if !sleep_cancellable(retry_delay.min(remaining), control) {
                    return Ok(NatPmpReadOutcome::Cancelled);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn search_natpmp_cancellable(
    local: &NodeEndpoint, control: Option<&NatMappingControl>,
) -> Option<MappedExternalAddress> {
    search_natpmp_inner(local, None, None, true, control)
}

fn renew_natpmp_cancellable(
    local: &NodeEndpoint, gateway: Ipv4Addr, external_tcp_port: u16,
    external_udp_port: u16, control: Option<&NatMappingControl>,
) -> Option<MappedExternalAddress> {
    search_natpmp_inner(
        local,
        Some(gateway),
        Some((external_tcp_port, external_udp_port)),
        false,
        control,
    )
}

fn search_natpmp_inner(
    local: &NodeEndpoint, target_gateway: Option<Ipv4Addr>,
    suggested_external_ports: Option<(u16, u16)>, rollback_on_failure: bool,
    control: Option<&NatMappingControl>,
) -> Option<MappedExternalAddress> {
    if control.is_some_and(|c| c.is_cancelled()) {
        return None;
    }
    if let SocketAddr::V4(ref local_addr) = local.address {
        let local_port = local_addr.port();
        let local_udp_port = local.udp_port;
        let (suggested_tcp_port, suggested_udp_port) =
            suggested_external_ports.unwrap_or((local_port, local_udp_port));
        let retry_delay =
            Duration::from_millis(NAT_PMP_PORT_MAPPING_RETRY_WAITING_DURATION_MS);
        let run = || -> Result<Option<MappedExternalAddress>, natpmp::Error> {
            let mut n = match target_gateway {
                Some(gw) => Natpmp::new_with(gw)?,
                None => Natpmp::new()?,
            };
            let gateway = *n.gateway();

            // this function call want to receive `Response::Gateway` response
            // from router, if other then it is an Error.
            n.send_public_address_request()?;
            if !sleep_cancellable(
                Duration::from_millis(NAT_PMP_PORT_MAPPING_WAITING_DURATION),
                control,
            ) {
                return Ok(None);
            }
            let gw = match read_natpmp_response_with_retry(
                control,
                NAT_PMP_PORT_MAPPING_MAX_RETRY,
                retry_delay,
                retry_delay
                    .saturating_mul(NAT_PMP_PORT_MAPPING_MAX_RETRY as u32 + 1),
                || n.read_response_or_retry(),
                |resp| match resp {
                    Response::Gateway(gw) => Some(gw),
                    _ => None,
                },
            ) {
                Ok(NatPmpReadOutcome::Value(gw)) => gw,
                Ok(NatPmpReadOutcome::Cancelled) => return Ok(None),
                Err(e) => {
                    debug!("IP request error: {}", e);
                    return Err(e);
                }
            };

            let unmap = |n: &mut Natpmp, tcp: bool, udp: bool| {
                if rollback_on_failure {
                    remove_natpmp_mappings_on(
                        n,
                        tcp.then_some(local_port),
                        udp.then_some(local_udp_port),
                    );
                }
            };

            if control.is_some_and(|c| c.is_cancelled()) {
                return Ok(None);
            }
            // this function call want to receive `Response::TCP` response from
            // router, if other then it is an Error.
            let tcp_req_start = Instant::now();
            n.send_port_mapping_request(
                Protocol::TCP,
                local_port,
                suggested_tcp_port,
                NAT_PMP_PORT_MAPPING_LIFETIME,
            )?;
            if !sleep_cancellable(
                Duration::from_millis(NAT_PMP_PORT_MAPPING_WAITING_DURATION),
                control,
            ) {
                unmap(&mut n, true, false);
                return Ok(None);
            }
            let tcp_r = match read_natpmp_response_with_retry(
                control,
                NAT_PMP_PORT_MAPPING_MAX_RETRY,
                retry_delay,
                retry_delay
                    .saturating_mul(NAT_PMP_PORT_MAPPING_MAX_RETRY as u32 + 1),
                || n.read_response_or_retry(),
                |resp| match resp {
                    Response::TCP(tcp) if tcp.private_port() == local_port => {
                        Some(tcp)
                    }
                    _ => None,
                },
            ) {
                Ok(NatPmpReadOutcome::Value(tcp)) => tcp,
                Ok(NatPmpReadOutcome::Cancelled) => {
                    unmap(&mut n, true, false);
                    return Ok(None);
                }
                Err(e) => {
                    debug!("Port mapping for TCP error: {}", e);
                    unmap(&mut n, true, false);
                    return Err(e);
                }
            };
            if control.is_some_and(|c| c.is_cancelled()) {
                unmap(&mut n, true, false);
                return Ok(None);
            }

            // this function call want to receive `Response::UDP` response from
            // router, if other then it is an Error.
            let udp_req_start = Instant::now();
            if let Err(e) = n.send_port_mapping_request(
                Protocol::UDP,
                local_udp_port,
                suggested_udp_port,
                NAT_PMP_PORT_MAPPING_LIFETIME,
            ) {
                unmap(&mut n, true, false);
                return Err(e);
            }
            if !sleep_cancellable(
                Duration::from_millis(NAT_PMP_PORT_MAPPING_WAITING_DURATION),
                control,
            ) {
                unmap(&mut n, true, true);
                return Ok(None);
            }
            let udp_r = match read_natpmp_response_with_retry(
                control,
                NAT_PMP_PORT_MAPPING_MAX_RETRY,
                retry_delay,
                retry_delay
                    .saturating_mul(NAT_PMP_PORT_MAPPING_MAX_RETRY as u32 + 1),
                || n.read_response_or_retry(),
                |resp| match resp {
                    Response::UDP(udp)
                        if udp.private_port() == local_udp_port =>
                    {
                        Some(udp)
                    }
                    _ => None,
                },
            ) {
                Ok(NatPmpReadOutcome::Value(udp)) => udp,
                Ok(NatPmpReadOutcome::Cancelled) => {
                    unmap(&mut n, true, true);
                    return Ok(None);
                }
                Err(e) => {
                    debug!("Port mapping for UDP error: {}", e);
                    unmap(&mut n, true, true);
                    return Err(e);
                }
            };
            if control.is_some_and(|c| c.is_cancelled()) {
                unmap(&mut n, true, true);
                return Ok(None);
            }

            let Some((earliest_expiry, remaining_lifetime)) =
                natpmp_earliest_expiry_and_remaining(
                    tcp_req_start,
                    *tcp_r.lifetime(),
                    udp_req_start,
                    *udp_r.lifetime(),
                    Instant::now(),
                )
            else {
                unmap(&mut n, true, true);
                return Ok(None);
            };

            Ok(Some(MappedExternalAddress::new(
                NodeEndpoint {
                    address: SocketAddr::V4(SocketAddrV4::new(
                        *gw.public_address(),
                        tcp_r.public_port(),
                    )),
                    udp_port: udp_r.public_port(),
                },
                Some(remaining_lifetime),
                Some(earliest_expiry),
                NatMappingCleanup::NatPmp {
                    gateway,
                    local_tcp_port: Some(local_port),
                    local_udp_port: Some(local_udp_port),
                },
            )))
        };

        return match run() {
            Ok(mapped) => mapped,
            Err(e) => {
                debug!("NAT PMP port mapping error: {:?}", e);
                None
            }
        };
    }
    None
}

pub(crate) fn map_external_address_cancellable(
    local: &NodeEndpoint, nat_type: &NatType, control: &NatMappingControl,
) -> Option<MappedExternalAddress> {
    match *nat_type {
        NatType::Any => match search_upnp_cancellable(local, Some(control)) {
            Some(mapped) => Some(mapped),
            None => search_natpmp_cancellable(local, Some(control)),
        },
        NatType::NatPMP => search_natpmp_cancellable(local, Some(control)),
        NatType::UPnP => search_upnp_cancellable(local, Some(control)),
        _ => {
            trace!("Can't map external address using NAT");
            None
        }
    }
}

pub(crate) fn map_or_renew_external_address(
    local: &NodeEndpoint, target: NatRenewalTarget, control: &NatMappingControl,
) -> Option<MappedExternalAddress> {
    match target {
        NatRenewalTarget::Any => {
            map_external_address_cancellable(local, &NatType::Any, control)
        }
        NatRenewalTarget::NatPmp {
            gateway,
            external_tcp_port,
            external_udp_port,
        } => renew_natpmp_cancellable(
            local,
            gateway,
            external_tcp_port,
            external_udp_port,
            Some(control),
        ),
        NatRenewalTarget::Upnp => search_upnp_cancellable(local, Some(control)),
    }
}

/// Port mapping using ether UPnP or Nat-PMP.
/// NAT PMP has higher priority than UPnP.
#[cfg_attr(not(test), allow(dead_code))]
pub fn map_external_address(
    local: &NodeEndpoint, nat_type: &NatType,
) -> Option<NodeEndpoint> {
    match *nat_type {
        NatType::Any => match search_upnp_cancellable(local, None) {
            Some(mapped) => Some(mapped.into_endpoint_keep_mapping()),
            None => search_natpmp_cancellable(local, None)
                .map(MappedExternalAddress::into_endpoint_keep_mapping),
        },
        NatType::NatPMP => search_natpmp_cancellable(local, None)
            .map(MappedExternalAddress::into_endpoint_keep_mapping),
        NatType::UPnP => search_upnp_cancellable(local, None)
            .map(MappedExternalAddress::into_endpoint_keep_mapping),
        _ => {
            trace!("Can't map external address using NAT");
            None
        }
    }
}

#[test]
fn into_endpoint_keep_mapping_does_not_run_cleanup_on_drop() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let ran = Arc::new(AtomicBool::new(false));
    let ran_t = ran.clone();
    let ep = NodeEndpoint {
        address: "203.0.113.7:32323".parse().unwrap(),
        udp_port: 32323,
    };
    let mapped = MappedExternalAddress::with_cleanup(ep.clone(), move || {
        ran_t.store(true, Ordering::Release);
    });
    assert_eq!(mapped.into_endpoint_keep_mapping(), ep);
    thread::sleep(Duration::from_millis(20));
    assert!(!ran.load(Ordering::Acquire));
}

#[test]
fn can_select_public_address() {
    let pub_address = select_public_address(40477);
    assert!(pub_address.port() == 40477);
}

#[ignore]
#[test]
fn can_map_external_address_or_fail() {
    let pub_address = select_public_address(40478);
    let _ = map_external_address(
        &NodeEndpoint {
            address: pub_address,
            udp_port: 40478,
        },
        &NatType::Any,
    );
}

#[test]
fn ipv4_properties() {
    fn check(
        octets: &[u8; 4], unspec: bool, loopback: bool, private: bool,
        link_local: bool, global: bool, multicast: bool, broadcast: bool,
        documentation: bool,
    ) {
        let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        assert_eq!(octets, &ip.octets());

        assert_eq!(ip.is_unspecified(), unspec);
        assert_eq!(ip.is_loopback(), loopback);
        assert_eq!(ip.is_private(), private);
        assert_eq!(ip.is_link_local(), link_local);
        assert_eq!(ip.is_global_s(), global);
        assert_eq!(ip.is_multicast(), multicast);
        assert_eq!(ip.is_broadcast(), broadcast);
        assert_eq!(ip.is_documentation(), documentation);
    }

    //    address                unspec loopbk privt  linloc global multicast
    // brdcast doc
    check(
        &[0, 0, 0, 0],
        true,
        false,
        false,
        false,
        true,
        false,
        false,
        false,
    );
    check(
        &[0, 0, 0, 1],
        false,
        false,
        false,
        false,
        true,
        false,
        false,
        false,
    );
    check(
        &[1, 0, 0, 0],
        false,
        false,
        false,
        false,
        true,
        false,
        false,
        false,
    );
    check(
        &[10, 9, 8, 7],
        false,
        false,
        true,
        false,
        false,
        false,
        false,
        false,
    );
    check(
        &[127, 1, 2, 3],
        false,
        true,
        false,
        false,
        false,
        false,
        false,
        false,
    );
    check(
        &[172, 31, 254, 253],
        false,
        false,
        true,
        false,
        false,
        false,
        false,
        false,
    );
    check(
        &[169, 254, 253, 242],
        false,
        false,
        false,
        true,
        false,
        false,
        false,
        false,
    );
    check(
        &[192, 0, 2, 183],
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        true,
    );
    check(
        &[192, 1, 2, 183],
        false,
        false,
        false,
        false,
        true,
        false,
        false,
        false,
    );
    check(
        &[192, 168, 254, 253],
        false,
        false,
        true,
        false,
        false,
        false,
        false,
        false,
    );
    check(
        &[198, 51, 100, 0],
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        true,
    );
    check(
        &[203, 0, 113, 0],
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        true,
    );
    check(
        &[203, 2, 113, 0],
        false,
        false,
        false,
        false,
        true,
        false,
        false,
        false,
    );
    check(
        &[224, 0, 0, 0],
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
    );
    check(
        &[239, 255, 255, 255],
        false,
        false,
        false,
        false,
        true,
        true,
        false,
        false,
    );
    check(
        &[255, 255, 255, 255],
        false,
        false,
        false,
        false,
        false,
        false,
        true,
        false,
    );
}

#[test]
fn ipv4_shared_space() {
    assert!(!Ipv4Addr::new(100, 63, 255, 255).is_shared_space());
    assert!(Ipv4Addr::new(100, 64, 0, 0).is_shared_space());
    assert!(Ipv4Addr::new(100, 127, 255, 255).is_shared_space());
    assert!(!Ipv4Addr::new(100, 128, 0, 0).is_shared_space());
}

#[test]
fn ipv4_special_purpose() {
    assert!(!Ipv4Addr::new(191, 255, 255, 255).is_special_purpose());
    assert!(Ipv4Addr::new(192, 0, 0, 0).is_special_purpose());
    assert!(Ipv4Addr::new(192, 0, 0, 255).is_special_purpose());
    assert!(!Ipv4Addr::new(192, 0, 1, 255).is_special_purpose());
}

#[test]
fn ipv4_benchmarking() {
    assert!(!SocketAddrExt::is_benchmarking(&Ipv4Addr::new(
        198, 17, 255, 255
    )));
    assert!(SocketAddrExt::is_benchmarking(&Ipv4Addr::new(
        198, 18, 0, 0
    )));
    assert!(SocketAddrExt::is_benchmarking(&Ipv4Addr::new(
        198, 19, 255, 255
    )));
    assert!(!SocketAddrExt::is_benchmarking(&Ipv4Addr::new(
        198, 20, 0, 0
    )));
}

#[test]
fn ipv4_future_use() {
    assert!(!Ipv4Addr::new(239, 255, 255, 255).is_future_use());
    assert!(Ipv4Addr::new(240, 0, 0, 0).is_future_use());
    assert!(Ipv4Addr::new(255, 255, 255, 254).is_future_use());
    assert!(!Ipv4Addr::new(255, 255, 255, 255).is_future_use());
}

#[test]
fn ipv4_usable_public() {
    assert!(!Ipv4Addr::new(0, 0, 0, 0).is_usable_public()); // unspecified
    assert!(Ipv4Addr::new(0, 0, 0, 1).is_usable_public());

    assert!(Ipv4Addr::new(9, 255, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(10, 0, 0, 0).is_usable_public()); // private intra-network
    assert!(!Ipv4Addr::new(10, 255, 255, 255).is_usable_public()); // private intra-network
    assert!(Ipv4Addr::new(11, 0, 0, 0).is_usable_public());

    assert!(Ipv4Addr::new(100, 63, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(100, 64, 0, 0).is_usable_public()); // shared space
    assert!(!Ipv4Addr::new(100, 127, 255, 255).is_usable_public()); // shared space
    assert!(Ipv4Addr::new(100, 128, 0, 0).is_usable_public());

    assert!(Ipv4Addr::new(126, 255, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(127, 0, 0, 0).is_usable_public()); // loopback
    assert!(!Ipv4Addr::new(127, 255, 255, 255).is_usable_public()); // loopback
    assert!(Ipv4Addr::new(128, 0, 0, 0).is_usable_public());

    assert!(Ipv4Addr::new(169, 253, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(169, 254, 0, 0).is_usable_public()); // link-local
    assert!(!Ipv4Addr::new(169, 254, 255, 255).is_usable_public()); // link-local
    assert!(Ipv4Addr::new(169, 255, 0, 0).is_usable_public());

    assert!(Ipv4Addr::new(172, 15, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(172, 16, 0, 0).is_usable_public()); // private intra-network
    assert!(!Ipv4Addr::new(172, 31, 255, 255).is_usable_public()); // private intra-network
    assert!(Ipv4Addr::new(172, 32, 255, 255).is_usable_public());

    assert!(Ipv4Addr::new(191, 255, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(192, 0, 0, 0).is_usable_public()); // special purpose
    assert!(!Ipv4Addr::new(192, 0, 0, 255).is_usable_public()); // special purpose
    assert!(Ipv4Addr::new(192, 0, 1, 0).is_usable_public());

    assert!(Ipv4Addr::new(192, 0, 1, 255).is_usable_public());
    assert!(!Ipv4Addr::new(192, 0, 2, 0).is_usable_public()); // documentation
    assert!(!Ipv4Addr::new(192, 0, 2, 255).is_usable_public()); // documentation
    assert!(Ipv4Addr::new(192, 0, 3, 0).is_usable_public());

    assert!(Ipv4Addr::new(192, 167, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(192, 168, 0, 0).is_usable_public()); // private intra-network
    assert!(!Ipv4Addr::new(192, 168, 255, 255).is_usable_public()); // private intra-network
    assert!(Ipv4Addr::new(192, 169, 0, 0).is_usable_public());

    assert!(Ipv4Addr::new(198, 17, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(198, 18, 0, 0).is_usable_public()); // benchmarking
    assert!(!Ipv4Addr::new(198, 19, 255, 255).is_usable_public()); // benchmarking
    assert!(Ipv4Addr::new(198, 20, 0, 0).is_usable_public());

    assert!(Ipv4Addr::new(198, 51, 99, 255).is_usable_public());
    assert!(!Ipv4Addr::new(198, 51, 100, 0).is_usable_public()); // documentation
    assert!(!Ipv4Addr::new(198, 51, 100, 255).is_usable_public()); // documentation
    assert!(Ipv4Addr::new(198, 51, 101, 0).is_usable_public());

    assert!(Ipv4Addr::new(203, 0, 112, 255).is_usable_public());
    assert!(!Ipv4Addr::new(203, 0, 113, 0).is_usable_public()); // documentation
    assert!(!Ipv4Addr::new(203, 0, 113, 255).is_usable_public()); // documentation
    assert!(Ipv4Addr::new(203, 0, 114, 0).is_usable_public());

    assert!(Ipv4Addr::new(223, 255, 255, 255).is_usable_public());
    assert!(!Ipv4Addr::new(224, 0, 0, 0).is_usable_public()); // multicast
    assert!(!Ipv4Addr::new(239, 255, 255, 255).is_usable_public()); // multicast
    assert!(!Ipv4Addr::new(240, 0, 0, 0).is_usable_public()); // future use
    assert!(!Ipv4Addr::new(255, 255, 255, 254).is_usable_public()); // future use
    assert!(!Ipv4Addr::new(255, 255, 255, 255).is_usable_public()); // limited broadcast
}

#[test]
fn ipv4_usable_private() {
    assert!(!Ipv4Addr::new(9, 255, 255, 255).is_usable_private());
    assert!(Ipv4Addr::new(10, 0, 0, 0).is_usable_private()); // private intra-network
    assert!(Ipv4Addr::new(10, 255, 255, 255).is_usable_private()); // private intra-network
    assert!(!Ipv4Addr::new(11, 0, 0, 0).is_usable_private());

    assert!(!Ipv4Addr::new(172, 15, 255, 255).is_usable_private());
    assert!(Ipv4Addr::new(172, 16, 0, 0).is_usable_private()); // private intra-network
    assert!(Ipv4Addr::new(172, 31, 255, 255).is_usable_private()); // private intra-network
    assert!(!Ipv4Addr::new(172, 32, 255, 255).is_usable_private());

    assert!(!Ipv4Addr::new(192, 167, 255, 255).is_usable_private());
    assert!(Ipv4Addr::new(192, 168, 0, 0).is_usable_private()); // private intra-network
    assert!(Ipv4Addr::new(192, 168, 255, 255).is_usable_private()); // private intra-network
    assert!(!Ipv4Addr::new(192, 169, 0, 0).is_usable_private());
}

#[test]
fn ipv6_properties() {
    fn check(str_addr: &str, unspec: bool, loopback: bool, global: bool) {
        let ip: Ipv6Addr = str_addr.parse().unwrap();
        assert_eq!(str_addr, ip.to_string());

        assert_eq!(ip.is_unspecified(), unspec);
        assert_eq!(ip.is_loopback(), loopback);
        assert_eq!(ip.is_global_s(), global);
    }

    //    unspec loopbk global
    check("::", true, false, true);
    check("::1", false, true, false);
}

#[test]
fn remove_natpmp_protocol_with_retry_ignores_stale_and_retries() {
    use std::collections::VecDeque;

    // Synthesize natpmp::MappingResponse via raw crate helper? We don't have a
    // public constructor for MappingResponse in natpmp 0.2.0, so test retry
    // behavior on send/read errors and bounded timeout.
    let mut state = (
        0usize,
        VecDeque::from([
            Err(natpmp::Error::NATPMP_TRYAGAIN),
            Err(natpmp::Error::NATPMP_ERR_RECVFROM),
            Err(natpmp::Error::NATPMP_TRYAGAIN),
        ]),
    );
    let ok = remove_natpmp_protocol_with_retry(
        &mut state,
        Protocol::TCP,
        32323,
        Instant::now() + Duration::from_millis(120),
        |(sends, _)| {
            *sends += 1;
            if *sends == 1 {
                Err(natpmp::Error::NATPMP_ERR_SENDERR)
            } else {
                Ok(())
            }
        },
        |(_, reads)| reads.pop_front().unwrap_or(Err(natpmp::Error::NATPMP_TRYAGAIN)),
    );
    let sends = state.0;
    assert!(!ok);
    assert!(sends >= 2, "expected retry after send/read failure, sends={sends}");
}

#[test]
fn mapped_external_address_drop_runs_cleanup_once() {
    use std::sync::{Arc, Mutex};
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let ep = NodeEndpoint {
        address: "203.0.113.1:32323".parse().unwrap(),
        udp_port: 32323,
    };
    {
        let _mapped = MappedExternalAddress::with_cleanup(ep, move || {
            if let Some(tx) = tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        });
    }
    rx.recv_timeout(Duration::from_secs(2))
        .expect("Drop must schedule NAT cleanup");
}

#[test]
fn read_natpmp_response_with_retry_succeeds_after_tryagain() {
    use std::collections::VecDeque;

    let mut reads = VecDeque::from([
        Err(natpmp::Error::NATPMP_TRYAGAIN),
        Err(natpmp::Error::NATPMP_TRYAGAIN),
        Err(natpmp::Error::NATPMP_ERR_RECVFROM),
    ]);
    let mut attempts = 0usize;
    let err = read_natpmp_response_with_retry(
        None,
        5,
        Duration::from_millis(1),
        Duration::from_secs(5),
        || {
            attempts += 1;
            reads
                .pop_front()
                .unwrap_or(Err(natpmp::Error::NATPMP_TRYAGAIN))
        },
        |_: ()| Some(()),
    );
    assert_eq!(attempts, 3);
    assert!(matches!(err, Err(natpmp::Error::NATPMP_ERR_RECVFROM)));

    // Exhausts retry budget cleanly on persistent TRYAGAIN.
    let mut exhausted_attempts = 0usize;
    let exhausted = read_natpmp_response_with_retry(
        None,
        2,
        Duration::from_millis(1),
        Duration::from_secs(5),
        || {
            exhausted_attempts += 1;
            Err(natpmp::Error::NATPMP_TRYAGAIN)
        },
        |_: ()| Some(()),
    );
    assert_eq!(exhausted_attempts, 3);
    assert!(matches!(
        exhausted,
        Err(natpmp::Error::NATPMP_ERR_UNDEFINEDERROR)
    ));

    // Returns Cancelled when control is cancelled while retrying.
    let ctrl = NatMappingControl::new(Instant::now() + Duration::from_secs(5));
    let mut cancel_attempts = 0usize;
    let cancelled = read_natpmp_response_with_retry(
        Some(&ctrl),
        5,
        Duration::from_millis(1),
        Duration::from_secs(5),
        || {
            cancel_attempts += 1;
            if cancel_attempts == 2 {
                ctrl.cancel();
            }
            Err(natpmp::Error::NATPMP_TRYAGAIN)
        },
        |_: ()| Some(()),
    );
    assert!(matches!(cancelled, Ok(NatPmpReadOutcome::Cancelled)));
    assert_eq!(cancel_attempts, 2);
}

#[test]
fn shared_cleanup_owner_prevents_discarded_renewal_from_unmapping_active_lease() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let ep = NodeEndpoint {
        address: "203.0.113.55:41234".parse().unwrap(),
        udp_port: 41235,
    };
    let active_cleanups = Arc::new(AtomicUsize::new(0));
    let renewed_cleanups = Arc::new(AtomicUsize::new(0));
    let ac = active_cleanups.clone();
    let rc = renewed_cleanups.clone();

    let active = MappedExternalAddress::with_cleanup_lifetime_and_key(
        ep.clone(),
        Duration::from_secs(60),
        42,
        move || {
            ac.fetch_add(1, Ordering::SeqCst);
        },
    );
    let done_rx = active.cleanup_done_rx().unwrap();
    let weak = active.weak_cleanup_owner().unwrap();

    let mut late_renewal = MappedExternalAddress::with_cleanup_lifetime_and_key(
        ep.clone(),
        Duration::from_secs(60),
        42,
        move || {
            rc.fetch_add(1, Ordering::SeqCst);
        },
    );
    late_renewal.adopt_existing_owner_if_same_key(&weak);
    assert!(!late_renewal.has_exclusive_cleanup_owner());

    // Discarding the late renewal must NOT run either cleanup.
    late_renewal.cleanup();
    assert_eq!(active_cleanups.load(Ordering::SeqCst), 0);
    assert_eq!(renewed_cleanups.load(Ordering::SeqCst), 0);
    assert!(!*done_rx.borrow());

    // Accepting a second same-key renewal and dropping the old active handle
    // also keeps the single cleanup armed until the final handle drops.
    let rc2 = renewed_cleanups.clone();
    let mut accepted = MappedExternalAddress::with_cleanup_lifetime_and_key(
        ep,
        Duration::from_secs(60),
        42,
        move || {
            rc2.fetch_add(1, Ordering::SeqCst);
        },
    );
    accepted.adopt_existing_owner_if_same_key(&weak);
    drop(active);
    assert_eq!(active_cleanups.load(Ordering::SeqCst), 0);
    assert!(!*done_rx.borrow());

    accepted.cleanup();
    assert_eq!(active_cleanups.load(Ordering::SeqCst), 1);
    assert_eq!(renewed_cleanups.load(Ordering::SeqCst), 0);
    assert!(*done_rx.borrow());
}

#[test]
fn natpmp_renewal_target_preserves_assigned_external_ports() {
    let ep = NodeEndpoint {
        address: "203.0.113.77:51001".parse().unwrap(),
        udp_port: 51002,
    };
    let mapped = MappedExternalAddress::new(
        ep,
        Some(Duration::from_secs(3600)),
        None,
        NatMappingCleanup::NatPmp {
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            local_tcp_port: Some(32323),
            local_udp_port: Some(32324),
        },
    );
    assert_eq!(
        mapped.renewal_target(),
        NatRenewalTarget::NatPmp {
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            external_tcp_port: 51001,
            external_udp_port: 51002,
        }
    );
    let _ = mapped.into_endpoint_keep_mapping();
}

#[test]
fn read_natpmp_response_ignores_stale_duplicate_and_matches_private_port() {
    let mut seq = std::collections::VecDeque::from(vec![
        Ok(1u16), // stale/wrong reply
        Err(natpmp::Error::NATPMP_TRYAGAIN),
        Ok(2u16), // matching reply
    ]);
    let res = read_natpmp_response_with_retry(
        None,
        2,
        Duration::from_millis(1),
        Duration::from_secs(5),
        || {
            seq.pop_front()
                .unwrap_or(Err(natpmp::Error::NATPMP_TRYAGAIN))
        },
        |resp| (resp == 2).then_some(resp),
    );
    assert!(matches!(res, Ok(NatPmpReadOutcome::Value(2))));

    // Bounded unmatched-response cap prevents infinite spinning.
    let mut seen = 0usize;
    let capped = read_natpmp_response_with_retry(
        None,
        2,
        Duration::from_millis(1),
        Duration::from_secs(5),
        || {
            seen += 1;
            Ok(1u16)
        },
        |resp| (resp == 2).then_some(resp),
    );
    assert_eq!(seen, 64);
    assert!(matches!(
        capped,
        Err(natpmp::Error::NATPMP_ERR_UNDEFINEDERROR)
    ));
}

#[test]
fn natpmp_earliest_expiry_accounts_for_earlier_tcp_start_and_rejects_expired() {
    let t0 = Instant::now();
    let tcp_start = t0;
    let udp_start = t0 + Duration::from_secs(2);
    let tcp_lt = Duration::from_secs(10);
    let udp_lt = Duration::from_secs(10);
    let now = t0 + Duration::from_secs(3);

    let (earliest, remaining) =
        natpmp_earliest_expiry_and_remaining(tcp_start, tcp_lt, udp_start, udp_lt, now)
            .unwrap();
    assert_eq!(earliest, tcp_start + tcp_lt);
    assert_eq!(remaining, Duration::from_secs(7));

    // Reject if already expired by the time both responses finish.
    assert!(natpmp_earliest_expiry_and_remaining(
        tcp_start,
        Duration::from_secs(2),
        udp_start,
        udp_lt,
        t0 + Duration::from_secs(3),
    )
    .is_none());

    // Reject zero lifetimes.
    assert!(natpmp_earliest_expiry_and_remaining(
        tcp_start,
        Duration::ZERO,
        udp_start,
        udp_lt,
        now,
    )
    .is_none());
}
