// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    ip_utils::{map_external_address, select_public_address},
    node_table::NodeEndpoint,
    NatType, NetworkConfiguration,
};
use log::info;
use parking_lot::RwLock;
use std::sync::Arc;
use tokio::runtime::Handle;

/// Compute the initial public endpoint without blocking the event loop on
/// UPnP/NAT-PMP discovery.
pub fn resolve_initial_public_endpoint(
    config: &NetworkConfiguration, local_endpoint: &NodeEndpoint,
) -> NodeEndpoint {
    match config.public_address {
        Some(addr) => NodeEndpoint {
            address: addr,
            udp_port: local_endpoint.udp_port,
        },
        None => {
            let public_address =
                select_public_address(local_endpoint.address.port());
            NodeEndpoint {
                address: public_address,
                udp_port: local_endpoint.udp_port,
            }
        }
    }
}

/// Spawn a non-blocking background task to attempt NAT port mapping when
/// enabled and no explicit `public_address` is configured.
pub fn spawn_nat_mapping(
    rt: &Handle, config: &NetworkConfiguration, local_endpoint: NodeEndpoint,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
) {
    if !config.nat_enabled || config.public_address.is_some() {
        return;
    }

    rt.spawn(async move {
        let mapped = tokio::task::spawn_blocking(move || {
            map_external_address(&local_endpoint, &NatType::Any)
        })
        .await;
        if let Ok(Some(endpoint)) = mapped {
            info!("NAT mapped to external address {}", endpoint.address);
            *public_endpoint.write() = endpoint;
        }
    });
}
