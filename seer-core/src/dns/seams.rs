//! The `#[cfg(test)]` seams the delegation checker and the trace walker
//! share: a pinned recursive upstream, per-host ports for direct queries,
//! loopback targets let through the SSRF check, and addresses that fail as
//! if this host had no route to them.
//!
//! Production builds carry an empty [`Seams`] whose answers are the
//! production behavior (port 53, no override, reserved addresses refused,
//! every address routable), so no production path depends on a test flag.

use std::net::IpAddr;

use hickory_resolver::net::NetError;

/// Test-only hooks for direct nameserver queries; see the module docs.
#[derive(Debug, Clone, Default)]
pub(super) struct Seams {
    /// Pin the recursive resolver to a loopback mock.
    #[cfg(test)]
    pub(super) recursive_upstream: Option<(IpAddr, u16)>,
    /// Per-host port for direct queries, keyed by lowercase name without the
    /// trailing dot, so each mock "server" can live on its own port.
    #[cfg(test)]
    port_map: std::collections::HashMap<String, u16>,
    /// Skip the reserved-address check on direct targets.
    #[cfg(test)]
    pub(super) allow_private_hosts: bool,
    /// Addresses a direct query fails for at once, before anything is sent,
    /// each with the local socket error its function makes.
    #[cfg(test)]
    unroutable: Vec<(IpAddr, fn() -> std::io::Error)>,
}

/// The map key for `host`: lowercase, trailing dot dropped.
#[cfg(test)]
fn port_key(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

impl Seams {
    /// Route direct queries for these host names to their ports.
    #[cfg(test)]
    pub(super) fn set_port_map(&mut self, map: std::collections::HashMap<String, u16>) {
        self.port_map = map
            .into_iter()
            .map(|(host, port)| (port_key(&host), port))
            .collect();
    }

    /// Fail every direct query to `addrs` with the error `error` makes.
    #[cfg(test)]
    pub(super) fn add_unroutable(&mut self, addrs: &[IpAddr], error: fn() -> std::io::Error) {
        self.unroutable.extend(addrs.iter().map(|&ip| (ip, error)));
    }

    /// The recursive resolver's pinned upstream; `None` in production.
    pub(super) fn recursive_upstream(&self) -> Option<(IpAddr, u16)> {
        #[cfg(test)]
        return self.recursive_upstream;
        #[cfg(not(test))]
        None
    }

    /// Whether reserved addresses may be queried; `false` in production.
    pub(super) fn allow_private(&self) -> bool {
        #[cfg(test)]
        return self.allow_private_hosts;
        #[cfg(not(test))]
        false
    }

    /// The port of a direct query to `host`; 53 in production.
    pub(super) fn direct_port(&self, host: &str) -> u16 {
        #[cfg(test)]
        if let Some(&port) = self.port_map.get(&port_key(host)) {
            return port;
        }
        let _ = host;
        53
    }

    /// The local routing failure simulated for `ip`, if any; never one in
    /// production, where the socket reports it.
    pub(super) fn simulated_no_route(&self, ip: IpAddr) -> Option<NetError> {
        #[cfg(test)]
        return self
            .unroutable
            .iter()
            .find(|(addr, _)| *addr == ip)
            .map(|(_, error)| NetError::from(error()));
        #[cfg(not(test))]
        {
            let _ = ip;
            None
        }
    }
}
