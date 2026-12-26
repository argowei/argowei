//! Read-only evidence from observation interfaces in the server's network namespace.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{extract::State, http::header, routing::get, Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncReadExt, process::Command, sync::Mutex, time::timeout};

use crate::{error::ApiError, state::AppState};

const MAX_OUTPUT: u64 = 8 * 1024 * 1024;

#[derive(Clone, Default)]
pub struct ObservationCache(Arc<Mutex<Option<CachedSnapshot>>>);

struct CachedSnapshot {
    at: Instant,
    kernel: Arc<Kernel>,
}

impl ObservationCache {
    async fn snapshot(&self) -> Arc<Kernel> {
        let mut cached = self.0.lock().await;
        if let Some(snapshot) = &*cached {
            if snapshot.at.elapsed() < Duration::from_secs(5) {
                return Arc::clone(&snapshot.kernel);
            }
        }
        let snapshot = Arc::new(Kernel::read().await);
        *cached = Some(CachedSnapshot {
            at: Instant::now(),
            kernel: Arc::clone(&snapshot),
        });
        snapshot
    }
}

#[derive(Default)]
struct Kernel {
    checked_at: Option<DateTime<Utc>>,
    neighbors: Option<Vec<Neighbor>>,
    ipv4_default_routes: Option<Vec<DefaultRoute>>,
    ipv6_default_routes: Option<Vec<DefaultRoute>>,
    sockets: Option<Vec<Socket>>,
    interfaces: Vec<Interface>,
}

#[derive(Deserialize)]
struct Neighbor {
    dev: String,
    dst: IpAddr,
    lladdr: Option<String>,
    #[serde(default)]
    state: Vec<String>,
}

#[derive(Deserialize)]
struct NextHop {
    dev: Option<String>,
    gateway: Option<IpAddr>,
}

#[derive(Deserialize)]
struct DefaultRoute {
    #[serde(flatten)]
    top_level: NextHop,
    #[serde(default)]
    nexthops: Vec<NextHop>,
}

impl DefaultRoute {
    fn gateways(&self) -> impl Iterator<Item = (&str, IpAddr)> {
        std::iter::once(&self.top_level)
            .chain(&self.nexthops)
            .filter_map(|hop| Some((hop.dev.as_deref()?, hop.gateway?.to_canonical())))
    }
}

#[derive(Deserialize)]
struct Interface {
    ifname: String,
    addr_info: Vec<LocalAddress>,
}

#[derive(Deserialize)]
struct LocalAddress {
    local: IpAddr,
}

#[derive(Clone)]
struct Endpoint {
    ip: IpAddr,
    scope: Option<String>,
}

struct Socket {
    local: Endpoint,
    peer: Endpoint,
}

impl Endpoint {
    fn parse(value: &str) -> Option<Self> {
        let (address, port) = value.rsplit_once(':')?;
        port.parse::<u16>().ok()?;
        let address = address.trim_matches(['[', ']']);
        let (raw_ip, scope) = address
            .rsplit_once('%')
            .map_or((address, None), |(ip, scope)| (ip, Some(scope.to_owned())));
        Some(Self {
            ip: raw_ip.parse::<IpAddr>().ok()?.to_canonical(),
            scope,
        })
    }
}

impl Socket {
    fn parse(line: &str) -> Option<Self> {
        // With a state filter and no header, ss lists recv/send queues, then endpoints.
        let mut columns = line.split_whitespace();
        let local = Endpoint::parse(columns.nth(2)?)?;
        let peer = Endpoint::parse(columns.next()?)?;
        Some(Self { local, peer })
    }
}

async fn read(program: &str, arguments: &[&str]) -> Option<Vec<u8>> {
    timeout(Duration::from_secs(2), async {
        let mut child = Command::new(program)
            .args(arguments)
            .kill_on_drop(true)
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut bytes = Vec::new();
        child
            .stdout
            .take()?
            .take(MAX_OUTPUT + 1)
            .read_to_end(&mut bytes)
            .await
            .ok()?;
        if bytes.len() as u64 > MAX_OUTPUT || !child.wait().await.ok()?.success() {
            return None;
        }
        Some(bytes)
    })
    .await
    .ok()
    .flatten()
}

async fn ip<T: serde::de::DeserializeOwned>(arguments: &[&str]) -> Option<T> {
    serde_json::from_slice(&read("ip", arguments).await?).ok()
}

impl Kernel {
    async fn read() -> Self {
        if !cfg!(target_os = "linux") {
            return Self::default();
        }
        let (neighbors, v4, v6, addresses, sockets) = tokio::join!(
            ip(&["-j", "neigh", "show"]),
            ip::<Vec<DefaultRoute>>(&["-j", "-4", "route", "show", "default"]),
            ip::<Vec<DefaultRoute>>(&["-j", "-6", "route", "show", "default"]),
            ip(&["-j", "addr", "show"]),
            read("ss", &["-Htn", "state", "established"]),
        );
        Self {
            checked_at: neighbors.as_ref().map(|_| Utc::now()),
            neighbors,
            ipv4_default_routes: v4,
            ipv6_default_routes: v6,
            sockets: addresses.as_ref().and(sockets).and_then(|bytes| {
                let output = String::from_utf8(bytes).ok()?;
                output.lines().map(Socket::parse).collect()
            }),
            interfaces: addresses.unwrap_or_default(),
        }
    }

    fn session_counts(&self) -> Option<BTreeMap<(&str, IpAddr), usize>> {
        let sockets = self.sockets.as_ref()?;
        let mut local = BTreeMap::<IpAddr, BTreeSet<&str>>::new();
        for interface in &self.interfaces {
            for addr in &interface.addr_info {
                local
                    .entry(addr.local.to_canonical())
                    .or_default()
                    .insert(&interface.ifname);
            }
        }
        let mut counts = BTreeMap::new();
        for socket in sockets {
            let Some(interfaces) = local.get(&socket.local.ip) else {
                continue;
            };
            let scope = socket
                .local
                .scope
                .as_deref()
                .or(socket.peer.scope.as_deref());
            let interface = match scope {
                Some(scope) if interfaces.contains(scope) => scope,
                None if interfaces.len() == 1 => *interfaces.first().expect("unique interface"),
                _ => continue,
            };
            if socket
                .peer
                .scope
                .as_deref()
                .is_none_or(|scope| scope == interface)
            {
                *counts.entry((interface, socket.peer.ip)).or_default() += 1;
            }
        }
        Some(counts)
    }
}

#[derive(sqlx::FromRow)]
struct StoredAddress {
    id: i32,
    interface: String,
    mac_address: String,
    address: Option<String>,
    last_seen: DateTime<Utc>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Evidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen: Option<DateTime<Utc>>,
    gateway: bool,
    mapping_changed: bool,
    states: BTreeSet<String>,
    tcp_sessions: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InterfaceEvidence {
    name: String,
    devices: BTreeMap<i32, Evidence>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObservationSources {
    neighbor_cache: bool,
    ipv4_default_routes: bool,
    ipv6_default_routes: bool,
    /// Requires both the local address list and parsed socket output.
    tcp_sessions: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObservationSnapshot {
    checked_at: Option<DateTime<Utc>>,
    sources: ObservationSources,
    interfaces: Vec<InterfaceEvidence>,
}

fn correlate(
    interfaces: Vec<String>,
    rows: Vec<StoredAddress>,
    kernel: &Kernel,
) -> ObservationSnapshot {
    let mut scoped: BTreeMap<_, BTreeMap<i32, Evidence>> = interfaces
        .into_iter()
        .map(|name| (name, BTreeMap::new()))
        .collect();
    let mut neighbors = BTreeMap::<_, BTreeMap<String, BTreeSet<String>>>::new();
    for row in kernel.neighbors.iter().flatten() {
        let Some(mac) = &row.lladdr else { continue };
        if row
            .state
            .iter()
            .any(|state| matches!(state.as_str(), "FAILED" | "INCOMPLETE"))
        {
            continue;
        }
        neighbors
            .entry((row.dev.as_str(), row.dst.to_canonical()))
            .or_default()
            .entry(mac.to_ascii_lowercase())
            .or_default()
            .extend(row.state.iter().cloned());
    }
    let counts = kernel.session_counts();
    let gateways: BTreeSet<_> = kernel
        .ipv4_default_routes
        .iter()
        .chain(&kernel.ipv6_default_routes)
        .flatten()
        .flat_map(DefaultRoute::gateways)
        .collect();
    let mut known = BTreeMap::new();
    for row in &rows {
        let Some(devices) = scoped.get_mut(&row.interface) else {
            continue;
        };
        let observed = devices.entry(row.id).or_default();
        observed.last_seen = observed.last_seen.max(Some(row.last_seen));
        if kernel.neighbors.is_some() && counts.is_some() {
            observed.tcp_sessions.get_or_insert(0);
        }
        let mac = row.mac_address.to_ascii_lowercase();
        let interface = row.interface.as_str();
        if let Some(ip) = row
            .address
            .as_deref()
            .and_then(|address| address.parse::<IpAddr>().ok())
        {
            let key = (interface, ip.to_canonical());
            if let Some(mappings) = neighbors.get(&key) {
                observed.mapping_changed |= mappings.keys().any(|current| current != &mac);
            }
        }
        known.insert((interface, mac), row.id);
    }
    for (key @ (interface, _), mappings) in neighbors {
        if mappings.len() != 1 {
            continue;
        }
        let (mac, states) = mappings.into_iter().next().expect("unique mapping");
        let Some(device) = known.get(&(interface, mac)) else {
            continue;
        };
        let observed = scoped
            .get_mut(interface)
            .and_then(|devices| devices.get_mut(device))
            .expect("known device is scoped");
        observed.states.extend(states);
        observed.gateway |= gateways.contains(&key);
        if let (Some(total), Some(count)) = (
            observed.tcp_sessions.as_mut(),
            counts.as_ref().and_then(|counts| counts.get(&key)),
        ) {
            *total += count;
        }
    }
    ObservationSnapshot {
        checked_at: kernel.checked_at,
        sources: ObservationSources {
            neighbor_cache: kernel.neighbors.is_some(),
            ipv4_default_routes: kernel.ipv4_default_routes.is_some(),
            ipv6_default_routes: kernel.ipv6_default_routes.is_some(),
            tcp_sessions: counts.is_some(),
        },
        interfaces: scoped
            .into_iter()
            .map(|(name, devices)| InterfaceEvidence { name, devices })
            .collect(),
    }
}

pub fn router() -> Router<AppState> {
    Router::new().route("/api/observations", get(snapshot))
}

async fn snapshot(
    State(state): State<AppState>,
) -> Result<
    (
        [(header::HeaderName, &'static str); 1],
        Json<ObservationSnapshot>,
    ),
    ApiError,
> {
    let interfaces: Vec<_> = state
        .discovery
        .snapshot()
        .into_iter()
        .map(|row| row.interface)
        .collect();
    let result = if interfaces.is_empty() {
        correlate(interfaces, Vec::new(), &Kernel::default())
    } else {
        let rows = sqlx::query_as::<_, StoredAddress>(
            "SELECT d.id, d.last_seen_interface AS interface, d.mac_address,
                    observed.ip_address AS address, d.last_seen
             FROM devices d
             LEFT JOIN LATERAL (
                 SELECT DISTINCT sighting.ip_address
                 FROM discovery_scans scan
                 JOIN device_sightings sighting ON sighting.scan_id = scan.id
                 WHERE scan.interface = d.last_seen_interface
                   AND scan.scanned_at = d.last_seen
                   AND sighting.device_id = d.id
             ) observed ON true
             WHERE d.last_seen_interface = ANY($1)",
        )
        .bind(&interfaces)
        .fetch_all(&state.db)
        .await?;
        let kernel = state.observations.snapshot().await;
        correlate(interfaces, rows, &kernel)
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn stored(id: i32, interface: &str, address: &str, mac: &str) -> StoredAddress {
        StoredAddress {
            id,
            interface: interface.into(),
            address: Some(address.into()),
            mac_address: mac.into(),
            last_seen: Utc::now(),
        }
    }

    #[test]
    fn gateway_and_tcp_evidence_require_matching_address_mac_and_interface() {
        let first = "02:00:00:00:00:01";
        let second = "02:00:00:00:00:02";
        let kernel = Kernel {
            checked_at: Some(Utc::now()),
            neighbors: Some(
                serde_json::from_value(json!([
                    {"dev":"lan0","dst":"192.0.2.1","lladdr":first,"state":["REACHABLE"]},
                    {"dev":"lan1","dst":"192.0.2.1","lladdr":second,"state":["STALE"]}
                ]))
                .unwrap(),
            ),
            ipv4_default_routes: serde_json::from_value(
                json!([{"dev":"lan0","gateway":"192.0.2.1"}]),
            )
            .unwrap(),
            ipv6_default_routes: None,
            sockets: Some(vec![Socket::parse(
                "0 0 [::ffff:192.0.2.20]:50000 192.0.2.1:443",
            )
            .unwrap()]),
            interfaces: serde_json::from_value(json!([
                {"ifname":"lan0","addr_info":[{"local":"192.0.2.20"}]},
                {"ifname":"lan1","addr_info":[{"local":"192.0.2.21"}]}
            ]))
            .unwrap(),
        };
        let snapshot = correlate(
            vec!["lan0".into(), "lan1".into()],
            vec![
                stored(1, "lan0", "192.0.2.1", first),
                stored(2, "lan1", "192.0.2.1", second),
                stored(3, "lan0", "192.0.2.1", second),
                stored(4, "unconfigured", "192.0.2.1", first),
            ],
            &kernel,
        );
        let lan0 = &snapshot.interfaces[0].devices;
        assert!(snapshot.sources.ipv4_default_routes);
        assert!(!snapshot.sources.ipv6_default_routes);
        assert!(lan0[&1].gateway);
        assert_eq!(lan0[&1].tcp_sessions, Some(1));
        assert!(lan0[&3].mapping_changed);
        assert!(!lan0[&3].gateway);
        assert_eq!(lan0[&3].tcp_sessions, Some(0));
        assert!(!snapshot.interfaces[1].devices[&2].gateway);
        assert_eq!(snapshot.interfaces[1].devices[&2].tcp_sessions, Some(0));
        assert!(!lan0.contains_key(&4));
    }

    #[test]
    fn multipath_default_route_matches_each_gateway_on_its_own_interface() {
        let first = "02:00:00:00:00:01";
        let second = "02:00:00:00:00:02";
        let other = "02:00:00:00:00:03";
        // iproute2 6.19: ip -j -4 route show default
        let routes = br#"[{"dst":"default","nexthops":[{"gateway":"192.0.2.1","dev":"d0"},{"gateway":"198.51.100.1","dev":"d1"}]}]"#;
        let kernel = Kernel {
            checked_at: Some(Utc::now()),
            neighbors: serde_json::from_value(json!([
                {"dev":"d0","dst":"192.0.2.1","lladdr":first,"state":["REACHABLE"]},
                {"dev":"d1","dst":"198.51.100.1","lladdr":second,"state":["STALE"]},
                {"dev":"d0","dst":"198.51.100.1","lladdr":other,"state":["REACHABLE"]}
            ]))
            .unwrap(),
            ipv4_default_routes: serde_json::from_slice(routes).unwrap(),
            ipv6_default_routes: Some(vec![]),
            sockets: Some(vec![]),
            ..Kernel::default()
        };
        let snapshot = correlate(
            vec!["d0".into(), "d1".into()],
            vec![
                stored(1, "d0", "192.0.2.1", first),
                stored(2, "d1", "198.51.100.1", second),
                stored(3, "d0", "198.51.100.1", other),
            ],
            &kernel,
        );
        assert!(snapshot.sources.ipv4_default_routes && snapshot.sources.ipv6_default_routes);
        assert!(snapshot.interfaces[0].devices[&1].gateway);
        assert!(snapshot.interfaces[1].devices[&2].gateway);
        assert!(!snapshot.interfaces[0].devices[&3].gateway);
    }

    #[test]
    fn ipv6_routes_require_an_interface_and_address_on_the_same_hop() {
        let routes: Vec<DefaultRoute> = serde_json::from_value(json!([
            {"dev":"d0","gateway":"fe80::1"},
            {"nexthops":[
                {"dev":"d1","gateway":"fe80::1","weight":2},
                {"dev":"d2"},
                {"gateway":"fe80::2"}
            ]}
        ]))
        .unwrap();
        let gateway = "fe80::1".parse::<IpAddr>().unwrap();
        assert_eq!(
            routes
                .iter()
                .flat_map(DefaultRoute::gateways)
                .collect::<Vec<_>>(),
            [("d0", gateway), ("d1", gateway)]
        );
    }

    #[test]
    fn unavailable_routes_do_not_erase_a_successful_empty_socket_read() {
        let kernel = Kernel {
            checked_at: Some(Utc::now()),
            neighbors: Some(vec![]),
            sockets: Some(vec![]),
            ..Kernel::default()
        };
        let snapshot = correlate(
            vec!["lan0".into()],
            vec![stored(1, "lan0", "192.0.2.1", "02:00:00:00:00:01")],
            &kernel,
        );
        assert_eq!(snapshot.interfaces[0].devices[&1].tcp_sessions, Some(0));
        assert_eq!(
            serde_json::to_value(snapshot).unwrap()["sources"],
            json!({
                "neighborCache": true,
                "ipv4DefaultRoutes": false,
                "ipv6DefaultRoutes": false,
                "tcpSessions": true
            })
        );
    }

    #[test]
    fn empty_route_tables_are_available_even_when_session_counts_are_missing() {
        let kernel = Kernel {
            checked_at: Some(Utc::now()),
            neighbors: Some(vec![]),
            ipv4_default_routes: Some(vec![]),
            ipv6_default_routes: Some(vec![]),
            ..Kernel::default()
        };
        let snapshot = correlate(
            vec!["lan0".into()],
            vec![stored(1, "lan0", "192.0.2.1", "02:00:00:00:00:01")],
            &kernel,
        );
        assert!(snapshot.sources.ipv4_default_routes && snapshot.sources.ipv6_default_routes);
        assert!(!snapshot.sources.tcp_sessions);
        assert_eq!(snapshot.interfaces[0].devices[&1].tcp_sessions, None);
    }

    #[test]
    fn ipv6_gateway_evidence_survives_an_ipv4_route_failure() {
        let mac = "02:00:00:00:00:01";
        let kernel = Kernel {
            checked_at: Some(Utc::now()),
            neighbors: serde_json::from_value(json!([
                {"dev":"lan0","dst":"fe80::1","lladdr":mac,"state":["STALE"]}
            ]))
            .unwrap(),
            ipv6_default_routes: serde_json::from_value(json!([
                {"dev":"lan0","gateway":"fe80::1"}
            ]))
            .unwrap(),
            ..Kernel::default()
        };
        let snapshot = correlate(
            vec!["lan0".into()],
            vec![stored(1, "lan0", "fe80::1", mac)],
            &kernel,
        );
        assert!(!snapshot.sources.ipv4_default_routes && snapshot.sources.ipv6_default_routes);
        assert!(snapshot.interfaces[0].devices[&1].gateway);
    }

    #[test]
    fn missing_kernel_snapshot_preserves_discovery_history_without_claiming_live_evidence() {
        let snapshot = correlate(
            vec!["lan0".into()],
            vec![stored(1, "lan0", "2001:db8::1", "02:00:00:00:00:01")],
            &Kernel::default(),
        );
        let evidence = &snapshot.interfaces[0].devices[&1];
        assert!(evidence.last_seen.is_some());
        assert!(!evidence.gateway && evidence.states.is_empty() && evidence.tcp_sessions.is_none());
        assert!(snapshot.checked_at.is_none());
        assert!(!snapshot.sources.neighbor_cache);
        assert!(!snapshot.sources.tcp_sessions);
    }
}
