use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

const MAX_SNAPSHOT_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
struct Entry {
    dst: IpAddr,
    dev: String,
    lladdr: Option<String>,
    #[serde(default)]
    state: Vec<String>,
}

#[derive(Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Observation {
    interface: String,
    address: IpAddr,
    source: &'static str,
    states: Vec<String>,
    mac: Option<String>,
}

#[derive(Serialize)]
struct MappingFinding<'a> {
    interface: &'a str,
    address: IpAddr,
    kind: &'static str,
    previous_macs: Option<BTreeSet<&'a str>>,
    observed_macs: BTreeSet<&'a str>,
}

#[derive(Serialize)]
struct Report<'a> {
    schema_version: u8,
    probe_state_entries: usize,
    observations: &'a [Observation],
    mapping_findings: Vec<MappingFinding<'a>>,
}

pub(crate) fn run(input: Option<&Path>, previous: Option<&Path>) -> Result<(), Box<dyn Error>> {
    let baseline = previous.map(load).transpose()?;
    let current = match input {
        Some(path) => load(path)?,
        None => live_snapshot()?,
    };
    let mut output = io::stdout().lock();
    serde_json::to_writer_pretty(&mut output, &report(&current, baseline.as_deref()))?;
    writeln!(output)?;
    Ok(())
}

fn load(path: &Path) -> Result<Vec<Observation>, Box<dyn Error>> {
    read_snapshot(File::open(path)?).map_err(|error| format!("{}: {error}", path.display()).into())
}

fn live_snapshot() -> Result<Vec<Observation>, Box<dyn Error>> {
    if !cfg!(target_os = "linux") {
        return Err("live neighbor snapshots require Linux and iproute2; use --input".into());
    }
    let mut child = Command::new("ip")
        .args(["-j", "neigh", "show"])
        .stdout(Stdio::piped())
        .spawn()?;
    let result = read_snapshot(child.stdout.take().expect("piped stdout"));
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let observations = result?;
    if !status.success() {
        return Err(format!("ip -j neigh show exited with {status}").into());
    }
    Ok(observations)
}

fn read_snapshot(input: impl Read) -> Result<Vec<Observation>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    input.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err("neighbor snapshot exceeds the 8 MiB limit".into());
    }

    let entries: Vec<Entry> = serde_json::from_slice(&bytes)?;
    let mut observations = Vec::with_capacity(entries.len());
    for mut entry in entries {
        if entry.dev.trim().is_empty() {
            return Err("neighbor entry has an empty interface".into());
        }
        entry.state.sort_unstable();
        entry.state.dedup();
        let unresolved = entry
            .state
            .iter()
            .any(|s| matches!(s.as_str(), "FAILED" | "INCOMPLETE"));
        observations.push(Observation {
            interface: entry.dev,
            address: entry.dst,
            source: if entry.dst.is_ipv4() {
                "arp_cache"
            } else {
                "ndp_cache"
            },
            states: entry.state,
            mac: entry
                .lladdr
                .filter(|mac| !unresolved && is_unicast_mac(mac))
                .map(|mac| mac.to_ascii_lowercase()),
        });
    }
    observations.sort_unstable();
    observations.dedup();
    Ok(observations)
}

fn is_unicast_mac(mac: &str) -> bool {
    let mut octets = [0; 6];
    let mut parts = mac.split(':');
    for octet in &mut octets {
        let Some(part) = parts
            .next()
            .filter(|part| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
        else {
            return false;
        };
        let Ok(value) = u8::from_str_radix(part, 16) else {
            return false;
        };
        *octet = value;
    }
    parts.next().is_none() && octets[0] & 1 == 0 && octets != [0; 6]
}

type Mappings<'a> = BTreeMap<(&'a str, IpAddr), BTreeSet<&'a str>>;

fn mappings(snapshot: &[Observation]) -> Mappings<'_> {
    let mut mappings = Mappings::new();
    for row in snapshot {
        if let Some(mac) = row.mac.as_deref() {
            mappings
                .entry((&row.interface, row.address))
                .or_default()
                .insert(mac);
        }
    }
    mappings
}

fn report<'a>(current: &'a [Observation], previous: Option<&'a [Observation]>) -> Report<'a> {
    let observed = mappings(current);
    let baseline = previous.map(mappings).unwrap_or_default();
    let mapping_findings = observed
        .iter()
        .filter_map(|(&(interface, address), macs)| {
            let prior = baseline.get(&(interface, address));
            let kind = if macs.len() > 1 {
                "conflicting_mapping"
            } else if prior.is_some_and(|prior| prior.len() == 1 && prior != macs) {
                "mapping_changed"
            } else {
                return None;
            };
            Some(MappingFinding {
                interface,
                address,
                kind,
                previous_macs: prior.cloned(),
                observed_macs: macs.clone(),
            })
        })
        .collect();
    Report {
        schema_version: 1,
        probe_state_entries: current
            .iter()
            .filter(|row| row.states.iter().any(|s| s == "PROBE"))
            .count(),
        observations: current,
        mapping_findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_interface_scope_and_reports_changes_without_treating_probes_as_packets() {
        let baseline = read_snapshot(
            br#"[
            {"dst":"fe80::1","dev":"eth0","lladdr":"02:00:00:00:00:0A","state":["STALE"]},
            {"dst":"192.0.2.3","dev":"eth0","lladdr":"02:00:00:00:00:03","state":["REACHABLE"]},
            {"dst":"fe80::1","dev":"eth1","lladdr":"02:00:00:00:00:05","state":["REACHABLE"]}
        ]"#
            .as_slice(),
        )
        .unwrap();
        let current = read_snapshot(
            br#"[
            {"dst":"fe80::1","dev":"eth0","lladdr":"02:00:00:00:00:0B","state":["PROBE"]},
            {"dst":"192.0.2.3","dev":"eth0","lladdr":"02:00:00:00:00:15","state":["FAILED"]},
            {"dst":"fe80::1","dev":"eth1","lladdr":"02:00:00:00:00:05","state":["STALE"]}
        ]"#
            .as_slice(),
        )
        .unwrap();
        let output = serde_json::to_value(report(&current, Some(&baseline))).unwrap();
        assert_eq!(output["probe_state_entries"], 1);
        assert!(output["observations"][0]["mac"].is_null());
        assert_eq!(output["observations"][0]["source"], "arp_cache");
        assert_eq!(
            output["mapping_findings"],
            json!([{
                "interface": "eth0", "address": "fe80::1", "kind": "mapping_changed",
                "previous_macs": ["02:00:00:00:00:0a"], "observed_macs": ["02:00:00:00:00:0b"]
            }])
        );
    }

    #[test]
    fn deduplicates_rows_and_keeps_conflicting_mappings_as_evidence() {
        let snapshot = read_snapshot(
            br#"[
            {"dst":"fe80::1","dev":"eth0","lladdr":"02:00:00:00:00:02","state":["PROBE"]},
            {"dst":"fe80::1","dev":"eth0","lladdr":"02:00:00:00:00:01","state":["STALE"]},
            {"dst":"fe80::1","dev":"eth0","lladdr":"02:00:00:00:00:02","state":["PROBE","PROBE"]},
            {"dst":"fe80::2","dev":"eth0","state":["INCOMPLETE"]}
        ]"#
            .as_slice(),
        )
        .unwrap();
        let output = report(&snapshot, None);
        assert_eq!(output.observations.len(), 3);
        assert_eq!(output.probe_state_entries, 1);
        assert_eq!(output.mapping_findings.len(), 1);
        assert_eq!(output.mapping_findings[0].kind, "conflicting_mapping");
    }

    #[test]
    fn rejects_invalid_mac_candidates_and_oversize_inputs() {
        for mac in [
            "01:00:00:00:00:01",
            "00:00:00:00:00:00",
            "02:00:00:00:00:+1",
        ] {
            assert!(!is_unicast_mac(mac));
        }
        let oversized = io::repeat(b' ').take(MAX_SNAPSHOT_BYTES + 1);
        assert!(read_snapshot(oversized)
            .err()
            .unwrap()
            .to_string()
            .contains("8 MiB"));
    }
}
