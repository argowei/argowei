//! Explainable review priority for one device at one point in time.
//!
//! The default weights are heuristics and allow at most 55 points from the
//! current signals. A zero score can mean missing evidence or disabled rules.
//! The score does not estimate a probability or authorize an action.
//! This module performs no lookups and carries no evidence between calls.

use serde::{Deserialize, Serialize};

use crate::{device::TrustLevel, oui::MacInfo, scan_diff::ScanDiff};

/// Magnitudes. A zero weight turns off a rule. Only trust subtracts points.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Weights {
    pub unknown_device: u8,
    pub unknown_vendor: u8,
    pub new_open_port: u8,
    pub trusted_discount: u8,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            unknown_device: 20,
            unknown_vendor: 15,
            new_open_port: 20,
            trusted_discount: 20,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    UnknownDevice,
    UnknownVendor,
    NewOpenPort,
    ManuallyTrusted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Contribution {
    pub signal: Signal,
    /// Signed points before clamping the total.
    pub points: i16,
}

/// Why an input supplied no evidence, or only partial coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    NoVendorLookup,
    LocalAddress,
    NoScanComparison,
    TargetChanged,
    UncomparedPorts,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Assessment {
    pub score: u8,
    pub contributions: Vec<Contribution>,
    pub gaps: Vec<Gap>,
}

/// The scorer only needs these facts, even when the source is a full diff.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PortEvidence {
    Unavailable,
    TargetChanged,
    Compared { opened: usize, uncompared: usize },
}

impl From<Option<&ScanDiff>> for PortEvidence {
    fn from(comparison: Option<&ScanDiff>) -> Self {
        match comparison {
            None => Self::Unavailable,
            Some(diff) if diff.address_changed.is_some() => Self::TargetChanged,
            Some(diff) => Self::Compared {
                opened: diff.opened.len(),
                uncompared: diff.not_comparable.len(),
            },
        }
    }
}

/// Score a snapshot in stable rule order. Pass the OUI result for a valid
/// device address, or None if the address or lookup was unavailable. Supply
/// only the current comparison of two successful scans of this device.
/// Withdrawing a comparison or replacing it with one that shows no new
/// opening clears the port signal. A service name alone proves no exposure.
pub fn score(
    trust: TrustLevel,
    mac: Option<MacInfo<'_>>,
    comparison: impl Into<PortEvidence>,
    weights: Weights,
) -> Assessment {
    let mut contributions = Vec::new();
    let mut gaps = Vec::new();
    let mut add = |signal, points| {
        if points != 0 {
            contributions.push(Contribution { signal, points });
        }
    };

    // Other trust labels have no assigned weight. Never reinterpret an
    // operator's restriction or suspicion as a measured network event.
    if trust == TrustLevel::Unknown {
        add(Signal::UnknownDevice, i16::from(weights.unknown_device));
    }
    match mac {
        None => gaps.push(Gap::NoVendorLookup),
        Some(info) if info.locally_administered => gaps.push(Gap::LocalAddress),
        Some(info) if info.vendor.is_none() => {
            add(Signal::UnknownVendor, i16::from(weights.unknown_vendor))
        }
        Some(_) => {}
    }
    match comparison.into() {
        PortEvidence::Unavailable => gaps.push(Gap::NoScanComparison),
        PortEvidence::TargetChanged => gaps.push(Gap::TargetChanged),
        PortEvidence::Compared { opened, uncompared } => {
            if uncompared > 0 {
                gaps.push(Gap::UncomparedPorts);
            }
            if opened > 0 {
                add(Signal::NewOpenPort, i16::from(weights.new_open_port));
            }
        }
    }
    if trust == TrustLevel::Trusted {
        add(
            Signal::ManuallyTrusted,
            -i16::from(weights.trusted_discount),
        );
    }

    let total: i16 = contributions.iter().map(|item| item.points).sum();
    Assessment {
        score: total.clamp(0, 100) as u8,
        contributions,
        gaps,
    }
}

#[cfg(test)]
mod tests;
