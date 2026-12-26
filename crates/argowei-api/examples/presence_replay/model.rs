//! Versioned input and deterministic replay results.

use serde::{Deserialize, Serialize};

use crate::departure_windows::{self, DepartureWindow, Label};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    pub schema_version: u32,
    pub dataset: Dataset,
    #[serde(default)]
    pub policy: Policy,
    pub traces: Vec<Trace>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Dataset {
    pub id: String,
    pub kind: DatasetKind,
    pub description: String,
    pub ground_truth_source: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DatasetKind {
    Synthetic,
    Lab,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub offline_after_missed_scans: u32,
    pub offline_after_secs: u64,
}

impl Default for Policy {
    fn default() -> Self {
        let production = argowei_api::presence::PresencePolicy::default();
        Self {
            offline_after_missed_scans: production.offline_after_missed_scans,
            offline_after_secs: production.offline_after.as_secs(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Trace {
    pub device_id: String,
    #[serde(default, deserialize_with = "departure_windows::deserialize_window_id")]
    pub window_id: Option<String>,
    pub interface: String,
    pub duration_ms: u64,
    pub observations: Vec<Observation>,
    pub ground_truth: Vec<Label>,
    #[serde(default)]
    pub departure_windows: Vec<DepartureWindow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    pub at_ms: u64,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Reply,
    Miss,
    Failed,
    Skipped,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Method {
    ProductionAnd,
    TimeOnly,
    MissesOnly,
    OneMiss,
}

pub(super) const METHODS: [Method; 4] = [
    Method::ProductionAnd,
    Method::TimeOnly,
    Method::MissesOnly,
    Method::OneMiss,
];

/// A deterministic result: no wall clock, host names, or generated identifiers.
#[derive(Serialize)]
pub struct Report {
    pub(super) schema_version: u32,
    pub(super) dataset: Dataset,
    pub(super) policy: Policy,
    pub(super) methodology: String,
    pub(super) traces: Vec<TraceReport>,
    pub(super) aggregate: Vec<AggregateReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) devices: Option<Vec<DeviceReport>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) device_count: Option<usize>,
}

#[derive(Serialize)]
pub(super) struct TraceReport {
    pub device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    pub interface: String,
    pub duration_ms: u64,
    pub methods: Vec<MethodReport>,
}

#[derive(Serialize)]
pub(super) struct MethodReport {
    pub method: Method,
    pub metrics: Metrics,
    pub departures: Vec<Departure>,
    pub detection: DetectionSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bounded_departures: Vec<BoundedDeparture>,
}

#[derive(Serialize)]
pub(super) struct DeviceReport {
    pub device_id: String,
    pub methods: Vec<AggregateReport>,
}

#[derive(Serialize)]
pub(super) struct AggregateReport {
    pub method: Method,
    pub trace_count: usize,
    pub metrics: Metrics,
    pub detection: DetectionSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounded_detection: Option<BoundedDetectionSummary>,
}

#[derive(Default, Serialize)]
pub(super) struct Metrics {
    pub duration_ms: u64,
    pub confusion: Confusion,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_rates: Option<TimeRates>,
    pub false_offline_episodes: u64,
    pub false_online_episodes: u64,
    pub completed_scans: u64,
    pub failed_scans: u64,
    pub skipped_scans: u64,
}

#[derive(Serialize)]
pub(super) struct TimeRates {
    pub truth_online_ms: u64,
    pub false_offline: Option<f64>,
    pub unknown_when_online: Option<f64>,
    pub truth_offline_ms: u64,
    pub false_online: Option<f64>,
    pub unknown_when_offline: Option<f64>,
}

#[derive(Default, Serialize)]
pub(super) struct Confusion {
    pub truth_online: PredictionDurations,
    pub truth_offline: PredictionDurations,
    pub unlabeled_ms: u64,
}

#[derive(Default, Serialize)]
pub(super) struct PredictionDurations {
    pub online_ms: u64,
    pub offline_ms: u64,
    pub unknown_ms: u64,
}

#[derive(Serialize)]
pub(super) struct Departure {
    pub at_ms: u64,
    #[serde(flatten)]
    pub outcome: Detection,
}

#[derive(Serialize)]
pub(super) struct BoundedDeparture {
    #[serde(flatten)]
    pub window: DepartureWindow,
    pub outcome_after_latest: Detection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_from_departure_ms: Option<DelayBounds>,
}

#[derive(Serialize)]
pub(super) struct DelayBounds {
    pub minimum: u64,
    pub maximum: u64,
}

#[derive(Default, Serialize)]
pub(super) struct BoundedDetectionSummary {
    pub departures: usize,
    pub detected: usize,
    pub undetected: usize,
    pub censored: usize,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum Detection {
    Detected {
        detected_at_ms: u64,
        delay_ms: u64,
    },
    Undetected {
        returned_at_ms: u64,
        observed_for_ms: u64,
    },
    Censored {
        censored_at_ms: u64,
        observed_for_ms: u64,
        reason: &'static str,
    },
}

#[derive(Default, Serialize)]
pub(super) struct DetectionSummary {
    pub departures: usize,
    pub detected: usize,
    pub undetected: usize,
    pub censored: usize,
    pub detected_delay_p50_ms: Option<u64>,
    pub detected_delay_p95_ms: Option<u64>,
}
