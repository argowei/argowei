//! Replay scan evidence against separately recorded presence labels.

mod model;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashSet},
    time::Duration,
};

use crate::departure_windows::{self, State};
use argowei_api::presence::PresencePolicy;
use chrono::{DateTime, Utc};
pub use model::Report;
use model::*;

const METHODOLOGY: &str = "Intervals are [at_ms, next_event_ms), ending at duration_ms. Labels and observations at the same timestamp apply together. Prediction starts unknown until a reply; failed and skipped attempts preserve state and miss count; only completed scans change predictions. An online-to-offline label transition starts a departure; an already-offline prediction detects it with zero delay. A return before detection is undetected; loss of labels or the trace ending before detection is censored. Delay p50/p95 use nearest-rank quantiles of detected departures only; undetected and censored counts are reported separately. Lab provenance is supplied by the recorder, not verified by this tool.";
const WINDOW_METHODOLOGY: &str = "Declared departure windows are scored separately, starting at the latest possible departure. Bounds describe the delay to the first offline prediction at or after that point. Predictions within the uncertain window do not establish detection.";

/// Parse and validate versioned JSON, then replay all four methods without I/O.
pub fn replay_json(input: &[u8]) -> Result<Report, String> {
    let input: Input = serde_json::from_slice(input).map_err(|error| error.to_string())?;
    validate(&input)?;
    let traces: Vec<_> = input
        .traces
        .iter()
        .map(|trace| TraceReport {
            device_id: trace.device_id.clone(),
            window_id: trace.window_id.clone(),
            interface: trace.interface.clone(),
            duration_ms: trace.duration_ms,
            methods: METHODS
                .iter()
                .map(|method| replay(trace, input.policy, *method))
                .collect(),
        })
        .collect();
    let aggregate = aggregate_methods(traces.iter());
    let devices: Option<Vec<_>> = (input.schema_version == 4).then(|| {
        let mut groups = BTreeMap::<&str, Vec<&TraceReport>>::new();
        for trace in &traces {
            groups.entry(&trace.device_id).or_default().push(trace);
        }
        groups
            .into_iter()
            .map(|(device_id, traces)| DeviceReport {
                device_id: device_id.to_owned(),
                methods: aggregate_methods(traces.iter().copied()),
            })
            .collect()
    });
    Ok(Report {
        schema_version: input.schema_version.max(2),
        dataset: input.dataset,
        policy: input.policy,
        methodology: if input.schema_version >= 3 {
            format!("{METHODOLOGY} {WINDOW_METHODOLOGY}")
        } else {
            METHODOLOGY.to_owned()
        },
        traces,
        aggregate,
        device_count: devices.as_ref().map(Vec::len),
        devices,
    })
}

impl Report {
    /// Divide only after pooling each method's device-milliseconds at each scope.
    pub fn with_time_rates(mut self) -> Self {
        for trace in &mut self.traces {
            for method in &mut trace.methods {
                method.metrics.include_time_rates();
            }
        }
        let per_device = self
            .devices
            .iter_mut()
            .flatten()
            .flat_map(|device| &mut device.methods);
        for method in self.aggregate.iter_mut().chain(per_device) {
            method.metrics.include_time_rates();
        }
        self.methodology.push_str(" Time rates divide pooled error or unknown prediction duration by all time with the corresponding known reference state. A missing reference duration gives null.");
        self
    }
}

fn aggregate_methods<'a>(
    traces: impl ExactSizeIterator<Item = &'a TraceReport> + Clone,
) -> Vec<AggregateReport> {
    METHODS
        .iter()
        .enumerate()
        .map(|(index, method)| {
            let mut metrics = Metrics::default();
            let mut departures = Vec::new();
            let mut bounded = BoundedDetectionSummary::default();
            for trace in traces.clone() {
                let result = &trace.methods[index];
                metrics.add(&result.metrics);
                departures.extend(&result.departures);
                for departure in &result.bounded_departures {
                    bounded.departures += 1;
                    match departure.outcome_after_latest {
                        Detection::Detected { .. } => bounded.detected += 1,
                        Detection::Undetected { .. } => bounded.undetected += 1,
                        Detection::Censored { .. } => bounded.censored += 1,
                    }
                }
            }
            AggregateReport {
                method: *method,
                trace_count: traces.len(),
                metrics,
                detection: summarize(departures),
                bounded_detection: (bounded.departures > 0).then_some(bounded),
            }
        })
        .collect()
}

fn validate(input: &Input) -> Result<(), String> {
    if !matches!(input.schema_version, 1..=4) {
        return Err("schema_version must be 1, 2, 3 or 4".into());
    }
    for (name, value) in [
        ("dataset.id", &input.dataset.id),
        ("dataset.description", &input.dataset.description),
        (
            "dataset.ground_truth_source",
            &input.dataset.ground_truth_source,
        ),
    ] {
        nonempty(name, value)?;
    }
    if input.policy.offline_after_missed_scans == 0 {
        return Err("offline_after_missed_scans must be positive".into());
    }
    chrono::Duration::from_std(Duration::from_secs(input.policy.offline_after_secs))
        .map_err(|_| "offline_after_secs exceeds the supported time range")?;
    if input.traces.is_empty() {
        return Err("traces must not be empty".into());
    }
    let mut ids = HashSet::new();
    let mut total = 0_u64;
    for trace in &input.traces {
        nonempty("device_id", &trace.device_id)?;
        nonempty("interface", &trace.interface)?;
        let (key, id) = match (input.schema_version, &trace.window_id) {
            (4, Some(id)) => ("window_id", id),
            (4, None) => return Err("window_id is required in schema_version 4".into()),
            (_, Some(_)) => return Err("window_id requires schema_version 4".into()),
            (_, None) => ("device_id", &trace.device_id),
        };
        nonempty(key, id)?;
        if !ids.insert(id) {
            return Err(format!("duplicate {key}: {id}"));
        }
        if trace.duration_ms == 0 {
            return Err("duration_ms must be positive".into());
        }
        timestamp(trace.duration_ms).ok_or("duration_ms exceeds the supported time range")?;
        total = total
            .checked_add(trace.duration_ms)
            .ok_or("total trace duration overflows u64")?;
        validate_times(
            "observations",
            trace.duration_ms,
            trace.observations.iter().map(|event| event.at_ms),
        )?;
        if input.schema_version == 1
            && trace
                .observations
                .iter()
                .any(|event| matches!(event.outcome, Outcome::Skipped))
        {
            return Err("skipped observations require schema_version 2".into());
        }
        validate_times(
            "ground_truth",
            trace.duration_ms,
            trace.ground_truth.iter().map(|event| event.at_ms),
        )?;
        if input.schema_version < 3 && !trace.departure_windows.is_empty() {
            return Err("departure windows require schema_version 3".into());
        }
        departure_windows::validate(&trace.departure_windows, &trace.ground_truth)?;
    }
    Ok(())
}

fn nonempty(name: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        Err(format!("{name} must not be blank"))
    } else {
        Ok(())
    }
}

fn validate_times(
    name: &str,
    duration: u64,
    times: impl Iterator<Item = u64>,
) -> Result<(), String> {
    let mut previous = None;
    for at in times {
        if at >= duration {
            return Err(format!("{name} timestamps must be less than duration_ms"));
        }
        if previous.is_some_and(|previous| at <= previous) {
            return Err(format!("{name} timestamps must strictly increase"));
        }
        previous = Some(at);
    }
    if previous.is_none() {
        return Err(format!("{name} must not be empty"));
    }
    Ok(())
}

fn timestamp(ms: u64) -> Option<DateTime<Utc>> {
    DateTime::UNIX_EPOCH
        .checked_add_signed(chrono::Duration::try_milliseconds(ms.try_into().ok()?)?)
}

fn replay(trace: &Trace, config: Policy, method: Method) -> MethodReport {
    let policy = PresencePolicy {
        offline_after_missed_scans: config.offline_after_missed_scans,
        offline_after: Duration::from_secs(config.offline_after_secs),
    };
    let mut metrics = Metrics::default();
    let mut departures = Vec::new();
    let (mut evidence, mut labels, mut previous) = (0, 0, 0);
    let (mut truth, mut prediction) = (State::Unknown, State::Unknown);
    let (mut last_seen, mut pending) = (None, None);
    let mut misses = 0_i64;
    let mut last_error = None;
    while evidence < trace.observations.len() || labels < trace.ground_truth.len() {
        let at = trace
            .observations
            .get(evidence)
            .map(|event| event.at_ms)
            .unwrap_or(trace.duration_ms)
            .min(
                trace
                    .ground_truth
                    .get(labels)
                    .map(|event| event.at_ms)
                    .unwrap_or(trace.duration_ms),
            );
        metrics.interval(truth, prediction, at - previous, &mut last_error);
        if let Some(label) = trace
            .ground_truth
            .get(labels)
            .filter(|label| label.at_ms == at)
        {
            if truth == State::Offline && label.state != State::Offline {
                finish_departure(
                    &mut departures,
                    &mut pending,
                    at,
                    label.state == State::Unknown,
                    "ground_truth_unknown",
                );
            }
            if label.state == State::Offline
                && (truth == State::Online || window_at(trace, at).is_some())
            {
                pending = Some(at);
            }
            truth = label.state;
            labels += 1;
        }
        if let Some(observation) = trace
            .observations
            .get(evidence)
            .filter(|event| event.at_ms == at)
        {
            match observation.outcome {
                Outcome::Failed => metrics.failed_scans += 1,
                Outcome::Skipped => metrics.skipped_scans += 1,
                Outcome::Reply => {
                    metrics.completed_scans += 1;
                    last_seen = Some(at);
                    misses = 0;
                    prediction = State::Online;
                }
                Outcome::Miss => {
                    metrics.completed_scans += 1;
                    misses = misses.saturating_add(1);
                    if let Some(seen) = last_seen {
                        let offline = match method {
                            Method::ProductionAnd => policy.is_offline(
                                misses,
                                timestamp(seen).expect("validated timestamp"),
                                timestamp(at).expect("validated timestamp"),
                            ),
                            Method::TimeOnly => {
                                Duration::from_millis(at - seen) >= policy.offline_after
                            }
                            Method::MissesOnly => {
                                misses >= i64::from(config.offline_after_missed_scans)
                            }
                            Method::OneMiss => true,
                        };
                        prediction = if offline {
                            State::Offline
                        } else {
                            State::Online
                        };
                    }
                }
            }
            evidence += 1;
        }
        if truth == State::Offline && prediction == State::Offline {
            if let Some(departed) = pending.take() {
                departures.push(Departure {
                    at_ms: departed,
                    outcome: Detection::Detected {
                        detected_at_ms: at,
                        delay_ms: at - departed,
                    },
                });
            }
        }
        previous = at;
    }
    metrics.interval(
        truth,
        prediction,
        trace.duration_ms - previous,
        &mut last_error,
    );
    finish_departure(
        &mut departures,
        &mut pending,
        trace.duration_ms,
        true,
        "trace_end",
    );
    let mut exact_departures = Vec::new();
    let mut bounded_departures = Vec::new();
    for departure in departures {
        if let Some(window) = window_at(trace, departure.at_ms) {
            let delay_from_departure_ms = match departure.outcome {
                Detection::Detected { detected_at_ms, .. } => Some(DelayBounds {
                    minimum: detected_at_ms - window.latest_ms,
                    maximum: detected_at_ms - window.earliest_ms,
                }),
                _ => None,
            };
            bounded_departures.push(BoundedDeparture {
                window,
                outcome_after_latest: departure.outcome,
                delay_from_departure_ms,
            });
        } else {
            exact_departures.push(departure);
        }
    }
    let detection = summarize(&exact_departures);
    MethodReport {
        method,
        metrics,
        departures: exact_departures,
        detection,
        bounded_departures,
    }
}

fn window_at(trace: &Trace, latest_ms: u64) -> Option<departure_windows::DepartureWindow> {
    trace
        .departure_windows
        .binary_search_by_key(&latest_ms, |window| window.latest_ms)
        .ok()
        .map(|index| trace.departure_windows[index])
}

fn finish_departure(
    departures: &mut Vec<Departure>,
    pending: &mut Option<u64>,
    at: u64,
    censored: bool,
    reason: &'static str,
) {
    if let Some(departed) = pending.take() {
        let outcome = if censored {
            Detection::Censored {
                censored_at_ms: at,
                observed_for_ms: at - departed,
                reason,
            }
        } else {
            Detection::Undetected {
                returned_at_ms: at,
                observed_for_ms: at - departed,
            }
        };
        departures.push(Departure {
            at_ms: departed,
            outcome,
        });
    }
}

fn summarize<'a>(departures: impl IntoIterator<Item = &'a Departure>) -> DetectionSummary {
    let mut summary = DetectionSummary::default();
    let mut delays = Vec::new();
    for departure in departures {
        summary.departures += 1;
        match departure.outcome {
            Detection::Detected { delay_ms, .. } => {
                summary.detected += 1;
                delays.push(delay_ms);
            }
            Detection::Undetected { .. } => summary.undetected += 1,
            Detection::Censored { .. } => summary.censored += 1,
        }
    }
    delays.sort_unstable();
    if !delays.is_empty() {
        summary.detected_delay_p50_ms = Some(delays[delays.len().div_ceil(2) - 1]);
        // ceil(n * 95 / 100), without overflowing the multiplication.
        let rank = delays.len() / 100 * 95 + (delays.len() % 100 * 95).div_ceil(100);
        summary.detected_delay_p95_ms = Some(delays[rank - 1]);
    }
    summary
}

impl Metrics {
    fn include_time_rates(&mut self) {
        fn share(ms: u64, total: u64) -> Option<f64> {
            if total == 0 {
                return None;
            }
            Some(ms as f64 / total as f64)
        }
        let online = &self.confusion.truth_online;
        let offline = &self.confusion.truth_offline;
        let truth_online_ms = online.total_ms();
        let truth_offline_ms = offline.total_ms();
        self.time_rates = Some(TimeRates {
            truth_online_ms,
            false_offline: share(online.offline_ms, truth_online_ms),
            unknown_when_online: share(online.unknown_ms, truth_online_ms),
            truth_offline_ms,
            false_online: share(offline.online_ms, truth_offline_ms),
            unknown_when_offline: share(offline.unknown_ms, truth_offline_ms),
        });
    }

    fn interval(
        &mut self,
        truth: State,
        prediction: State,
        ms: u64,
        last_error: &mut Option<State>,
    ) {
        if ms == 0 {
            return;
        }
        self.duration_ms += ms;
        let durations = match truth {
            State::Online => Some(&mut self.confusion.truth_online),
            State::Offline => Some(&mut self.confusion.truth_offline),
            State::Unknown => {
                self.confusion.unlabeled_ms += ms;
                None
            }
        };
        if let Some(durations) = durations {
            match prediction {
                State::Online => durations.online_ms += ms,
                State::Offline => durations.offline_ms += ms,
                State::Unknown => durations.unknown_ms += ms,
            }
        }
        let error = match (truth, prediction) {
            (State::Online, State::Offline) => Some(State::Offline),
            (State::Offline, State::Online) => Some(State::Online),
            _ => None,
        };
        if error != *last_error {
            match error {
                Some(State::Offline) => self.false_offline_episodes += 1,
                Some(State::Online) => self.false_online_episodes += 1,
                _ => {}
            }
        }
        *last_error = error;
    }

    fn add(&mut self, other: &Self) {
        self.duration_ms += other.duration_ms;
        self.confusion
            .truth_online
            .add(&other.confusion.truth_online);
        self.confusion
            .truth_offline
            .add(&other.confusion.truth_offline);
        self.confusion.unlabeled_ms += other.confusion.unlabeled_ms;
        self.false_offline_episodes += other.false_offline_episodes;
        self.false_online_episodes += other.false_online_episodes;
        self.completed_scans += other.completed_scans;
        self.failed_scans += other.failed_scans;
        self.skipped_scans += other.skipped_scans;
    }
}

impl PredictionDurations {
    fn total_ms(&self) -> u64 {
        self.online_ms + self.offline_ms + self.unknown_ms
    }

    fn add(&mut self, other: &Self) {
        self.online_ms += other.online_ms;
        self.offline_ms += other.offline_ms;
        self.unknown_ms += other.unknown_ms;
    }
}
