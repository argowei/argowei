//! Export one device's persisted scan attempts to the presence replay schema.
//! Labels and a pseudonym come from a separate, operator-written JSON file.

use std::path::Path;
use std::process::ExitCode;

use chrono::{DateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

#[path = "presence_replay/windows.rs"]
mod departure_windows;
use departure_windows::{DepartureWindow, Label, State};

#[cfg(test)]
#[path = "presence_replay/mod.rs"]
mod presence_replay;

#[cfg(test)]
#[path = "presence_reference/mod.rs"]
mod presence_reference;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Study {
    schema_version: u8,
    dataset: Dataset,
    policy: Policy,
    traces: Vec<Window>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    offline_after_missed_scans: u32,
    offline_after_secs: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Dataset {
    id: String,
    kind: String,
    description: String,
    ground_truth_source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Window {
    device_id: String,
    #[serde(default, deserialize_with = "departure_windows::deserialize_window_id")]
    window_id: Option<String>,
    mac_address: String,
    interface: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    ground_truth: Vec<ReferenceLabel>,
    #[serde(default)]
    departure_windows: Vec<ReferenceDepartureWindow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceLabel {
    at: DateTime<Utc>,
    state: State,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceDepartureWindow {
    earliest: DateTime<Utc>,
    latest: DateTime<Utc>,
}

#[derive(Serialize)]
struct ReplayInput {
    schema_version: u8,
    dataset: Dataset,
    policy: Policy,
    traces: Vec<ReplayTrace>,
}

#[derive(Serialize)]
struct ReplayTrace {
    device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    window_id: Option<String>,
    interface: String,
    duration_ms: u64,
    observations: Vec<Observation>,
    ground_truth: Vec<Label>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    departure_windows: Vec<DepartureWindow>,
}

#[derive(Serialize)]
struct Observation {
    at_ms: u64,
    outcome: &'static str,
}

// Only prepared studies reach the database. Keep lookup keys separate from
// the serializable trace, which contains the operator's pseudonym.
struct PreparedStudy {
    schema_version: u8,
    dataset: Dataset,
    policy: Policy,
    expected_policy: (i64, i64),
    windows: Vec<PreparedWindow>,
}

struct PreparedWindow {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    mac: String,
    trace: ReplayTrace,
}

#[derive(sqlx::FromRow)]
struct Attempt {
    attempted_at: DateTime<Utc>,
    outcome: String,
    replied: bool,
    scan_interface: Option<String>,
    scanned_at: Option<DateTime<Utc>>,
    offline_after_missed_scans: Option<i64>,
    offline_after_secs: Option<i64>,
}

fn offset(at: DateTime<Utc>, start: DateTime<Utc>, end: DateTime<Utc>) -> Result<u64, String> {
    if at < start || at >= end {
        return Err("event timestamp is outside its half-open trace window".into());
    }
    u64::try_from((at - start).num_milliseconds()).map_err(|_| "invalid event offset".into())
}

fn labels(window: &Window) -> Result<Vec<Label>, String> {
    let mut result = Vec::with_capacity(window.ground_truth.len());
    let mut previous = None;
    for item in &window.ground_truth {
        exact_reference_time(item.at)?;
        let at_ms = offset(item.at, window.start, window.end)?;
        if previous.is_some_and(|at| at >= at_ms) {
            return Err(format!(
                "ground-truth labels must strictly increase for {}",
                window.device_id
            ));
        }
        result.push(Label {
            at_ms,
            state: item.state,
        });
        previous = Some(at_ms);
    }
    if result.is_empty() {
        return Err(format!(
            "ground-truth labels are required for {}",
            window.device_id
        ));
    }
    Ok(result)
}

fn exact_reference_time(at: DateTime<Utc>) -> Result<(), String> {
    if at.nanosecond() >= 1_000_000_000 || !at.nanosecond().is_multiple_of(1_000_000) {
        return Err("study boundaries and reference labels must use whole milliseconds without leap seconds; account for rounding in reference uncertainty".into());
    }
    Ok(())
}

fn windows(window: &Window, labels: &[Label]) -> Result<Vec<DepartureWindow>, String> {
    let mut result = Vec::with_capacity(window.departure_windows.len());
    for departure in &window.departure_windows {
        exact_reference_time(departure.earliest)?;
        exact_reference_time(departure.latest)?;
        result.push(DepartureWindow {
            earliest_ms: offset(departure.earliest, window.start, window.end)?,
            latest_ms: offset(departure.latest, window.start, window.end)?,
        });
    }
    departure_windows::validate(&result, labels)?;
    Ok(result)
}

fn validate_window_ids(study: &Study) -> Result<(), String> {
    use std::collections::{HashMap, HashSet};

    let mut ids = HashSet::new();
    let mut mac_by_device = HashMap::new();
    let mut device_by_mac = HashMap::new();
    let mut ordered = Vec::new();
    for window in &study.traces {
        match (study.schema_version, window.window_id.as_deref()) {
            (3, Some(id)) if !id.trim().is_empty() && ids.insert(id) => ordered.push(window),
            (3, _) => {
                return Err(
                    "window IDs must be nonempty and unique in study schema_version 3".into(),
                )
            }
            (_, Some(_)) => return Err("window_id requires study schema_version 3".into()),
            (_, None) if ids.insert(&window.device_id) => {}
            (_, None) => return Err("device IDs must be unique".into()),
        }
        let mac = window.mac_address.as_str();
        let device = window.device_id.as_str();
        if *mac_by_device.entry(device).or_insert(mac) != mac
            || *device_by_mac.entry(mac).or_insert(device) != device
        {
            return Err("device IDs and MAC addresses must map one-to-one within a study".into());
        }
    }
    ordered.sort_by_key(|window| (&window.device_id, window.start));
    for pair in ordered.windows(2) {
        let [first, second] = pair else {
            unreachable!()
        };
        if first.device_id == second.device_id && second.start < first.end {
            return Err(format!(
                "overlapping windows for device {}",
                first.device_id
            ));
        }
    }
    Ok(())
}

fn prepare_study(mut study: Study) -> Result<PreparedStudy, String> {
    if !matches!(study.schema_version, 1..=3)
        || study.dataset.kind != "lab"
        || study.traces.is_empty()
    {
        return Err(
            "expected schema_version 1, 2 or 3, dataset.kind lab and nonempty traces".into(),
        );
    }
    if study.policy.offline_after_missed_scans == 0 {
        return Err("offline_after_missed_scans must be positive".into());
    }
    chrono::Duration::from_std(std::time::Duration::from_secs(
        study.policy.offline_after_secs,
    ))
    .map_err(|_| "offline_after_secs exceeds the supported time range")?;
    for value in [
        &study.dataset.id,
        &study.dataset.description,
        &study.dataset.ground_truth_source,
    ] {
        if value.trim().is_empty() {
            return Err("dataset provenance fields must not be blank".into());
        }
    }
    // Use the same key for identity checks and the inventory lookup.
    for window in &mut study.traces {
        window.mac_address.make_ascii_lowercase();
    }
    validate_window_ids(&study)?;
    let expected_policy = (
        i64::from(study.policy.offline_after_missed_scans),
        i64::try_from(study.policy.offline_after_secs)
            .map_err(|_| "study policy exceeds BIGINT seconds")?,
    );
    let mut prepared = Vec::with_capacity(study.traces.len());
    for window in study.traces {
        exact_reference_time(window.start)?;
        exact_reference_time(window.end)?;
        if window.device_id.trim().is_empty()
            || window.interface.trim().is_empty()
            || window.mac_address.trim().is_empty()
        {
            return Err("trace identifiers, interface and MAC must be nonempty".into());
        }
        let duration_ms = u64::try_from((window.end - window.start).num_milliseconds())
            .map_err(|_| "trace end must be after start".to_string())?;
        if duration_ms == 0 {
            return Err("trace duration must be positive".into());
        }
        let ground_truth = labels(&window)?;
        if study.schema_version < 2 && !window.departure_windows.is_empty() {
            return Err("departure windows require study schema_version 2".into());
        }
        let departure_windows = windows(&window, &ground_truth)?;
        prepared.push(PreparedWindow {
            start: window.start,
            end: window.end,
            mac: window.mac_address,
            trace: ReplayTrace {
                device_id: window.device_id,
                window_id: window.window_id,
                interface: window.interface,
                duration_ms,
                observations: Vec::new(),
                ground_truth,
                departure_windows,
            },
        });
    }
    Ok(PreparedStudy {
        schema_version: study.schema_version,
        dataset: study.dataset,
        policy: study.policy,
        expected_policy,
        windows: prepared,
    })
}

async fn export(pool: &PgPool, study: PreparedStudy) -> Result<ReplayInput, String> {
    // A single read-only snapshot keeps the inventory lookup, completeness
    // check, attempts and sightings consistent while discovery is running.
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("cannot start export snapshot: {e}"))?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("cannot configure export snapshot: {e}"))?;
    let mut traces = Vec::with_capacity(study.windows.len());
    for window in study.windows {
        let mut trace = window.trace;
        let pruned_through: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT pruned_through FROM discovery_retention WHERE interface = $1",
        )
        .bind(&trace.interface)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("cannot check discovery retention: {e}"))?;
        if let Some(through) = pruned_through.filter(|through| *through >= window.start) {
            return Err(format!(
                "device {}: discovery evidence was pruned through {}; use a later window or a preserved export",
                trace.device_id, through.to_rfc3339()
            ));
        }
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM devices WHERE mac_address = $1)")
                .bind(&window.mac)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("cannot look up device: {e}"))?;
        if !known {
            return Err(format!(
                "device {} has no inventory record",
                trace.device_id
            ));
        }
        let unjournaled: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM discovery_scans s \
             LEFT JOIN scan_attempts a ON a.scan_id = s.id \
                 AND a.interface = s.interface AND a.attempted_at = s.scanned_at \
             WHERE s.interface = $1 AND s.scanned_at >= $2 AND s.scanned_at < $3 \
             AND a.id IS NULL)",
        )
        .bind(&trace.interface)
        .bind(window.start)
        .bind(window.end)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("cannot check scan history: {e}"))?;
        if unjournaled {
            return Err(format!(
                "window for {} contains completed scans without attempt records",
                trace.device_id
            ));
        }
        let rows: Vec<Attempt> = sqlx::query_as(
            "SELECT a.attempted_at, a.outcome, s.interface AS scan_interface, \
                    s.scanned_at, a.offline_after_missed_scans, a.offline_after_secs, \
                    EXISTS (SELECT 1 FROM device_sightings s \
                            JOIN devices d ON d.id = s.device_id \
                            WHERE s.scan_id = a.scan_id AND d.mac_address = $4) AS replied \
             FROM scan_attempts a \
             LEFT JOIN discovery_scans s ON s.id = a.scan_id \
             WHERE a.interface = $1 AND a.attempted_at >= $2 AND a.attempted_at < $3 \
             ORDER BY a.attempted_at, a.id",
        )
        .bind(&trace.interface)
        .bind(window.start)
        .bind(window.end)
        .bind(&window.mac)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| format!("cannot read scan attempts: {e}"))?;
        let mut previous = None;
        let mut has_non_skipped = false;
        for row in rows {
            if row.outcome == "completed"
                && (row.scan_interface.as_deref() != Some(trace.interface.as_str())
                    || row.scanned_at != Some(row.attempted_at))
            {
                return Err(format!(
                    "completed attempt has mismatched scan interface or timestamp for {}",
                    trace.device_id
                ));
            }
            if row.outcome == "completed" {
                let recorded = (row.offline_after_missed_scans, row.offline_after_secs);
                if recorded.0.is_none() || recorded.1.is_none() {
                    return Err(format!(
                        "completed attempt has no recorded presence policy for {}; use a window after migration 0012",
                        trace.device_id
                    ));
                }
                let expected = study.expected_policy;
                if recorded != (Some(expected.0), Some(expected.1)) {
                    return Err(format!(
                        "recorded presence policy differs from study policy for {}; use a separate study for each policy or correct the study",
                        trace.device_id
                    ));
                }
            }
            let at_ms = offset(row.attempted_at, window.start, window.end)?;
            if previous.is_some_and(|at| at >= at_ms) {
                return Err(format!(
                    "scan attempts share one millisecond for {}; narrow or repair the window",
                    trace.device_id
                ));
            }
            let outcome = match row.outcome.as_str() {
                "completed" if row.replied => "reply",
                "completed" => "miss",
                "failed" => "failed",
                "skipped" => "skipped",
                _ => return Err("unsupported attempt outcome".into()),
            };
            has_non_skipped |= outcome != "skipped";
            trace.observations.push(Observation { at_ms, outcome });
            previous = Some(at_ms);
        }
        if !has_non_skipped {
            return Err(format!("no non-skipped attempts for {}", trace.device_id));
        }
        traces.push(trace);
    }
    tx.commit()
        .await
        .map_err(|e| format!("cannot finish export snapshot: {e}"))?;
    Ok(ReplayInput {
        schema_version: study.schema_version + 1,
        dataset: study.dataset,
        policy: study.policy,
        traces,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("presence_export: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        return Err("usage: presence_export <study.json> (requires DATABASE_URL)".into());
    }
    let bytes =
        std::fs::read(Path::new(&args[0])).map_err(|e| format!("cannot read study: {e}"))?;
    let study: Study = serde_json::from_slice(&bytes).map_err(|e| format!("invalid study: {e}"))?;
    let study = prepare_study(study)?;
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
    let pool = PgPool::connect(&url)
        .await
        .map_err(|e| format!("cannot connect: {e}"))?;
    let result = export(&pool, study).await?;
    serde_json::to_writer_pretty(std::io::stdout().lock(), &result)
        .map_err(|e| format!("cannot write export: {e}"))?;
    println!();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use argowei_api::discovery::{record_scan, ObservedHost};
    use argowei_api::presence::PresencePolicy;
    use chrono::{Duration, TimeZone};
    use std::net::Ipv4Addr;

    const MAC: &str = "aa:bb:cc:00:00:01";

    fn start() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap()
    }

    fn policy() -> PresencePolicy {
        PresencePolicy {
            offline_after_missed_scans: 4,
            offline_after: std::time::Duration::from_secs(1200),
        }
    }

    /// A reply, a miss, a failed and a skipped attempt in one ten-minute window,
    /// with a matching study. Each error test starts from this clean state and
    /// mutates one thing, so the tests do not depend on each other's order.
    async fn seed(db: &PgPool) -> serde_json::Value {
        let start = start();
        record_scan(
            db,
            "eth0",
            &[ObservedHost {
                ip: Ipv4Addr::new(192, 168, 1, 10),
                mac: MAC.into(),
            }],
            start,
            &policy(),
        )
        .await
        .unwrap();
        record_scan(db, "eth0", &[], start + Duration::minutes(5), &policy())
            .await
            .unwrap();
        for (minute, outcome, kind) in [(7, "failed", Some("scanner")), (8, "skipped", None)] {
            sqlx::query(
                "INSERT INTO scan_attempts (interface, attempted_at, outcome, failure_kind) \
                         VALUES ('eth0', $1, $2, $3)",
            )
            .bind(start + Duration::minutes(minute))
            .bind(outcome)
            .bind(kind)
            .execute(db)
            .await
            .unwrap();
        }
        minimal_study()
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn exports_disjoint_windows_without_counting_a_device_twice(db: PgPool) {
        use serde_json::json;

        let mut study = seed(&db).await;
        study["schema_version"] = json!(3);
        let mut first = study["traces"][0].clone();
        let mut second = first.clone();
        let boundary = start() + Duration::minutes(5);
        first["window_id"] = json!("first");
        first["end"] = json!(boundary);
        second["window_id"] = json!("second");
        second["mac_address"] = json!(MAC.to_ascii_uppercase());
        second["start"] = json!(boundary);
        second["ground_truth"][0]["at"] = json!(boundary);
        study["traces"] = json!([second, first]);

        let replay_input = export(&db, prepare_fixture(study.clone()).unwrap())
            .await
            .unwrap();
        let bytes = serde_json::to_vec(&replay_input).unwrap();
        let report = serde_json::to_value(presence_replay::replay_json(&bytes).unwrap()).unwrap();
        assert_eq!(report["schema_version"], 4);
        assert_eq!(report["device_count"], 1);
        assert_eq!(report["devices"][0]["methods"][0]["trace_count"], 2);
        assert!(!String::from_utf8(bytes)
            .unwrap()
            .to_ascii_lowercase()
            .contains(MAC));

        let mut overlap = study.clone();
        overlap["traces"][1]["end"] = json!(boundary + Duration::milliseconds(1));
        assert!(study_error(overlap).contains("overlapping windows"));
        study["traces"][1]["device_id"] = json!("another-id");
        assert!(study_error(study).contains("one-to-one"));
    }

    fn prepare_fixture(study: serde_json::Value) -> Result<PreparedStudy, String> {
        prepare_study(serde_json::from_value(study).unwrap())
    }

    fn study_error(study: serde_json::Value) -> String {
        prepare_fixture(study).err().expect("invalid study")
    }

    async fn export_error(db: &PgPool, study_json: serde_json::Value) -> String {
        export(db, prepare_fixture(study_json).unwrap())
            .await
            .err()
            .expect("export should have failed")
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn exports_reply_miss_failure_and_skip(db: PgPool) {
        let study_json = seed(&db).await;
        let output = export(&db, prepare_fixture(study_json).unwrap())
            .await
            .unwrap();
        presence_replay::replay_json(&serde_json::to_vec(&output).unwrap()).unwrap();
        let value = serde_json::to_value(output).unwrap();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["policy"]["offline_after_missed_scans"], 4);
        assert_eq!(value["policy"]["offline_after_secs"], 1200);
        assert_eq!(
            value["traces"][0]["observations"],
            serde_json::json!([
                { "at_ms": 0, "outcome": "reply" },
                { "at_ms": 300000, "outcome": "miss" },
                { "at_ms": 420000, "outcome": "failed" },
                { "at_ms": 480000, "outcome": "skipped" }
            ])
        );
        assert_eq!(
            value["traces"][0]["ground_truth"],
            serde_json::json!([{ "at_ms": 0, "state": "online" }])
        );
        // The pseudonym travels; the real MAC never does.
        assert!(value.to_string().contains("device-1"));
        assert!(!value.to_string().contains(MAC));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_pruned_evidence_only_for_the_affected_interface(db: PgPool) {
        let study = seed(&db).await;
        let insert = |interface: &'static str| {
            sqlx::query(
                "INSERT INTO discovery_retention (interface, pruned_through) VALUES ($1, $2)",
            )
            .bind(interface)
            .bind(start())
        };
        insert("eth1").execute(&db).await.unwrap();
        assert!(export(&db, prepare_fixture(study.clone()).unwrap())
            .await
            .is_ok());
        insert("eth0").execute(&db).await.unwrap();
        assert!(export_error(&db, study)
            .await
            .contains("evidence was pruned through"));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn exports_converted_uncertainty_without_scoring_it_as_known(db: PgPool) {
        let mut study = seed(&db).await;
        // These reference events are constructed test data, not lab evidence.
        let reference = serde_json::json!({
            "schema_version": 1, "kind": "synthetic", "device_id": "device-1",
            "start": start(), "end": start() + Duration::minutes(10),
            "source": { "description": "Synthetic link transitions",
                "raw_log_sha256": "0".repeat(64), "state_definition": "Test LAN membership",
                "completeness": "All constructed changes included" },
            "clock": { "offset_ms": 0, "uncertainty_ms": 1000, "evidence": "Synthetic clock bound" },
            "events": [
                { "id": "initial", "recorded_at": start() - Duration::seconds(10),
                    "uncertainty_ms": 0, "state": "online" },
                { "id": "disconnect", "recorded_at": start() + Duration::minutes(4),
                    "uncertainty_ms": 1000, "state": "offline" }
            ]
        });
        let artifact =
            super::presence_reference::convert_json(&serde_json::to_vec(&reference).unwrap())
                .unwrap();
        let artifact = serde_json::to_value(artifact).unwrap();
        study["schema_version"] = serde_json::json!(2);
        study["traces"][0]["ground_truth"] = artifact["ground_truth"].clone();
        study["traces"][0]["departure_windows"] = artifact["departure_windows"].clone();
        let mut legacy = study.clone();
        legacy["schema_version"] = serde_json::json!(1);
        assert!(study_error(legacy).contains("study schema_version 2"));
        let output = export(&db, prepare_fixture(study).unwrap()).await.unwrap();
        assert_eq!(output.schema_version, 3);
        let window = output.traces[0].departure_windows[0];
        assert_eq!((window.earliest_ms, window.latest_ms), (238000, 242000));
        let report = presence_replay::replay_json(&serde_json::to_vec(&output).unwrap()).unwrap();
        let value = serde_json::to_value(report).unwrap();
        for method in value["aggregate"].as_array().unwrap() {
            assert_eq!(method["metrics"]["confusion"]["unlabeled_ms"], 4000);
            assert_eq!(method["detection"]["detected"], 0);
            assert_eq!(method["bounded_detection"]["departures"], 1);
        }
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_a_study_policy_that_differs_from_the_recorded_one(db: PgPool) {
        let mut study_json = seed(&db).await;
        study_json["policy"]["offline_after_missed_scans"] = serde_json::json!(3);
        assert!(export_error(&db, study_json)
            .await
            .contains("recorded presence policy differs"));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_a_completed_scan_without_a_policy_snapshot(db: PgPool) {
        let study_json = seed(&db).await;
        sqlx::query(
            "UPDATE scan_attempts SET offline_after_missed_scans = NULL, offline_after_secs = NULL \
             WHERE attempted_at = $1",
        )
        .bind(start())
        .execute(&db)
        .await
        .unwrap();
        assert!(export_error(&db, study_json)
            .await
            .contains("no recorded presence policy"));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_a_completed_scan_without_an_attempt_record(db: PgPool) {
        let study_json = seed(&db).await;
        sqlx::query(
            "INSERT INTO discovery_scans (interface, scanned_at, hosts_seen) \
                     VALUES ('eth0', $1, 0)",
        )
        .bind(start() + Duration::minutes(9))
        .execute(&db)
        .await
        .unwrap();
        assert!(export_error(&db, study_json)
            .await
            .contains("without attempt records"));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_a_completed_attempt_linked_to_a_different_interface(db: PgPool) {
        let study_json = seed(&db).await;
        sqlx::query("UPDATE discovery_scans SET interface = 'wlan0' WHERE scanned_at = $1")
            .bind(start())
            .execute(&db)
            .await
            .unwrap();
        assert!(export_error(&db, study_json)
            .await
            .contains("mismatched scan interface or timestamp"));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_a_completed_attempt_linked_to_a_different_timestamp(db: PgPool) {
        let study_json = seed(&db).await;
        sqlx::query("UPDATE discovery_scans SET scanned_at = $1 WHERE scanned_at = $2")
            .bind(start() - Duration::seconds(1))
            .bind(start())
            .execute(&db)
            .await
            .unwrap();
        assert!(export_error(&db, study_json)
            .await
            .contains("mismatched scan interface or timestamp"));
    }

    fn minimal_study() -> serde_json::Value {
        let start = start();
        serde_json::json!({
            "schema_version": 1,
            "dataset": { "id": "test", "kind": "lab", "description": "test window",
                "ground_truth_source": "independent test label" },
            "policy": { "offline_after_missed_scans": 4, "offline_after_secs": 1200 },
            "traces": [{ "device_id": "device-1", "mac_address": MAC,
                "interface": "eth0", "start": start,
                "end": start + Duration::minutes(10),
                "ground_truth": [{ "at": start, "state": "online" }] }]
        })
    }

    #[test]
    fn rejects_a_study_that_is_not_a_lab_window() {
        let mut study = minimal_study();
        study["dataset"]["kind"] = serde_json::json!("synthetic");
        assert!(study_error(study).contains("schema_version 1, 2 or 3, dataset.kind lab"));
    }

    #[test]
    fn rejects_a_non_positive_miss_threshold() {
        let mut study = minimal_study();
        study["policy"]["offline_after_missed_scans"] = serde_json::json!(0);
        assert!(study_error(study).contains("offline_after_missed_scans must be positive"));
    }

    #[test]
    fn rejects_blank_dataset_provenance() {
        let mut study = minimal_study();
        study["dataset"]["ground_truth_source"] = serde_json::json!("   ");
        assert!(study_error(study).contains("dataset provenance fields must not be blank"));
    }

    #[test]
    fn rejects_a_trace_whose_end_precedes_its_start() {
        let mut study = minimal_study();
        // end < start: a negative duration, which is the "end after start" check.
        study["traces"][0]["end"] = serde_json::to_value(start() - Duration::minutes(1)).unwrap();
        assert!(study_error(study).contains("trace end must be after start"));
    }

    #[test]
    fn rejects_a_zero_length_trace() {
        let mut study = minimal_study();
        // end == start: a zero duration, caught by the positive-duration check.
        study["traces"][0]["end"] = serde_json::to_value(start()).unwrap();
        assert!(study_error(study).contains("trace duration must be positive"));
    }

    #[test]
    fn rejects_duplicate_device_pseudonyms() {
        let mut study = minimal_study();
        let second = study["traces"][0].clone();
        study["traces"].as_array_mut().unwrap().push(second);
        assert!(study_error(study).contains("device IDs must be unique"));
    }

    #[test]
    fn legacy_studies_cannot_count_one_mac_under_two_pseudonyms() {
        use serde_json::json;

        for version in [1, 2] {
            let mut study = minimal_study();
            study["schema_version"] = json!(version);
            let mut second = study["traces"][0].clone();
            second["device_id"] = json!("device-2");
            second["mac_address"] = json!(MAC.to_ascii_uppercase());
            study["traces"].as_array_mut().unwrap().push(second);

            assert!(study_error(study.clone()).contains("one-to-one"));

            study["traces"][1]["mac_address"] = json!("aa:bb:cc:00:00:02");
            assert!(prepare_fixture(study).is_ok());
        }
    }

    #[test]
    fn rejects_missing_labels_in_a_later_trace_before_database_access() {
        let mut study = minimal_study();
        let mut second = study["traces"][0].clone();
        second["device_id"] = serde_json::json!("device-2");
        second["mac_address"] = serde_json::json!("aa:bb:cc:00:00:02");
        second["ground_truth"] = serde_json::json!([]);
        study["traces"].as_array_mut().unwrap().push(second);
        assert_eq!(
            study_error(study),
            "ground-truth labels are required for device-2"
        );
    }

    #[test]
    fn rejects_departure_windows_without_matching_labels() {
        let mut study = minimal_study();
        study["schema_version"] = serde_json::json!(2);
        study["traces"][0]["departure_windows"] = serde_json::json!([{
            "earliest": start() + Duration::minutes(1),
            "latest": start() + Duration::minutes(2)
        }]);
        assert!(study_error(study).contains("departure windows must match"));
    }

    #[test]
    fn rejects_non_increasing_ground_truth_labels() {
        let mut study = minimal_study();
        let start = start();
        study["traces"][0]["ground_truth"] = serde_json::json!([
            { "at": start, "state": "online" },
            { "at": start, "state": "offline" }
        ]);
        assert!(study_error(study).contains("ground-truth labels must strictly increase"));
    }

    #[test]
    fn rejects_a_label_outside_the_trace_window() {
        let mut study = minimal_study();
        let start = start();
        study["traces"][0]["ground_truth"] =
            serde_json::json!([{ "at": start - Duration::minutes(1), "state": "online" }]);
        assert!(study_error(study).contains("outside its half-open trace window"));
    }

    #[test]
    fn rejects_lossy_reference_times() {
        let original = minimal_study();
        for field in ["start", "end"] {
            let mut study = original.clone();
            let at = if field == "start" {
                start()
            } else {
                start() + Duration::minutes(10)
            };
            study["traces"][0][field] =
                serde_json::to_value(at + Duration::microseconds(1)).unwrap();
            assert!(study_error(study).contains("whole milliseconds"));
        }
        let mut study = original.clone();
        // This isolated label would previously truncate backwards to 239999 ms,
        // silently shrinking an independently declared unknown interval.
        study["traces"][0]["ground_truth"] = serde_json::json!([
            { "at": start(), "state": "unknown" },
            { "at": start() + Duration::minutes(4) - Duration::microseconds(1), "state": "online" }
        ]);
        assert!(study_error(study).contains("whole milliseconds"));
        let mut study = original;
        study["traces"][0]["ground_truth"][0]["at"] = serde_json::json!("2026-01-01T12:00:60Z");
        assert!(study_error(study).contains("without leap seconds"));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn preserves_exact_reference_milliseconds_and_existing_observation_quantization(
        db: PgPool,
    ) {
        let mut study = seed(&db).await;
        study["traces"][0]["ground_truth"] = serde_json::json!([
            { "at": start(), "state": "unknown" },
            { "at": start() + Duration::milliseconds(240001), "state": "online" }
        ]);
        sqlx::query("INSERT INTO scan_attempts (interface, attempted_at, outcome, failure_kind) VALUES ('eth0', $1, 'failed', 'scanner')")
            .bind(start() + Duration::microseconds(540001234))
            .execute(&db).await.unwrap();
        let output = export(&db, prepare_fixture(study).unwrap()).await.unwrap();
        let value = serde_json::to_value(&output).unwrap();
        assert_eq!(value["traces"][0]["ground_truth"][1]["at_ms"], 240001);
        assert_eq!(value["traces"][0]["observations"][4]["at_ms"], 540001);
        let report = presence_replay::replay_json(&serde_json::to_vec(&output).unwrap()).unwrap();
        let report = serde_json::to_value(report).unwrap();
        for method in report["aggregate"].as_array().unwrap() {
            assert_eq!(method["metrics"]["confusion"]["unlabeled_ms"], 240001);
        }
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_a_window_with_only_skipped_attempts(db: PgPool) {
        // Seed a known device, then a window whose only attempt is skipped.
        let study_json = seed(&db).await;
        let late = start() + Duration::minutes(20);
        sqlx::query(
            "INSERT INTO scan_attempts (interface, attempted_at, outcome) \
                     VALUES ('eth0', $1, 'skipped')",
        )
        .bind(late)
        .execute(&db)
        .await
        .unwrap();
        let mut study = study_json;
        study["traces"][0]["start"] = serde_json::to_value(late).unwrap();
        study["traces"][0]["end"] = serde_json::to_value(late + Duration::minutes(5)).unwrap();
        study["traces"][0]["ground_truth"] = serde_json::json!([{ "at": late, "state": "online" }]);
        assert!(export_error(&db, study)
            .await
            .contains("no non-skipped attempts"));
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn rejects_attempts_that_share_a_millisecond(db: PgPool) {
        // Seed a device, then two failed attempts at the same instant.
        let study_json = seed(&db).await;
        let late = start() + Duration::minutes(20);
        for _ in 0..2 {
            sqlx::query(
                "INSERT INTO scan_attempts (interface, attempted_at, outcome, failure_kind) \
                         VALUES ('eth0', $1, 'failed', 'scanner')",
            )
            .bind(late)
            .execute(&db)
            .await
            .unwrap();
        }
        let mut study = study_json;
        study["traces"][0]["start"] = serde_json::to_value(late).unwrap();
        study["traces"][0]["end"] = serde_json::to_value(late + Duration::minutes(5)).unwrap();
        study["traces"][0]["ground_truth"] = serde_json::json!([{ "at": late, "state": "online" }]);
        assert!(export_error(&db, study)
            .await
            .contains("share one millisecond"));
    }
}
