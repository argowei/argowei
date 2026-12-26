//! Hand-calculated timelines and schema boundaries, independent of the CLI.

use serde_json::{json, Value};

use super::*;

fn input() -> Value {
    json!({
        "schema_version": 1,
        "dataset": {"id": "hand-calculated", "kind": "synthetic", "description": "Test timeline", "ground_truth_source": "Independent scenario labels"},
        "policy": {"offline_after_missed_scans": 3, "offline_after_secs": 15},
        "traces": [{
            "device_id": "device-a", "interface": "test0", "duration_ms": 30000,
            "observations": [
                {"at_ms": 0, "outcome": "reply"},
                {"at_ms": 10000, "outcome": "miss"},
                {"at_ms": 15000, "outcome": "miss"},
                {"at_ms": 18000, "outcome": "miss"},
                {"at_ms": 22000, "outcome": "reply"},
                {"at_ms": 25000, "outcome": "miss"},
                {"at_ms": 28000, "outcome": "miss"},
                {"at_ms": 29000, "outcome": "miss"}
            ],
            "ground_truth": [
                {"at_ms": 0, "state": "online"},
                {"at_ms": 5000, "state": "offline"},
                {"at_ms": 20000, "state": "online"},
                {"at_ms": 24000, "state": "offline"}
            ]
        }]
    })
}

fn run(value: &Value) -> Report {
    replay_json(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn bounded_input() -> Value {
    let mut value = input();
    value["schema_version"] = json!(3);
    value["traces"][0]["ground_truth"]
        .as_array_mut()
        .unwrap()
        .splice(
            1..2,
            [
                json!({"at_ms": 5000, "state": "unknown"}),
                json!({"at_ms": 6000, "state": "offline"}),
            ],
        );
    value["traces"][0]["departure_windows"] = json!([
        {"earliest_ms": 5000, "latest_ms": 6000}
    ]);
    value
}

#[test]
fn bounded_detection_does_not_enter_exact_delay_quantiles() {
    let value = bounded_input();
    let report = run(&value);
    let production = &report.traces[0].methods[0];
    assert_eq!(report.schema_version, 3);
    assert_eq!(production.metrics.confusion.unlabeled_ms, 1000);
    assert_eq!(production.detection.departures, 1);
    assert_eq!(production.detection.censored, 1);
    assert_eq!(production.detection.detected_delay_p50_ms, None);
    let [departure] = &production.bounded_departures[..] else {
        panic!("expected one bounded departure");
    };
    assert!(matches!(
        departure.outcome_after_latest,
        Detection::Detected {
            detected_at_ms: 18000,
            delay_ms: 12000
        }
    ));
    let bounds = departure.delay_from_departure_ms.as_ref().unwrap();
    assert_eq!((bounds.minimum, bounds.maximum), (12000, 13000));
    let aggregate = report.aggregate[0].bounded_detection.as_ref().unwrap();
    assert_eq!((aggregate.departures, aggregate.detected), (1, 1));
}

#[test]
fn bounded_detection_distinguishes_a_return_from_censoring() {
    let mut value = bounded_input();
    value["traces"][0]["ground_truth"][3]["at_ms"] = json!(16000);
    let report = run(&value);
    let result = &report.traces[0].methods[0].bounded_departures[0];
    assert!(matches!(
        result.outcome_after_latest,
        Detection::Undetected {
            returned_at_ms: 16000,
            observed_for_ms: 10000
        }
    ));
    assert!(result.delay_from_departure_ms.is_none());
    value["traces"][0]["ground_truth"][3]["state"] = json!("unknown");
    let report = run(&value);
    assert!(matches!(
        report.traces[0].methods[0].bounded_departures[0].outcome_after_latest,
        Detection::Censored {
            censored_at_ms: 16000,
            observed_for_ms: 10000,
            reason: "ground_truth_unknown"
        }
    ));
}

#[test]
fn bounded_scoring_starts_at_the_latest_possible_departure() {
    let mut value = bounded_input();
    value["traces"][0]["observations"][1]["at_ms"] = json!(5500);
    let report = run(&value);
    let result = &report.traces[0].methods[3].bounded_departures[0];
    assert!(matches!(
        result.outcome_after_latest,
        Detection::Detected {
            detected_at_ms: 6000,
            delay_ms: 0
        }
    ));
    let bounds = result.delay_from_departure_ms.as_ref().unwrap();
    assert_eq!((bounds.minimum, bounds.maximum), (0, 1000));
}

#[test]
fn arbitrary_reference_gaps_are_never_treated_as_bounded_departures() {
    let mut value = bounded_input();
    value["traces"][0]["departure_windows"] = json!([]);
    assert!(run(&value).traces[0].methods[0]
        .bounded_departures
        .is_empty());
    for windows in [
        json!([{"earliest_ms": 4999, "latest_ms": 6000}]),
        json!([{"earliest_ms": 5000, "latest_ms": 5999}]),
        json!([{"earliest_ms": 6000, "latest_ms": 5000}]),
        json!([{"earliest_ms": 5000, "latest_ms": 6000}, {"earliest_ms": 5000, "latest_ms": 6000}]),
    ] {
        value["traces"][0]["departure_windows"] = windows;
        assert!(replay_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let mut value = bounded_input();
    value["schema_version"] = json!(2);
    assert!(replay_json(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn irregular_intervals_weight_time_and_preserve_every_departure() {
    let report = run(&input());
    let result = &report.traces[0].methods[0];
    let confusion = &result.metrics.confusion;
    assert_eq!(confusion.truth_online.online_ms, 7000);
    assert_eq!(confusion.truth_online.offline_ms, 2000);
    assert_eq!(confusion.truth_offline.offline_ms, 2000);
    assert_eq!(confusion.truth_offline.online_ms, 19000);
    assert_eq!(result.metrics.false_online_episodes, 2);
    assert_eq!(result.metrics.false_offline_episodes, 1);
    assert_eq!(result.metrics.completed_scans, 8);
    assert_eq!(result.detection.departures, 2);
    assert_eq!(result.detection.detected, 1);
    assert_eq!(result.detection.censored, 1);
    assert_eq!(result.detection.detected_delay_p50_ms, Some(13000));
    assert!(matches!(
        result.departures[0].outcome,
        Detection::Detected {
            delay_ms: 13000,
            ..
        }
    ));
    assert!(matches!(
        result.departures[1].outcome,
        Detection::Censored {
            observed_for_ms: 6000,
            reason: "trace_end",
            ..
        }
    ));
}

#[test]
fn failed_scans_do_not_decide_even_when_the_time_threshold_has_passed() {
    let mut value = input();
    let trace = &mut value["traces"][0];
    trace["duration_ms"] = json!(50000);
    trace["observations"] = json!([
        {"at_ms":0,"outcome":"reply"},
        {"at_ms":5000,"outcome":"miss"},
        {"at_ms":20000,"outcome":"failed"},
        {"at_ms":25000,"outcome":"miss"}
    ]);
    trace["ground_truth"] = json!([{"at_ms":0,"state":"online"}]);
    value["policy"]["offline_after_missed_scans"] = json!(2);
    let report = run(&value);
    for result in &report.traces[0].methods[..3] {
        assert_eq!(result.metrics.confusion.truth_online.online_ms, 25000);
        assert_eq!(result.metrics.confusion.truth_online.offline_ms, 25000);
        assert_eq!(result.metrics.completed_scans, 3);
        assert_eq!(result.metrics.failed_scans, 1);
    }
    assert_eq!(
        report.traces[0].methods[3]
            .metrics
            .confusion
            .truth_online
            .offline_ms,
        45000
    );
}

#[test]
fn skipped_attempts_are_counted_without_changing_presence() {
    let mut value = input();
    value["schema_version"] = json!(2);
    let trace = &mut value["traces"][0];
    trace["duration_ms"] = json!(50000);
    trace["observations"] = json!([
        {"at_ms":0,"outcome":"reply"},
        {"at_ms":5000,"outcome":"miss"},
        {"at_ms":20000,"outcome":"skipped"},
        {"at_ms":25000,"outcome":"miss"}
    ]);
    trace["ground_truth"] = json!([{"at_ms":0,"state":"online"}]);
    value["policy"]["offline_after_missed_scans"] = json!(2);
    let report = run(&value);
    for result in &report.traces[0].methods[..3] {
        assert_eq!(result.metrics.confusion.truth_online.online_ms, 25000);
        assert_eq!(result.metrics.confusion.truth_online.offline_ms, 25000);
        assert_eq!(result.metrics.completed_scans, 3);
        assert_eq!(result.metrics.failed_scans, 0);
        assert_eq!(result.metrics.skipped_scans, 1);
    }
    assert_eq!(report.aggregate[0].metrics.skipped_scans, 1);
}

#[test]
fn unknown_predictions_and_labels_are_not_counted_as_online_or_offline() {
    let mut value = input();
    let trace = &mut value["traces"][0];
    trace["duration_ms"] = json!(20000);
    trace["observations"] = json!([
        {"at_ms":2000,"outcome":"failed"},
        {"at_ms":5000,"outcome":"miss"},
        {"at_ms":10000,"outcome":"reply"},
        {"at_ms":15000,"outcome":"miss"}
    ]);
    trace["ground_truth"] = json!([
        {"at_ms":0,"state":"online"},
        {"at_ms":8000,"state":"unknown"},
        {"at_ms":12000,"state":"offline"}
    ]);
    let report = run(&value);
    let result = &report.traces[0].methods[3];
    assert_eq!(result.metrics.confusion.unlabeled_ms, 4000);
    assert_eq!(result.metrics.confusion.truth_online.unknown_ms, 8000);
    assert_eq!(result.metrics.confusion.truth_offline.online_ms, 3000);
    assert_eq!(result.metrics.confusion.truth_offline.offline_ms, 5000);
    assert_eq!(result.detection.departures, 0);
    assert_eq!(result.detection.detected_delay_p95_ms, None);
}

#[test]
fn ties_apply_both_streams_and_preexisting_offline_predictions_detect_at_zero_delay() {
    let mut value = input();
    let trace = &mut value["traces"][0];
    trace["observations"] = json!([
        {"at_ms":0,"outcome":"reply"},
        {"at_ms":10000,"outcome":"miss"}
    ]);
    trace["ground_truth"] = json!([
        {"at_ms":0,"state":"online"},
        {"at_ms":10000,"state":"offline"}
    ]);
    let report = run(&value);
    let result = &report.traces[0].methods[3];
    assert_eq!(result.metrics.confusion.truth_offline.online_ms, 0);
    assert!(matches!(
        result.departures[0].outcome,
        Detection::Detected { delay_ms: 0, .. }
    ));
    value["traces"][0]["ground_truth"][1]["at_ms"] = json!(12000);
    let report = run(&value);
    let result = &report.traces[0].methods[3];
    assert_eq!(result.metrics.confusion.truth_online.offline_ms, 2000);
    assert!(matches!(
        result.departures[0].outcome,
        Detection::Detected { delay_ms: 0, .. }
    ));
}

#[test]
fn returns_are_undetected_and_unknown_labels_censor_departures() {
    let mut value = input();
    let trace = &mut value["traces"][0];
    trace["observations"] = json!([{"at_ms":0,"outcome":"reply"}]);
    trace["ground_truth"] = json!([
        {"at_ms":0,"state":"online"},
        {"at_ms":5000,"state":"offline"},
        {"at_ms":10000,"state":"online"},
        {"at_ms":12000,"state":"offline"},
        {"at_ms":15000,"state":"unknown"},
        {"at_ms":18000,"state":"offline"},
        {"at_ms":20000,"state":"online"},
        {"at_ms":25000,"state":"offline"}
    ]);
    let report = run(&value);
    let result = &report.traces[0].methods[0];
    assert_eq!(result.detection.departures, 3);
    assert_eq!(result.detection.undetected, 1);
    assert_eq!(result.detection.censored, 2);
    assert!(matches!(
        result.departures[0].outcome,
        Detection::Undetected {
            observed_for_ms: 5000,
            ..
        }
    ));
    assert!(matches!(
        result.departures[1].outcome,
        Detection::Censored {
            observed_for_ms: 3000,
            reason: "ground_truth_unknown",
            ..
        }
    ));
    assert!(matches!(
        result.departures[2].outcome,
        Detection::Censored {
            observed_for_ms: 5000,
            reason: "trace_end",
            ..
        }
    ));
}

#[test]
fn aggregates_sum_durations_and_keep_deterministic_order() {
    let mut value = input();
    let mut second = value["traces"][0].clone();
    second["device_id"] = json!("device-b");
    value["traces"].as_array_mut().unwrap().push(second);
    let first = run(&value);
    let second = run(&value);
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
    assert_eq!(first.aggregate[0].trace_count, 2);
    assert_eq!(first.aggregate[0].metrics.duration_ms, 60000);
    assert_eq!(
        first.aggregate[0].metrics.confusion.truth_offline.online_ms,
        38000
    );
    assert_eq!(first.aggregate[0].detection.departures, 4);
    assert_eq!(first.aggregate[0].detection.censored, 2);
}

#[test]
fn time_rates_separate_unknown_predictions_from_missing_reference_time() {
    let mut value = input();
    let trace = &mut value["traces"][0];
    trace["observations"] = json!([{"at_ms": 4000, "outcome": "reply"}]);
    trace["ground_truth"] = json!([
        {"at_ms": 2000, "state": "offline"},
        {"at_ms": 10000, "state": "online"}
    ]);
    let report = run(&value).with_time_rates();
    for method in &report.aggregate {
        assert_eq!(method.metrics.confusion.unlabeled_ms, 2000);
        assert_eq!(
            serde_json::to_value(&method.metrics.time_rates).unwrap(),
            json!({
                "truth_online_ms": 20000, "false_offline": 0.0, "unknown_when_online": 0.0,
                "truth_offline_ms": 8000, "false_online": 0.75, "unknown_when_offline": 0.25
            })
        );
    }

    value["traces"][0]["ground_truth"] = json!([{"at_ms": 0, "state": "unknown"}]);
    let report = run(&value).with_time_rates();
    assert_eq!(
        serde_json::to_value(&report.aggregate[0].metrics.time_rates).unwrap(),
        json!({
            "truth_online_ms": 0, "false_offline": null, "unknown_when_online": null,
            "truth_offline_ms": 0, "false_online": null, "unknown_when_offline": null
        })
    );
}

#[test]
fn time_rates_pool_unequal_windows_per_device_and_across_devices() {
    let mut value = input();
    value["schema_version"] = json!(4);
    let window = |id, device, duration| {
        json!({
            "window_id": id, "device_id": device, "interface": "test0", "duration_ms": duration,
            "ground_truth": [{"at_ms": 0, "state": "online"}],
            "observations": [{"at_ms": 0, "outcome": "reply"}]
        })
    };
    let mut short = window("short", "a", 100);
    short["observations"]
        .as_array_mut()
        .unwrap()
        .push(json!({"at_ms": 10, "outcome": "miss"}));
    value["traces"] = json!([short, window("long", "a", 900), window("other", "b", 1000)]);
    let report = run(&value).with_time_rates();
    let devices = report.devices.unwrap();
    let rate = |metrics: &Metrics| metrics.time_rates.as_ref().unwrap().false_offline;
    // One miss leaves 90 ms falsely offline. Each scope has a different denominator.
    assert_eq!(rate(&report.traces[0].methods[3].metrics), Some(0.9));
    assert_eq!(rate(&devices[0].methods[3].metrics), Some(0.09));
    assert_eq!(rate(&devices[1].methods[3].metrics), Some(0.0));
    assert_eq!(rate(&report.aggregate[3].metrics), Some(0.045));
    assert_eq!(rate(&report.aggregate[0].metrics), Some(0.0));
}

#[test]
fn repeated_windows_are_grouped_without_inflating_device_count() {
    let mut value = bounded_input();
    value["schema_version"] = json!(4);
    value["traces"][0]["window_id"] = json!("first");
    let mut second = value["traces"][0].clone();
    second["window_id"] = json!("second");
    let mut third = second.clone();
    third["window_id"] = json!("third");
    third["device_id"] = json!("device-b");
    value["traces"] = json!([third, value["traces"][0], second]);
    let report = run(&value);
    assert_eq!(report.device_count, Some(2));
    assert_eq!(report.aggregate[0].trace_count, 3);
    let devices = report.devices.unwrap();
    assert_eq!(devices[0].device_id, "device-a");
    assert_eq!(devices[0].methods[0].trace_count, 2);
    assert_eq!(devices[0].methods[0].metrics.duration_ms, 60000);
    assert_eq!(devices[0].methods[0].detection.departures, 2);
    assert_eq!(
        devices[0].methods[0]
            .bounded_detection
            .as_ref()
            .unwrap()
            .departures,
        2
    );
    assert_eq!(devices[1].methods[0].trace_count, 1);
    value["traces"][2]["window_id"] = json!("first");
    assert!(replay_json(&serde_json::to_vec(&value).unwrap()).is_err());
    value["traces"][2]
        .as_object_mut()
        .unwrap()
        .remove("window_id");
    assert!(replay_json(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn rejects_ambiguous_unknown_and_out_of_range_inputs() {
    let mut null_id = input();
    null_id["traces"][0]["window_id"] = json!(null);
    let mut cases = vec![null_id];
    let mut change = |path: &[&str], invalid: Value| {
        let mut value = input();
        let mut target = &mut value;
        for key in path {
            target = &mut target[*key];
        }
        *target = invalid;
        cases.push(value);
    };
    change(&["schema_version"], json!(5));
    change(&["extra"], json!(true));
    change(&["dataset", "kind"], json!("real"));
    change(&["dataset", "ground_truth_source"], json!("  "));
    change(&["dataset", "extra"], json!(true));
    change(&["policy", "offline_after_secs"], json!(u64::MAX));
    change(&["policy", "offline_after_missed_scans"], json!(0));
    change(&["traces"], json!([]));
    for value in cases {
        assert!(replay_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let mut old_schema_with_skip = input();
    old_schema_with_skip["traces"][0]["observations"][1]["outcome"] = json!("skipped");
    assert!(
        replay_json(&serde_json::to_vec(&old_schema_with_skip).unwrap())
            .err()
            .expect("v1 must reject skipped")
            .contains("schema_version 2")
    );
    let invalid_traces = [
        ("duration_ms", json!(0)),
        ("duration_ms", json!(u64::MAX)),
        ("device_id", json!(" ")),
        ("interface", json!("")),
        ("extra", json!(true)),
        ("observations", json!([])),
        ("ground_truth", json!([])),
        (
            "observations",
            json!([{"at_ms":0,"outcome":"reply"},{"at_ms":0,"outcome":"miss"}]),
        ),
        (
            "ground_truth",
            json!([{"at_ms":100,"state":"online"},{"at_ms":99,"state":"offline"}]),
        ),
        ("observations", json!([{"at_ms":30000,"outcome":"miss"}])),
        (
            "observations",
            json!([{"at_ms":0,"outcome":"reply","extra":true}]),
        ),
        (
            "ground_truth",
            json!([{"at_ms":0,"state":"online","extra":true}]),
        ),
    ];
    for (key, invalid) in invalid_traces {
        let mut value = input();
        value["traces"][0][key] = invalid;
        assert!(
            replay_json(&serde_json::to_vec(&value).unwrap()).is_err(),
            "accepted invalid {key}"
        );
    }
    let mut value = input();
    let duplicate = value["traces"][0].clone();
    value["traces"].as_array_mut().unwrap().push(duplicate);
    assert!(replay_json(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut lab = input();
    lab["dataset"]["kind"] = json!("lab");
    lab["dataset"]["ground_truth_source"] = json!(" ");
    assert!(replay_json(&serde_json::to_vec(&lab).unwrap()).is_err());
}

#[test]
fn omitted_policy_uses_production_defaults_and_zero_time_is_supported() {
    let mut value = input();
    value.as_object_mut().unwrap().remove("policy");
    let report = run(&value);
    assert_eq!(report.schema_version, 2);
    assert_eq!(report.traces[0].methods[0].metrics.skipped_scans, 0);
    let production = PresencePolicy::default();
    assert_eq!(
        report.policy.offline_after_secs,
        production.offline_after.as_secs()
    );
    assert_eq!(
        report.policy.offline_after_missed_scans,
        production.offline_after_missed_scans
    );
    value["policy"] = json!({"offline_after_missed_scans":3,"offline_after_secs":0});
    let report = run(&value);
    assert_eq!(
        report.traces[0].methods[0]
            .metrics
            .confusion
            .truth_offline
            .offline_ms,
        3000
    );
}
