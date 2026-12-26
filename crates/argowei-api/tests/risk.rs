//! Current and saved assessments from synthetic database rows. No scanner is run.

mod common;

use argowei_api::{auth::AuthState, routes, state::AppState};
use argowei_core::risk::Weights;
use axum::http::{Method, StatusCode};
use chrono::Utc;
use common::*;
use serde_json::{json, Value};
use sqlx::PgPool;

const LOCAL: &str = "02:00:00:00:00:01";
const IP: &str = "192.168.1.10";

async fn review(h: &Harness, cookie: &str, id: i32) -> Value {
    let path = format!("/api/devices/{id}/risk");
    let reply = send(&h.app, Method::GET, &path, Some(cookie), None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["device_id"], id);
    reply.body
}

async fn history(h: &Harness, cookie: &str, id: i32) -> Value {
    let path = format!("/api/devices/{id}/risk/history");
    let reply = send(&h.app, Method::GET, &path, Some(cookie), None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.body
}

async fn completed(h: &Harness, device: i32, ago: i64, target: &str, ports: &[(i32, &str)]) -> i64 {
    let id = sqlx::query_scalar(
        "INSERT INTO scans (device_id, profile, target_ip, requested_by, status, started_at, finished_at) \
         VALUES ($1, 'quick', $2, 'fixture', 'completed', $3::timestamptz - interval '1 minute', $3) RETURNING id",
    )
    .bind(device)
    .bind(target)
    .bind(Utc::now() - minutes(ago))
    .fetch_one(&h.pool)
    .await
    .unwrap();
    for (number, state) in ports {
        sqlx::query(
            "INSERT INTO scan_ports (scan_id, protocol, port, state, product) \
                     VALUES ($1, 'tcp', $2, $3, 'private fixture')",
        )
        .bind(id)
        .bind(number)
        .bind(state)
        .execute(&h.pool)
        .await
        .unwrap();
    }
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn discovery_history_is_opt_in_and_keeps_the_first_evidence_across_edits(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    let existing = insert_device(&h.pool, "02:00:00:00:00:02").await;
    let hosts = [
        host(10, LOCAL),
        host(11, LOCAL),
        host(12, "02:00:00:00:00:02"),
    ];
    scan(&h, &hosts, t0()).await;
    let id = device_json(&h, &cookie, LOCAL).await["id"]
        .as_i64()
        .unwrap() as i32;
    let path = format!("/api/devices/{id}/risk/history?include_discovery=true");
    assert_eq!(
        send(&h.app, Method::GET, &path, None, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(history(&h, &cookie, id).await["items"], json!([]));
    let first = send(&h.app, Method::GET, &path, Some(&cookie), None).await;
    assert_eq!(first.status, StatusCode::OK);
    let event = &first.body["items"][0];
    assert_eq!(event["reason"], "device_discovered");
    let source: i64 = sqlx::query_scalar("SELECT id FROM discovery_scans")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    let saved = &event["review"];
    assert_eq!(
        saved["discovery"],
        json!({"scan_id": source, "observed_at": t0()})
    );
    assert_eq!(saved["scans"], json!([]));
    assert_eq!(saved["unavailable_reason"], "insufficient_history");
    assert_eq!(saved["ports_expire_at"], Value::Null);
    let live = review(&h, &cookie, id).await;
    for key in [
        "device_id",
        "trust_level",
        "score",
        "contributions",
        "weights",
        "gaps",
        "ports",
    ] {
        assert_eq!(saved[key], live[key], "{key}");
    }
    assert!(live.get("discovery").is_none());
    for private in [LOCAL, IP, "eth0"] {
        assert!(!saved.to_string().contains(private));
    }

    scan(&h, &[host(14, LOCAL)], t0() + minutes(2)).await;
    patch_device(&h, &cookie, id, json!({"trust_level":"trusted"})).await;
    let recent = send(&h.app, Method::GET, &path, Some(&cookie), None).await;
    assert_eq!(recent.body["items"].as_array().unwrap().len(), 2);
    assert_eq!(recent.body["items"][1], *event);
    let legacy = history(&h, &cookie, id).await;
    assert_eq!(legacy["items"], json!([recent.body["items"][0]]));
    assert_eq!(legacy["items"][0]["reason"], "trust_changed");
    let old = format!("/api/devices/{existing}/risk/history?include_discovery=true");
    let response = send(&h.app, Method::GET, &old, Some(&cookie), None).await;
    assert_eq!(
        response.body["items"],
        json!([]),
        "no backfill on rediscovery"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn session_required_and_malformed_addresses_never_add_vendor_points(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    let path = "/api/devices/999/risk";
    for (session, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(cookie.as_str()), StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            send(&h.app, Method::GET, path, session, None).await.status,
            status
        );
    }
    for mac in [
        "not-a-mac",
        "00:00:00:00:00:00",
        "01:00:00:00:00:01",
        "00:11:22::33:44:55",
    ] {
        let id = insert_device(&h.pool, mac).await;
        let result = review(&h, &cookie, id).await;
        assert_eq!(result["score"], 20);
        assert_eq!(
            result["gaps"],
            json!(["no_vendor_lookup", "no_scan_comparison"])
        );
        assert_eq!(result["unavailable_reason"], "insufficient_history");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_confirmed_transitions_contribute_once_and_new_evidence_replaces_them(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    scan(&h, &[host(10, LOCAL)], Utc::now() - minutes(90)).await;
    let id = device_json(&h, &cookie, LOCAL).await["id"]
        .as_i64()
        .unwrap() as i32;
    let old = completed(
        &h,
        id,
        60,
        IP,
        &[
            (22, "closed"),
            (80, "closed"),
            (81, "filtered"),
            (443, "open"),
        ],
    )
    .await;
    let new = completed(
        &h,
        id,
        30,
        IP,
        &[
            (22, "open"),
            (80, "open"),
            (81, "open"),
            (443, "open"),
            (444, "open"),
        ],
    )
    .await;
    let result = review(&h, &cookie, id).await;
    assert_eq!(result["score"], 40);
    assert_eq!(
        result["contributions"],
        json!([
            {"signal": "unknown_device", "points": 20},
            {"signal": "new_open_port", "points": 20}
        ])
    );
    assert_eq!(result["gaps"], json!(["local_address", "uncompared_ports"]));
    assert_eq!(
        result["ports"],
        json!({"state":"compared","opened":2,"uncompared":2})
    );
    assert_eq!(result["scans"][0]["id"], new);
    assert_eq!(result["scans"][1]["id"], old);
    assert!(result["ports_expire_at"].is_string());
    for private in [LOCAL, IP, "private fixture"] {
        assert!(!result.to_string().contains(private));
    }
    assert_eq!(count(&h.pool, "scans").await, 2);

    let patched = patch_device(&h, &cookie, id, json!({"trust_level": "trusted"})).await;
    assert_eq!(patched.status, StatusCode::OK);
    let trusted = review(&h, &cookie, id).await;
    assert_eq!(trusted["trust_level"], "trusted");
    assert_eq!(trusted["score"], 0);
    completed(&h, id, 5, IP, &[(22, "closed"), (80, "open")]).await;
    let next = review(&h, &cookie, id).await;
    assert_eq!(
        next["contributions"],
        json!([{"signal":"manually_trusted","points":-20}])
    );
    assert_eq!(next["ports"]["opened"], 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_same_observations_can_be_reviewed_with_a_different_policy(pool: PgPool) {
    let (mut h, cookie) = admin(pool).await;
    scan(&h, &[host(10, LOCAL)], Utc::now() - minutes(90)).await;
    let id = device_json(&h, &cookie, LOCAL).await["id"]
        .as_i64()
        .unwrap() as i32;
    completed(&h, id, 60, IP, &[(80, "closed")]).await;
    completed(&h, id, 30, IP, &[(80, "open")]).await;
    let initial = review(&h, &cookie, id).await;
    assert_eq!(initial["score"], 40);
    assert_eq!(
        initial["weights"],
        json!({
            "unknown_device": 20, "unknown_vendor": 15, "new_open_port": 20, "trusted_discount": 20
        })
    );

    // Rebuild the app over the same database, retaining the operator session.
    let weights = Weights {
        unknown_device: 0,
        new_open_port: 120,
        trusted_discount: 45,
        ..Weights::default()
    };
    let state = AppState::new(h.pool.clone(), AuthState::new(false, minutes(60)))
        .with_risk_weights(weights);
    h.app = routes::router(state);
    let updated = review(&h, &cookie, id).await;
    assert_eq!(
        updated["weights"],
        json!({
            "unknown_device": 0, "unknown_vendor": 15, "new_open_port": 120, "trusted_discount": 45
        })
    );
    assert_eq!(updated["trust_level"], "unknown");
    assert_eq!(updated["score"], 100);
    assert_eq!(
        updated["contributions"],
        json!([{"signal":"new_open_port","points":120}])
    );
    for key in ["scans", "ports", "ports_expire_at", "gaps"] {
        assert_eq!(updated[key], initial[key], "{key}");
    }

    let patched = patch_device(&h, &cookie, id, json!({"trust_level":"trusted"})).await;
    assert_eq!(patched.status, StatusCode::OK);
    let trusted = review(&h, &cookie, id).await;
    assert_eq!(trusted["score"], 75);
    assert_eq!(
        trusted["contributions"][1],
        json!({"signal":"manually_trusted","points":-45})
    );
    assert_eq!(count(&h.pool, "scans").await, 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn history_keeps_only_saved_trust_changes_and_their_original_weights(pool: PgPool) {
    let (mut h, cookie) = admin(pool).await;
    let path = "/api/devices/999/risk/history";
    for (session, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(cookie.as_str()), StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            send(&h.app, Method::GET, path, session, None).await.status,
            status
        );
    }
    let id = insert_device(&h.pool, LOCAL).await;
    review(&h, &cookie, id).await;
    let notes = json!({"notes":"private notes", "trust_level":"unknown"});
    assert_eq!(
        patch_device(&h, &cookie, id, notes).await.status,
        StatusCode::OK
    );
    let invalid = json!({"trust_level":"trusted", "group_id":99999});
    assert_eq!(
        patch_device(&h, &cookie, id, invalid).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        history(&h, &cookie, id).await,
        json!({"limit":50,"items":[]})
    );

    let edit = json!({"trust_level":"trusted"});
    for _ in 0..2 {
        assert_eq!(
            patch_device(&h, &cookie, id, edit.clone()).await.status,
            StatusCode::OK
        );
    }
    let first = history(&h, &cookie, id).await;
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    let saved = &first["items"][0];
    assert_eq!(saved["reason"], "trust_changed");
    assert_eq!(saved["schema_version"], 1);
    assert_eq!(saved["review"]["trust_level"], "trusted");
    assert_eq!(saved["review"]["weights"]["trusted_discount"], 20);
    assert_eq!(
        saved["review"]["contributions"],
        json!([{"signal":"manually_trusted","points":-20}])
    );
    assert!(!first.to_string().contains("private notes"));
    assert!(!first.to_string().contains(LOCAL));

    let weights = Weights {
        unknown_device: 37,
        trusted_discount: 0,
        ..Weights::default()
    };
    h.app = routes::router(
        AppState::new(h.pool.clone(), AuthState::new(false, minutes(60)))
            .with_risk_weights(weights),
    );
    assert_eq!(review(&h, &cookie, id).await["contributions"], json!([]));
    assert_eq!(history(&h, &cookie, id).await, first);
    patch_device(&h, &cookie, id, json!({"trust_level":"unknown"})).await;
    let recent = history(&h, &cookie, id).await;
    assert_eq!(recent["items"][0]["review"]["score"], 37);
    assert_eq!(
        recent["items"][0]["review"]["weights"]["trusted_discount"],
        0
    );
    assert_eq!(recent["items"][1], *saved);
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_device_keeps_its_own_latest_fifty_assessments(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    let id = insert_device(&h.pool, LOCAL).await;
    let other = insert_device(&h.pool, "02:00:00:00:00:02").await;
    patch_device(&h, &cookie, other, json!({"trust_level":"trusted"})).await;
    for i in 0..51 {
        let level = if i % 2 == 0 { "normal" } else { "unknown" };
        let reply = patch_device(&h, &cookie, id, json!({"trust_level":level})).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    assert_eq!(count(&h.pool, "device_risk_history").await, 51);
    let page = history(&h, &cookie, id).await;
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 50);
    assert!(items
        .windows(2)
        .all(|pair| pair[0]["id"].as_i64().unwrap() > pair[1]["id"].as_i64().unwrap()));
    assert!(items.iter().all(|item| item["review"]["device_id"] == id));
    assert_eq!(items[0]["review"]["trust_level"], "normal");
    assert_eq!(items[49]["review"]["trust_level"], "unknown");
    assert_eq!(
        history(&h, &cookie, other).await["items"][0]["review"]["device_id"],
        other
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn comparison_needs_current_ownership_and_ordered_completion_times(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    scan(&h, &[host(10, LOCAL)], Utc::now() - minutes(1500)).await;
    let id = device_json(&h, &cookie, LOCAL).await["id"]
        .as_i64()
        .unwrap() as i32;
    completed(&h, id, 40, IP, &[(22, "closed")]).await;
    completed(&h, id, 30, IP, &[(22, "open")]).await;
    let stale = review(&h, &cookie, id).await;
    assert_eq!(stale["score"], 20);
    assert_eq!(stale["unavailable_reason"], "unverified_address");

    scan(&h, &[host(10, LOCAL)], Utc::now() - minutes(20)).await;
    sqlx::query(
        "INSERT INTO scans (device_id, profile, target_ip, requested_by, status, finished_at) \
                 VALUES ($1, 'quick', $2, 'fixture', 'failed', now())",
    )
    .bind(id)
    .bind(IP)
    .execute(&h.pool)
    .await
    .unwrap();
    assert_eq!(review(&h, &cookie, id).await["score"], 40);
    scan(&h, &[host(11, LOCAL)], Utc::now() - minutes(10)).await;
    let moved = review(&h, &cookie, id).await;
    assert_eq!(moved["score"], 20);
    assert_eq!(moved["unavailable_reason"], "unverified_address");
    for ago in [35, -10] {
        completed(&h, id, ago, IP, &[(22, "open")]).await;
        assert_eq!(
            review(&h, &cookie, id).await["unavailable_reason"],
            "invalid_time"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn reclaiming_an_address_after_the_baseline_cannot_rewrite_its_owner(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    let now = Utc::now();
    scan(&h, &[host(10, LOCAL)], now - minutes(60)).await;
    let id = device_json(&h, &cookie, LOCAL).await["id"]
        .as_i64()
        .unwrap() as i32;
    scan(&h, &[host(10, "02:00:00:00:00:02")], now - minutes(50)).await;
    completed(&h, id, 45, IP, &[(22, "closed")]).await;
    scan(&h, &[host(10, LOCAL)], now - minutes(40)).await;
    completed(&h, id, 35, IP, &[(22, "open")]).await;
    let uncertain = review(&h, &cookie, id).await;
    assert_eq!(uncertain["score"], 20);
    assert_eq!(uncertain["unavailable_reason"], "unverified_address");

    // Both measurements now follow the device's return to this address.
    completed(&h, id, 25, IP, &[(22, "closed")]).await;
    scan(&h, &[host(10, LOCAL)], now - minutes(20)).await;
    completed(&h, id, 10, IP, &[(22, "open")]).await;
    assert_eq!(review(&h, &cookie, id).await["score"], 40);

    // The address summary survives retention. A later sighting alone
    // cannot place the returning device at the start of the baseline.
    sqlx::query(
        "DELETE FROM device_sightings s USING discovery_scans d \
         WHERE d.id = s.scan_id AND d.scanned_at < $1",
    )
    .bind(now - minutes(25))
    .execute(&h.pool)
    .await
    .unwrap();
    let pruned = review(&h, &cookie, id).await;
    assert_eq!(pruned["score"], 20);
    assert_eq!(pruned["unavailable_reason"], "unverified_address");
}

#[sqlx::test(migrations = "../../migrations")]
async fn scans_expire_and_a_changed_or_reassigned_target_cannot_supply_points(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    scan(&h, &[host(10, LOCAL)], Utc::now() - minutes(3000)).await;
    scan(&h, &[host(10, LOCAL)], Utc::now() - minutes(60)).await;
    let id = device_json(&h, &cookie, LOCAL).await["id"]
        .as_i64()
        .unwrap() as i32;
    completed(&h, id, 2000, IP, &[(22, "closed")]).await;
    completed(&h, id, 1500, IP, &[(22, "open")]).await;
    let stale = review(&h, &cookie, id).await;
    assert_eq!(stale["score"], 20);
    assert_eq!(stale["unavailable_reason"], "expired");
    completed(&h, id, 50, "192.168.1.11", &[(22, "closed")]).await;
    completed(&h, id, 40, IP, &[(22, "open")]).await;
    let changed = review(&h, &cookie, id).await;
    assert_eq!(changed["ports"]["state"], "target_changed");
    assert_eq!(changed["score"], 20);
    completed(&h, id, 30, IP, &[(22, "closed")]).await;
    completed(&h, id, 20, IP, &[(22, "open")]).await;
    assert_eq!(review(&h, &cookie, id).await["score"], 40);
    scan(
        &h,
        &[host(10, "02:00:00:00:00:02")],
        Utc::now() - minutes(10),
    )
    .await;
    scan(&h, &[host(10, LOCAL)], Utc::now() - minutes(5)).await;
    let reclaimed = review(&h, &cookie, id).await;
    assert_eq!(reclaimed["score"], 20);
    assert_eq!(reclaimed["unavailable_reason"], "unverified_address");
}
