mod common;

use std::time::Duration;

use argowei_api::config::Settings;
use argowei_api::routes;
use argowei_api::state::AppState;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{admin, device_json, insert_device};
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;

fn test_state() -> AppState {
    AppState::connect(&Settings {
        bind_address: "127.0.0.1:8000".parse().unwrap(),
        postgres_user: "argowei".to_string(),
        postgres_password: "argowei".to_string(),
        postgres_db: "argowei".to_string(),
        postgres_host: "127.0.0.1".to_string(),
        postgres_port: 1,
        cookie_secure: false,
        session_ttl_hours: 24,
        discovery_interfaces: Vec::new(),
        discovery_interval_secs: 300,
        discovery_timeout_secs: 3,
        hostname_sources: Vec::new(),
        dhcp_leases_file: None,
        dns_server: None,
        hostname_timeout_ms: 1000,
        hostname_refresh_secs: 3600,
        hostname_concurrency: 16,
        offline_after_missed_scans: 3,
        offline_after_secs: 900,
        baseline_window_secs: 0,
        webhook_enabled: false,
        risk_weights: Default::default(),
        nmap_path: "nmap".to_string(),
        scan_concurrency: 2,
        scan_targets: Default::default(),
        scan_max_secs: 0,
    })
}

#[tokio::test]
async fn list_devices_reports_service_unavailable_without_a_database() {
    // The test state points at an intentionally invalid Postgres port. This
    // keeps the error-path assertion stable even if a local dev database is
    // running on the default port.
    let app = routes::router(test_state());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/devices")
                // A session cookie makes the auth layer query the database,
                // which is the unavailable dependency under test.
                .header("cookie", "argowei_session=any")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[sqlx::test(migrations = "../../migrations")]
async fn inventory_reads_device_and_details_from_one_snapshot(pool: PgPool) {
    let (h, cookie) = admin(pool).await;
    let mac = "02:00:00:00:00:01";
    let other_mac = "02:00:00:00:00:02";
    let id = insert_device(&h.pool, mac).await;
    insert_device(&h.pool, other_mac).await;

    // Let the request read the device, then pause its address query until
    // the new name and address commit together.
    let mut writer = h.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE device_addresses IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .unwrap();
    sqlx::query("UPDATE devices SET name = 'printer', name_source = 'dhcp' WHERE id = $1")
        .bind(id)
        .execute(&mut *writer)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO device_names (device_id, source, name, first_seen, last_seen) \
         VALUES ($1, 'dhcp', 'printer', now(), now())",
    )
    .bind(id)
    .execute(&mut *writer)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO device_addresses (device_id, ip_address, protocol, source) \
         VALUES ($1, '192.0.2.1', 'ipv4', 'arp')",
    )
    .bind(id)
    .execute(&mut *writer)
    .await
    .unwrap();
    let (during, ()) = tokio::join!(device_json(&h, &cookie, mac), async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted \
                 AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
            )
            .fetch_one(&mut *writer)
            .await
            .unwrap()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("inventory did not reach its address query");
        writer.commit().await.unwrap();
    });

    assert_eq!(during["name"], mac);
    assert_eq!(during["names"], json!([]));
    assert_eq!(during["addresses"], json!([]));

    let after = device_json(&h, &cookie, mac).await;
    assert_eq!(after["name"], "printer");
    assert_eq!(after["names"][0]["name"], "printer");
    assert_eq!(after["addresses"][0]["ip_address"], "192.0.2.1");

    let other = device_json(&h, &cookie, other_mac).await;
    assert_eq!(other["names"], json!([]));
    assert_eq!(other["addresses"], json!([]));
}
