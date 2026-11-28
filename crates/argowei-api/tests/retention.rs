use std::net::Ipv4Addr;

use argowei_api::discovery::{record_scan, ObservedHost};
use argowei_api::presence::PresencePolicy;
use argowei_api::retention::{preview, prune, DiscoveryCounts};
use chrono::{DateTime, Duration, TimeZone, Utc};
use sqlx::PgPool;

#[sqlx::test(migrations = "../../migrations")]
async fn cleanup_preserves_live_presence_and_journals_committed_batches(db: PgPool) {
    let origin = Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap();
    let at = |minutes| origin + Duration::minutes(minutes);
    let policy = PresencePolicy::default();
    let reply = ObservedHost {
        mac: "02:00:00:00:00:01".into(),
        ip: Ipv4Addr::new(192, 0, 2, 2),
    };
    for minute in [0, 5] {
        record_scan(
            &db,
            "eth0",
            std::slice::from_ref(&reply),
            at(minute),
            &policy,
        )
        .await
        .unwrap();
    }
    for minute in [10, 15] {
        record_scan(&db, "eth0", &[], at(minute), &policy)
            .await
            .unwrap();
    }
    record_scan(&db, "eth2", &[], at(3), &policy).await.unwrap();
    sqlx::query(
        "INSERT INTO scan_attempts (interface, attempted_at, outcome, failure_kind) \
         VALUES ('eth1', $1, 'failed', 'scanner'), ('eth1', $2, 'skipped', NULL)",
    )
    .bind(at(2))
    .bind(at(15))
    .execute(&db)
    .await
    .unwrap();

    let expected = DiscoveryCounts {
        scans: 2,
        attempts: 3,
        sightings: 2,
    };
    assert_eq!(preview(&db, at(15)).await.unwrap(), expected);
    let audit_count = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_log WHERE action = 'retention.discovery.pruned'",
        )
        .fetch_one(&db)
    };
    assert_eq!(audit_count().await.unwrap(), 0);
    assert_eq!(prune(&db, at(15), 1).await.unwrap(), expected);
    assert_eq!(
        prune(&db, at(15), 1).await.unwrap(),
        DiscoveryCounts::default()
    );
    assert_eq!(audit_count().await.unwrap(), 2);
    assert_eq!(
        preview(&db, at(15)).await.unwrap(),
        DiscoveryCounts::default()
    );

    let watermarks: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT interface, pruned_through FROM discovery_retention ORDER BY interface",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        watermarks,
        vec![("eth0".into(), at(5)), ("eth1".into(), at(2))]
    );
    let remaining: Vec<DateTime<Utc>> =
        sqlx::query_scalar("SELECT scanned_at FROM discovery_scans ORDER BY scanned_at")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(remaining, vec![at(3), at(10), at(15)]);

    let next = record_scan(&db, "eth0", &[], at(20), &policy)
        .await
        .unwrap();
    assert_eq!(next.went_offline, 1);
}
