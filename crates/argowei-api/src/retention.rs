//! Bounded cleanup of discovery evidence. Preserve current scan timestamps
//! and every scan that can still count as an online device's consecutive miss.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgPool, PgTransaction};

use crate::audit::{self, AuditEntry, Outcome};
use crate::time_bounds;

const ELIGIBLE_SCANS: &str = "SELECT s.id, s.interface, s.scanned_at FROM discovery_scans s \
    WHERE s.scanned_at < $1 AND s.scanned_at < ( \
      SELECT max(latest.scanned_at) FROM discovery_scans latest WHERE latest.interface = s.interface) \
    AND NOT EXISTS ( \
      SELECT 1 FROM devices d WHERE d.is_online AND d.last_seen_interface = s.interface \
        AND d.last_seen < s.scanned_at)";

// These transaction-level locks coordinate cleanup with concurrent completed
// scans, including scans that move a device between interfaces.
const CLEANUP_LOCK: i64 = 0x0061_7267_6f77_6569;

pub(crate) async fn guard_scan(
    tx: &mut PgTransaction<'_>,
    interface: &str,
    at: DateTime<Utc>,
) -> sqlx::Result<()> {
    // The watermark must be read in a fresh snapshot after the lock is held.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(CLEANUP_LOCK)
        .execute(&mut **tx)
        .await?;
    let pruned: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM discovery_retention \
         WHERE interface = $1 AND scanned_through >= $2)",
    )
    .bind(interface)
    .bind(at)
    .fetch_one(&mut **tx)
    .await?;
    if pruned {
        return Err(sqlx::Error::InvalidArgument(
            "scan timestamp overlaps pruned completed discovery history".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct DiscoveryCounts {
    pub scans: i64,
    pub attempts: i64,
    pub sightings: i64,
}

fn exclusive_cutoff(before: DateTime<Utc>) -> sqlx::Result<DateTime<Utc>> {
    time_bounds::ceil_microsecond(before)
        .ok_or_else(|| sqlx::Error::InvalidArgument("retention cutoff is out of range".into()))
}

pub async fn preview(pool: &PgPool, before: DateTime<Utc>) -> sqlx::Result<DiscoveryCounts> {
    sqlx::query_as(&format!(
        "WITH eligible AS ({ELIGIBLE_SCANS}) SELECT \
          (SELECT count(*) FROM eligible) AS scans, \
          (SELECT count(*) FROM scan_attempts WHERE scan_id IN (SELECT id FROM eligible)) + \
          (SELECT count(*) FROM scan_attempts WHERE scan_id IS NULL AND attempted_at < $1) AS attempts, \
          (SELECT count(*) FROM device_sightings WHERE scan_id IN (SELECT id FROM eligible)) AS sightings"
    ))
    .bind(exclusive_cutoff(before)?)
    .fetch_one(pool)
    .await
}

pub async fn prune(
    pool: &PgPool,
    before: DateTime<Utc>,
    batch_size: u32,
) -> sqlx::Result<DiscoveryCounts> {
    if before >= Utc::now() || !(1..=1000).contains(&batch_size) {
        return Err(sqlx::Error::InvalidArgument(
            "retention requires a past cutoff and a batch size from 1 to 1000".into(),
        ));
    }
    let mut total = DiscoveryCounts::default();
    loop {
        let batch = prune_batch(pool, before, i64::from(batch_size)).await?;
        if batch == DiscoveryCounts::default() {
            return Ok(total);
        }
        total.scans += batch.scans;
        total.attempts += batch.attempts;
        total.sightings += batch.sightings;
    }
}

async fn prune_batch(
    pool: &PgPool,
    before: DateTime<Utc>,
    limit: i64,
) -> sqlx::Result<DiscoveryCounts> {
    let cutoff = exclusive_cutoff(before)?;
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(CLEANUP_LOCK)
        .execute(&mut *tx)
        .await?;
    let scans: Vec<(i64, String, DateTime<Utc>)> = sqlx::query_as(&format!(
        "{ELIGIBLE_SCANS} ORDER BY s.scanned_at, s.id LIMIT $2 FOR UPDATE OF s SKIP LOCKED"
    ))
    .bind(cutoff)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<i64> = scans.iter().map(|(id, _, _)| *id).collect();
    let attempts: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "WITH standalone AS ( \
             SELECT id FROM scan_attempts WHERE scan_id IS NULL AND attempted_at < $1 \
             ORDER BY attempted_at, id LIMIT $2 FOR UPDATE SKIP LOCKED \
         ) DELETE FROM scan_attempts WHERE scan_id = ANY($3) OR id IN (SELECT id FROM standalone) \
         RETURNING interface, attempted_at",
    )
    .bind(cutoff)
    .bind(limit)
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?;
    if scans.is_empty() && attempts.is_empty() {
        tx.rollback().await?;
        return Ok(DiscoveryCounts::default());
    }
    let sightings = sqlx::query("DELETE FROM device_sightings WHERE scan_id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    sqlx::query("DELETE FROM discovery_scans WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;

    let mut watermarks = BTreeMap::<&str, (DateTime<Utc>, Option<DateTime<Utc>>)>::new();
    for (interface, at) in &attempts {
        let (through, _) = watermarks.entry(interface).or_insert((*at, None));
        *through = (*through).max(*at);
    }
    for (_, interface, at) in &scans {
        let (through, scanned_through) =
            watermarks.entry(interface.as_str()).or_insert((*at, None));
        *through = (*through).max(*at);
        *scanned_through = Some(scanned_through.map_or(*at, |seen| seen.max(*at)));
    }
    for (interface, (through, scanned_through)) in watermarks {
        sqlx::query(
            "INSERT INTO discovery_retention (interface, pruned_through, scanned_through) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (interface) DO UPDATE SET \
             pruned_through = greatest(discovery_retention.pruned_through, EXCLUDED.pruned_through), \
             scanned_through = greatest(discovery_retention.scanned_through, EXCLUDED.scanned_through)",
        )
        .bind(interface)
        .bind(through)
        .bind(scanned_through)
        .execute(&mut *tx)
        .await?;
    }
    let removed = DiscoveryCounts {
        scans: scans.len() as i64,
        attempts: attempts.len() as i64,
        sightings: sightings as i64,
    };
    audit::record(
        &mut *tx,
        AuditEntry::new(
            audit::SYSTEM,
            "retention.discovery.pruned",
            Outcome::Success,
        )
        .payload(json!({ "before": before, "deleted": removed })),
    )
    .await?;
    tx.commit().await?;
    Ok(removed)
}
