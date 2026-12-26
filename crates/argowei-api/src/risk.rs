//! Device review priority from stored evidence. Current reads and event
//! snapshots share the same evidence checks and scoring rules.

pub(crate) mod history;

use std::net::Ipv4Addr;

use argowei_core::device::TrustLevel;
use argowei_core::oui;
use argowei_core::risk::{self, Assessment, PortEvidence, Weights};
use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::{Postgres, Transaction};

use crate::error::ApiError;
use crate::state::AppState;

const FRESHNESS: Duration = Duration::hours(24);

#[derive(sqlx::FromRow)]
struct DeviceEvidence {
    id: i32,
    trust_level: String,
    mac_address: String,
    first_seen: DateTime<Utc>,
    evaluated_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct DiscoveryRef {
    scan_id: i64,
    observed_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow, Serialize)]
struct ScanRef {
    id: i64,
    started_at: Option<DateTime<Utc>>,
    finished_at: DateTime<Utc>,
    #[serde(skip)]
    target_ip: String,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Missing {
    InsufficientHistory,
    InvalidTime,
    Expired,
    UnverifiedAddress,
}

#[derive(Serialize)]
struct Review {
    device_id: i32,
    evaluated_at: DateTime<Utc>,
    trust_level: TrustLevel,
    weights: Weights,
    #[serde(flatten)]
    assessment: Assessment,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<DiscoveryRef>,
    scans: Vec<ScanRef>,
    ports: PortEvidence,
    unavailable_reason: Option<Missing>,
    ports_expire_at: Option<DateTime<Utc>>,
}

pub(crate) async fn current(
    State(state): State<AppState>,
    Path(id): Path<i32>,
) -> Result<impl IntoResponse, ApiError> {
    let mut tx = state.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let review = evaluate(&mut tx, id, state.risk_weights())
        .await?
        .ok_or(ApiError::NotFound("no such device"))?;
    tx.commit().await?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(review)))
}

async fn devices(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[i32],
) -> sqlx::Result<Vec<DeviceEvidence>> {
    // Measure freshness after any wait for a competing writer's device lock.
    sqlx::query_as(
        "SELECT id, trust_level, mac_address, first_seen, statement_timestamp() AS evaluated_at \
         FROM devices WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut **tx)
    .await
}

async fn evaluate(
    tx: &mut Transaction<'_, Postgres>,
    id: i32,
    weights: Weights,
) -> sqlx::Result<Option<Review>> {
    let Some(device) = devices(tx, &[id]).await?.pop() else {
        return Ok(None);
    };
    let scans: Vec<ScanRef> = sqlx::query_as(
        "SELECT id, started_at, finished_at, target_ip FROM scans \
         WHERE device_id = $1 AND status = 'completed' ORDER BY id DESC LIMIT 2",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await?;
    assess(tx, device, weights, scans, None).await.map(Some)
}

async fn assess(
    tx: &mut Transaction<'_, Postgres>,
    device: DeviceEvidence,
    weights: Weights,
    scans: Vec<ScanRef>,
    discovery: Option<DiscoveryRef>,
) -> sqlx::Result<Review> {
    let trust_level = TrustLevel::parse(&device.trust_level)
        .ok_or_else(|| sqlx::Error::Decode("unknown device trust level".into()))?;
    let valid_mac = oui::is_unicast_mac(&device.mac_address);
    let (ports, unavailable_reason, ports_expire_at) =
        port_evidence(tx, device.id, valid_mac, &scans, device.evaluated_at).await?;

    Ok(Review {
        device_id: device.id,
        evaluated_at: device.evaluated_at,
        trust_level,
        weights,
        assessment: risk::score(
            trust_level,
            valid_mac.then(|| oui::lookup(&device.mac_address)),
            ports,
            weights,
        ),
        discovery,
        scans,
        ports,
        unavailable_reason,
        ports_expire_at,
    })
}

async fn port_evidence(
    tx: &mut Transaction<'_, Postgres>,
    device: i32,
    valid_mac: bool,
    scans: &[ScanRef],
    now: DateTime<Utc>,
) -> sqlx::Result<(PortEvidence, Option<Missing>, Option<DateTime<Utc>>)> {
    let missing = |reason| Ok((PortEvidence::Unavailable, Some(reason), None));
    let [new, old] = scans else {
        return missing(Missing::InsufficientHistory);
    };
    let (Some(baseline), Some(start)) = (old.started_at, new.started_at) else {
        return missing(Missing::InvalidTime);
    };
    if baseline > old.finished_at
        || old.finished_at > start
        || start > new.finished_at
        || old.finished_at >= new.finished_at
        || new.finished_at > now
    {
        return missing(Missing::InvalidTime);
    }
    if new.finished_at <= now - FRESHNESS {
        return missing(Missing::Expired);
    }
    if new.target_ip != old.target_ip {
        return Ok((PortEvidence::TargetChanged, None, None));
    }
    if !valid_mac
        || !new.target_ip.parse::<Ipv4Addr>().is_ok_and(|ip| {
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback()
        })
    {
        return missing(Missing::UnverifiedAddress);
    }

    // The address must still be the device's unique latest IPv4 address.
    // A competing holder after our first sighting requires evidence that
    // we regained the address *before* the baseline started. Today's latest
    // mapping alone cannot establish that, even if the device has returned.
    let seen: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT a.last_seen FROM device_addresses a \
         WHERE a.device_id = $1 AND a.ip_address = $2 AND a.protocol = 'ipv4' \
           AND a.first_seen <= $3 AND a.last_seen <= $4 AND a.last_seen > $5 \
           AND NOT EXISTS (SELECT 1 FROM device_addresses b \
               WHERE b.device_id = a.device_id AND b.protocol = 'ipv4' \
                 AND b.id <> a.id AND b.last_seen >= a.last_seen) \
           AND NOT EXISTS (SELECT 1 FROM device_addresses b \
               WHERE b.ip_address = a.ip_address AND b.device_id <> a.device_id \
                 AND b.last_seen >= a.first_seen \
                 AND NOT EXISTS (SELECT 1 FROM device_sightings s \
                     JOIN discovery_scans d ON d.id = s.scan_id \
                     WHERE s.device_id = a.device_id AND s.ip_address = a.ip_address \
                       AND d.scanned_at > b.last_seen AND d.scanned_at <= $3))",
    )
    .bind(device)
    .bind(&new.target_ip)
    .bind(baseline)
    .bind(now)
    .bind(now - FRESHNESS)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(seen) = seen else {
        return missing(Missing::UnverifiedAddress);
    };

    // Require an explicit closed -> open transition for this score. An
    // omitted or filtered port is not a negative measurement. Read counts
    // only, without parsing XML or exposing service/version strings.
    let (opened, uncompared): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE p.state = 'closed'), \
                count(*) FILTER (WHERE p.state IS NULL OR p.state NOT IN ('closed', 'open')) \
         FROM scan_ports n LEFT JOIN scan_ports p \
           ON p.scan_id = $1 AND p.protocol = n.protocol AND p.port = n.port \
         WHERE n.scan_id = $2 AND n.state = 'open'",
    )
    .bind(old.id)
    .bind(new.id)
    .fetch_one(&mut **tx)
    .await?;
    Ok((
        PortEvidence::Compared {
            opened: opened as usize,
            uncompared: uncompared as usize,
        },
        None,
        Some(seen.min(new.finished_at) + FRESHNESS),
    ))
}
