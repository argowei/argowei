//! Bounded, per-device snapshots of the review made at each supported event.

use argowei_core::risk::Weights;
use axum::extract::{Path, Query, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Acquire, PgPool, PgTransaction};

use crate::error::ApiError;
use crate::state::AppState;

const LIMIT: i64 = 50;

pub(crate) enum Reason {
    TrustChanged,
    ScanCompleted,
}

/// Newly inserted devices are still private to the discovery transaction.
/// They have no port scans or older assessments to read, lock or prune.
/// Bound the temporary JSON and use two data queries per batch. A repeated
/// sighting has no work here, even if a previous snapshot failed or aged out.
pub(crate) async fn record_discoveries(
    tx: &mut PgTransaction<'_>,
    scan_id: i64,
    inserted: &[i32],
    weights: Weights,
) -> sqlx::Result<()> {
    for batch in inserted.chunks(128) {
        let mut savepoint = tx.begin().await?;
        if insert_discoveries(&mut savepoint, scan_id, batch, weights)
            .await
            .is_err()
        {
            savepoint.rollback().await?;
            tracing::warn!(
                scan_id,
                count = batch.len(),
                "could not save initial assessments"
            );
        } else {
            savepoint.commit().await?;
        }
    }
    Ok(())
}

async fn insert_discoveries(
    tx: &mut PgTransaction<'_>,
    scan_id: i64,
    ids: &[i32],
    weights: Weights,
) -> sqlx::Result<()> {
    let mut reviews = Vec::with_capacity(ids.len());
    for device in super::devices(tx, ids).await? {
        let source = super::DiscoveryRef {
            scan_id,
            observed_at: device.first_seen,
        };
        reviews.push(super::assess(tx, device, weights, Vec::new(), Some(source)).await?);
    }
    sqlx::query(
        "INSERT INTO device_risk_history (device_id, reason, review) \
         SELECT (review->>'device_id')::integer, 'device_discovered', review \
         FROM jsonb_array_elements($1::jsonb) AS records(review)",
    )
    .bind(sqlx::types::Json(&reviews))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Writers may have to wait for a competing assessment on the same device.
/// After acquiring the lock, both evaluation and pruning must see its commit
/// even if the database defaults to a transaction-wide snapshot.
pub(crate) async fn begin_event(db: &PgPool) -> sqlx::Result<PgTransaction<'static>> {
    db.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await
}

/// Keep the snapshot in the source transaction so an aborted edit or scan
/// cannot leave a history entry. A failed assessment is less important than
/// retaining the actual observation, so isolate it behind a savepoint.
pub(crate) async fn record(
    tx: &mut PgTransaction<'_>,
    device: i32,
    weights: Weights,
    reason: Reason,
) -> sqlx::Result<()> {
    let reason = match reason {
        Reason::TrustChanged => "trust_changed",
        Reason::ScanCompleted => "scan_completed",
    };
    let mut savepoint = tx.begin().await?;
    if append(&mut savepoint, device, weights, reason)
        .await
        .is_err()
    {
        savepoint.rollback().await?;
        tracing::warn!(
            device_id = device,
            reason,
            "could not save device assessment"
        );
    } else {
        savepoint.commit().await?;
    }
    Ok(())
}

async fn append(
    tx: &mut PgTransaction<'_>,
    device: i32,
    weights: Weights,
    reason: &str,
) -> sqlx::Result<()> {
    // Trust edits already hold this lock. Serialize a competing scan on
    // the same device before reading evidence, assigning an ID or pruning.
    sqlx::query("SELECT id FROM devices WHERE id = $1 FOR NO KEY UPDATE")
        .bind(device)
        .fetch_one(&mut **tx)
        .await?;
    let review = super::evaluate(tx, device, weights)
        .await?
        .ok_or(sqlx::Error::RowNotFound)?;
    sqlx::query("INSERT INTO device_risk_history (device_id, reason, review) VALUES ($1, $2, $3)")
        .bind(device)
        .bind(reason)
        .bind(sqlx::types::Json(&review))
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "DELETE FROM device_risk_history WHERE device_id = $1 AND id <= (\
             SELECT id FROM device_risk_history WHERE device_id = $1 \
             ORDER BY id DESC OFFSET $2 LIMIT 1)",
    )
    .bind(device)
    .bind(LIMIT)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct HistoryQuery {
    // Older dashboards reject the entire list on an unfamiliar reason.
    #[serde(default)]
    include_discovery: bool,
}

pub(crate) async fn list(
    State(state): State<AppState>,
    Path(id): Path<i32>,
    Query(query): Query<HistoryQuery>,
) -> Result<impl IntoResponse, ApiError> {
    // Distinguish an unknown device from an empty history in one read.
    let items = sqlx::query_scalar::<_, Value>(
        "SELECT (SELECT coalesce(jsonb_agg(r ORDER BY r.id DESC), '[]'::jsonb) FROM (\
             SELECT id, reason, schema_version, review FROM device_risk_history \
             WHERE device_id = d.id AND ($3 OR reason IN ('trust_changed', 'scan_completed')) \
             ORDER BY id DESC LIMIT $2\
         ) r) FROM devices d WHERE d.id = $1",
    )
    .bind(id)
    .bind(LIMIT)
    .bind(query.include_discovery)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("no such device"))?;
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(json!({ "limit": LIMIT, "items": items })),
    ))
}
