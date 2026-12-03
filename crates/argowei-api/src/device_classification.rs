use argowei_core::{
    device_type::{classify, Signals},
    oui,
};
use sqlx::{Postgres, Transaction};

type Tx<'a> = Transaction<'a, Postgres>;

/// Re-infers a device's type from what is known about it and stores the
/// result. This only ever writes the *inferred* columns: a user's manual
/// override lives in its own column and is never touched here. Skips the
/// write when nothing changed, so a scan does not rewrite every row.
///
/// The name must come from discovery. Operator labels stay presentation metadata.
pub(crate) async fn classify_device(
    tx: &mut Tx<'_>,
    device_id: i32,
    mac: &str,
    hostname: Option<&str>,
) -> sqlx::Result<()> {
    let mac_info = oui::lookup(mac);
    let classification = classify(&Signals {
        vendor: mac_info.vendor,
        locally_administered_mac: mac_info.locally_administered,
        hostname,
        ..Signals::default()
    });
    let evidence = serde_json::to_value(&classification.evidence)
        .map_err(|error| sqlx::Error::Encode(Box::new(error)))?;

    sqlx::query(
        "UPDATE devices SET inferred_type = $2, inferred_confidence = $3, \
             inferred_evidence = $4 \
         WHERE id = $1 \
           AND (inferred_type, inferred_confidence, inferred_evidence) \
               IS DISTINCT FROM ($2, $3::smallint, $4::jsonb)",
    )
    .bind(device_id)
    .bind(classification.device_type.as_str())
    .bind(i16::from(classification.confidence))
    .bind(evidence)
    .execute(&mut **tx)
    .await?;

    Ok(())
}
