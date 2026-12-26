-- Store the assessment as it was made. A policy change must not rewrite
-- the contributions of previous observations.
CREATE TABLE device_risk_history (
    id BIGSERIAL PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    reason TEXT NOT NULL CHECK (reason IN ('trust_changed', 'scan_completed')),
    schema_version SMALLINT NOT NULL DEFAULT 1 CHECK (schema_version > 0),
    review JSONB NOT NULL CHECK (
        jsonb_typeof(review) = 'object'
        AND review ?& ARRAY['device_id', 'evaluated_at', 'score', 'weights', 'contributions']
        AND review->'device_id' = to_jsonb(device_id)
    )
);

CREATE INDEX ix_device_risk_history_recent ON device_risk_history (device_id, id DESC);
