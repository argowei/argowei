-- The latest time at which any discovery evidence was pruned for an interface.
-- A research window beginning at or before this timestamp could be incomplete.
CREATE TABLE discovery_retention (
    interface TEXT PRIMARY KEY,
    pruned_through TIMESTAMPTZ NOT NULL,
    -- Only completed scans can affect live presence's consecutive-miss count.
    scanned_through TIMESTAMPTZ CHECK (scanned_through <= pruned_through)
);

CREATE INDEX ix_discovery_scans_retention ON discovery_scans (scanned_at, id);
CREATE INDEX ix_scan_attempts_retention ON scan_attempts (attempted_at, id)
    WHERE scan_id IS NULL;
CREATE INDEX ix_online_devices_discovery_retention ON devices (last_seen_interface, last_seen)
    WHERE is_online;
