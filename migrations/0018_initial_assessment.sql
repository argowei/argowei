-- Only new devices get a first assessment. Earlier observations cannot
-- tell us which rules were active at the time.
ALTER TABLE device_risk_history
    DROP CONSTRAINT device_risk_history_reason_check,
    ADD CONSTRAINT device_risk_history_reason_check
        CHECK (reason IN ('trust_changed', 'scan_completed', 'device_discovered'));

CREATE UNIQUE INDEX ux_device_risk_history_discovery
    ON device_risk_history (device_id) WHERE reason = 'device_discovered';
