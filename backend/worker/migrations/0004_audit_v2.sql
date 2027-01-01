-- nrgasic.audit.v2: per-model interval telemetry, proxy instance fingerprinting,
-- DevFee gating, and server-side tuning classification.
-- Fully backwards-compatible with existing nrgasic.audit.v1 receipts.

PRAGMA defer_foreign_keys = ON;

DROP TRIGGER IF EXISTS project_receipt;
DROP VIEW IF EXISTS receipts;

ALTER TABLE asic_receipts ADD COLUMN schema_version TEXT NOT NULL DEFAULT 'nrgasic.audit.v1';
ALTER TABLE asic_receipts ADD COLUMN proxy_hash_prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE asic_receipts ADD COLUMN interval_sec INTEGER;

CREATE TABLE asic_samples_new (
    receipt_id TEXT NOT NULL REFERENCES asic_receipts ON DELETE CASCADE,
    sample_idx INTEGER NOT NULL DEFAULT 0,
    model TEXT NOT NULL,
    vendor TEXT NOT NULL,
    wallet_hash_prefix TEXT NOT NULL,
    proxy_hash_prefix TEXT NOT NULL DEFAULT '',
    protocol_mode TEXT NOT NULL,
    worker_count INTEGER NOT NULL DEFAULT 1,
    asic_api_covered_workers INTEGER NOT NULL DEFAULT 0,
    steady_state INTEGER NOT NULL DEFAULT 0,
    nameplate_hs REAL,
    proxy_verified_hs REAL NOT NULL,
    asic_reported_hs REAL,
    pct_of_nameplate REAL,
    tuning_bucket TEXT NOT NULL DEFAULT 'unknown'
        CHECK (tuning_bucket IN ('underclock', 'nominal', 'overclock', 'unknown')),
    interval_sec INTEGER,
    delta_shares_submitted_lan INTEGER,
    delta_shares_accepted INTEGER,
    delta_shares_rejected INTEGER,
    delta_shares_saved INTEGER,
    delta_bytes_in INTEGER,
    delta_bytes_out INTEGER,
    submitted_lan INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    rejected INTEGER NOT NULL,
    dropped_stale_local INTEGER NOT NULL,
    dropped_duplicate_local INTEGER NOT NULL,
    lost_during_outage INTEGER NOT NULL,
    reduction_pct REAL NOT NULL,
    PRIMARY KEY (receipt_id, sample_idx)
);

INSERT INTO asic_samples_new (
    receipt_id, sample_idx, model, vendor, wallet_hash_prefix, proxy_hash_prefix,
    protocol_mode, worker_count, asic_api_covered_workers, steady_state,
    nameplate_hs, proxy_verified_hs, asic_reported_hs, pct_of_nameplate, tuning_bucket,
    interval_sec, delta_shares_submitted_lan, delta_shares_accepted,
    delta_shares_rejected, delta_shares_saved, delta_bytes_in, delta_bytes_out,
    submitted_lan, accepted, rejected, dropped_stale_local, dropped_duplicate_local,
    lost_during_outage, reduction_pct
)
SELECT
    s.receipt_id,
    0,
    s.model,
    s.vendor,
    s.wallet_hash_prefix,
    '',
    s.protocol_mode,
    COALESCE(CAST(json_extract(r.raw_json, '$.worker_count') AS INTEGER), 1),
    CASE
        WHEN json_extract(r.raw_json, '$.hashrate.asic_reported_hs') IS NOT NULL
        THEN COALESCE(CAST(json_extract(r.raw_json, '$.worker_count') AS INTEGER), 1)
        ELSE 0
    END,
    0,
    s.nameplate_hs,
    s.proxy_verified_hs,
    json_extract(r.raw_json, '$.hashrate.asic_reported_hs'),
    CASE
        WHEN json_extract(r.raw_json, '$.asic.model_counts') IS NULL
             AND s.nameplate_hs > 0
             AND COALESCE(CAST(json_extract(r.raw_json, '$.worker_count') AS INTEGER), 1) > 0
        THEN ROUND((s.proxy_verified_hs / COALESCE(CAST(json_extract(r.raw_json, '$.worker_count') AS INTEGER), 1)) / s.nameplate_hs * 100.0, 2)
        ELSE NULL
    END,
    'unknown',
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    s.submitted_lan,
    s.accepted,
    s.rejected,
    s.dropped_stale_local,
    s.dropped_duplicate_local,
    s.lost_during_outage,
    s.reduction_pct
FROM asic_samples s
JOIN asic_receipts r ON r.receipt_id = s.receipt_id;

DROP TABLE asic_samples;
ALTER TABLE asic_samples_new RENAME TO asic_samples;
CREATE INDEX samples_model ON asic_samples (model, vendor);
CREATE INDEX samples_tuning ON asic_samples (tuning_bucket, model);

CREATE TABLE firmware_observations_new (
    receipt_id TEXT NOT NULL REFERENCES asic_receipts ON DELETE CASCADE,
    sample_idx INTEGER NOT NULL DEFAULT 0,
    firmware_family TEXT NOT NULL,
    firmware_string TEXT NOT NULL,
    advertised_devfee_pct REAL,
    observed_devfee_pct REAL,
    ratio REAL,
    ci_low REAL,
    ci_high REAL,
    PRIMARY KEY (receipt_id, sample_idx)
);

INSERT INTO firmware_observations_new (
    receipt_id, sample_idx, firmware_family, firmware_string,
    advertised_devfee_pct, observed_devfee_pct, ratio, ci_low, ci_high
)
SELECT
    receipt_id, 0, firmware_family, firmware_string,
    NULL, NULL, ratio, ci_low, ci_high
FROM firmware_observations;

DROP TABLE firmware_observations;
ALTER TABLE firmware_observations_new RENAME TO firmware_observations;
CREATE INDEX observations_firmware ON firmware_observations (firmware_family, firmware_string);

CREATE VIEW receipts AS
SELECT
    r.receipt_id,
    r.receipt_sha256,
    r.schema_version,
    r.coin,
    r.captured_at,
    json_extract(r.raw_json, '$.started_at') AS started_at,
    COALESCE(json_extract(r.raw_json, '$.route_id'), '') AS route_id,
    r.active_mining_sec,
    r.pool_slug,
    r.wan_latency_tier,
    r.wan_p50_ms,
    r.wan_p95_ms,
    s.sample_idx,
    s.model,
    s.vendor,
    s.wallet_hash_prefix,
    s.proxy_hash_prefix,
    s.protocol_mode,
    s.worker_count,
    s.asic_api_covered_workers,
    s.steady_state,
    s.nameplate_hs,
    s.proxy_verified_hs,
    s.asic_reported_hs,
    s.pct_of_nameplate,
    s.tuning_bucket,
    s.interval_sec,
    s.delta_shares_submitted_lan,
    s.delta_shares_accepted,
    s.delta_shares_rejected,
    s.delta_shares_saved,
    s.delta_bytes_in,
    s.delta_bytes_out,
    s.submitted_lan,
    s.accepted,
    s.rejected,
    s.dropped_stale_local,
    s.dropped_duplicate_local,
    s.lost_during_outage,
    s.reduction_pct,
    f.firmware_family,
    f.firmware_string,
    f.advertised_devfee_pct,
    f.observed_devfee_pct,
    f.ratio,
    f.ci_low,
    f.ci_high,
    CASE WHEN json_extract(r.raw_json, '$.asic.model_counts') IS NOT NULL THEN 1 ELSE 0 END AS is_mixed_v1
FROM asic_receipts r
JOIN asic_samples s ON s.receipt_id = r.receipt_id
JOIN firmware_observations f ON f.receipt_id = s.receipt_id AND f.sample_idx = s.sample_idx;

PRAGMA defer_foreign_keys = OFF;
