CREATE TABLE asic_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL,
    receipt_sha256 TEXT UNIQUE NOT NULL,
    coin TEXT NOT NULL,
    captured_at INTEGER NOT NULL,
    active_mining_sec INTEGER NOT NULL,
    pool_slug TEXT NOT NULL,
    wan_latency_tier TEXT NOT NULL,
    wan_p50_ms REAL,
    wan_p95_ms REAL,
    raw_json TEXT NOT NULL CHECK (json_valid(raw_json))
);
CREATE INDEX receipts_coin_time ON asic_receipts (coin, captured_at);
CREATE INDEX receipts_time ON asic_receipts (captured_at);
CREATE INDEX receipts_pool_tier ON asic_receipts (pool_slug, wan_latency_tier);

CREATE TABLE asic_samples (
    receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES asic_receipts ON DELETE CASCADE,
    model TEXT NOT NULL,
    vendor TEXT NOT NULL,
    wallet_hash_prefix TEXT NOT NULL,
    protocol_mode TEXT NOT NULL,
    nameplate_hs REAL,
    proxy_verified_hs REAL NOT NULL,
    submitted_lan INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    rejected INTEGER NOT NULL,
    dropped_stale_local INTEGER NOT NULL,
    dropped_duplicate_local INTEGER NOT NULL,
    lost_during_outage INTEGER NOT NULL,
    reduction_pct REAL NOT NULL
);
CREATE INDEX samples_model ON asic_samples (model, vendor);

CREATE TABLE firmware_observations (
    receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES asic_receipts ON DELETE CASCADE,
    firmware_family TEXT NOT NULL,
    firmware_string TEXT NOT NULL,
    ratio REAL,
    ci_low REAL,
    ci_high REAL
);
CREATE INDEX observations_firmware ON firmware_observations (firmware_family, firmware_string);

-- Project the verified document only on a successful insert. Replays never
-- replace a sample or add observations, even under concurrent submissions.
CREATE TRIGGER project_receipt AFTER INSERT ON asic_receipts
BEGIN
    INSERT INTO asic_samples (
        receipt_id, model, vendor, wallet_hash_prefix, protocol_mode,
        nameplate_hs, proxy_verified_hs, submitted_lan, accepted, rejected,
        dropped_stale_local, dropped_duplicate_local, lost_during_outage, reduction_pct
    ) VALUES (
        NEW.receipt_id,
        json_extract(NEW.raw_json, '$.asic.model'),
        json_extract(NEW.raw_json, '$.asic.vendor'),
        json_extract(NEW.raw_json, '$.asic.wallet_hash_prefix'),
        json_extract(NEW.raw_json, '$.protocol_mode'),
        json_extract(NEW.raw_json, '$.asic.nameplate_hs'),
        json_extract(NEW.raw_json, '$.hashrate.proxy_verified_hs'),
        json_extract(NEW.raw_json, '$.shares.submitted_lan'),
        json_extract(NEW.raw_json, '$.shares.accepted'),
        json_extract(NEW.raw_json, '$.shares.rejected'),
        json_extract(NEW.raw_json, '$.shares.dropped_stale_local'),
        json_extract(NEW.raw_json, '$.shares.dropped_duplicate_local'),
        json_extract(NEW.raw_json, '$.shares.lost_during_outage'),
        json_extract(NEW.raw_json, '$.bandwidth.reduction_pct')
    );
    INSERT INTO firmware_observations (
        receipt_id, firmware_family, firmware_string, ratio, ci_low, ci_high
    ) VALUES (
        NEW.receipt_id,
        json_extract(NEW.raw_json, '$.asic.firmware_family'),
        json_extract(NEW.raw_json, '$.asic.firmware_string'),
        json_extract(NEW.raw_json, '$.hidden_fee.ratio'),
        json_extract(NEW.raw_json, '$.hidden_fee.ci_low'),
        json_extract(NEW.raw_json, '$.hidden_fee.ci_high')
    );
END;

-- The matrix reads only the normalized columns, never the receipt blobs.
CREATE VIEW receipts AS
SELECT * FROM asic_receipts
JOIN asic_samples USING (receipt_id)
JOIN firmware_observations USING (receipt_id);

CREATE TABLE asic_catalog (
    model TEXT NOT NULL,
    coin TEXT NOT NULL,
    vendor TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'nameplate' CHECK (source IN ('nameplate', 'nrg_lab')),
    hashrate_hs REAL NOT NULL,
    power_w REAL,
    j_per_th REAL,
    j_per_ksol REAL,
    note TEXT,
    stock_protocol_quirks TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(stock_protocol_quirks)),
    PRIMARY KEY (model, coin)
);

-- Nameplate rows are estimated until replaced by an NRG lab measurement.
INSERT INTO asic_catalog
    (model, coin, vendor, hashrate_hs, power_w, j_per_th, j_per_ksol, note, stock_protocol_quirks)
VALUES
    ('Canaan Avalon Nano 3', 'BTC', 'canaan', 4000000000000, 140, 35, NULL,
     'manufacturer spec, verify', '[]'),
    ('Canaan Avalon Q', 'BTC', 'canaan', 90000000000000, 1674, 18.6, NULL,
     'manufacturer spec, verify', '[]'),
    ('Antminer Z15 Pro', 'ZEC', 'bitmain', 840000, 2780, NULL, 3.31,
     'manufacturer spec, verify',
     '[{"code":"extranonce_subscribe_unsupported","description":"Catalog note: verify extranonce subscribe behavior on stock Z15 Pro firmware","source":"catalog","verified":false}]');

CREATE TABLE firmware_catalog (
    firmware_family TEXT PRIMARY KEY NOT NULL,
    display_name TEXT NOT NULL,
    vendor TEXT NOT NULL,
    native_sv2 INTEGER,
    asicboost INTEGER,
    dev_fee_pct REAL,
    reflash_required INTEGER,
    unlocks_sv2_via_proxy INTEGER,
    notes TEXT NOT NULL,
    catalog_status TEXT NOT NULL DEFAULT 'seed_unverified'
        CHECK (catalog_status IN ('seed_unverified', 'verified'))
);

INSERT INTO firmware_catalog (
    firmware_family, display_name, vendor, native_sv2, asicboost, dev_fee_pct,
    reflash_required, unlocks_sv2_via_proxy, notes
) VALUES
    ('bitmain_stock', 'Bitmain Stock', 'Bitmain', 0, 1, 0, 0, 1,
     'Factory Antminer firmware using SV1; unlocks SV2 upstream via nrg-asic-proxy'),
    ('whatsminer_stock', 'Whatsminer Stock', 'MicroBT', 0, 1, 0, 0, 1,
     'Factory Whatsminer firmware using SV1; unlocks SV2 upstream via nrg-asic-proxy'),
    ('avalon_stock', 'Canaan Avalon Stock', 'Canaan', 0, NULL, 0, 0, 1,
     'Factory Avalon firmware (Nano 3 / Q / A-series); AsicBoost capability varies by model'),
    ('braiins_os', 'Braiins OS', 'Braiins', 1, 1, NULL, 1, 0,
     'Aftermarket firmware with native Stratum V2 support'),
    ('vnish', 'Vnish', 'Vnish', 0, 1, NULL, 1, 1,
     'Aftermarket tuning firmware; dev fee varies by build/mode'),
    ('luxos', 'LuxOS', 'Luxor', NULL, 1, NULL, 1, 1,
     'Aftermarket mining OS; dev fee varies by build/agreement'),
    ('bitaxe_axeos', 'Bitaxe AxeOS', 'Open Source', 0, 1, 0, 0, 1,
     'Open-source ESP-Miner/AxeOS firmware for Bitaxe solo miners'),
    ('unknown', 'Unknown Firmware', 'Unknown', NULL, NULL, NULL, NULL, NULL,
     'Unclassified firmware string');
