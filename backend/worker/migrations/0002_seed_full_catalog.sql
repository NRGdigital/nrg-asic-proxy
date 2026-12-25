-- Seed full BTC SHA-256d and ZEC Equihash (200,9) nameplate baseline catalog.
-- All rows default to source = 'nameplate' (verification_status = 'estimated')
-- until replaced by NRG lab measurements or >=5 community receipts / >=3 rigs.
INSERT OR IGNORE INTO asic_catalog
    (model, coin, vendor, source, hashrate_hs, power_w, j_per_th, j_per_ksol, note, stock_protocol_quirks)
VALUES
    -- Bitcoin (SHA-256d) — Bitmain Antminer
    ('Antminer S23 XP Hyd', 'BTC', 'bitmain', 'nameplate', 580000000000000, 5510, 9.5, NULL,
     'manufacturer spec (U3S23H / hydro), verify', '[]'),
    ('Antminer U3S23H', 'BTC', 'bitmain', 'nameplate', 1160000000000000, 11020, 9.5, NULL,
     'manufacturer spec (1U/3U rack hydro), verify', '[]'),
    ('Antminer S21 XP', 'BTC', 'bitmain', 'nameplate', 270000000000000, 3645, 13.5, NULL,
     'manufacturer spec, verify', '[]'),
    ('Antminer S21 Pro', 'BTC', 'bitmain', 'nameplate', 234000000000000, 3510, 15.0, NULL,
     'manufacturer spec, verify', '[]'),
    ('Antminer S21', 'BTC', 'bitmain', 'nameplate', 200000000000000, 3500, 17.5, NULL,
     'manufacturer spec, verify', '[]'),
    ('Antminer S19 XP', 'BTC', 'bitmain', 'nameplate', 141000000000000, 3032, 21.5, NULL,
     'manufacturer spec, verify', '[]'),
    ('Antminer S19k Pro', 'BTC', 'bitmain', 'nameplate', 120000000000000, 2760, 23.0, NULL,
     'manufacturer spec, verify', '[]'),

    -- Bitcoin (SHA-256d) — MicroBT Whatsminer
    ('Whatsminer M79S', 'BTC', 'microbt', 'nameplate', 1350000000000000, 18900, 14.0, NULL,
     'manufacturer spec (hydro), verify', '[]'),
    ('Whatsminer M70S+', 'BTC', 'microbt', 'nameplate', 260000000000000, 3510, 13.5, NULL,
     'manufacturer spec, verify', '[]'),
    ('Whatsminer M66S', 'BTC', 'microbt', 'nameplate', 298000000000000, 5513, 18.5, NULL,
     'manufacturer spec (immersion), verify', '[]'),
    ('Whatsminer M63S+', 'BTC', 'microbt', 'nameplate', 424000000000000, 7208, 17.0, NULL,
     'manufacturer spec (hydro), verify', '[]'),
    ('Whatsminer M60S+', 'BTC', 'microbt', 'nameplate', 210000000000000, 3570, 17.0, NULL,
     'manufacturer spec, verify', '[]'),
    ('Whatsminer M50S', 'BTC', 'microbt', 'nameplate', 126000000000000, 3276, 26.0, NULL,
     'manufacturer spec, verify', '[]'),

    -- Bitcoin (SHA-256d) — Canaan Avalon (Nano 3 & Q seeded in 0001_init.sql)
    ('Canaan Avalon A16 XP', 'BTC', 'canaan', 'nameplate', 300000000000000, 3840, 12.8, NULL,
     'manufacturer spec, verify', '[]'),
    ('Canaan Avalon A15', 'BTC', 'canaan', 'nameplate', 194000000000000, 3662, 18.9, NULL,
     'manufacturer spec, verify', '[]'),
    ('Canaan Avalon A1566HA', 'BTC', 'canaan', 'nameplate', 480000000000000, 8064, 16.8, NULL,
     'manufacturer spec (hydro), verify', '[]'),

    -- Bitcoin (SHA-256d) — Open-source solo miners
    ('Bitaxe Gamma', 'BTC', 'bitaxe', 'nameplate', 1200000000000, 18, 15.0, NULL,
     'open-source BM1370 solo miner, verify', '[]'),
    ('NerdQAxe++', 'BTC', 'bitaxe', 'nameplate', 4800000000000, 72, 15.0, NULL,
     'open-source quad-BM1370 solo miner, verify', '[]'),

    -- Zcash (Equihash 200,9) — Z15 Pro seeded in 0001_init.sql
    ('Antminer Z15K', 'ZEC', 'bitmain', 'nameplate', 630000, 2780, NULL, 4.41,
     'manufacturer spec, verify',
     '[{"code":"nonce1_length_unverified","description":"Catalog note: verify NONCE_1 and extranonce subscribe behavior on stock Z15K firmware","source":"catalog","verified":false}]'),
    ('Antminer Z15', 'ZEC', 'bitmain', 'nameplate', 420000, 1510, NULL, 3.60,
     'manufacturer spec, verify', '[]'),
    ('Antminer Z11', 'ZEC', 'bitmain', 'nameplate', 135000, 1418, NULL, 10.50,
     'manufacturer spec, verify', '[]'),
    ('Innosilicon A9++', 'ZEC', 'other', 'nameplate', 140000, 1550, NULL, 11.07,
     'manufacturer spec, verify', '[]'),
    ('Goldshell Z1 Max', 'ZEC', 'other', 'nameplate', 1000000, 3000, NULL, 3.00,
     'upcoming / unverified manufacturer spec', '[]');
