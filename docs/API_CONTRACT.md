# NRG ASIC Proxy — Worker API Contract (`nrgasic.api.v1`)

> **Note:** Numeric values in `docs/api-samples/*.json` are **illustrative only**. Nameplate baselines marked `estimated` are manufacturer specs awaiting NRG lab verification.

This document is the authoritative contract between:
- **Cloudflare Worker** (`backend/worker/`, Codex Task C)
- **Go Proxy** (`github.com/NRGdigital/nrg-asic-proxy`, receipt producer)
- **`nrg.monster` frontend** (separate conversation consuming read endpoints)

---

## 1. Overview

- **Service name:** `nrg-asic-bench-api`
- **Base URL:** `https://asic-api.nrg.monster` *(deployment pending in Phase 5)*
- **API schema version:** `nrgasic.api.v1`
- **Receipt schema version:** `nrgasic.audit.v1`
- **Content-Type:** `application/json; charset=utf-8`
- **No third-party aggregators.** Baselines come from manufacturer specs (`estimated`) or NRG lab measurements (`verified`). Live rows come from anonymized `nrg-asic-proxy` benchmark receipts (enabled by default; opt out via installer or CLI).

---

## 2. Envelope & Error Format

### Success Envelope

Every successful JSON response wraps its payload in:

```json
{
  "schema": "nrgasic.api.v1",
  "generated_at": 1766533600,
  "data": {},
  "meta": {
    "source": "d1+catalog",
    "cache_seconds": 60
  }
}
```

### Error Envelope

```json
{
  "schema": "nrgasic.api.v1",
  "error": {
    "code": "sha256_mismatch",
    "message": "receipt_sha256 does not match canonical payload digest"
  }
}
```

| Error code | HTTP status | Meaning |
|---|---|---|
| `invalid_json` | 400 | Request body is not valid JSON |
| `unsupported_schema` | 400 | `schema_version` is not `nrgasic.audit.v1` |
| `invalid_receipt_id` | 400 | `receipt_id` does not match `^[a-f0-9]{32}$` |
| `sha256_mismatch` | 400 | `receipt_sha256` failed canonical SHA-256 verification |
| `invalid_field` | 400 | Enum/range/finite-number validation failed |
| `payload_too_large` | 413 | Request exceeds 256 KiB (`262144` bytes) |
| `not_found` | 404 | Route or receipt ID not found |
| `method_not_allowed` | 405 | Unsupported HTTP method for route |
| `internal_error` | 500 | Unexpected server or storage error |

---

## 3. CORS & Caching

### CORS

On all `GET`, `POST`, and `OPTIONS` responses:
- Echo `Access-Control-Allow-Origin: <Origin>` **only** when `Origin` matches:
  - `https://nrg.monster`
  - `https://www.nrg.monster`
  - `http://localhost:<any-port>` or `http://localhost`
  - `http://127.0.0.1:<any-port>` or `http://127.0.0.1`
- For any other origin (or no origin), omit `Access-Control-Allow-Origin`.
- Always send:
  - `Vary: Origin`
  - `Access-Control-Allow-Methods: GET, POST, OPTIONS`
  - `Access-Control-Allow-Headers: Content-Type, Accept`
  - `Access-Control-Max-Age: 86400`
- `OPTIONS` preflight returns `204 No Content`.
- `POST /v1/audits` is intended for server-to-server submissions from proxies and does not require a browser `Origin`.

### Caching

- **GET endpoints** (except `/health`): `Cache-Control: public, max-age=0, s-maxage=60, stale-while-revalidate=300`
- **`GET /health` & `POST /v1/audits`:** `Cache-Control: no-store`

---

## 4. Endpoints

### `GET /health`

Liveness probe. Sample: [`docs/api-samples/health.json`](api-samples/health.json).

| Field (`data`) | Type | Notes |
|---|---|---|
| `status` | `string` | `"ok"` |
| `service` | `string` | `"nrg-asic-bench-api"` |
| `version` | `string` | Worker version string |

---

### `GET /v1/meta`

Returns supported enums, algorithm definitions, latency tiers, and verification status definitions. Sample: [`docs/api-samples/meta.json`](api-samples/meta.json).

| Field (`data`) | Type | Notes |
|---|---|---|
| `receipt_schema` | `string` | `"nrgasic.audit.v1"` |
| `coins` | `string[]` | `["BTC", "ZEC"]` |
| `algorithms` | `object[]` | `[{ id, coin, unit }]` |
| `firmware_families` | `string[]` | Canonical 8-value enum |
| `protocol_modes` | `string[]` | `["sv1->sv2", "sv1->sv1", "zip301->zip301"]` |
| `latency_tiers` | `object[]` | `[{ id, max_ms: number \| null }]` |
| `verification_statuses` | `object[]` | `[{ id, definition }]` |

---

### `POST /v1/audits`

Ingests a finalized, privacy-preserving `nrgasic.audit.v1` receipt.

**Validation rules:**
1. Body size (both `Content-Length` header if present and actual UTF-8 byte length) `<= 262144` bytes (else `413 payload_too_large`).
2. Valid JSON object (else `400 invalid_json`).
3. `schema_version === "nrgasic.audit.v1"` (else `400 unsupported_schema`).
4. `receipt_id` matches `^[a-f0-9]{32}$` (else `400 invalid_receipt_id`).
5. `receipt_sha256` matches canonical SHA-256 digest (else `400 sha256_mismatch`).
6. `coin` ∈ `{"BTC", "ZEC"}`; `protocol_mode` ∈ `{"sv1->sv2", "sv1->sv1", "zip301->zip301"}`; `asic.firmware_family` ∈ canonical enum; all numeric metrics finite (else `400 invalid_field`).

**Idempotency:** Duplicate `receipt_id` or `receipt_sha256` returns `200 OK` with `duplicate: true`. New receipts return `201 Created` with `duplicate: false`.

Samples:
- [`docs/api-samples/audit_post_201.json`](api-samples/audit_post_201.json)
- [`docs/api-samples/audit_post_200_duplicate.json`](api-samples/audit_post_200_duplicate.json)
- [`docs/api-samples/error_sha256_mismatch.json`](api-samples/error_sha256_mismatch.json)

| Field (`data`) | Type | Notes |
|---|---|---|
| `accepted` | `boolean` | `true` |
| `receipt_id` | `string` | 32-char lowercase hex |
| `receipt_sha256` | `string` | Verified 64-char lowercase hex |
| `stored` | `boolean` | `true` when persisted to D1 |
| `duplicate` | `boolean` | `true` on idempotent replay |

---

### `GET /v1/audits/{receipt_id}`

Fetches a previously stored `nrgasic.audit.v1` receipt wrapped in the standard envelope. Returns `404 not_found` if absent or invalid ID.

---

### `GET /v1/benchmarks/summary`

**Query params:** `coin` (optional: `BTC` or `ZEC`).
Sample: [`docs/api-samples/summary.json`](api-samples/summary.json).

| Field (`data`) | Type | Notes |
|---|---|---|
| `receipts` | `integer` | Total receipts in 30-day window |
| `distinct_rigs` | `integer` | Distinct non-empty `wallet_hash_prefix` values |
| `audited_hours` | `number` | Sum of `active_mining_sec / 3600` (1 decimal) |
| `by_coin` | `object` | `{ BTC: { receipts, median_hs }, ZEC: { receipts, median_hs } }` |
| `by_protocol_mode` | `object` | `{ "sv1->sv2": int, "sv1->sv1": int, "zip301->zip301": int }` |
| `median_bandwidth_reduction_pct` | `number \| null` | Median `bandwidth.reduction_pct` |
| `median_saved_share_pct` | `number \| null` | Median `(dropped_stale_local + dropped_duplicate_local) / max(1, submitted_lan) * 100` |
| `median_outage_loss_pct` | `number \| null` | Median `lost_during_outage / max(1, submitted_lan) * 100` |
| `latency_tiers` | `object` | `{ lan, good, fair, high, extreme, unknown }` counts |
| `last_captured_at` | `integer \| null` | Max `captured_at` Unix seconds |

---

### `GET /v1/benchmarks/asics`

Powers the **`nrg.monster` ASIC Matrix**.
**Query params:** `coin` (optional), `vendor` (optional), `status` (optional: `verified` | `community` | `estimated`).
Sample: [`docs/api-samples/asics.json`](api-samples/asics.json).

`data: { rows: AsicRow[] }`

| Field (`AsicRow`) | Type | Notes |
|---|---|---|
| `model` | `string` | Canonical ASIC model name |
| `vendor` | `string` | `bitmain` \| `microbt` \| `canaan` \| `bitaxe` \| `other` \| `unknown` |
| `coin` | `string` | `"BTC"` \| `"ZEC"` |
| `algorithm` | `string` | `"sha256d"` \| `"equihash-200-9"` |
| `hashrate_unit` | `string` | `"TH/s"` \| `"kSol/s"` |
| `verification_status` | `string` | `verified` \| `community` \| `estimated` |
| `baseline` | `object` | `{ source: "nameplate"\|"nrg_lab", hashrate_hs: number, power_w: number\|null, j_per_th: number\|null, j_per_ksol: number\|null }` |
| `live` | `object \| null` | `{ samples, distinct_rigs, audited_hours, median_hs, p25_hs, p75_hs, median_pct_of_nameplate, median_reject_pct, median_saved_pct }` (`null` when 0 live samples) |
| `median_bandwidth_reduction_pct` | `number \| null` | Median WAN bandwidth reduction % across live receipts for this model |
| `stock_protocol_quirks` | `Quirk[]` | `[{ code, description, source: "catalog"\|"observed", verified: boolean, value?: number }]` |
| `sv1_to_sv2_compat` | `object` | `{ status: "verified"\|"community"\|"untested"\|"not_applicable", receipts: int, last_seen_at: int\|null }` (`not_applicable` for ZEC) |
| `top_firmware` | `object[]` | `[{ firmware_family, firmware_string, samples }]` |
| `protocol_modes` | `object` | `{ "sv1->sv2": int, "sv1->sv1": int, "zip301->zip301": int }` |

**Allowed `stock_protocol_quirks[].code` values:**
- `version_rolling_supported`
- `version_rolling_unsupported`
- `extranonce_subscribe_supported`
- `extranonce_subscribe_unsupported`
- `nonce1_max_bytes` *(includes numeric `value` field)*
- `suggest_difficulty_sent`
- `tls_unsupported`
- `requires_set_difficulty_before_notify`

---

### `GET /v1/benchmarks/firmware`

Powers the **`nrg.monster` Firmware Matrix** — includes both the seeded `firmware_catalog` (so the frontend does not maintain a separate static dataset) and live aggregated `rows`.
**Query params:** `model` (optional), `coin` (optional), `family` (optional).
Sample: [`docs/api-samples/firmware.json`](api-samples/firmware.json).

`data: { firmware_catalog: FirmwareCatalogEntry[], rows: FirmwareRow[] }`

| Field (`FirmwareCatalogEntry`) | Type | Notes |
|---|---|---|
| `firmware_family` | `string` | One of the 8 canonical firmware families |
| `display_name` | `string` | Human-readable name |
| `vendor` | `string` | Maintainer/vendor |
| `native_sv2` | `boolean \| null` | Built-in Stratum V2 support without proxy |
| `asicboost` | `boolean \| null` | BIP-320 overt AsicBoost / version rolling |
| `dev_fee_pct` | `number \| null` | Advertised dev fee % (`null` if variable/unknown) |
| `reflash_required` | `boolean \| null` | Whether switching to this firmware requires reflashing |
| `unlocks_sv2_via_proxy` | `boolean \| null` | Whether `nrg-asic-proxy` enables SV2 upstream for this firmware |
| `notes` | `string` | Short factual description |
| `catalog_status` | `string` | `"seed_unverified"` \| `"verified"` |

**Seeded `firmware_catalog` baseline values** (all `catalog_status: "seed_unverified"`):

| `firmware_family` | `native_sv2` | `asicboost` | `dev_fee_pct` | `reflash_required` | `unlocks_sv2_via_proxy` |
|---|---|---|---|---|---|
| `bitmain_stock` | `false` | `true` | `0` | `false` | `true` |
| `whatsminer_stock` | `false` | `true` | `0` | `false` | `true` |
| `avalon_stock` | `false` | `null` | `0` | `false` | `true` |
| `braiins_os` | `true` | `true` | `null` | `true` | `false` |
| `vnish` | `false` | `true` | `null` | `true` | `true` |
| `luxos` | `null` | `true` | `null` | `true` | `true` |
| `bitaxe_axeos` | `false` | `true` | `0` | `false` | `true` |
| `unknown` | `null` | `null` | `null` | `null` | `null` |

| Field (`FirmwareRow`) | Type | Notes |
|---|---|---|
| `firmware_family` | `string` | Canonical firmware family |
| `firmware_string` | `string` | Reported firmware version string |
| `model` | `string` | ASIC model |
| `coin` | `string` | `"BTC"` \| `"ZEC"` |
| `samples` | `integer` | Receipt count |
| `distinct_rigs` | `integer` | Distinct non-empty `wallet_hash_prefix` |
| `median_pct_of_nameplate` | `number \| null` | Median `proxy_verified_hs / nameplate_hs * 100` |
| `median_reject_pct` | `number \| null` | Median `rejected / max(1, accepted + rejected) * 100` |
| `median_hidden_fee_pct` | `number \| null` | Median `(1 - 1 / hidden_fee.ratio) * 100` over non-null `hidden_fee` rows |
| `hidden_fee_ci` | `object \| null` | `{ low: number, high: number }` |
| `sv2_translation_share_pct` | `number \| null` | `%` of receipts using `protocol_mode === "sv1->sv2"` |
| `verification_status` | `string` | `verified` \| `community` \| `estimated` |

---

### `GET /v1/benchmarks/latency`

**Query params:** `coin` (optional).
Sample: [`docs/api-samples/latency.json`](api-samples/latency.json).

`data: { rows: LatencyRow[] }`

| Field (`LatencyRow`) | Type | Notes |
|---|---|---|
| `pool_slug` | `string` | Canonical pool slug |
| `coin` | `string` | `"BTC"` \| `"ZEC"` |
| `latency_tier` | `string` | `lan` \| `good` \| `fair` \| `high` \| `extreme` \| `unknown` |
| `receipts` | `integer` | Receipt count |
| `wan_p50_ms` | `number \| null` | Median WAN p50 RTT |
| `wan_p95_ms` | `number \| null` | Median WAN p95 RTT |
| `median_saved_share_pct` | `number \| null` | Median locally saved share % |
| `median_outage_loss_pct` | `number \| null` | Median outage-lost share % |
| `bandwidth_reduction_pct_by_mode` | `object` | `{ "sv1->sv2": number\|null, "sv1->sv1": number\|null, "zip301->zip301": number\|null }` |

---

## 5. Receipt Schema (`nrgasic.audit.v1`)

Go-generated reference samples (with valid canonical `receipt_sha256`):
- [`docs/api-samples/receipt.json`](api-samples/receipt.json) (BTC `sv1->sv2`, Canaan Avalon Nano 3)
- [`docs/api-samples/receipt_zec.json`](api-samples/receipt_zec.json) (ZEC `zip301->zip301`, Antminer Z15 Pro)

| Field | Type | Notes |
|---|---|---|
| `schema_version` | `string` | `"nrgasic.audit.v1"` |
| `receipt_id` | `string` | 32 lowercase hex chars (`crypto/rand`) |
| `receipt_sha256` | `string` | 64 lowercase hex SHA-256 of canonical JSON with this field omitted |
| `proxy_version` | `string` | Proxy semver |
| `setup_mode` | `string` | `"rig"` \| `"server"` |
| `route_id` | `string` | Route identifier |
| `coin` | `string` | `"BTC"` \| `"ZEC"` |
| `algorithm` | `string` | `"sha256d"` \| `"equihash-200-9"` |
| `hashrate_unit` | `string` | `"TH/s"` \| `"kSol/s"` |
| `protocol_mode` | `string` | `"sv1->sv2"` \| `"sv1->sv1"` \| `"zip301->zip301"` |
| `upstream_protocol` | `string` | `"sv1"` \| `"sv2"` \| `"zip301"` |
| `upstream_mode` | `string` | `"passthrough"` \| `"aggregate"` \| `"sv2-per-asic"` \| `"sv2-aggregate"` |
| `pool_slug` | `string` | Canonical pool slug |
| `wan_latency_tier` | `string` | `unknown` (<1 sample), `lan` (<10 ms), `good` (<60), `fair` (<150), `high` (<400), `extreme` (≥400) |
| `started_at`, `captured_at`, `duration_sec`, `active_mining_sec`, `worker_count` | `integer` | Timing & worker count |
| `asic` | `object` | `{ model, model_source, vendor, firmware_family, firmware_string, user_agent, wallet_hash_prefix, nameplate_hs }` |
| `hashrate` | `object` | `{ proxy_verified_hs, asic_reported_hs, asic_api_samples, ci_low_hs, ci_high_hs, accuracy_status }` |
| `shares` | `object` | `{ submitted_lan, forwarded_wan, filtered_below_upstream_target, accepted, rejected, dropped_stale_local, dropped_duplicate_local, lost_during_outage, accepted_work_sum }` |
| `latency` | `object` | `{ lan_rtt_ms: RTTStats, wan_rtt_ms: RTTStats, sv2_handshake_ms: number\|null }` |
| `bandwidth` | `object` | `{ lan_in_bytes, lan_out_bytes, wan_in_bytes, wan_out_bytes, reduction_pct, breakdown: { aggregation_bytes_saved, share_filter_bytes_saved, sv2_framing_bytes_saved } }` |
| `outage` | `object` | `{ events, total_sec, resumed_sessions, keepalive_jobs_issued, lost_shares }` |
| `hidden_fee` | `object \| null` | `{ asic_reported_hs, proxy_verified_hs, ratio, ci_low, ci_high, verdict }` |
| `pools` | `object[]` | `[{ id, label, slug, protocol, tls, encrypted, target_weight_pct, shares_accepted, shares_rejected, wan_rtt_ms }]` |
| `capabilities` | `object` | `{ asic_api, multi_worker, aggregation, sv2_translation, pool_splitting, agent_heartbeat }` |

### Canonical Hashing Rule

1. Remove `receipt_sha256` from the top-level JSON object.
2. Serialize recursively with object keys sorted lexicographically (UTF-16/ASCII order), compact (no whitespace), **without HTML escaping** (`<`, `>`, `&` stay literal so `"sv1->sv2"` stays `"sv1->sv2"`), and ECMAScript-compatible float formatting (`-0` → `0`, `1e21` → `1e+21`, `1e-6` → `0.000001`).
3. Compute lowercase hex `SHA-256` over the UTF-8 bytes.

### Privacy & Consent

- Only the first 12 lowercase hex chars of `SHA-256(wallet)` are stored in `asic.wallet_hash_prefix`.
- Raw wallet addresses and IP addresses are **never** included.
- Telemetry is **enabled by default** with installer/CLI-only opt-out (cannot be toggled from the Web UI). Uploads are disabled when `--no-report` is passed or when `consent.json` contains `"opted_out": true` (via `--revoke-telemetry`, `telemetry opt-out`, or installer `--no-telemetry` / `n`).

---

## 6. Verification Status & Aggregation Rules

- **Rolling window:** Live medians aggregate receipts with `captured_at >= now - 30 days`.
- **`distinct_rigs`:** Count of distinct non-empty `wallet_hash_prefix` values.
- **`verification_status`:**
  - `verified`: Backed by an NRG lab baseline (`baseline.source === "nrg_lab"`).
  - `community`: At least **5 receipts** from at least **3 distinct rigs** within the 30-day window.
  - `estimated`: Fewer than 5 receipts or fewer than 3 distinct rigs (nameplate baseline only).
- **`hidden_fee` median:** Computed only across receipts where `hidden_fee` is non-null.

---

## 7. D1 Schema Layout (Informative for Task C)

Tables in `backend/worker/migrations/0001_init.sql`:
- `asic_receipts` (indexed on `(coin, captured_at)`, `(pool_slug, wan_latency_tier)`, unique `receipt_sha256`)
- `asic_samples` (model, vendor, firmware, protocol_mode, hashrate, shares, bandwidth, wallet_hash_prefix)
- `firmware_observations` (firmware_family, firmware_string, model, coin, hidden_fee fields)
- `asic_catalog` (seeded manufacturer nameplate specs, marked `estimated`)
- `firmware_catalog` (seeded with the table in §4 above, `catalog_status = 'seed_unverified'`)

Do **not** commit real Cloudflare account IDs or D1 database IDs.

---

## 8. Versioning

Additive optional fields are non-breaking within `nrgasic.api.v1`. Breaking field removals, renames, or type changes require a new schema identifier (`nrgasic.api.v2`).
