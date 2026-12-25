# Codex Task C — Cloudflare Worker Telemetry & Matrix API (`backend/worker/**`)

## Context & Ownership

- **Repository:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy`
- **Worktree:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-c-worker`
- **Branch:** `codex/task-c-worker`
- **Base commit:** `phase1-contracts` (`4b3d119a5992610dd130ed0f9a811e2486266efe`)
- **Writable paths ONLY:** `backend/worker/**`
- **Windows PATH refresh (run at start of PowerShell session):**
  ```powershell
  $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
  ```

## Read First

- `docs/API_CONTRACT.md` (authoritative — implement strictly!)
- `docs/api-samples/*.json` (all 11 sample payloads, including `receipt.json` and `receipt_zec.json`)
- `internal/audit/canonical.go` (exact canonical JSON / SHA-256 spec for Go↔TS parity)
- `internal/audit/receipt.go`

## Frozen / Forbidden

- Do **NOT** edit `docs/API_CONTRACT.md`, `docs/api-samples/**`, `go.mod`, `go.sum`, `internal/**`, `.github/**`, `scripts/**`, `deploy/**`, or anything outside `backend/worker/**`.
- **Zero runtime npm dependencies.** Keep `package.json` free of `dependencies` (only built-in Node test runner `node --test` and TypeScript types if desired).
- **Never commit real Cloudflare account IDs, real D1 database IDs, API tokens, or secrets.** Use `<REPLACE_WITH_D1_DATABASE_ID>` in `wrangler.jsonc` and omit `account_id` (or use `<REPLACE_WITH_CLOUDFLARE_ACCOUNT_ID>`). Do **NOT** deploy to Cloudflare!
- If you find an ambiguity or bug in `docs/API_CONTRACT.md`, write `backend/worker/INTERFACE_REQUEST.md` instead of editing `docs/API_CONTRACT.md`.
- Commit on `codex/task-c-worker` only. Do not push, tag, or merge.

## Requirements

1. **Project Structure (`backend/worker/`):**
   - `package.json` (`"type": "module"`, `"test": "node --test src/*.test.ts"`).
   - `tsconfig.json` (strict TypeScript; Node 22+ native TS execution compatible — avoid TS syntax requiring transpilation such as `enum` or parameter properties!).
   - `wrangler.jsonc`:
     - `"name": "nrg-asic-bench-api"`
     - D1 binding `DB` with `"database_name": "nrg-asic-benchmarks"` and `"database_id": "<REPLACE_WITH_D1_DATABASE_ID>"`
     - Commented custom route for `asic-api.nrg.monster` (deployment is Phase 5)
     - Compatibility date set cleanly (no `account_id` secret)
   - `migrations/0001_init.sql`:
     - Tables for `receipts` (deduped by `receipt_id`, storing normalized indexed fields + raw JSON), `asic_catalog`, and `firmware_catalog`.
     - Seed `asic_catalog` and `firmware_catalog` with the rows represented in `docs/api-samples/asics.json` and `docs/api-samples/firmware.json` (nameplate baselines marked `estimated`).
2. **Canonical Hashing (`src/canonical.ts`):**
   - Recursive key-sorted compact UTF-8 JSON with `receipt_sha256` omitted and **no HTML escaping** (must match Go `internal/audit/canonical.go` with `SetEscapeHTML(false)` — critical for strings like `"sv1->sv2"`).
   - Web Crypto `crypto.subtle.digest("SHA-256", ...)` hex output.
   - Verify exact parity on **both** `docs/api-samples/receipt.json` and `docs/api-samples/receipt_zec.json`.
3. **Endpoints (`src/index.ts`, `src/db.ts`, `src/validate.ts`, `src/catalog.ts`):**
   - Strictly implement every endpoint, envelope, error code, status code, CORS header, and `Cache-Control` rule in `docs/API_CONTRACT.md`:
     - `GET /health` (`no-store`)
     - `GET /v1/meta`
     - `POST /v1/audits` (`no-store`, max 256 KiB → `413 payload_too_large`, schema/enum/finite-number validation, canonical SHA-256 verification → `400 sha256_mismatch`, `201` on insert, `200` on duplicate `receipt_id`)
     - `GET /v1/benchmarks/summary`
     - `GET /v1/benchmarks/asics` (must include `median_bandwidth_reduction_pct`, `stock_protocol_quirks`, `sv1_to_sv2_compat`, plus filter params per contract)
     - `GET /v1/benchmarks/firmware` (must include seeded `firmware_catalog` block alongside aggregated live rows)
     - `GET /v1/benchmarks/latency`
     - `GET /v1/audits/:id` (400 on invalid ID regex, 404 when absent)
   - CORS: echo `Access-Control-Allow-Origin` **only** for `https://nrg.monster`, `https://www.nrg.monster`, `http://localhost(:port)`, `http://127.0.0.1(:port)`. Always emit `Vary: Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Max-Age`. `OPTIONS` → `204`.
   - Verification thresholds: verified status requires `>= 5` receipts across `>= 3` distinct `instance_id`s (match `docs/API_CONTRACT.md` verbatim).
   - `hidden_fee` median & `median_bandwidth_reduction_pct` computed cleanly across qualifying rows (null when insufficient data).
4. **Tests (`src/*.test.ts`):**
   - Use built-in `node:test` + `node:assert/strict` with an in-memory D1 fake supporting `prepare().bind().first()/.all()/.run()` and `batch()`.
   - Required test coverage:
     - Contract conformance checks against `docs/api-samples/*.json` shapes.
     - Go↔TS canonical SHA-256 parity on **both** `docs/api-samples/receipt.json` and `docs/api-samples/receipt_zec.json` (plus `"sv1->sv2"` `>` unescaped test).
     - CORS allowlist, disallowed origin omission, `Vary: Origin`, and `OPTIONS` 204.
     - `POST /v1/audits`: 201 new, 200 duplicate idempotency, 400 invalid JSON / schema / receipt_id / `sha256_mismatch` (tampered field) / invalid_field, 413 `payload_too_large` (> 262144 bytes).
     - Verification thresholds (5 receipts / 3 distinct instances).
     - `hidden_fee` median and `median_bandwidth_reduction_pct` aggregation.
     - `stock_protocol_quirks` & `sv1_to_sv2_compat` on `/v1/benchmarks/asics`.
     - `firmware_catalog` returned on `/v1/benchmarks/firmware`.

## Acceptance Commands

Run inside `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-c-worker`:

```powershell
Set-Location backend\worker
node --test src/*.test.ts
```

Confirm zero runtime dependencies in `backend/worker/package.json` and no real Cloudflare IDs in `backend/worker/wrangler.jsonc`.

## Final Reply Format

Report concisely:
- Branch & commit SHA
- Files created/modified (confirm only `backend/worker/**` touched)
- Exact `node --test` pass/fail output summary
- Confirmation of zero runtime deps and placeholder-only `wrangler.jsonc`
- Any `INTERFACE_REQUEST.md` notes (or "none")
