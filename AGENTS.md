# AGENTS.md — `nrg-asic-proxy`

Guide for autonomous coding agents (Antigravity and OpenAI Codex CLI) working in `github.com/NRGdigital/nrg-asic-proxy`.

## Build & Verification Commands

- **Format check:** `gofmt -l .` (must print nothing)
- **Vet:** `go vet ./...`
- **Unit tests (Windows):** `go test -count=1 ./...`
- **Race detector (WSL Ubuntu / CI):** `go test -race -count=1 ./...`
- **Build:** `go build ./cmd/nrg-asic-proxy`
- **Module verify:** `go mod verify`
- **Worker tests:** `cd backend/worker && node --test src/*.test.ts`

## Directory Ownership Matrix

Each owner may only modify files inside its writable paths.

| Owner | Writable paths | Read-only dependencies |
|---|---|---|
| **Antigravity (Phase 1, frozen)** | `go.mod`, `go.sum`, `cmd/**`, `internal/transport/**`, `internal/telemetry/**`, `internal/config/**`, `internal/algo/**`, `internal/audit/**`, `docs/**`, `AGENTS.md`, `README.md`, `LICENSE`, `.gitignore`, `.gitattributes` | — |
| **Antigravity (Phase 2)** | `internal/sv1/**`, `internal/asicapi/**`, `internal/web/**`, `internal/mcp/**`, `internal/agent/**`, `internal/e2e/**` | `transport`, `telemetry`, `config`, `audit` |
| **Codex Task A** | `internal/sv2/**` (do **not** delete `internal/sv2/deps.go`) | `transport`, `telemetry`, `docs/` |
| **Codex Task B** | `internal/zec/**` | `transport`, `telemetry`, `docs/` |
| **Codex Task C** | `backend/worker/**` | `docs/API_CONTRACT.md`, `docs/api-samples/**` |
| **Codex Task D** | `.github/**`, `scripts/**`, `deploy/**` | `cmd/`, `docs/` |

## Rules for Codex Tasks

1. Never edit `go.mod`, `go.sum`, `internal/transport/**`, or `internal/telemetry/**`.
2. If a shared interface needs a change, write `<your-dir>/INTERFACE_REQUEST.md` and proceed with a local adapter instead of editing frozen files.
3. Never delete `internal/sv2/deps.go` (it pins the vetted crypto modules).
4. Do not make external network calls in tests — bind in-process mock servers on `127.0.0.1:0`.
5. Never use `math/rand` for security-relevant values (keys, nonces, session tokens, receipt IDs). Use `crypto/rand`.
6. Never commit secrets, real Cloudflare account/D1 IDs, binaries, `dist/`, `node_modules/`, or `consent.json`.

## Protocol & Security Invariants (Do Not Break)

- **Canonical `receipt_sha256`:** Computed over recursively key-sorted compact UTF-8 JSON with `receipt_sha256` omitted and HTML escaping disabled (`SetEscapeHTML(false)`). Go (`internal/audit/canonical.go`) and TypeScript (`backend/worker/src/canonical.ts`) must produce byte-identical output and matching digests (verified against `docs/api-samples/receipt.json` and `docs/api-samples/receipt_zec.json`).
- **4 MiB bounded line framing:** Always read JSON-RPC lines with a bounded reader (4 MiB cap) rather than `bufio.Scanner`'s 64 KiB default.
- **Default-on anonymized telemetry with CLI/installer opt-out:** Hourly anonymized receipts are enabled by default (no raw wallets or LAN IPs) and must not be toggled/revoked from the Web UI. Honor `--no-report` and persistent `opted_out: true` records in `consent.json` (written via `--revoke-telemetry` / `telemetry opt-out` or installer `--no-telemetry` / `n`). Fail closed if `consent.json` is unreadable or corrupt.
- **No donation feature in v0.1:** Weighted pool splits are supported; do not add a 1% donation path, wallet, or flag.
- **Privacy in receipts:** Never include raw wallet addresses or IP addresses in `nrgasic.audit.v1` receipts (only the 12-hex `wallet_hash_prefix`).
- **Crypto dependency boundary:** `github.com/btcsuite/btcd/btcec/v2` and `golang.org/x/crypto` are imported **only** inside `internal/sv2/**`.
- **SV2 interop gate:** Before tagging `v0.1.0`, `TestInterop_PoolSV2` (`//go:build interop`) must pass against Dockerized SRI `pool_sv2` or live Braiins Pool SV2.
