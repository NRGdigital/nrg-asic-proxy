# NRG ASIC Proxy (`NRGdigital/nrg-asic-proxy`)

**Status: v0.3.0 (Open Core Edition)** — Single-pool Stratum gateway with **SV1→SV2** Noise_NX translation, **SOS (Save Our Shares)** outage recovery, `:4028` hardware telemetry, and live **Hardware Matrix API** benchmarks across all ASIC models (including `Unknown`).

A standalone Go Stratum gateway for **Bitcoin (SHA-256)** and **Zcash (Equihash 200,9)** ASIC miners running **stock/factory firmware** (no reflashing required).

## Open Core vs. Pro

### Free & Open Source Forever (Open Core)
- **Bitcoin `SV1 -> SV2` translation (`stratum2+tcp://`):** Stock ASICs speak Stratum V1 on the LAN while the proxy speaks encrypted (`Noise_NX` + `ChaCha20-Poly1305`), authenticated (`Base58Check` authority key), binary Stratum V2 upstream.
- **Bitcoin `SV1 -> SV1` high-latency mode (`stratum+tcp://` / `stratum+ssl://`):** Persistent upstream connections, keepalives, session resume, clean-job priority writes, and `--upstream-mode=auto` (`aggregate` on `*.nrg.monster`, `passthrough` elsewhere).
- **SOS (Save Our Shares):** Local stale/duplicate share dropping plus bounded WAN outage share buffering, keepalive jobs, and automatic replay on reconnect.
- **Zcash `ZIP-301 -> ZIP-301` high-latency mode:** Strict ZIP-301 handling with configurable `NONCE_1` policy for Antminer Z15 / Z15 Pro / Z15K hardware.
- **Single-pool identity modes:** `Adopt from ASIC` (raw `wallet.worker` pass-through) or `Override Account` (preserving `.worker` in `per-asic` mode).
- **All ASIC models supported:** Including `Unknown` user-agents and custom firmware builds.
- **Live Hardware Matrix API (`GET /api/matrix`):** Pulls aggregated community benchmarks (verified SV2 status, median hashrate, WAN BW saved) with a 15-minute TTL cache and silent offline fallback.
- **Browser Setup Wizard & LAN Dashboard (`:3355`)** plus **MCP endpoint (`/mcp`)** for AI agents.

### NRG ASIC Proxy Pro (Coming Soon)
- Multi-pool **Hybrid Pin + Swing** hashrate splitting
- Per-miner split & identity override rules
- Tor privacy routing

> `v0.3.0` establishes the focused Open Core baseline while multi-pool splitting and Tor privacy move to the Pro edition. Clean extension interfaces (`transport.UpstreamDialer` and `router.RoutePlanner`) allow Pro modules to extend core packages without forking Stratum transport code.

## Default Ports

Ports coexist cleanly with `gpu-pool-proxy` and `pearl-pool-proxy` (`3333`/`3334`) and avoid the ASIC cgminer API (`4028`):

| Port | Purpose |
|---|---|
| `3350` | Bitcoin SV1 downstream (stock SHA-256 ASICs) |
| `3351` | Zcash ZIP-301 downstream (Z15 / Z15 Pro / Z15K) |
| `3352` | *Reserved:* future SV2-native downstream |
| `3355` | LAN Web UI, HTTP API (`/api/live`, `/api/matrix`), `/mcp`, `/agent/heartbeat` |

## Privacy & Hardware Matrix Give-Back

**Anonymous benchmark telemetry is enabled by default.** `nrg-asic-proxy` sends hourly anonymized benchmark receipts (12-char SHA-256 `wallet_hash_prefix` only; zero raw wallet addresses and zero local LAN IP addresses) to `https://asic-api.nrg.monster/v1/audits` — building the public [Hardware Matrix](https://nrg.monster/benchmarks) and unlocking live community comparisons directly inside your dashboard.

Telemetry **cannot** be toggled or revoked from the Web UI. You can opt out anytime during installation or via the CLI:
- **Installer opt-out:** pass `--no-telemetry` to `install.sh` (or `-NoTelemetry` to `install.ps1`), or answer `n` to the `[Y/n]` prompt.
- **Per-run CLI opt-out:** pass `--no-report` when starting `nrg-asic-proxy`.
- **Persistent CLI opt-out:** run `nrg-asic-proxy --revoke-telemetry` (or `nrg-asic-proxy telemetry opt-out`), which writes an opted-out `consent.json`. Re-enable with `--enable-telemetry` or `telemetry opt-in`, and inspect state with `telemetry status`.

## Quick-Start Examples

Configure your pool directly in the Browser Setup Wizard on `http://127.0.0.1:3355`, or run via CLI:

```sh
# One-line Linux installer (server mode)
curl -fsSL https://raw.githubusercontent.com/NRGdigital/nrg-asic-proxy/main/scripts/install.sh | sudo bash -s -- --server

# Bitcoin SV1 -> SV2 translation
nrg-asic-proxy --btc-upstream stratum2+tcp://btc.nrg.monster:34265/9cDaR9d6NHV7BkkQLLJg2xY6kX6YUrPbwGTFEhT3HKkxxnmbriA

# Bitcoin SV1 -> SV1 high-latency mode
nrg-asic-proxy --btc-upstream stratum+tcp://btc.nrg.monster:3337

# Zcash ZIP-301 high-latency mode
nrg-asic-proxy --zec-upstream stratum+tcp://zec.nrg.monster:3338

# Validate config without starting listeners
nrg-asic-proxy --print-config --mode=server --routes-file=deploy/proxy-routes.example.json
```

## Release Notes — `v0.3.0` (Open Core)

- Established the focused Open Core baseline: single-pool routes with SV1→SV2, SV1→SV1, ZIP-301, **SOS (Save Our Shares)**, and all ASIC models (including `Unknown`).
- Added live **Hardware Matrix API** client (`internal/telemetry/matrix.go` + `GET /api/matrix`) with 15-minute caching, 3-second timeout, and graceful offline fallback.
- Added clean Go extension hooks (`transport.UpstreamDialer` and `router.RoutePlanner`) for future Pro capabilities.
- Moved multi-pool splitting and Tor privacy routing to the upcoming **NRG ASIC Proxy Pro** edition.

## Documentation

- [API Contract (`docs/API_CONTRACT.md`)](docs/API_CONTRACT.md) — Cloudflare Worker ingestion & query API for `nrg.monster`.
- [Agent Guide (`AGENTS.md`)](AGENTS.md) — build commands, ownership boundaries, and protocol invariants.

## License

MIT — Copyright (c) 2026 NRG Digital.
