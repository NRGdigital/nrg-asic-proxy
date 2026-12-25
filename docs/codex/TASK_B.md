# Codex Task B — Zcash ZIP-301 Equihash (200,9) Engine (`internal/zec/**`)

## Context & Ownership

- **Repository:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy`
- **Worktree:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-b-zec`
- **Branch:** `codex/task-b-zec`
- **Base commit:** `phase1-contracts` (`4b3d119a5992610dd130ed0f9a811e2486266efe`)
- **Writable paths ONLY:** `internal/zec/**`
- **Windows PATH refresh (run at start of PowerShell session):**
  ```powershell
  $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
  ```

## Read First

- `AGENTS.md`
- `internal/transport/transport.go`
- `internal/transport/zec.go`
- `internal/transport/zec_test.go`
- `internal/telemetry/telemetry.go`
- `internal/transport/mock/mock.go`

## Frozen / Forbidden

- Do **NOT** edit `go.mod`, `go.sum`, `internal/transport/**`, `internal/telemetry/**`, `internal/config/**`, `internal/audit/**`, `docs/**`, or any path outside `internal/zec/**`.
- Do **NOT** import `internal/config` (accept all tuning parameters via constructor/functional options).
- Do **NOT** claim Antminer Z15 Pro / Z15K quirks are hardware-verified — mark profiles clearly as configurable / unverified until pcap verification.
- If you need an upstream contract change, write `internal/zec/INTERFACE_REQUEST.md` and do not modify the frozen file.
- Do **NOT** make network calls in default `go test`. No secrets or personal wallets.
- Commit on `codex/task-b-zec` only. Do not push, tag, or merge.

## Requirements

Implement the Zcash Equihash (200,9) ZIP-301 Stratum engine in `package zec`, reusing `internal/transport/zec.go` helpers (`ValidateNonce1Hex`, `Nonce2Size`, `ZECNonce`, `BuildZECHeader`, `EncodeEquihashSolution`, `DecodeEquihashSolutionHex`, `ZECShareHash`, `ZIP301Notify`):

1. **Miner Profiles (`profiles.go`):**
   - Configurable, explicitly unverified hardware quirk profiles (including `z15-pro`, `z15k`, and `generic`) controlling `NONCE_1` length expectations, session resume behavior, and `mining.set_target` formatting.
   - Functional option support for:
     - `Nonce1Policy` (`auto` | `strict` | `truncate` | `pad`) matching `--zec-nonce1-policy`
     - `MaxNonce1Bytes` (`int`, `0` = profile default) matching `--zec-max-nonce1-bytes`
     - `OutageGrace` (default `120s`)
     - `OutageKeepalive` (default `45s`)
     - `MaxNTimeDrift` (default `300s`)
     - `OutageBufferShares` (default `512`)
     - `Telemetry` (`telemetry.Sink`, default `telemetry.Nop{}`)
2. **Upstream ZIP-301 Client (`client.go`):**
   - Implements `transport.UpstreamTransport` with `Protocol: transport.ProtoZIP301`.
   - Handles `mining.subscribe` (`[SESSION_ID, NONCE_1]`, including resume with prior `SESSION_ID`), `mining.authorize`, `mining.set_target`, `mining.notify` (140-byte header fields in ZIP-301 LE wire order), and `mining.submit` (1,344-byte Equihash solution with compactSize encoding).
   - Accurate `WireStats`, RTT correlation, non-blocking `Submit()`, safe double-`Close()`, clean `Events()` shutdown, and `telemetry.TelemetryEvent` emissions.
   - Optional TLS (`tls.Config`) support for `stratum+ssl://`.
3. **Downstream ZIP-301 Server (`server.go`):**
   - Implements `transport.DownstreamServer` (`Serve`, `Sessions`).
   - Strict ZIP-301 framing with bounded line reading (handle large frames safely, reject oversize lines).
   - Detects ASIC model / firmware from `mining.subscribe` user-agent string (best-effort parser with explicit unknown fallback).
   - Enforces `NONCE_1` policy quirks (strict reject, auto-adapt, or configured `MaxNonce1Bytes`), slices unique downstream `NONCE_1` suffixes when aggregating multiple miners.
   - Local duplicate & stale share dropping with `telemetry.KindShareDroppedDup` / `telemetry.KindShareDroppedStale` events.
   - **Outage survival & keepalive jobs:**
     - During upstream outage grace (`120s`), keep LAN ASIC sessions alive and buffer valid shares up to `512` (accounting drops with `telemetry.KindShareLostOutage` when full or grace expires).
     - **Only re-issue a keepalive job if upstream silence exceeds `OutageKeepalive` (~45s).**
     - **Cap keepalive `ntime` increments so total drift never exceeds `MaxNTimeDrift` (300s).**
     - Emit `telemetry.KindKeepaliveJob` when a keepalive job is sent.
4. **SV2-Ready Hook (`transport_hook.go`):**
   - Define a clean internal factory/registry seam (e.g., `UpstreamFactory`) so a future experimental Zcash SV2 `transport.UpstreamTransport` can plug in without modifying `Server`.
5. **In-Process Mock Helpers (`internal/zec/zectest/`):**
   - Mock ZIP-301 pool (configurable `NONCE_1` length, resume support, `set_target`, `notify`, share accept/reject, simulated outage/silence) and mock ASIC client helper.
6. **Required Tests:**
   - ZIP-301 subscribe / resume / `set_target` / `notify` LE byte-order round-trip.
   - 140-byte header assembly & 1,344-byte Equihash solution encode/decode + malformed rejection.
   - `NONCE_1` policy tests (`auto`, `strict`, `MaxNonce1Bytes`) and Z15 Pro / Z15K configurable profile tests.
   - Multi-miner aggregation uniqueness of `NONCE_1` slices.
   - Duplicate & stale share local drop telemetry.
   - **`TestKeepaliveJob_OnlyAfterSilenceThreshold`** (no keepalive before `OutageKeepalive`, emitted once silence exceeds it).
   - **`TestKeepaliveJob_NTimeCappedByDrift`** (`ntime` never advances beyond `baseTime + MaxNTimeDrift`).
   - Outage buffer cap (`OutageBufferShares`) and reconnect/replay.
   - Target coverage: **≥ 80%** on `internal/zec`.

## Acceptance Commands

Run inside `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-b-zec`:

```powershell
gofmt -l ./internal/zec
go vet ./internal/zec/...
go test -count=1 -cover ./internal/zec/...
```

## Final Reply Format

Report concisely:
- Branch & commit SHA
- Files created/modified (confirm only `internal/zec/**` touched)
- Exact test pass count & coverage percentage
- Any `INTERFACE_REQUEST.md` notes (or "none")
- Confirm `go test -race` is deferred to CI
