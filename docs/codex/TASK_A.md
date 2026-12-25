# Codex Task A — Pure-Go Stratum V2 Client/Translator (`internal/sv2/**`)

## Context & Ownership

- **Repository:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy`
- **Worktree:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-a-sv2`
- **Branch:** `codex/task-a-sv2`
- **Base commit:** `phase1-contracts` (`4b3d119a5992610dd130ed0f9a811e2486266efe`)
- **Writable paths ONLY:** `internal/sv2/**` (keep `internal/sv2/deps.go` intact!)
- **Windows PATH refresh (run at start of PowerShell session):**
  ```powershell
  $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
  ```

## Read First

- `AGENTS.md`
- `internal/transport/transport.go`
- `internal/transport/btc.go`
- `internal/telemetry/telemetry.go`
- `internal/sv2/deps.go`
- `go.mod`

## Frozen / Forbidden

- Do **NOT** edit `go.mod`, `go.sum`, `internal/transport/**`, `internal/telemetry/**`, `internal/config/**`, `internal/audit/**`, `docs/**`, or any path outside `internal/sv2/**`.
- Do **NOT** remove or modify `internal/sv2/deps.go` (pins `github.com/btcsuite/btcd/btcec/v2` + `ellswift` + `schnorr` and `golang.org/x/crypto/chacha20poly1305`).
- If you need an upstream contract change, write `internal/sv2/INTERFACE_REQUEST.md` and do not modify the frozen file.
- Do **NOT** use `math/rand` for ephemeral keys, nonces, or crypto. Use `crypto/rand`.
- Do **NOT** make network calls in default `go test`. No secrets or personal pool credentials.
- Commit on `codex/task-a-sv2` only. Do not push, tag, or merge.

## Requirements

Implement a pure-Go Stratum V2 upstream client in `package sv2` satisfying `transport.UpstreamTransport`:

1. **Authority Key & Certificate Verification (`authority.go`):**
   - Base58Check decode/verify for SV2 authority public keys (`stratum2+tcp://host:port/<AUTHORITY_PUBKEY>`).
   - Verify pool Noise static-key certificate signature (BIP-340 Schnorr via `btcec/v2/schnorr`), `valid_from` / `not_valid_after` bounds (injectable clock for tests), and version/usage fields.
2. **Noise_NX + EllSwift + AEAD Transport (`noise.go`):**
   - Implement SV2 Noise_NX handshake with ElligatorSwift (`btcec/v2/ellswift`) and `ChaCha20-Poly1305` (`golang.org/x/crypto/chacha20poly1305`) frame encryption/decryption (length-prefixed encrypted frames + nonce rotation/rekeying per spec).
   - **Explicitly test** `ellswift.V2Ecdh` vs `ellswift.EllswiftECDHXOnly` directly against official SRI/BIP-324 test vectors so the ECDH derivation matches the SV2 Noise_NX spec byte-for-byte.
3. **Binary Framing & Message Codec (`codec.go`, `messages.go`):**
   - Verify every SV2 `extension_type`, `msg_type`, and field layout against `stratum-mining/sv2-spec` (record the exact spec commit/tag in `internal/sv2/testdata/sri/SOURCE.md`).
   - Encode/decode: `SetupConnection` / `Success` / `Error`, `OpenStandardMiningChannel` / `OpenExtendedMiningChannel` + `Success` / `Error`, `UpdateChannel`, `SetTarget`, `SetNewPrevHash`, `NewMiningJob`, `NewExtendedMiningJob`, `SubmitSharesStandard`, `SubmitSharesExtended`, `SubmitShares.Success`, `SubmitShares.Error`.
   - Port official SRI spec test vectors into `internal/sv2/testdata/sri/` with `SOURCE.md`.
4. **Client State Machine (`client.go`):**
   - Implements `transport.UpstreamTransport` (`Name`, `Connect`, `Authorize`, `Submit`, `Events`, `Stats`, `Close`).
   - Reports `SessionInfo{Protocol: transport.ProtoSV2, Encrypted: true, ...}`, accurate `WireStats` (`BytesIn`, `BytesOut`, `FramesIn`, `FramesOut`, `Reconnects`, `HandshakeRTT`).
   - Emits normalized `telemetry.TelemetryEvent`s via an optional `telemetry.Sink` (defaulting to `telemetry.Nop{}`).
   - Supports both **extended** and **standard** mining channel modes via functional options (do **not** import `internal/config`).
   - Correctly maps SV2 jobs to `transport.Job`:
     - **Future job** (`min_ntime = None`): cached by `job_id`; when `SetNewPrevHash` activates it, emit `transport.Job` with `Clean: true` and the `prev_hash` / `min_ntime` from `SetNewPrevHash`.
     - **Non-future job** (`min_ntime = Some(t)`): emit `transport.Job` immediately with `Clean: false` using the current active `prev_hash`.
   - Safe double-`Close()`, clean `Events()` channel closure, non-blocking `Submit()`, bounded queues, context cancellation.
5. **In-Process Mock SV2 Pool (`internal/sv2/sv2test/`):**
   - Full Noise_NX mock pool supporting valid authority key, bad/mismatched authority key, expired certificate, extended & standard channels, future & non-future jobs, `SetNewPrevHash`, `SetTarget`, and share accept/error responses.
6. **Required Tests:**
   - Authority key Base58Check decode/reject, expired/bad-signature cert reject.
   - Noise_NX handshake & AEAD frame round-trip + tamper reject + `V2Ecdh` vs `EllswiftECDHXOnly` vector test.
   - Binary codec round-trips against `internal/sv2/testdata/sri/` vectors.
   - **`TestClient_FutureJob_SetNewPrevHash_EmitsCleanTrue`**
   - **`TestClient_NonFutureJob_EmitsCleanFalse`**
   - Share submit → `SubmitShares.Success` and `SubmitShares.Error` RTT/result correlation.
   - WireStats byte/frame accounting, context cancel, double-close safety.
   - Target coverage: **≥ 80%** on `internal/sv2`.
7. **Interop Gate (`//go:build interop`):**
   - Add `internal/sv2/interop_test.go` with `//go:build interop` containing `TestInterop_PoolSV2` reading `NRG_SV2_INTEROP_ADDR` and `NRG_SV2_AUTHORITY_KEY` (skip clearly if unset).
   - Add `internal/sv2/interop/docker-compose.yml` and `internal/sv2/interop/README.md` documenting how to run Dockerized SRI `pool_sv2` and execute `go test -tags=interop -v ./internal/sv2`.

## Acceptance Commands

Run inside `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-a-sv2`:

```powershell
gofmt -l ./internal/sv2
go vet ./internal/sv2/...
go test -count=1 -cover ./internal/sv2/...
go test -tags=interop -c ./internal/sv2 -o "$env:TEMP\sv2_interop.test.exe" ; Remove-Item "$env:TEMP\sv2_interop.test.exe" -ErrorAction SilentlyContinue
```

## Final Reply Format

Report concisely:
- Branch & commit SHA
- Files created/modified (confirm only `internal/sv2/**` touched)
- Exact test pass count & coverage percentage
- Spec commit/tag used in `SOURCE.md` and `V2Ecdh` vs `EllswiftECDHXOnly` finding
- Any `INTERFACE_REQUEST.md` notes (or "none")
- Confirm `go test -race` is deferred to CI
