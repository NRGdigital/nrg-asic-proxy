# Codex Task D — CI, Cross-Platform Release Builds, Installers & Deploy Units (`.github/**`, `scripts/**`, `deploy/**`)

## Context & Ownership

- **Repository:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy`
- **Worktree:** `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-d-ci`
- **Branch:** `codex/task-d-ci`
- **Base commit:** `phase1-contracts` (`4b3d119a5992610dd130ed0f9a811e2486266efe`)
- **Writable paths ONLY:** `.github/**`, `scripts/**`, `deploy/**`
- **Windows PATH refresh (run at start of PowerShell session):**
  ```powershell
  $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
  ```

## Read First

- `AGENTS.md`
- `README.md`
- `go.mod`
- `cmd/nrg-asic-proxy/main.go`
- `internal/config/config.go`
- `internal/audit/consent.go`

## Frozen / Forbidden

- Do **NOT** edit `go.mod`, `go.sum`, `internal/**`, `cmd/**`, `backend/**`, `docs/**`, or any path outside `.github/**`, `scripts/**`, `deploy/**`.
- Do **NOT** create, read, or reference `config.json`. Consent file is `consent.json`; routes file is `proxy-routes.json`.
- Do **NOT** include any donation flags, 1% donation prompts, secrets, real wallets, or real Cloudflare IDs.
- Do **NOT** commit build outputs (`dist/`, `*.exe`, binaries). Delete any temporary `dist/` before committing!
- Commit on `codex/task-d-ci` only. Do not push, tag, or merge.

## Requirements

1. **GitHub Actions CI/Release Workflow (`.github/workflows/ci.yml`):**
   - Workflow-level `permissions: contents: read`.
   - `go` job (Ubuntu):
     - `actions/setup-go` with `go-version-file: go.mod`
     - Check `gofmt -l .` is empty
     - `go vet ./...`
     - `go test -race -v ./...`
     - `govulncheck ./...` (pinned version or `go run golang.org/x/vuln/cmd/govulncheck@latest`)
     - Static `CGO_ENABLED=0` cross-platform builds via `scripts/build-release.sh` for `linux/amd64`, `linux/arm64`, and `windows/amd64` with `-ldflags` version injection into `internal/config.Version` (check exact symbol name in `internal/config/config.go`!)
     - Generate `SHA256SUMS.txt` **inside `dist/`** (relative filenames so `cd dist && sha256sum -c SHA256SUMS.txt` passes)
     - Upload `dist/` artifact
   - `worker` job (Ubuntu):
     - Skip gracefully if `backend/worker/package.json` does not exist yet
     - Otherwise setup Node 22+ and run `node --test src/*.test.ts` in `backend/worker`
   - Optional non-blocking `gitleaks` job (or clearly documented note in comment/step).
   - `release` job:
     - `needs: [go, worker]`
     - `if: startsWith(github.ref, 'refs/tags/v')`
     - `permissions: contents: write`
     - Download `dist/` artifact and publish GitHub Release with binaries + `SHA256SUMS.txt`.
2. **Release Build Script (`scripts/build-release.sh`):**
   - POSIX/bash script with `set -euo pipefail`.
   - Accepts optional version arg (defaults to git tag/describe or `0.1.0-dev`).
   - Builds `CGO_ENABLED=0` stripped static binaries into `dist/`:
     - `nrg-asic-proxy-linux-amd64`
     - `nrg-asic-proxy-linux-arm64`
     - `nrg-asic-proxy-windows-amd64.exe`
   - Writes `dist/SHA256SUMS.txt` with basenames only (`cd dist && sha256sum -c SHA256SUMS.txt`).
3. **Linux Installer (`scripts/install.sh`):**
   - Detects `amd64` / `arm64`, downloads matching release binary + `SHA256SUMS.txt` from `NRGdigital/nrg-asic-proxy` (supporting version override env var).
   - **Mandatory SHA-256 verification** before installing.
   - `--server` mode installs systemd unit (`nrg-asic-proxy.service`) with clean defaults.
   - Explicit **`[y/N]` telemetry consent prompt**: writes `consent.json` (matching `internal/audit/consent.go` schema!) **only** if user explicitly answers `y`/`yes`; defaults to local-only (`N`).
   - Supports non-interactive safe default (no auto opt-in).
4. **Windows Installer (`scripts/install.ps1`):**
   - Downloads `windows-amd64.exe` + `SHA256SUMS.txt`, **verifies SHA-256** via `Get-FileHash`.
   - Creates a clean `.bat` launcher script.
   - Same explicit **`[y/N]` telemetry consent prompt** writing `consent.json` (matching `internal/audit/consent.go` schema) **only** on `y`/`yes`.
   - No admin requirement unless explicitly requested.
5. **Deploy Templates (`deploy/`):**
   - `deploy/nrg-asic-proxy.service` (systemd unit, unprivileged user or clearly documented hardening, Restart=on-failure, ports 3350/3351/3355 notes).
   - `deploy/nrg-asic-agent.service` (systemd unit for `--agent` mode).
   - `deploy/proxy-routes.example.json`:
     - BTC route on `0.0.0.0:3350` with placeholder `stratum+tcp://btc.nrg.monster:<PORT>` (and commented/secondary example note in service or readme if needed — valid JSON!).
     - ZEC route on `0.0.0.0:3351` with placeholder `stratum+tcp://zec.nrg.monster:<PORT>`.
     - Zero donations, zero real wallets, zero secrets.

## Acceptance Commands

Run inside `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-d-ci`:

```powershell
# 1. Validate bash syntax (if Git Bash / WSL bash available)
bash -n scripts/build-release.sh scripts/install.sh
# 2. Test build-release.sh and checksum verification (then remove dist/)
bash -c "./scripts/build-release.sh && (cd dist && sha256sum -c SHA256SUMS.txt)"
Remove-Item -Recurse -Force dist -ErrorAction SilentlyContinue
# 3. Validate PowerShell script syntax via parser
$tokens = $null; $errors = $null
[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "scripts/install.ps1").Path, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) { $errors; exit 1 } else { "install.ps1 syntax OK" }
# 4. Validate JSON template
Get-Content deploy/proxy-routes.example.json -Raw | ConvertFrom-Json | Out-Null; "proxy-routes.example.json OK"
# 5. actionlint (if installed)
if (Get-Command actionlint -ErrorAction SilentlyContinue) { actionlint .github/workflows/ci.yml } else { "actionlint not installed (skipped)" }
```

## Final Reply Format

Report concisely:
- Branch & commit SHA
- Files created/modified (confirm only `.github/**`, `scripts/**`, `deploy/**` touched, and no `dist/` or binaries committed)
- Exact output summary of every acceptance check run (note any skipped tool like `actionlint`)
- Confirmation of `consent.json` schema match with `internal/audit/consent.go`
- Any `INTERFACE_REQUEST.md` notes (or "none")
