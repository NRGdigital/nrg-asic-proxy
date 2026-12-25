# Codex Parallel Worktree Guide — `nrg-asic-proxy` Phase 2

Base commit: `phase1-contracts` (`4b3d119a5992610dd130ed0f9a811e2486266efe`).

All four Codex tasks run **in parallel** in isolated Git worktrees with **zero overlapping writable directories**.

| Task | Worktree | Branch | Writable Paths | Spec |
|---|---|---|---|---|
| **A** | `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-a-sv2` | `codex/task-a-sv2` | `internal/sv2/**` | [TASK_A.md](TASK_A.md) |
| **B** | `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-b-zec` | `codex/task-b-zec` | `internal/zec/**` | [TASK_B.md](TASK_B.md) |
| **C** | `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-c-worker` | `codex/task-c-worker` | `backend/worker/**` | [TASK_C.md](TASK_C.md) |
| **D** | `C:\Users\ngall\Documents\dev\nrg-asic-proxy-wt\task-d-ci` | `codex/task-d-ci` | `.github/**`, `scripts/**`, `deploy/**` | [TASK_D.md](TASK_D.md) |

## Universal Rules for All Tasks

1. **Refresh Windows shell `PATH` first** (required for `gh`, `codex`, `gitleaks`):
   ```powershell
   $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
   ```
2. **Never edit frozen files:** `go.mod`, `go.sum`, `internal/transport/**`, `internal/telemetry/**`, `internal/algo/**`, `internal/config/**`, `internal/audit/**`, `cmd/**`, `docs/API_CONTRACT.md`, `docs/api-samples/**`, or another task's directory.
3. **Never create, read, or reference `config.json`.** Use `consent.json` and `proxy-routes.json`.
4. **Interface changes:** If you genuinely need a change to a frozen package or API contract, **do not edit it**—write `INTERFACE_REQUEST.md` inside your own writable directory describing the minimal change needed and continue with everything else.
5. **No network calls in default unit/integration tests.** Live interop tests must be gated behind `//go:build interop`.
6. **No `math/rand` for crypto/nonces/security.** Use `crypto/rand`.
7. **No secrets, tokens, real Cloudflare account IDs, real D1 IDs, or personal wallets.**
8. **Commit only on your assigned branch.** Do not push, tag, merge into `main`, deploy, or modify other worktrees.
9. **Race detector note:** Windows lacks a local cgo C toolchain and WSL Ubuntu has no Go installed; `go test -race` runs in CI. Run `go test -count=1 -cover ./...` locally (with `-ldflags` or package scope as specified) and note race verification is deferred to CI.
