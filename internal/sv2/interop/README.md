# SV2 interop gate

Run from the repository root with Go and current Docker Compose using Linux
containers. The first run pulls [SRI pool_sv2 v0.9.2](https://github.com/stratum-mining/sv2-apps/tree/b37785efcffb765beb7e41396291774bd2e9858f/pool-apps/pool)
and [Bitcoin Core 31.3](https://hub.docker.com/r/bitcoin/bitcoin). Core runs
offline on regtest, generates 101 blocks to `raw(51)`, and supplies templates
over a Unix socket. Only the pool port is published, on loopback.

The launcher generates a disposable authority, passes the private key as a
Compose secret, waits for the pool listener, then prints the public key.
Use a local Docker daemon and keep its clock synchronized with the host.

Run in PowerShell from the repository root.

```powershell
$env:NRG_SV2_INTEROP_ADDR = "127.0.0.1:34254"
$env:NRG_SV2_AUTHORITY_KEY = go run -tags=interop ./internal/sv2/interop
if ($LASTEXITCODE -ne 0) { throw "SRI startup failed" }
go test -tags=interop -v ./internal/sv2
```

Confirm that `TestInterop_PoolSV2` **passes** before tagging v0.1.0. Missing
environment variables cause a skip, which does not satisfy the gate. Use
`-count=1` to force a fresh connection when repeating the test. For an
existing pool, set the address to `host:port` and use its trusted Base58Check
authority public key instead of starting Compose.

Inspect startup failures with
`docker compose -f internal/sv2/interop/docker-compose.yml logs`. When done,
remove the disposable containers, regtest data and local test settings.

```powershell
docker compose -f internal/sv2/interop/docker-compose.yml down -v
Remove-Item Env:NRG_SV2_INTEROP_ADDR, Env:NRG_SV2_AUTHORITY_KEY -ErrorAction SilentlyContinue
```
