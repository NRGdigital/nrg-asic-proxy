#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
version=${1:-$(git describe --tags --match 'v[0-9]*' 2>/dev/null || echo 0.1.0-dev)}
# The CLI adds the v prefix. Keep the linker assignment a single argument.
version=${version#v}
if [[ ! $version =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]]; then
    echo "Invalid version: $version" >&2
    exit 1
fi

mkdir -p dist
export CGO_ENABLED=0
ldflags="-s -w -X github.com/NRGdigital/nrg-asic-proxy/internal/config.Version=$version"
assets=()
for target in linux/amd64 linux/arm64 windows/amd64; do
    os=${target%/*}
    arch=${target#*/}
    asset="nrg-asic-proxy-$os-$arch"
    if [[ $os == windows ]]; then
        asset+=.exe
    fi
    GOOS=$os GOARCH=$arch go build -trimpath -ldflags "$ldflags" -o "dist/$asset" ./cmd/nrg-asic-proxy
    assets+=("$asset")
done

# Git Bash marks binary inputs with '*'. Use the same bare names as Linux.
(cd dist && sha256sum "${assets[@]}" | sed 's/ \*/  /' > SHA256SUMS.txt)
