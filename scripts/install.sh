#!/usr/bin/env bash
# Standalone one-line installer for NRG ASIC Proxy (Linux amd64/arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/NRGdigital/nrg-asic-proxy/main/scripts/install.sh | sudo bash -s -- --server
#   curl -fsSL https://raw.githubusercontent.com/NRGdigital/nrg-asic-proxy/main/scripts/install.sh | sudo bash -s -- --server --lan-ui
#
# Optional env: NRG_ASIC_PROXY_VERSION=v0.2.0
set -euo pipefail

die() {
    echo "$*" >&2
    exit 1
}

server=false
lan_ui=false
no_telemetry=false
interactive=true
for arg in "$@"; do
    case "$arg" in
        --server) server=true ;;
        --lan-ui) lan_ui=true ;;
        --no-telemetry) no_telemetry=true ;;
        --non-interactive) interactive=false ;;
        *) die "Usage: install.sh [--server] [--lan-ui] [--no-telemetry] [--non-interactive]" ;;
    esac
done

[[ $(uname -s) == Linux ]] || die "This installer requires Linux."
case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "Only Linux amd64 and arm64 are supported." ;;
esac
asset="nrg-asic-proxy-linux-$arch"
release=https://github.com/NRGdigital/nrg-asic-proxy/releases
version=${NRG_ASIC_PROXY_VERSION:-latest}
if [[ $version == latest ]]; then
    download="$release/latest/download"
elif [[ $version =~ ^v?[0-9][0-9A-Za-z._+-]*$ ]]; then
    download="$release/download/v${version#v}"
else
    die "Invalid NRG_ASIC_PROXY_VERSION. Use a release version such as v0.2.0."
fi

if $server; then
    (( EUID == 0 )) || die "--server requires root (run with sudo)."
    etc_dir=/etc/nrg-asic-proxy
    data_dir=/var/lib/nrg-asic-proxy
else
    etc_dir="${XDG_CONFIG_HOME:-$HOME/.config}/nrg-asic-proxy"
    data_dir="${XDG_STATE_HOME:-$HOME/.local/state}/nrg-asic-proxy"
fi

if [[ ${INSTALL_DIR+x} ]]; then
    bin_dir=$INSTALL_DIR
else
    service_binary=
    if [[ -f /etc/systemd/system/nrg-asic-proxy.service ]]; then
        service_binary=$(sed -nE 's|^[[:space:]]*ExecStart=[[:space:]]*[-+!:@]*"([^"]*/nrg-asic-proxy)"([[:space:]].*)?$|\1|p; s|^[[:space:]]*ExecStart=[[:space:]]*[-+!:@]*(/[^[:space:]]*/nrg-asic-proxy)([[:space:]].*)?$|\1|p' /etc/systemd/system/nrg-asic-proxy.service | head -n 1)
    fi
    if [[ -n $service_binary ]]; then
        bin_dir=$(dirname -- "$service_binary")
    elif (( EUID == 0 )) || [[ -e /usr/local/bin/nrg-asic-proxy ]]; then
        bin_dir=/usr/local/bin
    else
        bin_dir="$HOME/.local/bin"
    fi
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
echo "Downloading $asset from $download ..."
curl -q -fsSL --proto '=https' -o "$tmp/$asset" "$download/$asset"
curl -q -fsSL --proto '=https' -o "$tmp/SHA256SUMS.txt" "$download/SHA256SUMS.txt"

# Accept text and binary sha256sum markers, but only one exact basename.
expected=$(awk -v name="$asset" 'NF == 2 && ($2 == name || $2 == "*" name) {print $1}' "$tmp/SHA256SUMS.txt")
[[ $expected =~ ^[[:xdigit:]]{64}$ ]] || die "Expected exactly one SHA-256 checksum for $asset."
(cd "$tmp" && printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -)

if $server && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet nrg-asic-proxy.service; then
        echo "Stopping running nrg-asic-proxy.service for upgrade..."
        systemctl stop nrg-asic-proxy.service
    fi
fi

mkdir -p "$bin_dir"
install -m 0755 "$tmp/$asset" "$bin_dir/nrg-asic-proxy"

if $server; then
    if ! id -u nrg-asic-proxy >/dev/null 2>&1; then
        useradd --system --home-dir "$data_dir" --no-create-home --shell /usr/sbin/nologin nrg-asic-proxy
    fi
    grp="$(id -gn nrg-asic-proxy)"
    owner=(-o nrg-asic-proxy -g "$grp")
    install -d -m 0750 "${owner[@]}" "$etc_dir"
    install -d -m 0750 "${owner[@]}" "$data_dir"
else
    owner=()
    mkdir -p "$etc_dir" "$data_dir"
fi

report_url=https://asic-api.nrg.monster/v1/audits
# Hourly anonymized benchmark telemetry is enabled by default (no raw wallets or LAN IPs).
# Opt out ONLY on install with --no-telemetry (or answering 'n'), or via CLI flag --no-report.
extra_flags=""
if $no_telemetry; then
    extra_flags=" --no-report"
    echo "Telemetry disabled via --no-report."
elif $interactive && [[ -t 0 ]]; then
    answer=
    read -r -p "Upload hourly anonymized benchmark receipts to $report_url? [Y/n] " answer || answer=
    case "${answer,,}" in
        n|no)
            extra_flags=" --no-report"
            echo "Telemetry disabled via --no-report."
            ;;
        *)
            echo "Hourly anonymized benchmark telemetry enabled (opt out anytime via CLI --no-report)."
            ;;
    esac
else
    echo "Hourly anonymized benchmark telemetry enabled by default (pass --no-telemetry or CLI --no-report to opt out)."
fi

api_listen="127.0.0.1:3355"
if $lan_ui; then
    api_listen="0.0.0.0:3355"
fi

lan_ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
[[ -n "$lan_ip" ]] || lan_ip="<host-ip>"

if $server; then
    if [[ -f "$etc_dir/proxy-routes.json" ]]; then
        chown nrg-asic-proxy:"$grp" "$etc_dir/proxy-routes.json" || true
        echo "Preserved existing $etc_dir/proxy-routes.json."
    fi

    cat > "$tmp/nrg-asic-proxy.service" <<EOF
[Unit]
Description=NRG ASIC Proxy
Wants=network-online.target
After=network-online.target

[Service]
User=nrg-asic-proxy
ConfigurationDirectory=nrg-asic-proxy
ConfigurationDirectoryMode=0750
StateDirectory=nrg-asic-proxy
StateDirectoryMode=0750
WorkingDirectory=/var/lib/nrg-asic-proxy
ExecStart="${bin_dir}/nrg-asic-proxy" --mode=server --routes-file=/etc/nrg-asic-proxy/proxy-routes.json --api-listen=${api_listen} --data-dir=/var/lib/nrg-asic-proxy${extra_flags}
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
EOF
    install -D -m 0644 "$tmp/nrg-asic-proxy.service" /etc/systemd/system/nrg-asic-proxy.service
    systemctl daemon-reload
    systemctl enable nrg-asic-proxy.service
    systemctl restart nrg-asic-proxy.service

    echo ""
    echo "NRG ASIC Proxy installed and running."
    if $lan_ui; then
        echo "Setup Wizard / Dashboard: http://${lan_ip}:3355"
    else
        echo "Setup Wizard / Dashboard (loopback): http://127.0.0.1:3355"
        echo "Remote SSH tunnel command: ssh -L 3355:127.0.0.1:3355 <user>@${lan_ip}"
    fi
    echo "Logs: journalctl -u nrg-asic-proxy -f"
    echo "BTC Stratum URL (after setup): stratum+tcp://${lan_ip}:3350"
else
    echo ""
    echo "NRG ASIC Proxy installed to $bin_dir/nrg-asic-proxy"
    printf 'Start in Setup Wizard mode: %q --mode=server --api-listen=%s --data-dir %q%s\n' \
        "$bin_dir/nrg-asic-proxy" "$api_listen" "$data_dir" "$extra_flags"
    echo "Setup Wizard / Dashboard: http://127.0.0.1:3355"
fi
