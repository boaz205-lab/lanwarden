#!/usr/bin/env bash
set -euo pipefail

tags=""
[ "${1:-}" = "--pcap" ] && tags="-tags pcap"

go build $tags -o lw ./cmd/lw          # $tags is unquoted on purpose
sudo install -m 755 lw /usr/local/bin/lw

# Linux only: let the capture build run without root
if [ -n "$tags" ] && [ "$(uname)" = "Linux" ]; then
  sudo setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/lw
fi
echo "installed: $(command -v lw)"