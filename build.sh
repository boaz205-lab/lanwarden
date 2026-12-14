#!/usr/bin/env bash
set -euo pipefail
mkdir -p dist
for target in linux/amd64 linux/arm64 windows/amd64 darwin/arm64; do
  os=${target%/*}
  arch=${target#*/}
  ext=""
  [ "$os" = "windows" ] && ext=".exe"
  GOOS=$os GOARCH=$arch go build -o "dist/lanwarden-$os-$arch$ext" .
done
(cd dist && sha256sum * > SHA256SUMS)