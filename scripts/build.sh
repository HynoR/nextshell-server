#!/bin/bash
# Builds the release archives: scripts/build.sh <version>, into dist/. NextShell must be checked out
# beside this repository (see .nextshell-ref for the commit releases use).
set -euo pipefail
VERSION=${1:?usage: scripts/build.sh <version>}
[[ $VERSION =~ ^[0-9A-Za-z][0-9A-Za-z.+-]*$ ]] || { echo "bad version: $VERSION" >&2; exit 1; }
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
for p in linux/amd64 linux/arm64 darwin/arm64; do
  # No version in the name, so that releases/latest/download/<name> always works.
  name=nextshell-panel-${p%/*}-${p#*/}
  mkdir "dist/$name"
  CGO_ENABLED=0 GOOS=${p%/*} GOARCH=${p#*/} go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
    -o "dist/$name/nextshell-panel" ./cmd/nextshell-panel
  cp LICENSE README.md "dist/$name/"
  [[ $p == linux/* ]] && cp deploy/nextshell-panel.service "dist/$name/"
  tar -czf "dist/$name.tar.gz" -C dist "$name"
  rm -r "dist/$name"
done
cd dist
if command -v sha256sum >/dev/null; then sha256sum -- *.tar.gz; else shasum -a 256 -- *.tar.gz; fi >SHA256SUMS
cat SHA256SUMS
