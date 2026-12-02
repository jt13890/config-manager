#!/bin/sh
# Run on your own machine (needs Docker and curl). Collects the Go toolchain,
# Go modules and staticcheck for a linux/amd64 build sandbox.
set -eu
V=1.27.4
OUT="${1:-confmgr-deps}"
mkdir -p "$OUT/modcache" "$OUT/bin"
OUT=$(cd "$OUT" && pwd)
curl -fL -o "$OUT/go$V.linux-amd64.tar.gz" "https://go.dev/dl/go$V.linux-amd64.tar.gz"
docker run --rm --platform linux/amd64 \
  -v "$OUT/modcache:/modcache" -v "$OUT/bin:/out" \
  -e GOMODCACHE=/modcache -e GOFLAGS=-modcacherw "golang:$V" sh -ec '
    mkdir /tmp/m && cd /tmp/m && go mod init deps
    go get modernc.org/sqlite@latest github.com/jackc/pgx/v5@latest \
      golang.org/x/crypto@latest golang.org/x/sys@latest
    go mod download all
    cp go.mod go.sum /out/
    GOBIN=/out CGO_ENABLED=0 go install honnef.co/go/tools/cmd/staticcheck@latest
  '
tar -C "$OUT" -czf "$OUT.tar.gz" .
echo "Created $OUT.tar.gz"
