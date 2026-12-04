#!/bin/sh
# Format, vet, build and test the module. Run from the module root.
set -eu
cd "$(dirname "$0")/.."
# Keep Go caches beside the module unless the caller set them.
: "${GOCACHE:=$(pwd)/../.gocache/build}"
: "${GOMODCACHE:=$(pwd)/../.gocache/mod}"
: "${GOPATH:=$(pwd)/../.gocache/path}"
export GOCACHE GOMODCACHE GOPATH GOTOOLCHAIN=local GOPROXY=off GOTELEMETRY=off
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  echo "gofmt needed:"; echo "$unformatted"; exit 1
fi
go vet ./...
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -o /dev/null ./cmd/a2a
  done
done
go test ./...
