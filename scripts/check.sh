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
echo "docs:"
./scripts/check-docs.sh
echo "english:"
python3 ./scripts/check_english.py --verbose
# -count=1: a cached "ok" is not evidence about this tree. The acceptance
# suite builds the binary from source at run time, which the test cache cannot
# see, so a green that says "(cached)" can describe a build that is gone.
# CGO_ENABLED=0 keeps the test binaries pure Go, matching the release build.
# T5 needs a root tcpdump capture supplied through A2A_PCAP; it is an operator
# test, not part of the default build gate. Run it separately as documented in
# test/acceptance/t5_test.go.
CGO_ENABLED=0 go test -count=1 -skip '^TestT5NoThirdParty$' ./...
