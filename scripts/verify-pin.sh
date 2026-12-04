#!/bin/sh
# verify-pin.sh — prove that a checkout is fit to be a release baseline.
#
# Three checks, because each one has failed silently before:
#   1. the tree is clean (a dirty tree is not a baseline),
#   2. the main package is actually tracked (an ignore rule once matched
#      cmd/a2a and the build command in the README could not work from a clone),
#   3. the documented build command succeeds and prints a commit.
#
# Exit non-zero on the first failure. Prints the commit it verified last.
set -eu

cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
	echo "verify-pin: working tree is dirty; a baseline must be a commit" >&2
	git status --short >&2
	exit 1
fi

if ! git ls-files --error-unmatch cmd/a2a/main.go >/dev/null 2>&1; then
	echo "verify-pin: cmd/a2a/main.go is not tracked; the build cannot work from a clone" >&2
	exit 1
fi

commit=$(git rev-parse --short HEAD)

CGO_ENABLED=0 go build -o "${TMPDIR:-/tmp}/a2a-verify-pin" ./cmd/a2a
out=$("${TMPDIR:-/tmp}/a2a-verify-pin" version)
rm -f "${TMPDIR:-/tmp}/a2a-verify-pin"

case "$out" in
*"$commit"*) ;;
*)
	echo "verify-pin: version output does not name the commit ($out)" >&2
	exit 1
	;;
esac

echo "verify-pin: OK $out"
