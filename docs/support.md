# Support, compatibility and release policy

This document is the public support statement for A2A. The normative protocol contract
remains [`SPEC.md`](SPEC.md); this page describes what is supported, what changes are
compatible, and how releases are built and maintained.

## Supported Go versions

- **Minimum:** Go 1.26 (`go.mod` declares `go 1.26.0`).
- **Build and CI toolchain:** Go 1.27.5, pinned in `.github/workflows/ci.yml` and
  `.github/workflows/release.yml`.
- **Policy:** the current Go minor and the previous Go minor are supported for source
  builds. Release binaries are built with the pinned CI toolchain. A Go major/minor bump
  is treated like any other dependency change and must pass the full CI gate.

## Platforms and architectures

The release workflow currently publishes static binaries for six targets, each with a
`.sha256` checksum:

| Target | Artifact | Verification status |
|---|---|---|
| Linux amd64 | `a2a-linux-amd64` | Primary target: CI build/unit/acceptance and the published quickstart |
| Linux arm64 | `a2a-linux-arm64` | Cross-built and checksummed; native acceptance is part of the platform matrix work |
| macOS amd64 | `a2a-darwin-amd64` | Cross-built; native amd64 launchd verification pending |
| macOS arm64 | `a2a-darwin-arm64` | Cross-built; launchd lifecycle verified on GitHub runner and a real Apple Silicon Mac including reboot |
| Windows amd64 | `a2a-windows-amd64.exe` | Windows attach tests and SCM service lifecycle verified on GitHub Windows runner and a real Windows 11 host including reboot; crash recovery/ACL checks pending |
| Windows arm64 | `a2a-windows-arm64.exe` | Cross-built and checksummed; not yet exercised on native arm64 |

A target is advertised as a release artifact when it builds and its checksum is
published. Platform-specific service lifecycle claims are only made after the native
verification in the roadmap's Stage 1.2 has been performed and recorded.

## Compatibility policy

A2A follows semantic versioning for releases, while tracking three compatibility
surfaces separately:

1. **Wire protocol and envelopes:** governed by [`SPEC.md`](SPEC.md). Additive fields are
   introduced in a backward-compatible way; breaking changes require a documented
   migration and a major-version change. `roster_v: 2` requires two signatures and is
   refused rather than silently downgraded; a node that already holds a roster refuses a
   v1 successor.
2. **Roster and identity state:** roster sequence numbers are monotonic and chained by
   `prev`. Rotation/re-baseline procedures are in [`operations.md`](operations.md#4-roster).
   Private node keys and the data-directory identity must not be copied between hosts.
3. **Storage and configuration formats:** on-disk records are private to the node, but
   upgrades must preserve identities, roster history and queued messages. An upgrade that
   cannot preserve them requires explicit release notes and a backup/rollback procedure.

Patch releases preserve the release's documented wire, roster and storage formats. Minor
releases may add optional capabilities with explicit enablement (relay, hub, gateway and
scoped credentials are off unless configured). Pre-1.0 releases may still require a
documented migration when a compatibility surface must change; the release notes must
say so and link to the migration steps.

The current release is expected to interoperate with the immediately preceding release
on the direct two-node path, and compatibility testing against the previous supported
release is part of release-candidate checks.

## Dependency update policy

- Runtime dependencies are kept minimal and vendored (`vendor/`); the current direct
  dependencies are `golang.org/x/crypto` and `golang.org/x/sys`.
- Dependabot proposes dependency and toolchain updates; each update is reviewed as a
  normal pull request and must pass the CI gate, including `go vet`, the test suites,
  cross-platform builds, fuzzing and `govulncheck`.
- Security fixes are applied to the latest release and `main`. If a vulnerability affects
  an older release, report it privately as described in [`SECURITY.md`](../SECURITY.md).
- Third-party licenses are listed in [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

## Release builds, checksums and provenance

The current out-of-the-box readiness checklist and evidence are tracked in
[`release-gate.md`](release-gate.md).

- A release is built by `.github/workflows/release.yml` from a tagged commit.
- Release binaries embed the version and commit; every binary has a companion `.sha256`
  file, and `scripts/install.sh` refuses to install a binary whose checksum is missing
  or does not match.
- Building from a checkout is reproducible with
  `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags ... ./cmd/a2a` using the
  pinned Go toolchain; the workflow's build steps are the reference recipe.
- Windows code signing is being onboarded through SignPath Foundation; until signing is
  enabled, the Windows binary is unsigned and that is stated in
  [`code-signing.md`](code-signing.md). GitHub artifact attestations / SLSA provenance
  and signed release metadata remain roadmap work; do not represent the current
  checksums as a substitute for signatures.

## Security advisories

Report suspected vulnerabilities privately through the repository's GitHub Security
advisories feature as described in [`SECURITY.md`](../SECURITY.md). Maintainers will
coordinate a fix, a release, and an advisory when appropriate; public issues should not
contain exploit details before an advisory is published.

## Backup, restore and rollback

Backup scope, restore checks and upgrade/rollback limits are documented in
[`operations.md`](operations.md#8-backup-and-restore) and
[`operations.md`](operations.md#9-upgrade). In short: back up the data directory and
roster history, protect private keys and `run/` tokens, and never restore the same
identity onto two live hosts. A node whose data directory loses its identity refuses to
start with `DATA_DIR_LOST` rather than silently creating a new identity.

## Measured deployment range (support matrix)

The current measured range is described in
[`design/STAGE-3-CAPACITY-MODEL.md`](design/STAGE-3-CAPACITY-MODEL.md) and the
raw profiles in [`performance.md`](performance.md).

| Deployment shape | Evidence | Status |
|---|---|---|
| 2 nodes, 2 agents | loopback baseline S1/S3/S5; 10-VM cross-host baseline | Measured |
| 10 nodes, 10 agents | S1/S2/S3/S5 on ten PVE VMs, one host/bridge | Measured (single hypervisor) |
| 10 nodes, 20 agents | none | Untested |
| 10 nodes, 100 agents | none | Untested |
| 100 nodes, 100 agents | S6 simulation: 100 daemon processes on one host/loopback | Simulated only; not a multi-host claim |
| 100 nodes, 500 agents | none | Untested |
| Single-relay batch | S7: 32 x 1 KiB A -> H -> B on one host (custody 31.663 s, pickup 2.019 s) | Baseline measured; sustained/large unmeasured |

Broadcast is a separate bound: one broadcast has at most 64 destination
nodes, not 64 agents.

## Known limitations

- Relay, hub custody, broadcast, scoped external credentials and the public gateway are
  optional and disabled by default; qualification and abuse testing continue in Stage 2
  and later.
- Broadcast is capped at 64 destination **nodes** (not 64 agents). A broadcast resolves
  and deduplicates the roster first, excludes the sender, and refuses an over-cap roster
  before queueing anything. Supporting hundreds of agents does not mean one broadcast
  can address every agent; use separate sends or smaller recipient sets. See SPEC 13.
- Native macOS and Windows service lifecycle verification is still in progress; see the
  platform table above.
- A2A stores received payloads in plaintext in the node's data directory; volume-level
  encryption is the operator's responsibility. See the security posture in
  [`../README.md`](../README.md#security-posture).
- The project does not provide NAT traversal or a hosted service.
