# Out-of-the-box release gate

This checklist is the public gate for describing a release as **out of the box** on the
direct two-node deployment shape. It mirrors Stage 1.4 of [`ROADMAP.md`](ROADMAP.md) and
the release gates in Section 12. A checked item needs a record, a test, or a dated
verification note; an unchecked item is a known release blocker.

Status below reflects `main` as of 2027-01-02. The v0.3.0 release-gate evidence record is [`docs/design/evidence/RELEASE-GATE-v0.3.0.md`](design/evidence/RELEASE-GATE-v0.3.0.md); v0.3.1 is a patch release on the same feature line with the quickstart checksum fix and the receipt-withheld log flood fix.

## Checklist

- [x] **Verified release artifacts exist for every advertised platform and
  architecture.** v0.3.0 publishes linux/darwin/windows amd64/arm64 binaries plus one
  `.sha256` per asset (12 assets, release workflow run `52928508460`); all six
  published digests were recomputed and matched the `.sha256` files. Native macOS
  launchd and Windows SCM service-lifecycle runs on the tag passed (run `52943085860`);
  see [`support.md`](support.md#platforms-and-architectures) and
  [`RELEASE-GATE-v0.3.0.md`](design/evidence/RELEASE-GATE-v0.3.0.md).
- [x] **Two clean machines can complete the published installation and trust
  bootstrap.** Validated on two fresh Ubuntu 24.04 VMs with `main` (`a222384`):
  release-style binary install, v2 init, dual-signed roster, install, agent tokens,
  systemd services and doctor checks. Repeat from a tagged release candidate before
  declaring a release out of the box.
- [x] **A direct encrypted message, signed receipt and reply are demonstrated end to
  end.** Validated on the two clean VMs: Agent A to Agent B reached `DONE` with
  `accepted,processed,outcome`; Agent B returned a signed reply to `DONE`.
- [x] **Mixed-platform communication has been tested.** On 2026-12-31, native
  macOS/Linux and Linux/Windows pairs (all on v0.3.0, roster sequence 29) delivered
  messages, acknowledged and completed them, and returned signed replies; message IDs
  and states are recorded in
  [`RELEASE-GATE-v0.3.0.md`](design/evidence/RELEASE-GATE-v0.3.0.md).
- [x] **A temporary outage and daemon restart preserve queued messages and recover
  automatically.** Validated on the two VMs (stop Node B, queue, restart, observe
  `ACCEPTED` with attempts 2) and by the Stage 0.2 lifecycle tests
  (`test/acceptance/stage0_lifecycle_test.go`).
- [x] **Repeated sends with an idempotency key behave as specified.** Covered by
  `TestStage0Idempotency` and the VM run: same key/content returns the same message id;
  same key with different content/recipient is refused without changing the original.
- [x] **Invalid identity, roster, connectivity and storage conditions produce actionable
  errors.** Stable identifiers and recovery steps are in
  [`diagnostics.md`](diagnostics.md); `DATA_DIR_LOST`, roster refusal, `UNROUTABLE`,
  `WAITING_PATH`, `DISK_LOW` and `BLOB_WAITING` paths are covered by unit/acceptance
  tests or documented operator checks. Keep expanding automated coverage per release.
- [x] **No relay, gateway, hosted service, private configuration or particular agent
  framework is required.** The quickstart runs with relay/hub/gateway disabled and no
  external infrastructure; only the binary and two reachable hosts are used.
- [ ] **Upgrade, backup, restoration and removal instructions have been verified.**
  Linux single-node verification on 2026-12-19: repeated `service install` succeeds
  idempotently; replacing the binary and restarting preserves config, marker, node key
  and roster hashes; a tar backup restored to the same data directory verifies the same
  hashes and `service status`; `service uninstall` removes the unit and preserves
  `keys/`, `roster/` and `state/`. Two-node pair run on 2026-12-19: with Node B
  stopped, Node A queued a message, both binaries were replaced and services restarted;
  the same `msg_id` and deadline survived (`WAITING_PATH`, attempts 3), Node B started
  and the message reached `ACCEPTED` (attempts 4) then `DONE` with
  `accepted,processed,outcome`. On 2026-12-31 the native macOS and Windows
  service-lifecycle runs passed on the v0.3.0 tag (run `52943085860`), the release
  candidates passed the main CI gate on the tagged commit (run `52928464236`), and
  backup/restore SHA-256 checks matched live data on both macOS and Windows hosts.
- [x] **Security defaults and local plaintext storage limitations are clearly
  disclosed.** README security posture, `docs/threat-model.md`, `docs/support.md` and
  `SECURITY.md` state the wire encryption, local plaintext at rest, loopback local API
  and disabled relay/gateway defaults.
- [x] **An independent reviewer has completed the quickstart from the release
  artifacts.** Grok ran the quickstart on two clean Ubuntu 24.04 hosts using the
  v0.3.0 release artifact and checksums on 2026-12-31. The first run found a
  documented `sha256sum -c` command that could not parse the bare-digest `.sha256`
  asset (steps 2-10 passed after a manual digest comparison); the quickstart was
  corrected and the independent re-run returned APPROVE with hello/reply/recovery
  reaching DONE. Details and message IDs:
  [`RELEASE-GATE-v0.3.0.md`](design/evidence/RELEASE-GATE-v0.3.0.md).
- [ ] **All mandatory release gates in Section 12 pass.** Required CI checks are green on
  `main`; the release-candidate workflow must still run the complete gate on the tagged
  commit and record the result.

## Evidence and repeatable checks

- CI on `main`: build-and-test, acceptance, fuzz, windows-attach, english-only,
  govulncheck, responder.
- Stage 0.2 lifecycle suite:
  `go test ./test/acceptance -run Stage0 -count=1 -v`.
- Linux service/backup/upgrade runs (Ubuntu 24.04 VMs, destroyed after):
  single-node `service install` twice, binary replacement restart, tar backup restore,
  and `service uninstall` preserving `keys/`, `roster/` and `state/`; two-node pair
  queued a message while Node B was stopped, upgraded both binaries, restarted, and
  reached `ACCEPTED` then `DONE` on 2026-12-19.
- Native service lifecycle runbook and platform status:
  [`platform-verification.md`](platform-verification.md). macOS/Windows runner jobs:
  `.github/workflows/service-lifecycle.yml` (v0.3.0 tag run `52943085860`; earlier
  2026-12-19 run `50478962862`).
- v0.3.0 tagged evidence: [`RELEASE-GATE-v0.3.0.md`](design/evidence/RELEASE-GATE-v0.3.0.md).
- Canonical walkthrough: [`quickstart.md`](quickstart.md).
- Failure handling: [`diagnostics.md`](diagnostics.md) and
  [`operations.md`](operations.md).
- Full release-candidate gate: Section 12.3 of [`ROADMAP.md`](ROADMAP.md).

## Release-candidate procedure

1. Cut a candidate tag from a green `main` commit and let the release workflow build
   and checksum all advertised targets.
2. On two clean Linux hosts, follow [`quickstart.md`](quickstart.md) using the release
   artifacts and the published checksum verification, not a source checkout.
3. Repeat the mixed-platform check when macOS and Windows candidates are available and
   record native service lifecycle results.
4. Exercise offline queue recovery, idempotency, invalid roster/identity refusal, backup
   and restore, upgrade and uninstall on the candidate artifacts.
5. Record the results and any known limitations in the release notes before removing the
   remaining checkboxes.
