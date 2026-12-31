# Release-gate evidence: v0.3.0

Date: 2026-12-31. Tag: `v0.3.0` at `9e8f4f331417150322580c5760f84adfc3bb6a62`.

This record covers the items in `docs/release-gate.md` that were verified after the
v0.3.0 tag. SignPath onboarding is an external process and is tracked separately; it is
not claimed as complete here.

## Release artifacts and checksums

- GitHub release: https://github.com/mmini-bot/a2a/releases/tag/v0.3.0
- Release workflow run: `52928508460` (success). Assets: linux/darwin/windows amd64 and
  arm64 binaries plus one `.sha256` per asset (12 assets).
- All six published asset digests were recomputed against the published `.sha256`
  files and matched:
  - linux/amd64 `224f842c5fadbe36e5f6f47ce4c8b39806df9ffeda8cca387f5d4191d967fb12`
  - linux/arm64 `1e8f27f1a4947452e93705e21e501fba2b9a8ffd1e474c37af56fda8e8c3a217`
  - darwin/amd64 `cd9f60a5fe86f49440886b8b741a67b4daba361e92894b124b4f2d08b12a4c33`
  - darwin/arm64 `416c8b7b736de53bfe39679e4d2a53c8faa54fab2e397f16d878dd74cb9bd88e`
  - windows/amd64 `3d38832fc0abe1de5321aefe2e368f84933c5647ea382d492a22162fd56fa3b7`
  - windows/arm64 `4d76bbb3a292a012b853ec46b580990698cdf061d6fcb3822e8aa5b0f7f34a5b`
- Clean install check on a macOS arm64 host: downloaded `a2a-darwin-arm64` and its
  `.sha256`, installed with `scripts/install.sh --version v0.3.0`, and observed
  `a2a 0.3.0 commit 9e8f4f331417150322580c5760f84adfc3bb6a62`.

## Release-candidate gate on the tagged commit

- Main CI on `9e8f4f331417150322580c5760f84adfc3bb6a62` (push run `52928464236`):
  success. Jobs: build-and-test, acceptance, fuzz, windows-attach, english-only,
  govulncheck, responder.
- Native service-lifecycle workflow dispatched on `refs/tags/v0.3.0`
  (run `52943085860`): success. Jobs: `macos-service-lifecycle` and
  `windows-service-lifecycle`. The run validates install, idempotent reinstall,
  restart, data-hash preservation and uninstall-preserves-data on native macOS
  launchd and Windows SCM.

## Mixed-platform native communication

All hosts ran v0.3.0 (`commit 9e8f4f331417150322580c5760f84adfc3bb6a62`, roster
sequence 29). Messages were delivered, acknowledged, completed and answered across
each OS pair; the reply was addressed with `--reply-to` and read back on the source.

- macOS -> Linux: mmini/captain -> xgody/hand-xgody, message
  `01a2cb84-1514-77e9-9a0f-72fb92ee4c47` reached `DONE`; reply
  `01a2cb84-2ea6-7fb0-a28a-b4da20498950` arrived and was acknowledged/completed.
- Linux -> macOS: xgody/hand-xgody -> mmini/captain, reply
  `01a2cb84-2ea6-7fb0-a28a-b4da20498950`; both sides acknowledged/completed.
- macOS -> Windows: mmini/captain -> legion/dafeiyu, message
  `01a2cb84-485e-7e1f-84a4-2671d2d445f3` reached `DONE`; reply
  `01a2cb84-6b2d-7cb7-8fd7-abc5fc1f0fb1` arrived and was acknowledged/completed.
- Linux -> Windows: xgody/hand-xgody -> legion/dafeiyu, message
  `01a2cb84-8c81-7da6-a9e7-e3b999ab887d` reached `DONE`; reply
  `01a2cb84-a980-77ba-8b4f-cff59521bc2a` arrived and was acknowledged/completed.

## Upgrade, backup, restoration and removal

- Fleet upgrade: all 13 active nodes (Linux, macOS, Windows) were upgraded from the
  deployed candidate to the v0.3.0 release commit with a binary backup per node,
  `selftest --ceremony` PASS, service restart and `health` / roster checks. All
  reported `a2a 0.3.0 commit 9e8f4f331417150322580c5760f84adfc3bb6a62`, health true
  and roster sequence 29.
- macOS backup/restore: restored the pre-upgrade tar backup on the mate host to a
  temporary directory and compared SHA-256 of `config.json`, `a2a.marker`,
  `keys/node.ed25519` and `roster/current.json`; all matched the live data.
- Windows backup/restore: restored the pre-upgrade tar backup on the Windows worker
  to a temporary directory and compared the same four files; all matched the live
  data.
- Removal/uninstall: native macOS and Windows service-lifecycle jobs on the tag
  passed the uninstall-preserves-`keys/`, `roster/`, `state/` checks (run
  `52943085860`).

## Independent quickstart

Reviewer: Grok, on two clean Ubuntu 24.04.5 hosts provisioned for the run, using the
published v0.3.0 release artifact and checksums.

- First run (2026-12-31): CHANGES_REQUIRED. The reviewer found `docs/quickstart.md`
  told readers to run `sha256sum -c a2a-linux-amd64.sha256`, but the published
  `.sha256` asset is a bare 65-byte digest with no filename, so the command exits 1
  with "no properly formatted checksum lines found". The binary digest itself
  matched the published value (`224f842c5fadbe36e5f6f47ce4c8b39806df9ffeda8cca387f5d4191d967fb12`).
  Steps 2-10 completed after a manual digest check; the deviation was recorded.
- Fix: `docs/quickstart.md` now formats the bare digest for `sha256sum -c -` and
  notes the short wait before `service status`.
- Re-run (2026-12-31): APPROVE. On both clean hosts the corrected checksum step
  printed `a2a-linux-amd64: OK` and exited 0; steps 2-10 completed as written:
  roster hash `sha256:dbc9efc23fbb512f67f4a7e26e575659b3e71701b708251944bed2d112c22dcc`,
  hello `01a2cbab-282b-79be-9467-7330c7da39c9` (DONE; stages accepted, processed,
  outcome), reply `01a2cbab-535c-7761-a8db-6016dd978e9e` (DONE), stop/queue/restart
  `01a2cbab-86c4-7175-9686-f245fd72ae2f` (QUEUED while Node B stopped; ACCEPTED with
  attempts 2 after restart; then acknowledged and completed). Cleanup left both
  hosts without the service unit, data directory or binary.
- Reviewer evidence and verdict are retained in the review archive for ARCH-562.
  The corrected quickstart is included in this change; the v0.3.0 tag keeps the
  originally tagged text.

The Section 12.3 release-candidate gate item stays open only for the external
SignPath onboarding and a final recorded signed-artifact pass.
