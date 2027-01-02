# A2A status and design coverage

Date: 2027-01-02.

## Current status

- The v0.2 gate was approved on 2026-12-10 (`GATE-APPROVAL.md`). Stages 2, 3,
  4, 4.1, 4.2 and 5 have since been implemented and merged to `main`.
- The latest published release is v0.3.0. The v0.3.1 patch release is
  prepared from commit 2ed0c193 and is tagged from the docs-merged `main`
  commit after this status update lands. It adds the corrected quickstart
  checksum step (#204) and the receipt-withheld log flood fix (#205) without
  protocol changes. The v0.3.0 release-gate evidence is retained in
  `docs/design/evidence/RELEASE-GATE-v0.3.0.md`. The repository remains
  pre-1.0; the checklist in `docs/release-gate.md` is the authority for any
  "out of the box" claim.
- No issues are open, and all active nodes run commit 2ed0c193 with a
  commit-bearing binary, the same roster sequence and healthy peer checks.
- Optional capabilities (relay, public gateway, protected delegation) remain
  default-off and require explicit operator enablement.

## Where the design lives

- `main` is the public source of truth. Normative contracts, operational
  runbooks and the public design corpus live under `docs/` and `docs/design/`.
- Historical design and implementation branches remain in the repository for
  traceability, but they are not deployment references and their trees are not
  identical to `main`.
- `docs/SPEC.md` is the normative wire and behavior contract. Where a design
  note and the SPEC disagree, the SPEC wins until an explicit specification
  change is accepted.

## Design coverage

Present on `main`:

- `docs/SPEC.md`, `docs/threat-model.md`, `docs/architecture.md`,
  `docs/operations.md`, `docs/diagnostics.md`, `docs/performance.md`,
  `docs/support.md`, `docs/release-gate.md`, `docs/spec-drift.md`.
- Stage records `STAGE-0-SPEC-DRIFT-AUDIT.md`, `STAGE-2.md`,
  `STAGE-2-RELAY-AUDIT.md`, `STAGE-3.md`, `STAGE-3-CAPACITY-AUDIT.md`,
  `STAGE-3-CAPACITY-MODEL.md`, `STAGE-3-EXIT-STATUS.md`, `STAGE-4.md`,
  `STAGE-4-EXIT-STATUS.md`, `STAGE-4.1-DELEGATED-CREDENTIALS.md`,
  `STAGE-4.1-OPERATOR-ENABLEMENT.md`, `STAGE-4.2-PUBLIC-GATEWAY.md`,
  `STAGE-4.2-QUALIFICATION-REPORT.md`, `STAGE-5.md`, `STAGE-6.md`,
  `STAGE-7.md`, plus the gate approval and this status note.
- Protected delegation design and rollout:
  `docs/design/STAGE-4.1-DELEGATED-CREDENTIALS.md`,
  `docs/design/STAGE-4.1-OPERATOR-ENABLEMENT.md` and
  `docs/protected-delegation-deployment.md`.
- Public gateway design and rollout: `docs/design/STAGE-4.2-PUBLIC-GATEWAY.md`,
  `docs/design/STAGE-4.2-QUALIFICATION-REPORT.md`,
  `docs/public-gateway-deployment.md` and
  `docs/public-gateway-operator-checklist.md`.
- Gate evidence under `docs/design/evidence/`, including A1-A10, A11, A4B,
  Q6 client runs, inter-agent soak, negative tests, post-gate fixes and the
  captain preflight.
- Repository policies: `SECURITY.md`, `CONTRIBUTING.md`, `docs/code-signing.md`,
  `docs/adapters.md` and `docs/quickstart.md`.

Known gaps in the historical record:

- `STAGE-1` and `BATCH-1` through `BATCH-4` reports were not preserved in the
  public tree; `BATCH-36-REPORT.md` is explicitly incomplete.
- Some v0.2 program documents are only on the historical design branch;
  `docs/design/mcp-clients.md` is named by that program but is not present.
- The historical granularity of S1-S9 slice reports is uneven. The implemented
  behavior and its current evidence are on `main`; the missing reports are
  archival work, not an implementation gap.

## Implementation progress

- v0.1 transport: complete against its design (T1-T12, STAGE-2 through
  STAGE-7, including the operator packet capture for T5).
- v0.2 gate: approved and merged. This includes the local API, MCP surface,
  L3 paths, responder test slices, acceptance tests and the slice-2 access
  workflow.
- Stage 4.1 protected delegation: implementation slices 1-12 are merged.
  The protected envelope, offline policy tooling, provisioning manifest,
  recovery engine, caller approval ledger, lifecycle controls, readiness and
  status commands, issuance, admission fence, send/evidence reconciliation,
  issuer rotation and deployment runbook are in `main`.
- Post-gate fixes: macOS and Windows OS clock readers (#198, #199),
  the OpenClaw last-mile adapter (#183), L1/L2 destination path enforcement
  (#200) and pure roster renewal acceptance for installed protected policies
  (#201) are merged.
- Stage 4.2 public gateway: merged with the configuration boundary, transport,
  auth and replay controls, authorization and identity, bounded submission and
  audit, listener wiring, qualification tests and operator documentation. It is
  off by default and is not part of the default direct deployment.
- Stage 5 scale and cloud deployment: cloud-node delivery over the private
  overlay, L1/L2 local-or-overlay path rule, and the three Stage 5 decisions
  (sender-side path enforcement, overlay advertisement for the cloud node, and
  the free tailnet plan) are implemented and closed.
- Fleet: 13 active nodes run the same commit-bearing binary and the same
  roster sequence. Binary provenance is uniform; earlier provenance gaps are
  closed.

## Gate position

The v0.2 gate is approved and its evidence package is retained under
`docs/design/evidence/`. The earlier 3B freeze has been superseded by the
post-gate Stage 4/Stage 5 rollout decisions. Optional capabilities are still
default-off; enabling protected delegation or the public gateway remains an
explicit operator action with the checks in their deployment runbooks.

Remaining release work is not protocol implementation:

1. Publish and verify the v0.3.1 release assets after its tag is cut. The
   Gitee mirror carries source and tags; release assets may lag or be absent,
   matching the README's source-mirror statement.
2. Work through the outstanding `docs/release-gate.md` checkboxes without
   overstating them; for example the upgrade/backup/restoration/removal
   checkbox and Section 12 all-gates checkbox are still unchecked while the
   final signed-artifact pass is pending.
3. Finish Windows code-signing onboarding (SignPath), then record the final
   signed-artifact pass in `docs/release-gate.md`.
4. Keep `docs/spec-drift.md` current when wire or operator behavior changes;
   the protected-delegation and L1/L2 rules currently live in their design
   and operations documents rather than being folded into the SPEC.
5. Treat historical report backfill as documentation debt, not as work
   blocking the next protocol slice.

## Deployment

As of 2027-01-02, all 13 active nodes (Linux, macOS and Windows) run
commit 2ed0c193, the source of the v0.3.1 release, with a commit-bearing
`a2a version`. The v0.3.1 tag is cut from the docs-merged `main` commit after
this status update lands. The roster is at sequence 29. Protected delegation is enabled on the issuer,
receiver and sender roles described in
`docs/protected-delegation-deployment.md`; the cloud node is reachable over
the private overlay from nodes that participate in it. The public gateway
remains a default-off capability and is not enabled for general production
traffic.

## Next actions

1. After the v0.3.1 tag, verify its GitHub release assets and checksums,
   confirm the Gitee mirror carries the same tag and source, and run a clean
   install from the release artifacts.
2. Work through the outstanding `docs/release-gate.md` checkboxes without
   overstating them; a green CI run or a tests-only pass is not a substitute
   for the checklist record.
3. Complete SignPath onboarding before describing Windows release binaries as
   signed, then record the final signed-artifact pass.
4. Keep `docs/spec-drift.md` current with operator or wire behavior changes.
5. Treat historical report backfill as documentation debt, not as work blocking
   the next protocol slice.
