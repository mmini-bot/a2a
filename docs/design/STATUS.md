# A2A status and design coverage

Date: 2026-12-13; status updated 2026-12-17.

> **Status update 2026-12-18:** the v0.2 gate was approved on 2026-12-10 and the slice-2
> access workflow is deployed across the fleet. Slice-2 data delivery (export ticket +
> vault pickup, ARCH-392) is implemented and covered by unit tests; a pre-1.0 release
> readiness pass is in progress (version provenance, acceptance tests, install dry run
> and fleet convergence). Q6 real-client evidence is complete (Hermes Agent, DSH, Grok
> CLI, Claude Code). The older narrative below is retained as history; remaining
> post-gate work is tracked in ARCH-384 and ARCH-397 (Windows/gtr9pro signing and
> onboarding, advisor integration, DSH memory-card contract, and release gates).

**Gate:** the v0.2 gate is **approved** on 2026-12-10. See
`docs/design/GATE-APPROVAL.md`. The approval covers the gate only; 3B remains
frozen until the post-gate design-host and captain-host soaks finish and a
separate unfreeze decision is made.

**Integration:** on 2026-12-13 `integration/v0.2-gate` was fast-forwarded into
`main` (70 commits, no conflicts), so `main` now carries the gate
implementation and its evidence. The 3B freeze and the rollout decision are
unchanged by that merge.

## Where the design lives

- `design/a2a-program-v0.1` is the canonical v0.2 design branch. It carries the
  program design (revision 20), the D2 addendum and decision papers, the review
  and disposition records, and the v0.1 design corpus.
- `main` carries the public v0.1 design snapshot, the last-mile note for the
  Hermes and DSH adapters, the v0.2 gate implementation with its evidence
  (merged from `integration/v0.2-gate` on 2026-12-13), and the public
  repository documentation.
- `impl/a2a-v0.2-s8b` carries the original v0.2 implementation, the D2
  implementation, and the S8b evidence. Its content reached `main` through
  `integration/v0.2-gate`.

The trees are still not identical. The v0.2 program documents remain on the
design branch, and the design branch does not carry the last-mile note.

## Design coverage

Present:

- `DESIGN.md`, `DESIGN-v2.md`, `CONVERGENCE.md` and the normative `SPEC.md`.
- The staged v0.1 delivery reports, `STAGE-2` through `STAGE-7`.
- `BATCH-5-REPORT.md` through `BATCH-36-REPORT.md`, with the batch rulings.
- The v0.2 program design, revision 20, including ARCH-340, ARCH-341 and
  ARCH-342, the D2 addendum, the D2 decision and Captain decisions, the review
  outputs and the dispositions.
- `principals.md`, `responder-daemon.md`, `responder-go-wiring.md`,
  `a2a-data-boundary.md`, `advisors-via-warden.md`, `slice2-data-delivery.md` and
  `architecture.md`.
- The S8b evidence: A11 cases 1-22, 155 fixtures; A11 case 23 Go invariants;
  the A1-A10 run; the live smoke on two responder nodes; the self-test and
  mutation records.

Not present, or incomplete:

- `STAGE-1` is missing even though `STAGE-2` refers to stage 1, and
  `BATCH-1` through `BATCH-4` are missing; the batch record starts at 5.
- `BATCH-36-REPORT.md` is explicitly incomplete and stopped on blockers.
- There are no S1, S2, S3 or S4 reports in the design tree; the v0.2 evidence
  is concentrated in S5, S5b-S5d, S6, S8b and the evidence directory.
- `docs/design/mcp-clients.md` is named by the program design but does not
  exist.
- `docs/design/evidence/` is on the implementation branch only.
- The design README still calls the corpus complete, and the program status
  note still says S1 is the only implemented slice. Both are stale.
- `docs/spec-drift.md` is pinned to old code revisions and does not describe
  the S1-S9 changes.

## Implementation progress

The v0.1 transport line is complete against its design: T1-T12 and the staged
reports through STAGE-7, with the operator packet capture for T5 recorded.

The v0.2 implementation exists on `impl/a2a-v0.2-s8b`:

- S1 through S9a are implemented, including the seven-tool MCP surface, the
  L3 send and receive paths, the responder test slices, and D2.
- S9b: A11 cases 1-22 pass as 155 separate fixtures, 0 FAIL, 0 BLOCKED. The
  S8b record predates ARCH-346 option A; on the integration candidate the nine
  plain-text agent-mail expectations were rebased to `ACKED` and the full 155
  pass again (`evidence/A11-INTEGRATION.md`).
- A11 case 23: the five Go invariants pass.
- A1-A10: the integration full run produced 9 PASS; A4a failed once with a
  memory-turn count of 0 while its answer was present, then passed on a fresh
  root. A6 initially blocked until the bench passed the L3 purpose allow-list
  to the daemon; it then passed. See `evidence/A1-A10-INTEGRATION.md`.
- Live smoke: one A1 on each of the two deployed responder nodes, with their
  real brains, roster, guard and transport, both PASS.
- The responder CI job is green on `integration/v0.2-gate`. That branch was
  fast-forwarded into `main` on 2026-12-13 and is the alignment baseline for
  the cluster binary rollout (see Deployment).

## Gate position

The gate is **closed**: the owner approved the evidence package on 2026-12-10
(`GATE-APPROVAL.md`). The open items are now post-gate:

1. Design-host soak, 24 h, on the candidate: **running** on mmini2 (20 sends
   over 24 hours; health every five minutes; the silent watchdog reads the
   records). A separate agent-level soak is also running: `mmega/keeper` asks
   `mmini2/mate` and the reply is matched by `in_reply_to`
   (`evidence/INTER-AGENT-SOAK.md`).
2. Captain-host soak, 24 h, after the design host.
3. Separate 3B unfreeze and rollout decision after both soaks.
4. The last-mile adapter negative tests that need a live adapter: the
   kill-after-PRESENTED recovery and the prompt-injection tool-execution check.
   These are adapter hardening, not gate items.

## Percentages

These are engineering estimates, not a claim that the gate is passed.

- Design corpus present: about 85 percent. The core design and D2 record are
  there; the missing stage, batch and slice reports are the rest.
- v0.2 code and bench: about 85-90 percent. All named slices are implemented
  and the A11 and A1-A10 evidence is strong.
- Acceptance gate: about 50-60 percent. Q6, A4b, soak, negative tests and
  approval remain.
- Production deployment of the gate implementation: partial. It runs on the
  nodes listed under Deployment; 3B is still frozen and unshipped.
- Overall, treating code, gate and deployment separately: about 65-70 percent.

## Deployment

The gate implementation runs on these nodes as of 2026-12-13: mmini (captain),
mmini2 (mate), mmega (keeper), mintcontrol (bosun), plus daemons without a
resident responder on mintcontrolbkp, grok, cage, legion, nuc5, xgody and nuc10.

Binary provenance is uneven: only mmini, mmini2, mmega and mintcontrol report a
commit; the other nodes report none. The alignment rollout rebuilds every node
from the `main` head and is tracked in the cluster ticket ARCH-376.

## Next actions

1. Finish the design-host 24-hour soak; the captain preflight is recorded in
   `evidence/CAPTAIN-PREFLIGHT.md` and no captain production change is made
   until the design host passes.
2. Back up the captain, deploy the same candidate, and start its 24-hour soak.
3. After both soaks, request the separate 3B unfreeze/rollout decision.
4. Close the two adapter-level negative-test gaps before calling the adapters
   production-grade.
5. Backfill the missing stage, batch and slice reports, move the evidence into
   the design tree, and update the design README and program status.
