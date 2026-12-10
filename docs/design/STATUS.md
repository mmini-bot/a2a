# A2A status and design coverage

Date: 2026-12-10. This is a status note, not a design revision and not a
release statement.

## Where the design lives

- `design/a2a-program-v0.1` is the canonical v0.2 design branch. It carries the
  program design (revision 20), the D2 addendum and decision papers, the review
  and disposition records, and the v0.1 design corpus.
- `main` carries the public v0.1 design snapshot, the last-mile note for the
  Hermes and DSH adapters, and the public repository documentation.
- `impl/a2a-v0.2-s8b` carries the v0.2 implementation, the D2 implementation,
  and the S8b evidence. It is not merged into `main` and is not deployed.

The three trees are not one tree. In particular, the v0.2 program documents are
not on `main`, the last-mile note is not on the design branch, and the S8b
evidence exists only on the implementation branch.

## Design coverage

Present:

- `DESIGN.md`, `DESIGN-v2.md`, `CONVERGENCE.md` and the normative `SPEC.md`.
- The staged v0.1 delivery reports, `STAGE-2` through `STAGE-7`.
- `BATCH-5-REPORT.md` through `BATCH-36-REPORT.md`, with the batch rulings.
- The v0.2 program design, revision 20, including ARCH-340, ARCH-341 and
  ARCH-342, the D2 addendum, the D2 decision and Captain decisions, the review
  outputs and the dispositions.
- `principals.md`, `responder-daemon.md`, `responder-go-wiring.md`,
  `a2a-data-boundary.md` and `architecture.md`.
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
- A1-A10: 12 PASS, 0 FAIL. A4b was BLOCKED in the original live runner because
  the runner had no peer TLS key. The integration candidate adds a test-only
  ingress replay hook (`POST /local/v1/test/ingress`, enabled only by
  `A2A_TEST_INGRESS_REPLAY=1`), and the live A4b now PASSES: one inbound row,
  one turn, one answer, one outbox row (`evidence/A4B-LIVE.md`).
- Live smoke: one A1 on each of the two deployed responder nodes, with their
  real brains, roster, guard and transport, both PASS.
- The responder CI job is green on the branch. The v0.2 tree has not passed
  the full gate and has not been merged or deployed.

## Gate position

The gate is not closed. The open items are:

1. Q6: **revised on 2026-12-10** by the owner's written scope change in
   `docs/design/Q6-SCOPE-CHANGE.md`. DSH must pass a full round trip; Hermes is
   evidenced by the last-mile live-session injection; Claude Code is an accepted
   vendor pull-only boundary; Grok is downgraded to asynchronous coordination.
2. A4b: **closed** by the test-only ingress replay hook and the live PASS above.
3. The post-gate soak has not run. The design places it **after** the gate:
   candidate on the design host, then the captain host, 24 h each (48 h total).
4. The last-mile negative tests are not fully run at the adapter layer. Replay,
   busy queue and loop-guard paths are covered by A4b/A9 and the guard tests;
   the adapter kill-after-PRESENTED and prompt-injection cases still need a live
   adapter run. They are adapter hardening, not §3.5 gate items.
5. Captain's written approval is absent.

## Percentages

These are engineering estimates, not a claim that the gate is passed.

- Design corpus present: about 85 percent. The core design and D2 record are
  there; the missing stage, batch and slice reports are the rest.
- v0.2 code and bench: about 85-90 percent. All named slices are implemented
  and the A11 and A1-A10 evidence is strong.
- Acceptance gate: about 50-60 percent. Q6, A4b, soak, negative tests and
  approval remain.
- Production deployment of v0.2: 0 percent. The 3B freeze has not been lifted.
- Overall, treating code, gate and deployment separately: about 65-70 percent.

## Next actions

1. Run A1-A10 on the integration candidate; A4a is flaky in the current run
   and must be repeated on a fresh root. A6 passes after the daemon received the
   bench L3 purpose allow-list.
2. Run the last-mile adapter negative tests that need a live adapter.
3. Obtain Captain's written approval of the evidence package; the gate is not
   closed until then.
4. After the gate, run the separate 24-hour plus 24-hour soak and request the
   production/3B unfreeze approval.
5. Backfill the missing stage, batch and slice reports, move the evidence into
   the design tree, and update the design README and program status.
6. Keep the public tree English-only and free of cluster identifiers; the S5d
   `check_english.py` gate is the model, but it must be ported after the
   remaining live acknowledgement literals are accounted for.
