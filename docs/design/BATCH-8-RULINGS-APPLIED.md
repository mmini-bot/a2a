# Batch eight: the six rulings, applied

Date: 2026-11-29 (PST). This is an amendment to batch eight, not a ninth batch:
no work has started on the two CLI commands or on the round-three list. The
batch-eight report is left exactly as it stood when you were asked to verify it,
so that the thing you verify and the thing that changed are told apart by file.

Rulings 4 and 5 are marked "into the document" and are in `SPEC.md` and
`a2a/docs/operations.md`. Ruling 2 needed code as well as a sentence, so it is
in both. Rulings 1 and 3 needed nothing. Ruling 6 is recorded as a gap.

## 1. Quota numbers live in the roster `limits`

No change. There is no second signed configuration file and none was created.
The budget a node enforces is the roster's `limits` block, and `SPEC` 2 and 3
already point at it.

## 2. Quota refusals: logging only, plus a counter

Implemented as ruled. Three pieces:

- **Per-sender counter.** `localapi.PathInfo` gained `quota_refused` (refusals
  for that sender since this daemon started) and `quota_last_refused` (when the
  last one was). Both are served by `/local/v1/peers` and `/local/v1/reach`, so
  `a2a peers`, `a2a reach` and every `--json` form (including `a2a fleet --json`)
  carry them. The peers table gains a `REFUSED` column (`-` when none), placed
  next to `DURABILITY` so the line an operator already reads answers "is someone
  hammering us" without a second command.
- **At most one audit line per sender per minute.** `event: quota_refused` with
  `peer`, `refused_since_last`, `refused_total`, `interval_s` and `path`. The
  first refusal after a quiet minute is the line that reports it; the rest inside
  that minute only move the counter. A line is written outside the node lock,
  because it is a durable append and holding the mutex across a disk sync would
  stall every other handler.
- The daemon log still has one WARN per refusal (it rotates with the log); the
  audit trail - the thing an auditor reads and an attacker would like to fill -
  is the one that is rate-limited.

Interpretation, so you can correct it if you meant otherwise: `refused_since_last`
counts refusals since the previous line, and `refused_total` carries the running
total, so a line is useful on its own and the series reconstructs the whole
history without one line per request.

Tests: `TestQuotaRefusalsAreCountedAndAuditedAtMostOncePerMinute` (a burst of six
refusals yields one audit line, names the sender, and the peer row counts every
refusal), `TestPeersTableCountsQuotaRefusals` (the column, and `-` for zero).

## 3. `from_agent` defaults to the token's agent

No change. The field stays and keeps defaulting to the token's agent.

## 4. Operator may read another agent's queue - audited, not silent

Implemented. `/local/v1/inbox?agent=<owner>`:

- The owner's own token: unchanged, no audit line.
- Any other agent's token: still `403 AGENT_SCOPE`.
- The operator token (`run/api.token`, scoped to `operator`, readable by root as
  the host's human): **allowed**, and one `privileged_read` audit line is written
  before the answer is returned, naming `reader` (the operator), `owner` (the
  queue read), `messages` (how many were returned) and `all_states`.
- Reading is the only exception: acknowledge, complete and send as another agent
  stay refused with `AGENT_SCOPE`, so an inspection cannot change what it
  inspects. The existing test that the operator cannot acknowledge claude's task
  still passes unchanged.

Tests: `TestOperatorReadingAnotherAgentsQueueIsAuditedNotSilent` (operator reads
claude's queue: 200, exactly one `privileged_read` line naming both; claude
reading the operator's queue: 403; operator reading its own queue writes no
line).

Into the documents: `SPEC` 9, new bullet "The operator may read any local queue,
and the read is audited", including the reason in your words - a borrowed
credential makes the trail lie about who read what; and `operations.md` section
5, where an operator actually looks.

## 5. Key/roster mismatch: warning inside a 24-hour window, refusal after it

Implemented, with the deadline you gave:

- **What counts as the start of the rotation.** The moment the key the roster
  names was retired. That is the only recorded moment: `enckeys` writes
  `retired_at` with every retained key (`state/enc-keys/<hex>.json`), and the
  30-day retention always outlives a 24-hour window, so the start is always
  available to measure it against.
- **Inside the window:** the node starts, logs one warning, and exposes
  `rotation_pending` in the status output (`GET /local/v1/health`, i.e.
  `a2a health`) with `enc_key`, `since` (the retirement) and `deadline`
  (`since` + 24h).
- **Past the window:** the next start is refused (exit 78), and the refusal names
  the key, how long it has been retired, the 24-hour rule, and the key the node
  holds as current.
- A retained key whose retirement time cannot be read cannot be bounded and is a
  refusal, not a warning.
- The state is refreshed when a roster is installed: a roster naming the current
  key clears `rotation_pending`; one still naming the retired key keeps
  reporting it. The install itself never refuses - the refusal belongs to the
  next start, as ruled.

Interpretation, again for correction: "the status output" is `a2a health` (the
node-level status JSON). `a2a status` is the outbox view and was left alone; if
you meant that one, it is a two-line move.

Tests: `TestRotationPendingIsReportedInsideTheWindow` (30 minutes into a
rotation: no refused start, `rotation_pending` present with `since` and
`deadline`, and visible in the health JSON),
`TestRotationPastTheWindowRefusesTheStart` (25 hours: refused, names the window).

Into the documents: `SPEC` 9, new bullet "A key rotation in progress is a warning
with a deadline" (24 hours, stated as a number), `SPEC` 5 cross-references the
window from the retention rule, and `operations.md` section 5 says what an
operator sees and what to do.

## 6. CLI for key retention and delegation: next batch, recorded as a gap

Not built, as instructed. `operations.md` has a new section 11, "Not built yet",
that names both questions - "which keys are still retained, and until when" and
"show me the delegation chain for message X" - says where the underlying data is
(`state/enc-keys/*.json`, `state/delegation/{grants,records}/`) and that reading
it by hand is the only way today. `SPEC.md` describes neither command, so
neither document promises a capability that is not there.

## Verification

```
gofmt -l internal cmd test                      nothing
go vet ./...                                    VET-OK
go test ./internal/... -count=1                 all packages ok
    daemon 22.195s  roster 2.823s  audit 3.418s  store 0.520s  delegation 0.243s
go test -race ./internal/daemon ./internal/cli ./internal/quota ./internal/delegation
    daemon 31.865s  cli 1.017s  quota 1.013s  delegation 1.284s - ok
./cmd/a2a cross builds: linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
    windows/amd64 windows/arm64 - all ok
```

Acceptance, one full run with a real root `tcpdump` capture under it
(`batch8/rulings/acceptance-with-capture.txt`):

```
30 of 30 pass. T5 PASS: 4 A2A 4-tuples, each between one daemon's listener and
the other daemon's recorded client port on 127.0.0.1; every daemon-recorded
connection found in the capture; no daemon endpoint reached a third address or
DNS; observer never an endpoint; 1089 unrelated flow(s) listed, mode scoped.
T9 PUSH PASS: 1.170x frame bytes / 1.174x connection bytes; T9 PULL PASS.
Negative control (A2A_FAULT_THIRD_PARTY=1): T5 FAIL, naming the observer 4-tuple
(batch8/rulings/t5-negative-control.txt), so the capture still discriminates.
```

That whole-suite capture is 1.5 GB of mostly unrelated loopback traffic, so it was
not kept. The capture that is kept is from a clean T5-only run
(`batch8/rulings/t5-clean.txt`, 5 tuples, PASS; capture
`batch8/rulings/t5-rulings.pcap`, 1.4 MiB), which is the same evidence at a sane
size: every daemon-recorded connection found, no endpoint reached a third
address, observer never an endpoint.

The T9 knife-edge did not bite in this run; the same subtest is unchanged.

## Files touched

```
a2a/internal/localapi/localapi.go        PathInfo.quota_refused / quota_last_refused; RotationPending
a2a/internal/enckeys/enckeys.go          History.RetiredAt (the rotation's start)
a2a/internal/daemon/net.go               noteQuotaRefusal; QuotaRefusalAuditInterval (1 min)
a2a/internal/daemon/selfcheck.go         RotationWindow (24h); encryptionRotation; rotation_pending;
                                         refusal past the window; no-retirement-time refusal
a2a/internal/daemon/daemon.go            peer quota counters; Node.rotation; refresh on roster install
a2a/internal/daemon/local.go             operator privileged read + audit; quota fields in the peer view;
                                         rotation_pending in health
a2a/internal/cli/commands.go             REFUSED column in the peers table
a2a/internal/daemon/batch8_rulings_test.go  new: 4 tests (quota counter/audit, privileged read,
                                            rotation inside the window, rotation past it)
a2a/internal/cli/peers_test.go           new test: REFUSED column
a2a/docs/operations.md                   sections 3 (run/ table), 5 (tokens, privileged read,
                                         rotation_pending), 6 (REFUSED column), 9 (upgrade notes),
                                         11 (new: not built yet)
SPEC.md                                  3 (refusals counted, one audit line per minute),
                                         5 (cross-reference to the 24-hour window),
                                         9 (operator privileged read; rotation with a 24-hour deadline)
```

What is not started, and stays not started until you say go: `a2a keys`
(retention, until when), `a2a delegation` (chain for a message), and whatever the
round-three audit still lists as open.
