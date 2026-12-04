# Batch 12: an explicit, auditable re-baseline

One item, as asked. The upgrade path the wire note promised ("sign one fresh roster") did
not work, because a fresh roster's `prev` is an identity the older version on disk does not
have, so the join breaks wherever you cut it. This batch adds the supported path: a single
`a2a roster rebaseline` that records the jump and is refused everywhere it would be a
shortcut. Nothing below is invention: every claim here is backed by the logs in `batch12/`.

## What was broken, restated precisely

`Hash()` is the canonical document without its signatures, and `prev` is a `Hash()`. An
older build computed a different canonical form, so every roster it signed has an identity
this build does not reproduce. On the two real hosts, seq 8's `prev` names the old-form
identity of seq 7, while `Hash(seq7)` now returns a different string. The history walk goes
8 -> 7 and stops: "roster seq 7 is not the parent that seq 8 names". Signing a fresh seq 9
does not help: 9 -> 8 links fine, but 8 -> 7 is still the broken join. The break is below the
new current, not at its top.

## The item: `a2a roster rebaseline`

- **A signed baseline roster.** It signs a normal roster - the next seq, the same membership
  as current, two keys under the usual rules (routine pair keeps the epoch; a set with the
  offline recovery key raises it by one) - and installs it as current. It does not carry
  `supersedes` (this is not a fork resolution) and it does not touch the roster format.
- **A baseline record, `roster/baseline.json`.** It names: `seq` and `hash` of the baseline
  roster; `failed_seq` (the sequence at which verification first failed); `expected_parent`
  (the parent hash the version above named); `stored_hash` (the identity the store computed
  for the stored version); the mandatory `--why`; the signer key ids; and the time. The
  record is bound to a really-installed signed version: a fresh store only honours an entry
  whose `hash` still matches the history file at `seq`.
- **The chain is trusted from the baseline forward.** The walk stops at the baseline roster
  and does not walk below it; the versions below stay on disk, unmodified, and are reported
  as explained ("lies below the break"), not as damage. `a2a doctor` passes and its
  `roster_chain` line names the baseline, the failed seq, both hashes and the reason.
- **Refusals, each for a reason:**
  - The chain verifies -> refused, "the roster chain verifies; a re-baseline is a
    confession, not a convenience". Nothing changes.
  - One signature -> refused by the signature rule, in its own words ("a v2 roster needs at
    least two signatures..."), before any baseline decision. There is no flag to skip it.
  - A fork is recorded and unresolved -> refused as `ErrFork`; resolve the fork first.
  - A daemon is running in the data directory -> refused: the command changes current on
    disk, and a running daemon would keep its own copy until a restart.
- **It is audited.** `roster/baseline.json` is the authoritative account (signers, time,
  reason, both hashes). It is also mirrored as one `roster_rebaseline` line in
  `log/audit.log` (best effort; the JSON record is what doctor reads).
- **Order:** the baseline roster is installed first, then the record is written, so a record
  never explains a version that is not on the chain. If the record write fails after the
  install, doctor keeps failing loudly and running rebaseline again records it.

## What doctor now prints

Any join mismatch now names both identities, so an operator can tell a changed canonical form
from a genuinely different roster without reaching for a diff:

```
roster seq 7 is not the parent that seq 8 names: the parent it names is sha256:7577a464...,
and the identity of the stored version is sha256:4fe67f08...; (a roster signed by an older
build has a different identity, so a mismatch here is either an in-place upgrade whose signed
form changed - re-baseline - or a different roster), it and older versions are not used
```

## Tests (all in `batch12/`)

- `item1-red.txt` / `item1-green.txt`: the doctor-must-print-both-hashes test. Red = the old
  message ("...is not the parent that seq 8 names; it and older versions are not used"), test
  fails on the missing hashes; green = the new message, test passes.
- `item2-red.txt` / `item2-green.txt`: the whole rebaseline CLI flow. Red = "unknown roster
  subcommand \"rebaseline\""; green = doctor fails before (names both hashes), rebaseline runs,
  doctor exits 0 after and reports the baseline and the reason.
- `internal/roster` rebaseline tests (`item1-green.txt` includes them):
  1. broken chain re-baselined -> no unexplained problem; record holds both hashes and the
     reason; audit line present; a normal two-signature roster installs on top and the chain
     verifies seq 10 -> baseline seq 9; a reopened store keeps the baseline and still trusts
     the chain from there.
  2. intact chain -> refused, "verifies".
  3. one signature -> refused as "at least two signatures", not as a state problem.
  4. standing fork -> refused as `ErrFork`.

## Evidence

- `go test ./internal/... -count=1`: green, 198 top-level tests, 0 failures, 0 skips.
- `gofmt -l internal cmd test`: empty. `go vet ./...`: clean.
- Cross builds linux/arm64, darwin/amd64+arm64, windows/amd64+arm64: all succeed.
- Acceptance (`batch12/acceptance-full.txt`): 26 top-level tests + 4 subtests, all pass,
  110s, captured with root tcpdump.
- T5 positive (`batch12/t5-positive.txt`) PASS; negative control
  (`batch12/t5-negative.txt`) FAILs and names the observer 4-tuple, as it must. Full-run
  capture deleted; `batch12/t5.pcap` is the 1.2 MB T5-only capture.
- Built-binary smoke: `a2a roster rebaseline` on an intact chain exits 7 with the "verifies"
  refusal; `a2a help` lists the subcommand.

## What I did not change

- The roster format. No new signed field. `Supersedes`, `Sigs`, `Sig`, the epoch rule and
  `Hash()` are untouched.
- No flag lets rebaseline skip the two-signature rule.

## Files touched

- `a2a/internal/roster/roster.go`: `Baseline` record + `loadBaseline` + `ActiveBaseline`;
  `walk` stops at the baseline and reports `Expected`/`Stored` on a mismatch; `Rebaseline`,
  `appendBaseline`, `auditRebaseline`; `HistoryProblem` gained `Expected`/`Stored`.
- `a2a/internal/cli/commands.go`, `cli.go`: the `roster rebaseline` subcommand and its flags.
- `a2a/docs/operations.md`: replaced the "sign one fresh roster" sentence; added section 4a
  (the procedure and the refusals); the upgrade order-of-work now names rebaseline.
- `a2a/internal/roster/rebaseline_test.go`, `a2a/internal/cli/rebaseline_test.go`.

## The exact command sequence for your two hosts

Stop the daemon, then (daemon still stopped) run rebaseline once per node with the two keys:

```
# 1. stop the daemon (your supervisor; e.g. systemctl stop a2a, or Ctrl-C)
# 2. with the daemon stopped, on each node whose history predates the upgrade:
a2a roster rebaseline --data-dir /var/lib/a2a \
    --key /secure/coordinator.key \
    --mate-key /secure/mate.key \
    --why "signed form changed in the upgrade; the older roster history no longer links"
# 3. start the daemon again
# 4. the gate:
a2a doctor
```

`a2a doctor` must now pass, with `roster_chain` saying "history is re-baselined at seq N ...
the old chain below it stopped verifying at seq M ... (reason: ...)". If a node is already at
seq 8, the baseline roster is seq 9. If the daemon is still running, rebaseline refuses and
says so - stop it first. Do not delete anything under `roster/`; if you ever see a node that
still fails after this, send me the `roster_chain` line and we look, we do not cut history.
