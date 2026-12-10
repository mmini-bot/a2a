# Batch eighteen report

Three behaviour items and one document, from three Macs that each hit the same wall in a
different place. The root cause of all of it: the daemon owns the data directory, and the
operator's CLI was reading it as if it did not.

Every check below was run, not reasoned about. Raw output is in `batch18/`; the red runs are
against the batch-seventeen binary (`/tmp/a2a-b17`), so each is a real reproduction of the
reported failure, not a compile error dressed up as one.

## Surface changes (say exactly)

Signed-document (wire) changes: **none.** No roster field was added, removed or renamed, so no
`prev` identity changes and no re-baseline is implied.

New and changed:

- **Four local API endpoints**, answered by the running daemon and by the **operator bearer
  only** (`run/api.token`); another agent's bearer is refused with `AGENT_SCOPE`:
  `GET /local/v1/keys`, `GET /local/v1/delegation/<msg>`, `GET /local/v1/roster`,
  `GET /local/v1/doctor?version=<v>`.
- **New package** `internal/opview`: the read-only views (`keys retained`, `delegation show`,
  `roster show`) built once, so the daemon and the direct-read fallback cannot disagree.
- **Read-only commands ask the daemon first**: `peers`, `reach`, `fleet`, `health`, `inbox`,
  `status`, `keys retained`, `delegation show`, `roster show`, `doctor`. With no usable daemon
  they read the files and print one `note:` line saying so; if the files are unreadable too
  they fail with one sentence and exit 6.
- **`run/` is handed to the operator when the daemon runs as root.** A root daemon whose data
  directory belongs to another account gives that account `run/`, `run/api.addr`,
  `run/api.token` and `run/daemon.lock` at start-up (one log line). Everything else stays
  root's. Without this, item 1 could not work at all: the operator could not even read the
  bearer token it needs to ask the daemon. It is not a chown of the data directory; it is the
  operator's door.
- **`a2a service status` looks in both domains** (user unit and system unit), names the path
  and kind it found, marks a `--system` install as such, and reports a node with **both**
  installed as unhealthy naming both files.
- **`a2a service uninstall` removes the unit it finds**, not the one its flags would install,
  and **refuses when both exist**, naming both; an explicit `--system` (or its absence) then
  names the one to remove.
- **macOS `--system` runs as root again.** Batch seventeen made the LaunchDaemon name the
  invoking account; on a real node that is the configuration that could not dial (`THEY_DIAL`).
  The plist now names `UserName` root and `GroupName` wheel explicitly, with the reason in the
  code. `Plan.User` and `invokingUser()` are gone.
- **Docs**: `docs/operations.md` 5.1/5.2 rewritten, new **5.4 "Who runs the daemon, who owns
  the files"**, section 6 note; `SPEC.md` section 9 gains the both-domains/uninstall rule and
  the ownership MUST.
- **Test-only drive-by**: `internal/daemon/fork_wire_test.go` logged through a bare
  `bytes.Buffer` that the test reads while the daemon writes; the `-race` gate failed on it
  every run. A `syncBuffer` records the same lines under a mutex. No product code changed and
  no assertion was weakened.

## 1. The daemon owns the files; the operator asks the daemon

`internal/opview` builds the three views from the store; the daemon serves them; the CLI
decodes them over loopback. A refusal (no such message, no delegation link, a broken chain) is
a *daemon answer* and is printed as such: the CLI never re-reads the files to get a second
opinion, because a second opinion is how the two views of one node start disagreeing.

`a2a doctor` is answered by `doctor.Run` inside the daemon (`GET /local/v1/doctor`), for the
same reason plus one: doctor dials the peers, and the daemon is the process whose network path
the answer is about. The asking binary's version travels in the query string, so a CLI newer
than the running daemon is still caught by name.

### Red before

With the batch-seventeen binary and a daemon answering `/local/v1/keys`, `a2a keys retained`
did not ask it; it read the files and failed:

```
--- a2a keys retained (batch seventeen build):
a2a keys: open /tmp/red18-fake/keys/node.id: no such file or directory
exit=1
```

The new tests fail the same way on that code (`batch18/item1-red.txt`).

### Green after

`batch18/item1-green.txt` (28 packages ok), `batch18/race.txt` (-race clean). The tests that
hold the rule:

- `internal/cli/daemon_api_test.go` — keys, delegation, roster and doctor against a **fake
  daemon endpoint** in an otherwise empty data directory. A command that answered by reading
  files cannot pass: there are no files. `TestDelegationShowKeepsTheDaemonsRefusal` puts a
  *complete, valid* chain on disk and a daemon that refuses it, and requires the exit to be
  non-zero with the daemon's sentence and no printed chain — the silent-fallback case.
- `TestReadOnlyCommandsSayWhenTheyReadTheFiles`, `...FallBackWhenTheDaemonIsOlder` — the
  fallback exists and names its reason (`no usable daemon (...)`, or the older-daemon
  sentence).
- `internal/daemon/operatorview_test.go` — an agent bearer gets 403 `AGENT_SCOPE` on all four
  endpoints; the operator bearer is not refused.

### On the real thing

`batch18/smoke.txt`: a node initialised by `mark`, the daemon started **as root**, then the
operator's own account:

```
# as mark: keys retained (answered by the daemon, no note)      -> exit 0
# as mark: roster show                                          -> the document
# as mark: doctor                                               -> exit 0,
  PASS store_index ..., PASS binary_version ...
# run/ after start: owned by 1000 (mark), not root
```

and with the daemon stopped, the same command says why it fell back and doctor fails in one
sentence instead of a permission-denied stack:

```
a2a doctor: no usable daemon (.../run/api.addr: no such file or directory); this account
cannot read /home/operator/work/sm18-alpha directly either (open .../state/start.json: permission
denied): start the service (a2a service status) or run this command as the account that owns
the data directory
exit=6
```

## 2. The fallback that says so

This is item 1, not a feature: `daemonFirst` + `directReadNote` + `unreadable` in
`internal/cli/daemonfirst.go` (70 lines). Every read-only command is the same four lines:
ask, print the answer; if there was no answer, read and say so; if neither works, one
sentence and exit 6. `a2a doctor` adds one thing on its own — a wall is not a report, so when
the files are there and unreadable it returns the sentence instead of eleven checks, two of
which would say "permission denied" and nine of which would be misleading.

## 3. `service status` and `uninstall` find the unit wherever it is

`Plan.unitCandidates()` is the user path and the system path, and status now observes *both*
(the same list uninstall walks). The verdict is still computed in one place (`decide`), from
`Facts.Units`; the older single-unit `Facts` fields still work and are synthesised into one
candidate, so the existing table's meaning did not change.

### Red before

The reported bug, reproduced with the batch-seventeen binary — a unit installed with
`--system`, then a plain `a2a service status`:

```
unit: not installed (/tmp/red18-root/.../.config/systemd/user/a2a.service expected)
```

### Green after

`internal/service/units_test.go`, table-driven over the four states — **user only, system
only, both, neither** — for both OS values on whatever host runs the tests:

- the verdict for each state (installed/kind/path, conflict, problem sentence);
- **one fact flipped per row**, where the same assertions must disagree, or the row fails as
  "cannot tell the states apart";
- `TestStatusFindsTheSystemUnitWithoutTheFlag` — a real staged unit file plus a fake
  supervisor, no `--system` on the command line, and the status names the LaunchDaemon /
  systemd system unit and asks the *system* domain for its PID;
- `TestStatusWithBothUnitsIsNotHealthy` — two units, a reachable peer, still not healthy;
- `TestUninstallRemovesTheUnitThatIsInstalled` (system unit, user flags) and
  `TestUninstallRefusesWhenBothUnitsAreInstalled` (refusal names both and removes neither,
  then `--system` removes exactly the system one).

CLI-level words are pinned in `internal/cli/service_units_test.go`:
`unit: installed <path> (LaunchDaemon, --system)`, the both-units warning, and the refusal.
The old expectation `unit: not installed (<path> expected)` became
`unit: not installed (checked <user path> (<kind>) and <system path> (<kind>))`.

## 4. The ownership rule, written down

`docs/operations.md` **5.4** states it in one sentence — *the daemon owns the files, the
operator asks the daemon* — and then the four parts the operator asked for: which user runs the
daemon (root, both platforms), who owns the data directory (the daemon), what the operator's
CLI may do (ask; table of endpoint per command; operator bearer only), and **why root on
macOS**, with both symptoms of the Local Network wall:

- `dial tcp <peer>: connect: no route to host` — nothing dials;
- the sibling, `THEY_DIAL` — the peers reach us and we never reach them, which is what a
  user-identity daemon looks like.

5.2 now ends with the instruction the next person needs: **do not "fix" this by running the
daemon as the user** — the CLI asks the daemon, and root stays. The last paragraph of 5.4 is
the one-liner for someone about to `chown` the store by hand. SPEC 9 carries the same rule as
a MUST, including the `run/` exception and the exit-6 fallback.

## What was run

| Gate | Result |
|---|---|
| `gofmt -l internal cmd test` | nothing |
| `go vet ./...` | clean |
| `go test ./internal/... -count=1` | 28 packages ok (`batch18/item1-green.txt`) |
| `go test -race ./internal/daemon ./internal/cli ./internal/service ./internal/roster ./internal/store` | ok (`batch18/race.txt`) |
| Cross builds: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64, windows/arm64 | all ok |
| Acceptance suite under tcpdump | **27 top-level tests, 0 failures**, 129.8 s (`batch18/acceptance.txt`) |
| T5 alone, with capture | PASS (`batch18/t5.txt`, `t5.pcap` 1.2 MB) |
| T5 negative control (`A2A_FAULT_THIRD_PARTY=1`) | **FAILs as required**, naming the observer 4-tuple (`t5-negative.txt`, `t5-negative.pcap` 1.2 MB) |
| Real smoke: root daemon + operator account | `batch18/smoke.txt` |

The full-suite capture (~730 MB) was deleted; only the T5 pair is kept.

## Evidence

```
batch18/item1-red.txt      item 1 before: the old binary ignores a live daemon; the new tests on old code
batch18/item1-green.txt    every internal package after
batch18/item3-red.txt      item 3 before: "not installed" for a --system install (old binary) + the build red
batch18/race.txt           -race, five packages
batch18/acceptance.txt     full suite, 27 tests
batch18/t5.txt             T5 with capture
batch18/t5.pcap            1.2 MB
batch18/t5-negative.txt    the control that must fail
batch18/t5-negative.pcap   1.2 MB
batch18/smoke.txt          root daemon, operator account, fallback sentence
```

## Notes for the next person

- **The data directory's path must be traversable by the operator.** The `run/` handoff gives
  the account the door, but if the directory sits under a `0700` parent owned by another user,
  nothing can be opened. Seen in the first smoke run and fixed by using a normal home path.
- `run/agents/<agent>.token` stays root-only (`run/agents` is 0700): the handoff covers the
  operator's door, not the agents' credentials.
- `a2a doctor` over the API can take up to ~3 s per advertised endpoint (the daemon dials once
  per endpoint); the CLI's timeout for it is 3 minutes, not the usual 30 s.
- The four new endpoints answer the operator bearer only. A monitor that wants `doctor` must
  hold `run/api.token` deliberately; an agent token is refused by name.
- With the daemon stopped, the direct read is whatever the operator's account can open. On a
  node whose daemon ran as root, that can be most files but not the ones the daemon rewrote —
  which is why the answer is "start the service", not "chown the store".
