BATCH TWENTY-FOUR: what the machine told us on its first real day
===================================================================

Date: 2026-12-01 (PST). Tree: <repo> (no git).
Raw evidence: batch24/.


1. The two findings, in one paragraph each
------------------------------------------

A. `a2a doctor` with no --data-dir described the OS default path and nothing
else. On a node installed anywhere else that path is an empty directory, and
the report said it in the voice of a broken node: "no successful start is
recorded", "no ceremony self-test is recorded". Nothing was wrong with the
node. A command invoked without --data-dir now resolves the instance that is
there - the running daemon's own record first, then the registration install
writes beside the unit, then the unit's arguments, then the OS default - says
which one it used in one line, and says `no installed instance found` (one
line, exit 6) when there is no node at all instead of printing a page of
failures about an empty directory.

B. Three messages had sat unacknowledged since 03:38 and nothing said so.
`store_index` compares the index with the rows and `peers` is about transport,
so "delivered but unhandled" and "never delivered" were identical in
monitoring. Expiry already existed; what was missing was visibility. A
`doctor` check (`inbox_backlog`) warns - never fails - about messages older
than a threshold that defaults to half the message lifetime and is configured
per node; `a2a inbox --stale` lists exactly those rows oldest first; `a2a
peers` ends with one summary line. No wire field, no new state.

C. The boundary is in the repository now: `docs/architecture.md`, section
"What A2A is not".


2. Item A - a command with no arguments describes the right instance
--------------------------------------------------------------------

New file internal/service/instance.go. The resolution order is exactly:

	  1. the live daemon's record: <dir>/run/data_dir, written at startup
	     beside run/api.addr, believed only while something answers on that
	     address (a 250 ms loopback connect). A crashed daemon leaves both
	     files behind and is not reported live;
	  2. the registration `service install` writes beside the unit, <unit>.json;
	  3. the unit's own arguments (parsed by the same parser `service status`
	     uses, so a quoted path or a doubled % is read the same way);
	  4. the OS default path.

"Candidates" for 1 are the registered directories plus the default path, so a
daemon started by hand in the default directory is found. A daemon started by
hand in a directory no unit names is not, because nothing on the disk points at
it; the operator knows the path and passes --data-dir (named under 6).

service install (internal/service/service.go) now writes the record:

	{"unit": "/etc/systemd/system/a2a.service",
	 "data_dir": "/var/lib/a2a",
	 "binary": "/usr/local/bin/a2a",
	 "installed_at": "2026-12-02T02:28:37Z",
	 "scope": "system"}

The unit still carries --data-dir in its own arguments; the record is the
second copy, written beside the unit so removing one removes what describes it.
Uninstall deletes it and reports a record that would not go. A unit installed
before this batch has no record and resolves from its arguments - that is why
step 3 exists.

The daemon (internal/daemon/daemon.go, writeRunFiles) writes run/data_dir with
run/api.addr at startup and removes both at a clean stop; run/data_dir is also
handed to the data directory's owner by handRunDirToOperator, or a root daemon
would leave the operator unable to read the one file that says which node it
is.

Order of the two mechanisms for finding it (internal/cli/commands.go,
resolveFor) is in `parse`: every command's flags pass through it, so `a2a
peers`, `inbox`, `send`, `doctor`, `health`, `keys`, `delegation`, `roster
show/install`, `audit`, `blob`, `fleet`, `reach`, `status`, `ack`, `complete`
and `selftest` all resolve the same way. The line goes to stderr, so --json
output stays clean:

	using the running instance at /srv/a2a
	using the installed instance at /srv/a2a
	no installed instance found

Four commands do not resolve, and each for a stated reason:

	init     creates the default instance; resolving would re-init a node
	daemon   runs the directory it was told to run
	service install / uninstall
	         write and remove the registration resolution reads
	doctor   resolves on its own, because "no instance" is one of its answers
	         (it prints the line on stdout and exits 6, so the answer is the
	         whole output and not a prefix of a report)

`service status` deliberately does resolve: it asks whether the installed node
is healthy, and with the default path it used to report "this status asked
about /var/lib/a2a and pid N is using /srv/a2a" - a mismatch its own default
made. With resolution it names the same directory the process runs in.

`roster keygen` is a fifth exception, found by the acceptance suite rather than
by reasoning: it touches no node and its stdout is a public key. The note goes
to stderr, but a caller that captures both streams (`key=$(a2a roster keygen
--out k 2>&1)`) got `no installed instance found\nd25519:...` as the key and
the ceremony self-test failed to parse it. A command whose stdout is a value
does not get resolved; the comment in noInstanceResolution names the trap.

--data-dir still wins and two instances on one host stay legitimate; a directory
that is not the installed one is used and the disagreement is one line:

	note: --data-dir /srv/other differs from the installed instance at /srv/a2a; using /srv/other

When nothing is installed, doctor prints exactly one line and exits 6; no
config, roster or durability check runs, because none of them has a node to be
about. Other commands keep their own precise refusal (`no usable daemon ...`),
preceded by the same one line.


3. Item B - delivered but never read
------------------------------------

New file internal/opview/backlog.go (the set), internal/doctor/backlog.go (the
check). One definition of "unacknowledged" is used by all three surfaces:
state ACCEPTED, AVAILABLE or BLOB_WAITING; not a receipt; not rejected. TAKEN,
done and EXPIRED are answers, not backlog.

The threshold (opview.Threshold):

	default 12h - half the protocol's own 24h message lifetime (the send
	--deadline default). Half, because a message sitting for its whole
	lifetime is legal and a check that fires on legal states is one people
	learn to ignore; 12h is also above an ordinary overnight queue.
	per node: config.json "inbox_backlog_warn" ("2h", "24h", "90m").
	clamped to [1m, 24h]; a value that will not parse falls back to the
	default and the check says so in its detail rather than guessing.

doctor adds one check, `inbox_backlog`, between store_index and disk:

	PASS  inbox_backlog  no unacknowledged message is older than 12h (4
	      unacknowledged, oldest 2h)
	WARN  inbox_backlog  3 unacknowledged message(s) older than 12h; oldest
	      01JBACKLOG from node-b readable since 2026-12-01T03:38:00.000Z
	      (20h old)

It is a warning and stays one: Report.Fail counts only FAIL, so a backlog
cannot fail a deployment gate. A test asserts rep.Fail == 0 with a warning
present.

`a2a inbox --stale` (GET /local/v1/inbox?stale=1) lists the same set oldest
first, with MSG_ID FROM KIND STATE READABLE AGE. The time is when the row
became readable (FirstSeen; a row older than that field falls back to
CreatedAt) and a row whose time cannot be read is left out rather than counted
as zero. --json carries the same rows with readable_at and age_s.

`a2a peers` ends with one line (GET /local/v1/backlog, operator bearer):

	backlog: 3 past 12h, oldest 20h (01JBACKLOG from node-b since 2026-12-01T03:38:00.000Z)
	backlog: none

A daemon that predates the endpoint prints `backlog: unknown (...)` and the
command still exits 0: a missing summary is not a failed table.

The local endpoint is new; the wire is not. No envelope field, no receiver
state, no ack semantics changed: `ack` and `deadline` were already the
protocol.


4. Item C - the boundary in the repository
------------------------------------------

docs/architecture.md gained "What A2A is not" (two paragraphs, before "What is
not built yet"): the ticket write path stays with the tickets CLI and its
database on the primary node, the portal and the CLI are the only writers; A2A
may carry a ticket event as an ordinary message and offers message idempotency
and nothing else; whoever writes the database owns the truth; there is no
migration deadline and no interim channel to retire. The same paragraph names
what it deliberately does not do: no scheduler, no task assignment, no business
semantics, no central broker, no relay through a third party.

The Service and Delivery sections of the same file, and sections 5.1 and 6 of
operations.md, gained the operator-facing sentences for A and B, so the manual
describes the build and not the build before last.


5. The test batch twenty-three was fixing, folded in
---------------------------------------------------

internal/service/helper_process_test.go: the fixture's program now writes
run/data_dir at startup - the same record a real daemon writes, with the same
reader (service.RecordedDataDir):

	#!/bin/sh
	mkdir -p "$3/run" 2>/dev/null
	printf '%s\n' "$3" > "$3/run/data_dir"
	while :; do sleep 1; done

requireHelperProcess returns the process's binary from the process table (it
lives nowhere else) and its data directory from the record, and keeps the batch
twenty-three argv guard, so a `sh -c` fixture still fails by name
(`argv[1] should be the program that was started`). The fixture is smaller
(no data-directory parsing), the assertion is exact (the daemon's own word
rather than a reconstruction from ps), and TestProcessProblemComparesTheUnit-
WithWhatRuns now uses it.

LiveDataDir is split in two so the fixture does not need a listener:
RecordedDataDir reads the record, LiveDataDir adds the "and something answers"
probe. The CLI uses LiveDataDir; a test that only wants the words uses the
first.


6. Evidence
-----------

Every claimed rule was removed again and the test that is supposed to catch it
was run on the copy: scripts/batch24-red.py (11 items, copies under /tmp,
fails loudly if a test passes on the reverted rule). batch24/itemA1-red.txt ..
itemB5-red.txt, one file per rule, each with the revert, the test and the
failure:

	A1  live record beats the static registration
	    TestResolvePrefersTheLiveProcessOverTheInstalledRecord
	A2  install writes the record
	    TestInstallRecordsTheDataDirectoryBesideTheUnit
	A3  the record beats the unit's arguments
	    TestServiceRecordOutranksTheUnitArguments
	A4  no instance is one line, not a wall
	    TestDoctorSaysNoInstalledInstanceInsteadOfAWall
	A5  a --data-dir that is not the installed one is stated
	    TestExplicitDataDirStatesItsDisagreementWithTheInstall
	A6  service status describes the installed instance
	    TestServiceStatusDescribesTheInstalledInstance
	B1  the backlog is a warning that names the message
	    TestInboxBacklogWarnsAndNeverFailsTheGate
	B2  --stale lists only the rows past the threshold
	    TestInboxStaleListsTheUnacknowledgedOldestFirst
	B3  peers ends with the backlog line
	    TestPeersPrintsTheBacklogSummaryLine
	B4  --stale asks the daemon for the stale set
	    TestInboxStaleShowsTheReadableTimeAndAge
	B5  the threshold is the node's, not a constant
	    TestInboxBacklogUsesTheConfiguredThreshold

The first red was the tree itself: batch24/itemA-first-red.txt is the compile
error from running the new tests before any of the API existed (unknown field
DefaultDataDir, undefined Resolve/ReadRecord/WriteRecord). The revert logs are
the stronger evidence and were produced last.

batch23/item1-red.txt, item2-green.txt, item3-red.txt (copied from batch23/
after re-running scripts/batch23-red.py on this tree): the batch twenty-three
guard still catches `sh -c`, and the new fixture still passes with its shebang
changed to bash. The repaired fixture did not weaken what it feeds.

	batch24/unit.txt          go test ./internal/... -count=1: every package ok
	batch24/race.txt          go test -race ./internal/{service,cli,doctor,
	                          daemon,opview} -count=1: ok
	batch24/acceptance.txt    full acceptance under a root tcpdump capture:
	                          27 top-level tests, all PASS, exit 0
	                          (TestCeremonySelftest PASS 49.2 s)
	batch24/t5.txt            T5 alone with its own capture: PASS 24.5 s
	batch24/t5-negative.txt   A2A_FAULT_THIRD_PARTY=1: the observer's 4-tuple is
	                          caught, as it must be
	gofmt -l internal cmd test ..... nothing
	go vet ./... ................... clean
	GOOS=darwin go vet ./... ....... clean (amd64 and arm64 test files compile)
	GOOS=windows go vet ./... ...... still fails on
	                                 internal/daemon/idemclaim_test.go:190
	                                 (undefined: rowOnDisk) - pre-existing, test
	                                 only, untouched
	six cross builds ............... all succeed
	scripts/check.sh ............... gofmt, vet, six builds and the docs check
	                                 pass; its final `go test ./...` runs the
	                                 acceptance suite without a capture, so T5
	                                 fails there by design ("no capture to
	                                 analyse"). With T5 skipped the same suite
	                                 is green (160 s); with a capture, T5 is
	                                 green too (batch24/t5.txt).
	smoke of the built binary:
	  a2a doctor (no node installed) -> "no installed instance found", exit 6
	  a2a service install --prefix /tmp/... -> wrote the unit and the record
	  (the supervisor load failed on this host, which has no systemd user
	  manager; the record was already written, as designed)


7. Decisions I made that you should know about
----------------------------------------------

- Exit code for "no installed instance found" is 6 (ExitNoDaemon). It is not
  a doctor FAIL: a machine without a node is not a failed deployment gate, it
  is a machine without a node, and 6 already means "there is no daemon here".

- "Unacknowledged" is ACCEPTED, AVAILABLE, BLOB_WAITING. EXPIRED rows are not
  counted: expiry is the protocol's answer, and counting it would make the
  backlog grow forever on a node that is simply not used. If you want expired
  work counted, that is a one-line change in opview.Unacknowledged and a
  different meaning (nobody ever read it) - say which you want.

- Readable time is FirstSeen (when the row appeared). A blob message that waited
  for its file is therefore counted from when the envelope arrived, not when
  the file did: conservative (warns earlier), not exact. No field for "the blob
  finished arriving" is exposed in a way that would let the check be exact
  without adding one.

- The threshold is clamped to [1m, 24h] and an unparseable value falls back to
  12h with the reason in the check's detail. I did not make a bad value a
  failure: doctor is a gate and a typo in a warn threshold should not fail an
  install.

- Resolution is limited to the default path plus installed units (see 2). A
  hand-started daemon in an unrelated directory is not discovered; the
  operator passes --data-dir and the disagreement is stated when the host also
  has an installed instance.

- The live probe is one TCP connect with a 250 ms bound, per candidate that has
  both run files. On a healthy node that is one loopback connect per command;
  on a stale record it is 250 ms once. Nothing was added to the daemon's
  startup path beyond two small files.


8. What I did not change, and the risk that is left
---------------------------------------------------

- The darwin ps question from batch twenty-three is still open
  (process_darwin.go calls `ps -o args=` without -ww). It matters less now: the
  data directory no longer comes from ps in the batch twenty-two test, and
  resolution never uses ps. The binary name still does.

- internal/daemon/idemclaim_test.go's Windows compile failure is untouched.

- The daemon still runs doctor's checks against its own data directory
  (apiDoctor), which is right: the daemon knows which node it is, and asking it
  to resolve would be asking a process where it lives.

- Nothing in the roster or delegation code was touched, as instructed.
