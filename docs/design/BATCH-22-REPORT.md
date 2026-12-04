BATCH TWENTY-TWO: the gate must not lie
=======================================

Date: 2026-12-01 (PST). Tree: <repo> (no git). Raw
evidence: batch22/. The tree was never reverted; scripts/batch22-red.py copies
it per item and reverts exactly one finding's rule in the copy.

Scope: the service layer, the local API client, the ceremony self-test, doctor
and the operator views. Fifteen findings, five of them serious. The theme is the
one the bundle states: a gate that reports success it did not establish is worse
than no gate.


What the numbers are
--------------------

- 391 top-level test functions (was 363 at batch twenty-one), 196 .go files,
  48,372 lines across internal/ cmd/ test/.
- `go test ./internal/... -count=1`: every package passes.
- `go test -race` on daemon, cli, roster, delegation, store, service, localapi,
  selftest, opview, doctor: clean.
- `gofmt -l internal cmd test`: empty. `go vet ./...`: clean.
- Six cross-builds succeed (linux/amd64, linux/arm64, darwin/amd64,
  darwin/arm64, windows/amd64, windows/arm64).
- Acceptance: the full suite passed under the documented tcpdump command
  (exit 0, 142.6 s, 27 top-level tests), T5 included. The 741 MB capture was
  deleted; a T5-only capture (1.4 MB), its negative control (A2A_FAULT_THIRD_PARTY=1,
  fails naming the observer 4-tuple) and the full log are kept.
- `a2a selftest --ceremony`: PASS in 41.1 s on a node with a roster, now with
  seven steps (the rotation is followed by restart, doctor on each node, and one
  message each way).
- Real-binary smoke: init + roster sign/install + `roster show` (verified line)
  + `doctor` (pass/unknown/warn) + `keys retained` + staged `service status`.


How each finding is proved
--------------------------

scripts/batch22-red.py copies the tree, reverts exactly that finding's rule,
runs that finding's tests, and fails loudly if any of them still passes or does
not fail by name. All fifteen reds are shown; batch22/itemN-red.txt and
itemN-green.txt are real runs.

DOCTOR

1. A prior endpoint failure excused a new TLS identity failure.
   Rule: a dial failure that observed a certificate (none presented, SPKI
   mismatch) is an identity failure and is never excused; only a transport
   failure with a positive failure count can be explained by the daemon's
   record, and a recorded identity error excuses nothing.
   Test: TestDoctorFailsOnAChangedCertificateEvenWithAKnownFailure (roster pin
   vs a second node's certificate at that address, plus a fake daemon reporting
   failures/backoff for it) and TestDoctorSaysIdentityWasNotCheckedWhenItCouldNotDial
   (the warning now says identity was NOT checked).
   Red: item1-red.txt - "endpoints = warn ... want fail".

2. An old or unbound self-test record counted as a pass.
   Rule: the record carries the binary version, the roster sequence of the node
   whose data directory received it, and an expiry (seven days). Doctor passes
   only when all three match now; otherwise it says "no valid self-test" and
   what the record was. A failure fails the gate only for the same build and
   roster.
   Test: TestCeremonySelftestRecord (eight states) and
   TestACeremonySelftestPassNamesWhatItCovers (a pass names build, seq and
   expiry). The acceptance run proves the record is written with those fields
   and read back.
   Red: item2-red.txt - "status = pass, want warn" for the wrong-build,
   wrong-roster and expired records.

3. Passes described more than the check observed.
   Rule (words narrowed, not checks widened): node_identity names only the keys
   it compared and says when the roster pins no encryption key; durability
   reports the observation and the platform's expected value, not what the
   platform "can provide"; roster_chain says "above the recorded baseline (the
   chain below it is not verified)" when a re-baseline is on record.
   Test: TestNodeIdentityClaimsOnlyWhatItCompared (roster without EncKey),
   TestDurabilityPassReportsWhatItSaw, TestRosterChainScopesItsClaimToWhatItWalked
   (a real broken history, re-baselined).
   Red: item3-red.txt - the old sentences come back and all three tests fail.

SERVICE

4. Status certified whatever PID the supervisor named.
   Rule: status asks the process (/proc/<pid>/exe and cmdline on Linux, `ps` on
   macOS) for the binary and data directory it was started with, prints them,
   compares them with the unit file it parses, and refuses to call a mismatch
   healthy (Status.Mismatch, Healthy(), Problem()).
   Test: TestStatusRefusesAProcessThatIsNotTheUnit (stated facts, both fields)
   and TestProcessProblemComparesTheUnitWithWhatRuns (a real /bin/sh child with
   --data-dir; matching unit passes, another binary and another data directory
   are named).
   Red: item4-red.txt - "a process that is not the one the unit starts was
   reported healthy" and "the mismatch '' does not name both binaries".

5. Uninstall reported success with steps that failed.
   Rule: stop, removal, reload and the post-removal "is it still loaded" are
   each reported; any failure returns a non-zero uninstall naming the step.
   Test: TestUninstallReportsAStepThatFailed (stop returns Access denied) and
   TestUninstallFailsWhileTheSupervisorStillHoldsTheUnit.
   Red: item5-red.txt - "uninstall reported success although the stop failed".

6. Install success did not establish what was running.
   Rule: after `enable`, install reads back FragmentPath, ActiveState, MainPID
   and the argv from `systemctl show` (and `launchctl print` on macOS) and fails
   when the unit file, binary or data directory differs from what was written.
   Test: TestInstallFailsWhenTheSupervisorRunsAnotherUnitFile and
   TestInstallFailsWhenTheSupervisorStartedAnotherDataDirectory.
   Red: item6-red.txt - "install reported success although the running unit
   comes from another file".

7. The LaunchDaemon restarted a requested clean exit.
   Rule: KeepAlive is a dict with SuccessfulExit=false, so exit 0 does not
   restart and a crash does.
   Test: TestLaunchDaemonDoesNotRestartARequestedStop.
   Red: item7-red.txt - the unconditional `<key>KeepAlive</key><true/>` fails it.

8. The duplicate-install check recognised only the shape it assumed.
   Rule: the check parses the unit (systemd tokenizer; plist ProgramArguments)
   and compares the --data-dir argument, so a quoted path with a space and a
   doubled `%` are recognised.
   Test: TestInstallFindsAUnitItWroteWithAQuotedPath and
   TestUnitParseReadsWhatTheWriterWrote.
   Red: item8-red.txt - install accepted the second unit and failed later for an
   unrelated reason; the test fails because the refusal does not name the unit
   that already exists.

9. Local API: the real cause was lost, and the address file was trusted.
   Rule: a permission error on run/ is ErrRunFilesUnreadable ("run as the
   account that owns the data directory"), a missing file is ErrNoDaemon; status
   reports that cause instead of "no peer reachable"; the client accepts only a
   loopback IP (a name, even localhost, is refused) and re-checks before every
   request, so the bearer token cannot be sent elsewhere.
   Test: TestRunFileErrorNamesTheReason, TestLoopbackProblem,
   TestDoRefusesThatNonLoopbackAfterTheAddressChanges,
   TestClientRefusesANonLoopbackAddress, TestReachProblemNamesAnUnreadableRunDirectory,
   TestStatusNamesAnUnreadableRunDirectory.
   Red: item9-red.txt - "a permission error = no usable daemon ... want
   ErrRunFilesUnreadable"; "Do with a public address = ... want ErrNotLoopback".

CEREMONY

10. A rotation could pass while the fleet could not serve.
    Rule: a seventh step installs nothing new; it starts all three nodes again
    on the rotated roster, runs `a2a doctor` on each (no FAIL line, exit 0), and
    moves one message in each direction between every pair.
    Test: TestCeremonySelftest (acceptance, the shipped binary).
    Red: item10-red.txt - the step is gone from the record ("steps:6, want 7",
    "no PASS line for serve-after-rotation").

11. Cleanup returned before the daemon exited, and deleted the caller's
    directory.
    Rule: one goroutine owns Wait and everyone waits on a closed channel; the
    wait is bounded (SIGTERM, then SIGKILL) and a process that will not die is a
    finding; the run creates its own directory (inside --work when given),
    deletes only that, and never the directory the caller named.
    Test: TestCleanupLeavesTheCallersDirectory and
    TestStopDaemonsWaitsForTheProcess (a process that ignores SIGTERM).
    Red: item11-red.txt - "the directory the caller named was removed";
    "stopDaemons returned after 4.4µs".

12. The ceremony bypassed the operator's install path.
    Rule: every roster install (initial, successor, the refused old-key
    document, the partial share) goes through `a2a roster install`, the command
    an operator runs.
    Test: TestTheCeremonyInstallsThroughTheOperatorCommand (a shim binary that
    records its arguments).
    Red: item12-red.txt - "the ceremony did not run the operator's install
    command".

13. Traffic failures lost the diagnosis and could exceed their bound.
    Rule: a timeout returns one line per missing message with the receiver's
    inbox state and the sender's path evidence (mode, verdict, last error,
    every endpoint with failures and backoff, the outbox state); every HTTP call
    is bounded by what is left of the deliver window, and the loop enforces the
    deadline.
    Test: TestATimeoutNamesThePeerTheEndpointAndTheError (300 ms bound, fake
    local API on both ends).
    Red: item13-red.txt - the timeout carries only "message m1 alpha->beta".

OPERATOR VIEWS

14. The retained-key view dropped ciphertext; the delegation view read history
    with today's keys.
    Rule: a row whose envelope will not parse, whose envelope names no recipient
    key, or which is sealed to a key this node does not hold is listed with a
    Problem and counted in needs_attention (the CLI prints FLAG ... NEEDS
    ATTENTION); ChainOfVerified resolves the keeper and every delegator under
    the roster sequence the grant was issued under, names it, and refuses with
    that sequence rather than "not in the roster".
    Test: TestQueuedCiphertextThatCannotBeReadIsShown and
    TestAChainIsVerifiedAgainstTheRosterItWasIssuedUnder.
    Red: item14-red.txt - "needs attention = 1, want 2"; "a chain issued under
    roster seq 3 was refused: ... roster seq 1 ... does not name the keeper".

15. `roster show` printed the file without verifying it.
    Rule: the view verifies the bytes against the pinned keys (plus this node's
    retired keys), carries verified/seq/epoch/signers/hash/verify_error; the
    command prints "verified: ..." on stderr and the bytes on stdout, and a
    document that does not verify is not printed as the roster - it says why and
    exits non-zero.
    Test: TestRosterDocumentCarriesItsVerificationResult and
    TestRosterShowRefusesADocumentThatDoesNotVerify.
    Red: item15-red.txt - "a document this node cannot verify is reported
    verified"; "roster show printed a document that does not verify as if it
    were the roster".


Decisions I made that Mark should know about
--------------------------------------------

These are choices inside the requirements, not findings I skipped. Each is one
constant or one sentence away from a different answer.

1. What a self-test record is bound to (item 2): the roster sequence of the node
   whose data directory receives the record, taken when the command starts, not
   the ceremony fleet's own sequence (which is always 2 and says nothing about
   the operator's node). The window is seven days (selftest.Validity). If a
   longer or shorter window is wanted, it is one constant; if the record should
   name the fleet it used as well, that is an extra field.

2. launchd has no per-exit-status list (item 7): the conditional KeepAlive stops
   the restart loop for a requested stop (exit 0) and still restarts a crash. A
   configuration error (exit 78) is a crash to launchd and is restarted, bounded
   by the 10 s throttle. Making launchd honour exit 78 needs the daemon to exit
   0 on a configuration error, which changes the exit contract - that is your
   call, not mine, so I did not make it.

3. The client accepts only a loopback IP (item 9): "localhost" is refused even
   though it resolves to loopback, because a name is resolved by something this
   check does not control and the bearer token must not ride on that.

4. The retained-key view also lists ciphertext sealed to a key the node does not
   hold (item 14), not only envelopes it cannot parse. Same class - ciphertext
   that needs attention is exactly what the view is for - and it is wider than
   the finding's letter.

5. Status asks the process for its binary and data directory, not for a
   configuration hash (item 4). A configuration hash would have to be published
   by the daemon (a wire addition) and the requirement's sentence names the two
   things it needs. If you want the hash too, say so and I will bring the wire
   change to you first.

6. `--work DIR` now creates a run directory inside DIR (item 11) instead of
   treating DIR as the run's own directory. The directory you name is never
   deleted; `--keep` leaves the run's directory for inspection.


What an operator sees that is different
---------------------------------------

- `a2a service status` prints a `process:` line (the binary and data directory
  the running process uses), warns when that is not the unit, and says when this
  account cannot read run/ instead of blaming the network.
- `a2a service install` can fail after `enable` succeeded, naming the unit file
  or data directory that is actually running.
- `a2a service uninstall` can fail while removing, naming the step.
- `a2a doctor` says "no valid self-test" (warn) for a record from another build,
  another roster or an expired one, and fails only for a failure of this build
  and roster.
- `a2a selftest --ceremony` has seven steps and prints what the record is
  evidence for and until when.
- `a2a roster show` prints `verified: seq N epoch M signers=... hash=...` and
  refuses to print an unverified document.
- `a2a keys retained` shows unreadable ciphertext with a PROBLEM and a FLAG
  instead of omitting it.
- `a2a delegation show` says `verified against roster seq N`, the roster the
  grant was issued under.


Limits, stated plainly
----------------------

- Process inspection is skipped for staged installs (`--prefix`): the PIDs a
  fake supervisor reports are not processes on this machine, and a test states
  its process facts instead. A real install is always checked.
- On Linux the process is read from /proc. A root daemon under hidepid=2 is
  unreadable to another account, and status says it could not ask the process -
  which is not healthy, by design: the gate refuses rather than assumes.
- The ceremony's post-rotation traffic is six messages over loopback; it proves
  the rotated roster serves, not that every route to every peer works.
- The self-test record is per node, not per fleet: three nodes that ran the
  ceremony each hold their own record, and doctor on each checks its own.
