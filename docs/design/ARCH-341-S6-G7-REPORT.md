# ARCH-341 S6 report — gap 7, one answer writes one turn

Status: complete. Branch `impl/a2a-v0.2-s6`, base `8535196`
(`impl/a2a-v0.2-s5d`), four commits; the head is the commit that adds this file.
Go 1.27.4, Python 3.9.6 (the scripts use `from __future__ import annotations`),
`CGO_ENABLED=0`. Nothing merged, nothing deployed; no D2 work, no bench harness.

## 1. What the test pins

`RecordOnceTests` in `tools/responder/test_a2a_responder.py`, three tests:

| # | Assertion | Test |
|---|---|---|
| 1 | one answered message writes exactly one turn | `test_one_answer_writes_one_turn_from_stdin` |
| 2 | the record argv carries `--conclusion-file -`, the draft text and no draft path | same |
| 3 | the stub's stdin is the draft, byte for byte | same |
| 4 | `has` is asked before `record`, about the same answer id | same |
| 5 | two responder calls (ANSWERED, then the RECORDING recovery) write one turn | `test_second_record_call_writes_no_second_turn` |
| 6 | a restart that finds the turn stored writes nothing more | `test_restart_replay_of_the_completed_answer_writes_no_turn` |

"One turn" is counted at the CLI boundary, not in a store that could replace a
duplicate: the stub appends one log line per invocation, so a second `record`
is a second line even though `a2a_mem record` is keyed by message id.

## 2. The seam the test needs, and why it is production code

The responder ran `$PYTHON tools/memory/a2a_mem.py` by path, so no test could
see the argv the responder actually builds. `A2A_MEM_CMD` names the memory CLI
the way `A2A_BIN` names the transport: when set it is `shlex.split` and the
subcommand follows; when unset the bundled script runs under the service's
interpreter, exactly as before. That is the only production change:

```
tools/responder/a2a_responder.py   IO.mem: A2A_MEM_CMD, default unchanged
docs/design/responder-daemon.md    §9.2: the key and its default
tools/responder/README.md          the key, next to the memory paragraph
```

The stub (`MEM_STUB`, a string in the test module) answers `context`, `scan`
and `guard` with success, answers `has` from its message-keyed state file, and
appends `{command, argv, stdin}` to a log for every call. Anything outside those
five subcommands exits 2, which the responder treats as an alerting failure, so
a production call to an invented subcommand cannot pass silently.

The recorded `record` argv is also fed to `a2a_mem.build_parser()`, the same
check the existing `Fake` applies, so the argument list under test is one the
real CLI accepts.

## 3. Results

```
$ cd tools/responder
$ python3 -m unittest test_a2a_responder.RecordOnceTests -v
test_one_answer_writes_one_turn_from_stdin ... ok
test_restart_replay_of_the_completed_answer_writes_no_turn ... ok
test_second_record_call_writes_no_second_turn ... ok
Ran 3 tests in 0.356s
OK

$ python3 -m unittest discover -s tools/memory        Ran 78 tests  OK
$ python3 -m unittest discover -s tools/responder     Ran 54 tests  OK   (51 + 3)
$ python3 -m unittest discover -s scripts -p 'test_*.py'  Ran 16 tests  OK
$ python3 ./scripts/check_english.py
english-only: OK (883 tracked paths, vendor/ and fixtures excluded)
```

Go paths are untouched; run anyway as a sanity check on this tree:

```
$ gofmt -l .            (no output)
$ go vet ./...          ok
$ CGO_ENABLED=0 go build -o /dev/null ./cmd/a2a   ok
$ CGO_ENABLED=0 go test -count=1 ./internal/... ./cmd/...   all ok
```

`./scripts/check-docs.sh` exits 1 on this branch and on the base commit with an
identical set of 14 failures (`../SPEC.md: missing ...` and one
`docs/adapters.md` row); the diff between `base:FAIL` and `head:FAIL` is empty,
so the gate was red before this branch and stays red in the same places.

## 4. Mutations — every assertion was made to fail on purpose

Each row: the mutation applied to `record()`, then the focused run.

| Mutation | Caught by |
|---|---|
| drop the `has` guard and always record | all three tests |
| `--conclusion <draft>` instead of `--conclusion-file -` | test 1 (argv, stdin) |
| write the draft to a file and pass the path | test 1 (`--conclusion-file` is not `-`) |
| `record` before `has` | test 1 (order), tests 2 and 3 (turn count) |
| `--conclusion-file -` but no stdin | test 1 (stdin) |

Restored tree after the last mutation: `Ran 3 tests ... OK`.

## 5. No production defect exposed

The live path already records once, from stdin, after `has`. The tests found no
behaviour to report as broken; nothing in `record()` was changed.

## 6. One environment trap worth recording

The Command Line Tools interpreter keeps bytecode in
`~/Library/Caches/com.apple.python`, keyed by source path, not beside the source.
A mutated `a2a_responder.py` restored within the same second with the same size
can leave that cache entry valid, and the interpreter then runs the *old* code
while `inspect.getsource` shows the new file. That produced a false red during
this slice (record appeared to run before `has`). Clearing the cache entry and
re-running was the test: the tree is green. Reviewers editing this file in place
should clear
`~/Library/Caches/com.apple.python/Users/mmini2/work/a2a-s1/tools/responder/`
before trusting a red.

## 7. Scope

No merge, no deployment, no bench harness, no Go file changed, no identifier,
protocol field or command interface changed. No existing memory or responder test
was modified.
