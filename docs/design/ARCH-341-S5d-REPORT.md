# ARCH-341 S5d report — English-only repository cleanup

Status: complete. Branch `impl/a2a-v0.2-s5d`, base `fcc979d`
(`impl/a2a-v0.2-s5c`). Nothing merged, nothing deployed, S6 not started.

Go 1.27.4 (`~/sdk/go/bin/go`; the Homebrew 1.22.2 in `/usr/local/go` cannot
link a test binary this OS will run), Python 3.9.6 (the scripts use
`from __future__ import annotations`, so CI's 3.11 and this interpreter parse
the same files), `CGO_ENABLED=0`.

## 1. Files and outcomes

| File | Before | After |
|---|---|---|
| `deploy/a2a-relay.py` | module docstring in Chinese (11 lines) | English; endpoints and behaviour untouched |
| `docs/loop-guard.md` | R3 quoted a Chinese acknowledgement | English quote, notes that the guard also matches the operators' own wording |
| `tools/memory/a2a_mem.py` | Chinese example in the R2/R3 comment; seven Chinese phrases and the CJK punctuation set as literal characters | English comment; the same phrases and punctuation as `\u` escapes |
| `tools/memory/test_guard.py` | nine lines of Chinese test data | the same strings as `\u` escapes, with a comment saying why |
| `scripts/check_english.py` | — | new gate: CJK in any tracked text file fails |
| `scripts/test_check_english.py` | — | 16 tests for the gate |
| `.github/workflows/ci.yml` | — | new `english-only` job (gate plus the gate's tests) |
| `scripts/check.sh` | docs assertions, then tests | also runs the gate locally |
| `README.md` | — | "Repository checks" section naming the gate and its exceptions |
| `docs/design/responder-daemon.md` | §5.2 (and §4.4) named `ALREADY_TAKEN`, `CLAIM_MISMATCH`, `taken_by`/`taken_claim` on ack refusals | marked as design intent with an as-built note that matches the live path |

## 2. The acknowledgement vocabulary is data, not prose

The Chinese strings in `a2a_mem.py` are the operator phrases the loop guard
recognises, and the strings in `test_guard.py` are the inputs that prove it
recognises them. Translating them would be a behaviour change and would break
the tests, so they stay verbatim. They are written as `\u` escapes instead:
the runtime values are byte-for-byte the same, and every tracked file is ASCII.

Proof that the data did not move (old module loaded from `git show
HEAD:...`, new module loaded from disk, both imported and compared):

```
ACK_PHRASES equal: True
ACK_NORMS equal: True
PUNCTUATION equal: True
behaviour differences: []      # 20-string corpus, including the Chinese acks,
                               # the Chinese non-acks, keys and a commit id
```

The same check against `test_guard.py` compared every string constant in the
two ASTs: `added: {}`, `removed: {}` — the tests pass the identical values.

## 3. The gate

`scripts/check_english.py` scans every path `git ls-files` reports, so
Markdown, Go, Python and shell are all covered and no extension list has to be
maintained. It prints `path:line:column U+XXXX NAME` per finding and exits 1;
exit 2 means the tree could not be read.

Excluded, by design:

- `vendor/` — third-party code, not ours to edit;
- `scripts/testdata/` — the gate's own fixtures, which must contain CJK;
- binary files — a NUL byte in the first 8 KiB or invalid UTF-8.

"Not CJK" is deliberate: accented Latin, Greek, Cyrillic and English
punctuation such as the em dash are allowed; the blocks flagged are CJK
symbols and punctuation, Hiragana, Katakana, Bopomofo, Hangul, CJK Unified
Ideographs (A and B-F), compatibility ideographs and forms, and the
halfwidth/fullwidth forms. That range is pinned by
`test_every_cjk_script_is_found`, and `test_english_punctuation_is_clean`
pins the negative.

The CI job is `english-only` in `.github/workflows/ci.yml`: it runs the gate on
a clean checkout, then the gate's 16 tests. `scripts/check.sh` runs the gate
too, so a local `./scripts/check.sh` fails the same way CI does.

### Fixture proof

A temporary Markdown file and a temporary Go comment were staged so
`git ls-files` saw them:

```
$ git add docs/english-gate-probe.md internal/english_gate_probe.go
$ python3 scripts/check_english.py
FAIL docs/english-gate-probe.md:3:23 U+4E2D CJK UNIFIED IDEOGRAPH-4E2D
FAIL docs/english-gate-probe.md:3:24 U+6587 CJK UNIFIED IDEOGRAPH-6587
FAIL docs/english-gate-probe.md:3:25 U+5185 CJK UNIFIED IDEOGRAPH-5185
FAIL docs/english-gate-probe.md:3:26 U+5BB9 CJK UNIFIED IDEOGRAPH-5BB9
FAIL internal/english_gate_probe.go:3:21 U+6CE8 CJK UNIFIED IDEOGRAPH-6CE8
FAIL internal/english_gate_probe.go:3:22 U+91CA CJK UNIFIED IDEOGRAPH-91CA
english-only: 6 finding(s) in 2 file(s)
exit=1
```

Both fixtures were then removed (`git rm --cached`, `rm`), and the same
command over the tree answered:

```
english-only: OK (880 tracked paths, vendor/ and fixtures excluded)
exit=0
```

## 4. §5.2 reconciled with the live ack path

The stale vocabulary appears twice in `docs/design/responder-daemon.md`: the
§4.4 durable-claim bullet and §5.2 itself. Both now say, in a clearly marked
"As built (S5d)" note, that:

- a losing `ack` claim is 409 `CONFLICT` with a message naming the holder and
  no `taken_by`/`taken_claim` fields in the body;
- `ALREADY_TAKEN` and `CLAIM_MISMATCH` were never implemented (they belonged
  to the reference-only helper deleted in S5c);
- the daemon has no `NOT_TAKEN` code — a `--claim-only` ack on an `AVAILABLE`
  row answers 404 `NOT_FOUND`;
- `ALREADY_COMPLETED` survives for an entitled `complete` retry;
- the `--force --reason` operator override described by the design was never
  built (no such flag exists in `internal/cli`).

The bullets keep the original design wording under the note so the design
history stays readable; `docs/design/responder-go-wiring.md` remains the live
contract and is cross-referenced. No code changed. The claims were checked
against `internal/daemon/local.go`: `takeClaim` returns
`apiErr(localapi.CodeConflict, "message %s is TAKEN by %s", ...)`,
`apiComplete` returns `CodeConflict` for foreign claims and
`CodeAlreadyCompleted` for the entitled retry.

## 5. Evidence

Go, from the module root with `PATH=$HOME/sdk/go/bin:$PATH` and
`CGO_ENABLED=0`:

```
go build ./...                        BUILD OK
go vet ./...                          VET OK
gofmt -l .                            (no output)
go test ./internal/daemon \
  -run 'Claim|Complete|Ack|PreClaim|InlinePayload' -count=1
                                      ok  internal/daemon  2.964s
go test ./internal/... -count=1       exit 0, 28 packages ok, 0 FAIL
```

Full suite, `go test ./... -count=1`: every package passes except
`test/acceptance TestT5NoThirdParty`, which fails with "no capture to
analyse (A2A_PCAP is not set). The build user cannot capture packets on this
machine" — the documented root-capture prerequisite, not this change. The same
test fails the same way on the base commit `fcc979d`, checked in a detached
worktree:

```
base fcc979d: --- FAIL: TestT5NoThirdParty (31.10s)  [A2A_PCAP is not set]
branch S5d:   --- FAIL: TestT5NoThirdParty (22.38s)  [A2A_PCAP is not set]
```

The first full run also lost `TestCeremony*` to a cleanup timeout (the daemon
was not reaped within 5 seconds while the whole acceptance suite ran in
parallel); run alone on this branch, `go test ./test/acceptance -run
'TestCeremony'` answered `ok ... 104.003s`, so that was load, not the change.

Python:

```
python3 -m unittest discover -s tools/memory      Ran 78 tests  OK
python3 -m unittest discover -s tools/responder   Ran 51 tests  OK
python3 -m unittest discover -s scripts \
  -p "test_*.py"                                  Ran 16 tests  OK
```

Final tree scan, the command the task names (vendor excluded; exit 1 means
"no match"):

```
$ git grep -nP '[\x{1100}-\x{11FF}\x{2E80}-\x{2FDF}\x{3000}-\x{303F}\x{3040}-\x{30FF}\x{3100}-\x{312F}\x{3130}-\x{318F}\x{3400}-\x{4DBF}\x{4E00}-\x{9FFF}\x{A960}-\x{A97F}\x{AC00}-\x{D7AF}\x{F900}-\x{FAFF}\x{FE30}-\x{FE4F}\x{FF00}-\x{FFEF}]' -- . ':(exclude)vendor/*'
$ echo $?
1
```

## 6. Not started

S6, any merge, any deployment. No Go code, command interface, identifier,
protocol field value or test expectation changed; the two Python data files
carry the same values they did before.
