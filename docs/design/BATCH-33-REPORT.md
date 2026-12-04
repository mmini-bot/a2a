# BATCH THIRTY-THREE

A token file's protection was a claim, and on Windows it was a false one: the
check read a mode the platform does not honour, so the node could never start,
and a lenient version of the same check would have certified a token anyone
could rewrite.

## What was actually wrong

`agenttok.Open` wrote `run/api.token` with mode 0600 (0640 for the operator's)
and then read the mode back to decide whether the file was protected. On Unix
that is the right question. On Windows `os.Stat` reports 0666 for an ordinary
file and `os.Chmod` does not map to an ACL, so:

- the check could only ever see "writable by group or other", and the node
  refused to start no matter what the operator did (`win-host-b`'s report, verbatim);
- had the check been written "leniently" to make Windows start, it would have
  said *protected* about a file every local user can rewrite - the lie this
  batch exists to remove.

`agenttok` was the place the message came from, not the only place: the same
mode-is-protection assumption sat behind every private key the node writes.

## What changed

### 1. One helper that asks the platform, and never a mode where the mode is not the answer

New package `internal/secretfile`:

```go
func Write(path string, data []byte, perm os.FileMode, kind string) (fsutil.Durability, error)
func CreateExclusive(path string, data []byte, perm os.FileMode, kind string) (fsutil.Durability, error)
func Check(path string, kind string) (string, error)   // evidence, or why not
```

It writes through `fsutil` (atomic, durable, as before), then applies the
platform's protection and **reads it back**. The read-back is what makes the
protection a fact: a platform that accepted the call and changed nothing is
caught there, not by an attacker later. A file this call created is removed
again when its protection cannot be applied - a secret is not left on disk
under a protection nobody could set.

- Unix (`platform_unix.go`): the mode, unchanged, including the sentence the
  node has used since batch thirteen.
- Windows (`platform_windows.go`): `golang.org/x/sys/windows` - the file's DACL
  is replaced with full control for the owner, `SYSTEM` and `Administrators`,
  no inheritance, via `GetNamedSecurityInfo` / `ACLFromEntries` /
  `SetNamedSecurityInfo`. No `icacls`, no string to parse: a failure is an
  error. The check reads the DACL and hands the decision to a rule that lives
  in `aclpolicy.go` **without a build tag**, so the rule is a table test on
  every platform, not a claim only Windows can check.

### 2. The check is the ACL on Windows, the mode on Unix - and a refusal when neither can answer

`Check` returns three things apart: the evidence (protected), the finding (not
protected, with the platform's own words), and `*secretfile.Unavailable` (the
platform has an ACL and could not read it). The third is never a pass:

```
the token file's access control list could not be applied (Windows), so this node will not start
the token file's access control list could not be read (Windows), so this node will not start
the key file's access control list could not be applied (Windows), so it was not written
```

No fallback to the mode (which on Windows would pass a lie), no fallback to
"assume protected".

### 3. Every secret file, not just the token

| File | Written by | Now |
|---|---|---|
| `run/api.token` (operator) | `agenttok.Open` | `secretfile.Write`, 0640, ACL on Windows |
| `run/agents/<agent>.token` | the operator | `secretfile.Check` on load (the product never writes these) |
| `keys/node.ed25519`, `keys/node.x25519` | `identity.writePKCS8` | `secretfile.Write` |
| `keys/tls.pem` (key + cert) | `identity.Init` | `secretfile.Write` |
| `keys/agent-<agent>.ed25519` | `identity.CreateAgentKey` | `secretfile.CreateExclusive` |
| `state/enc-keys/*.x25519` (retained) | `enckeys.History.Retain` | `secretfile.Write` |
| the offline coordinator/recovery key | `identity.GenerateCoordinatorKey` | `secretfile.Write` |

### 4. The call-site rule is a source scan

`internal/secretfile/callsites_test.go` walks the tree, finds every write with a
private mode (0600 or 0640: `fsutil.WriteFileAtomic`, `CreateFileExclusive`,
`WriteJSONAtomic`, `os.WriteFile`, `os.OpenFile`), and fails any that does not
go through `secretfile` unless it is on the allowance list - ten entries, each
with the reason it is not a secret (logs, journals, blob staging, the marker,
signed documents, the record beside a key, the ceremony's throwaway keys). A
stale allowance is a failure too, so the list cannot rot into a hiding place.
Two tests prove the rule itself: a new package writing 0600 without the helper
is caught, and a file written through the helper is not.

### 5. `doctor` gets the line

`secret_files`: `FAIL` when any of the files above is writable by another user,
`PASS` with the platform's own evidence on every one of them
(`run/api.token mode 0640; group and other cannot write`, or
`owner, SYSTEM and Administrators only (3 entries grant write access)`),
`UNKNOWN` when the node holds no secret file yet, and `FAIL` naming the file
when the platform cannot read its protection - the node would not start, so
this is not an unknown.

## Tests

New: `internal/secretfile/{secretfile,platform_unix,callsites}_test.go`,
`internal/agenttok/batch33{,_unix}_test.go`, `internal/doctor/batch33_test.go`.

- fake platform pair: one where the ACL is applied and read back (the node
  starts, and the second start checks the file rather than writing it), one
  where applying fails (refused with the sentence above, no token left, never
  the word "protected").
- an apply that "succeeds" but did not take effect fails on read-back.
- an ACL that cannot be read is `Unavailable` (op `read`, kind `token`), refused.
- `aclVerdict` table: owner/SYSTEM/Administrators passes; `Users`, `Everyone`,
  `Authenticated Users` with write fail and are named; read-only `Users` passes.
- Unix unchanged: 0666/0660/0606/0602 refused with the exact old sentence, and
  the two pre-existing agenttok tests still pass.
- doctor: PASS with evidence, FAIL on a world-writable token, FAIL on an agent
  token, UNKNOWN with nothing to check, PASS with the Windows trustee list,
  FAIL when the ACL cannot be read.
- call-site rule: real tree clean, new unguarded writer caught, helper accepted.

## Evidence

`batch33/` holds it all.

| Log | What it shows |
|---|---|
| `pre/agenttok-on-old-call-sites.txt` | the new agenttok tests against the old call sites: three failures, including "a node started with a token whose access control list could not be applied" |
| `pre/doctor-on-old-tree.txt` | the old tree has no `checkSecretFiles` (build red) |
| `pre/old-token-tests.txt` | the pre-change token tests still pass - the Unix rule is not what changed |
| `item1..item5-red.txt` | one rule reverted at a time, each with the test that describes it failing; the script fails loudly if a revert passes |
| `item1..item5-green.txt` | the same tests on the real tree |
| `check.txt` | the gate: gofmt, vet, six cross-builds, 67 doc assertions, `go test -count=1 ./...` (acceptance 277s, no `(cached)`), exit 0 |
| `t5.txt`, `t5-negative.txt` | T5 PASS on 1.3 MB of loopback; the fault control FAILs naming the observer 4-tuple |
| `ceremony.txt` | `selftest --ceremony`: PASS in 31.2 s, all seven legs, `not bound to a deployment roster` |
| `smoke/` | real binary on Linux: `doctor` PASS with the new line, then a 0666 token -> doctor FAIL and the daemon refusing with exit 78 (verbatim, and the refusal record) |

## The Windows artifact

```
path    batch33/a2a-windows-amd64.exe
size    12422144 bytes
sha256  cc3fe89e4782bf8db03ac2a8ee9ad2cfcc790662e589d8358cbd24182f88eef8
        (prefix cc3fe89e4782bf8d)
```

Built from this tree with `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build
-trimpath`. `windows/arm64` builds too.

What to run on `win-host-b`, in order: `service install`, `service status`, `doctor`,
`selftest --ceremony`. What the ACL should be after a start:

```
icacls C:\ProgramData\a2a\node\run\api.token
  ... NT AUTHORITY\SYSTEM:(F)
      BUILTIN\Administrators:(F)
      <the account that runs the service>:(F)
```

`doctor` should print `secret_files … run/api.token owner, SYSTEM and
Administrators only (…); keys/node.ed25519 owner, SYSTEM and Administrators
only` and exit 0. If `SetNamedSecurityInfo` fails there, the daemon must refuse
with `the token file's access control list could not be applied (Windows), so
this node will not start` and exit 78 - that is the pass condition for the
failure path, not a pass for the feature.

## What I did not do, and one consequence you should decide on

- **The stop path is untouched.** No change in `internal/selftest`, no change to
  `/local/v1/stop` or `a2a stop`: batch thirty-two-B stays as delivered.
- **The ceremony's own throwaway keys are on the allowance list**, not written
  through the helper: they live in the ceremony's work directory and are deleted
  with it, and `selftest.go` is the file batch thirty-two is still in.
- **Consequence: on Windows the operator's shell must be able to read
  `run/api.token`.** The ACL you asked for grants write to the owner, SYSTEM and
  Administrators only - and read to no one else. On Unix the token is 0640 in the
  daemon's group, so a plain operator shell reads it. On Windows a *non-elevated*
  shell (a filtered administrator token, which is the default on a desktop
  Windows) is not "Administrators" at the access check, so `service status`,
  `a2a stop` and `doctor` would report the run files as unreadable instead of
  reaching the node. If that is how you run the CLI on `win-host-b`, the fix is to
  add the operator's SID with read-only access when the token is written - a
  different ACL than the one specified, so I have not made it. Tell me and it is
  a two-line change in `windowsApply` plus a test.
- The Windows paths compiled and are table-tested, but they were not executed on
  Windows here. `win-host-b` is the first real run: `SetNamedSecurityInfo` with a
  protected DACL, the `SidStart` cast in `windowsCheck`, and the read-back after
  apply are the three things only that machine can confirm.

## Manifest

```
path      <repo>   (module a2a/, no git)
manifest  45df41340a1c91656a3c5cf7e5e2cbc35c3ca6a6e2da0255a7dfc031d52110be
          sha256 over 256 *.go (sorted) plus go.mod, go.sum, *.sh and *.md
```

Pre-change sources of every file whose call sites changed are kept in
`batch33/pre-change/` so `scripts/batch33-red.py` can rebuild the old tree.
