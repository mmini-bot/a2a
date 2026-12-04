# Batch fourteen report

All four findings adjudicated (see BATCH-14-ADJUDICATION.md): none wrong, one
diagnosis corrected (item 1), one step added that the ceremony needs (item 3),
and two shape decisions named (item 4). The wire format is unchanged; nothing in
this batch touches `a2a service install`, which stays unimplemented.

## Surface changes (say exactly)

Signed-document (wire) changes: **none.** No roster field was added, removed or
renamed, so no `prev` identity changes and no re-baseline is implied.

Local state:

- `roster/rotation.json` — new, written by the store when a roster a declared
  successor signed becomes current: `{key_id, retired, successor, seq, at}` per
  rotation. Read before `roster/current.json` is verified; unreadable or
  malformed refuses the start.

Config (`config.json`):

- `coordinator_key_next`, `mate_key_next`, `recovery_key_next` — declared
  successors, optional.
- `key_rotation_start` — RFC 3339, when the successors were pinned. Missing with
  a successor pinned means the window cannot be measured (fail closed). A value
  that cannot be parsed refuses the start.

Command line (`a2a roster sign`):

- `--prepare` writes the document with `seq`, `prev`, `issued_at` filled, signing
  nothing.
- `--partial` writes one key's share as a signature file.
- `--combine` with `--sig a.sig,b.sig` verifies each share and assembles the
  roster.
- `--downgrade-to v1` writes the older one-signature envelope, refused unless the
  node holds no roster.

Go API:

- `roster.Prepare(*Roster, prev []byte) ([]byte, error)`
- `roster.SignPartial(raw []byte, s Signer) ([]byte, error)`, type
  `roster.PartialSignature`
- `roster.CombineSignatures(raw []byte, parts [][]byte, kr Keyring) ([]byte, error)`
- `roster.Keyring` gains `CaptainNext/MateNext/RecoveryNext`,
  `Retired map[string][]ed25519.PublicKey`, `RotationStart time.Time`, `Now func() time.Time`,
  plus `roster.RotationWindow = 24h`.
- `roster.Roster.PinOf map[string]string` (never signed) records which pin
  verified each signature.
- `(*roster.Store).Rotations() []roster.RotationRecord`.

## 1. Fork evidence only for legal successors

`Store.legalityLocked` runs before the identity comparison in `plan` (file
install) and in `InstallSegment` (carried versions): the v1-versus-v2 rule in
the transition function's own words, then the signer policy for the claimed
epoch, then the hash comparison. `InstallSegment` now also verifies every
carried version at or below the current seq before comparing it — that path had
no authentication at all. A document identical to one already held is a no-op
before the legality check, so re-offering a fork resolution after its epoch
advanced stays a no-op.

Tests: `TestV1CandidateOnAV2NodeLeavesNoFork`,
`TestUnauthenticatedCandidateLeavesNoFork` (passes before and after: the file
path already authenticated — the correction in the adjudication),
`TestLegalCompetingV2RosterStillRaisesAFork` (the hard stop still works),
`TestSegmentCarryingAnIllegalVersionLeavesNoFork`.

## 2. No silent downgrade

`roster sign` reads `roster_v` from the input before it loads keys and refuses a
v2 document offered one key, naming the second key and `--downgrade-to v1`. The
downgrade path requires the captain key alone, an input that declares v2, and no
`roster/current.json` under `--data-dir`; it warns loudly and writes the v1
envelope. A refusal writes nothing.

Tests: `TestSignWithOneKeyRefusesAV2DocumentAndWritesNothing`,
`TestExplicitDowngradeIsAllowedOnlyWhenTheNodeHoldsNoRoster` (which also covers
the same command refused once the data directory holds a roster).

## 3. Two-party signing

`--prepare` fills the version fields once; `--partial` signs the canonical bytes
of exactly that file; `--combine` verifies each share against the pinned key of
its id, sorts by key id, assembles and verifies the result. A share whose
document hash differs, a duplicate signer, a set of one, and a signature that
does not verify under the pinned key are each refused by name. A prepared
document that does not continue `--prev` is refused by `--partial`. A partial
file offered as a roster is refused with the sentence "this file is a partial
signature by X, not a roster; combine it with the other shares first".

Tests: `TestTwoPartyCeremonyReproducesTheSingleMachineRoster` (byte-identical to
the single-machine sign, both signature orders), `TestANodeAcceptsACombinedRoster`,
`TestAPartialSignatureIsNotARoster`, `TestCombineRefusesWhatItCannotProve`,
`TestPartialRefusesAnUnpreparedDocument`,
`TestTwoPartyCeremonyFromTheCommandLine` (prepare, two partials with separate key
files, combine, verify, install, and the partial refused as a roster).

## 4. Key rotation on a live node

`Keyring` classifies a signature as current, next or retired. A candidate that
verifies only under a retired key is refused; a candidate under a key being
rotated away from is accepted inside the 24-hour window and refused after it,
and refused when the window cannot be measured. A successor-signed roster
installs through the normal path, writes `roster/rotation.json`, and from then on
the old key signs nothing that becomes current — while still verifying the
stored history, so `a2a doctor` keeps passing. The record is read at open, so
the retirement survives a restart. Rotation records that cannot be parsed refuse
the start; one that cannot be written leaves the roster current and reports the
install as not durable.

`a2a roster verify` reads the retirement records too, so the offline check gives
the installing node's answer instead of accepting a file the node would refuse.

Tests: `TestSuccessorSignedRosterIsAcceptedAndRetiresTheOldKey` (acceptance,
retirement, old key refused, history still verified),
`TestOldKeySignsOnlyInsideTheWindow` (inside, past, unmeasurable),
`TestRetirementSurvivesARestart`, `TestKeyRotationOnALiveNode` (config pins, a
successor-signed install over the command line, an old-key roster refused by
both install and verify, and `a2a doctor` passing afterwards).

## Verification (real output in batch14/)

- `full-internal.txt` / `full-internal-verbose.txt` — `go test ./internal/...`:
  17 packages with tests ok, 283 test cases (237 top-level), 0 skipped,
  0 failed.
- `race.txt` — `go test -race` on daemon, cli, roster, delegation, store,
  enckeys, quota, blob, agenttok: all ok, no data race.
- `acceptance.txt` — full acceptance suite under tcpdump: 26 top-level tests
  PASS (T1–T4, T5, T6–T12, T9 one-way, blob-waiting, roster v2, path recovery,
  hung exchange). Capture deleted after the run; no leaked daemons.
- `t5-positive.txt` / `t5-negative.txt` / `t5.pcap` — T5 alone passes; the
  negative control (`A2A_FAULT_THIRD_PARTY=1`) FAILS naming the observer
  connection and the armed fault, as it must.
- Cross builds: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64,
  windows/amd64, windows/arm64 all built.
- `gofmt -l internal cmd test` prints nothing; `go vet ./...` clean.
- Binary smoke on a fresh data directory: `init`, `roster keygen` twice,
  `roster sign --prepare`, two `--partial`, `--combine` (wrong order on the
  command line), `roster install`, `roster verify`, `doctor` — all pass; a
  partial file refused as a roster; a v2 document with one key refused with no
  file written.
- Red/green: `item1-red.txt` (v1 candidate recorded a fork: the live failure),
  `item1-green.txt`; `item2-red.txt` (one key silently signed a v1 roster with
  the DEPRECATED line: the live failure), `item2-green.txt`; `item3-red.txt`
  (the pre-change CLI has no `--partial`, captured against a build with the old
  sign block restored), `item3-green.txt`; `item4-red.txt` (pre-change keyring
  refuses the successor with `the signature by "captain" does not verify` — the
  wall you hit — and accepts the old key past the window), `item4-green.txt`.

## Docs

`SPEC.md` section 2: the fork-evidence order, the no-downgrade and two-party
signing rules, and the rotation transition; SPEC open item 5 narrowed to
"whether a separate root should authorize a successor". `docs/operations.md`:
the two-party commands in section 4 and a new section 4b for rotating a signing
key.

## Left as is

- `a2a service install` is still unimplemented, as you asked.
- No `a2a key rotate` command: the pins and `key_rotation_start` are edited in
  `config.json` (section 4b says exactly how). A command that writes them is the
  obvious next step if you want one.
- No separate root key: a successor is authorized by the operator editing each
  node's config and by the quorum signing the first roster under it.
- `a2a doctor` does not yet report a rotation in progress (a successor pinned
  whose roster has not arrived, or a config still naming a retired key as
  current). Install and verify do refuse the old key, so the state is visible
  where it matters; a doctor warning would be the next convenience.
- The clearance comparison policy (batch thirteen, item 2) is still the
  operator's decision; nothing here touches it.
