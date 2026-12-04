# Batch nineteen report

Two areas, both about authority rather than plumbing: the Keeper authorisation (the
path that decides whether sensitive data is released) and the shared host (who may
speak as whom). Part A is first because it is the more dangerous one.

Everything below was run. Raw output is in `batch19/`: `unit-green.txt`, `race.txt`,
`acceptance.txt`, `t5.pcap` + `t5.txt` (T5-only capture, the 721 MB full-run capture was
deleted), `t5-negative.txt` (negative control, must fail - it does), and the red evidence
`item-cli-red.txt`, `item1-2-red.txt`, `item3-red.txt`, `itemB-red.txt`.

Numbers, measured on this tree: **337 test functions**, 181 Go files under `internal/`,
`cmd/` and `test/`, **43,107 lines** of Go; the acceptance suite is 26 tests / 31 including
subtests, **0 failures, 0 skips**; the internal suite is 20 packages, all ok, `-race` clean on
daemon, cli, roster, delegation, store, doctor, identity and opview; all six cross builds
(linux/darwin/windows, amd64/arm64) succeed.

## Surface changes (say exactly)

**Signed-document changes.** One new optional field in the roster (`agent_keys`, per node),
one new field in a Keeper grant (`roster_seq`), both `omitempty`:

- A roster that carries neither is byte-identical to what batch eighteen signed, so no `prev`
  identity changes and no re-baseline is implied. A node running the older build verifies a
  newer roster (the signature covers the bytes it received; the unknown member is ignored) and
  simply does not enforce the pins - that is a downgrade **on that node only**, and it is named
  in "What this does not do" below.
- A grant signed by an older build has no `roster_seq` and is now refused as `roster_unbound`.
  The delegation ledger was not wired into any message path before this batch (see `BATCH-18`
  and `docs/operations.md` section 11), so there is no deployed grant to keep alive.

**New local API endpoints** (loopback, bearer-scoped):

| Endpoint | Bearer | What it does |
|---|---|---|
| `POST /local/v1/delegation/grant` | any agent | record a Keeper authorisation (the ledger is told who the Keeper is) |
| `POST /local/v1/delegation/record` | the delegator's own node | record the one transit an authorisation carries |
| `GET /local/v1/delegation/ledger` | operator only | the ledger's order: intact / truncated / broken |
| `GET /local/v1/agents` | operator only | one row per agent: key, since when, pinned? |
| `POST /local/v1/agents/keygen` | operator only | enrol one agent's own signing key |

**New commands:** `a2a delegation ledger [--json]`, `a2a agent keygen --agent <id>`,
`a2a agent list [--json]`. Reads fall back to the files with one `note:` line (batch
eighteen's rule); `keygen` has no fallback, because a write the CLI performed itself would be a
second writer of the data directory.

**New config switch:** `require_agent_keys` (default off) in `config.json`.

**New doctor check:** `agent_keys`.

**Docs:** `SPEC.md` section 2 (the roster's agent scope and `agent_keys`), section 7
("An authorisation, proved (batch nineteen)"), section 9 (one key per agent, the fallback
switch, the endpoint list); `docs/operations.md` new 4d "One signing key per agent", section 6
(`delegation ledger`, `agent list`), section 11 rewritten.

## A. Keeper authorisations

The five rules are enforced in `internal/delegation` **and** reachable from the daemon; the
library rules alone would have been unfalsifiable on a real node, which is why the three
endpoints exist.

### 1. Bound to the roster it was issued under

`Grant.RosterSeq` names the sequence whose roster gave the Keeper its place. `AddGrant` asks a
`RosterFacts` (implemented by the daemon over the roster store's history) and refuses a sequence
that was never installed as `roster_seq_unknown` - not as an unknown grant - a Keeper that was
not in that sequence as `keeper_not_in_roster`, and a grant with no sequence at all as
`roster_unbound`. The same check runs again at use, against the **current** roster:
`keeper_left_roster` names both the sequence the authority came from and the one it has left.
Recording a grant that a departed Keeper signed is refused the same way rather than as
"unknown signer".

An authorisation issued under seq 8 therefore cannot carry data after seq 9 removes its Keeper.
Red: `batch19/item1-2-red.txt` (the rule removed, the tests refuse nothing). Green:
`TestGrantNamingASequenceThatWasNeverCurrentIsRefusedAsThat`,
`TestKeeperWhoLeftTheRosterCannotAuthoriseATransit`, and the live half in
`TestLedgerOverTheWireHoldsEveryPartARule`.

### 2. One transit per authorisation

An authorisation carries exactly one root record (the record whose signer holds the grant). A
second root is refused `grant_already_used`. The decision is read from the ledger's own records,
so a replay after a restart is caught the same way as one a second later - **not** from a
timestamp window. A byte-identical record is the same record (its id is its content hash) and is
re-offered harmlessly, which is what makes a redelivery idempotent.

The check is deliberately the *last* rule before the write: a second root that is also illegal
in another way is refused for that more specific reason, so the refusals an operator already
relies on keep their codes.

Red: `item1-2-red.txt` (`grant_already_used` never fires). Green:
`TestAuthorisationCarriesOneTransit` (including the reopen-the-ledger replay) and the live
second-transit over loopback.

### 3. Append-only, self-checking ledger

`state/delegation/ledger.log` is one line per committed document with `prev` = the previous
line's hash; `ledger.head.json` records how many lines there should be and the tip hash.

`a2a delegation ledger` (and the endpoint) answers:

```
ledger intact: 12 entries, tip sha256:6f1a...
ledger DOES NOT VERIFY: the ledger is truncated: the head records 12 entries (tip sha256:...),
  the journal holds 10 (tip sha256:...)
ledger DOES NOT VERIFY: entry 5 (sha256:...) does not continue the entry before it: its prev is
  sha256:..., the entry before it hashes to sha256:...
```

- **Truncation of the tail is distinguishable from a legitimate end of file**: the head names
  the count it expects, so "fewer lines than the head" is truncation, and a file whose last
  line ends in a newline with the head agreeing is a clean end.
- **A missing or reordered entry is reported**, not accepted: sequence and `prev` are both
  checked, so a line removed from the middle is named with the entry that broke.
- **Document presence is checked too** (operator reader): an entry naming a grant or record
  file that is not there is reported.
- **A damaged ledger refuses to be extended** (`ledger_unverifiable`) instead of burying the
  hole; a journal that changes underneath a running writer is caught by file size.
- **A partial last line is the one repaired case**: an append a crash cut short never committed
  (the head is written after the line), so the writer drops it and the report says
  `uncommitted_tail`; the ledger stays intact.

Red: `item3-red.txt` - the tail removed and the ledger still reporting `intact=true,
truncated=false`. Green: `TestJournalProvesTheOrderAndSeesATruncatedTail`,
`TestJournalSeesAnAlteredOrReorderedEntry`, `TestAnInterruptedAppendIsNotMistakenForDamage`.

### 4. Expiry at use, not at issue

Recording a grant no longer refuses an expired one - the ledger records what was signed. The
expiry is enforced where the data would be released, and the refusal names **both** times:

```
the authorisation was issued at 2026-12-01T05:00:00Z for a window ending 2026-12-01T06:00:00Z,
and is being used at 2026-12-01T08:00:00Z: it was valid when issued and has expired by the time
the data would be released
```

Green: `TestExpiryIsEnforcedAtUseAndNamesBothTimes`; live: the expired-grant POST over loopback
(recorded 200, transit 409).

### 5. Refusals are auditable

Every refusal carries `reason`, `detail`, `ledger_position` (committed entries) and
`ledger_tip` in its audit line, and the same position in the sentence the caller reads
(`... (checked against ledger entry 2, tip sha256:...)`); `delegation.ErrRefused` exposes
`LedgerPosition`/`LedgerTip`. A later reader can place the decision in the ledger without
replaying the node.

Green: `TestRefusalNamesTheLedgerPositionItWasCheckedAgainst` (audit line and answer agree with
`Journal().Position()`), and the live check on the second-transit refusal.

### The live test

`TestLedgerOverTheWireHoldsEveryPartARule` builds **two in-process daemons with real listeners
and real local APIs** and drives every rule through HTTP - no test calls the ledger directly.
It records an authorisation, refuses a transit under an expired one, records the one transit,
sends a message naming it, refuses the second root (naming the ledger position), reads the
ledger view (`intact`, 3 entries), installs roster seq 2 without the Keeper and refuses its
transit (`keeper_left_roster`), then removes the tail of the Keeper node's journal on disk and
shows `truncated` + `ledger_unverifiable`.

## B. One host, many agents

### 1. One key per agent per host

`keys/agent-<agent>.ed25519` beside `keys/node.ed25519`, with `keys/agent-<agent>.json`
recording the agent, the node and the public key (created time included, so `agent list` need
not open a private key). The daemon's send path (`signerFor`) signs an envelope with the agent's
own key when it holds one; the envelope's `key_id` is that key's fingerprint.

The receiving side (`checkEnvelopeSignature`) accepts, for an envelope whose `from_agent` is an
agent, only the key the roster pins in that node's `agent_keys`:

- host key + pinned agent → `host_key_not_sufficient_for_agent` (the attack this batch closes);
- agent key + no pin → `agent_key_not_in_roster` (nobody can authenticate it);
- agent not in the node's scope → `unknown_agent` (either key);
- `from_agent` empty, or `operator` → the host itself, unchanged.

### 2. Enrolment is explicit

`a2a agent keygen --agent <id>` goes through the daemon, refuses an agent the signed roster does
not give this node, refuses to replace an existing key, and prints the pin to sign into the
roster. `a2a agent list` shows each agent, its key id, since when, whether the roster pins it,
whether it is still on the host key, whether a local token exists, and a note when the local key
is not the pinned one.

### 3. Migration is honest

The default is unchanged behaviour: an agent with no key of its own is signed by the host key.
`a2a doctor`'s `agent_keys` check reports `N agent(s) still on the host key` naming them (warn),
fails when `require_agent_keys` is set and N > 0, fails on a pinned key this host does not hold,
and warns when a key exists but the roster does not pin it. `require_agent_keys` turns the
fallback off; the refused send says `agent "codex" has no signing key on this host and this node
requires one (config require_agent_keys); enrol it with: a2a agent keygen --agent codex`.
No silent upgrade, no silent downgrade, and doctor does not hide either.

### 4. Rotation and revocation per agent

Removing an agent from the node's `agents` scope in a signed roster makes its key refused
(`unknown_agent`) from the roster that carries the change, and leaves the other agents on that
host alone (`TestRemovingAnAgentFromTheScopeRevokesItsKey`,
`TestPerAgentKeysOnOneHostAndTheirRefusals` drives the same-host case end to end).

### The two tests asked for

- `TestPerAgentKeysOnOneHostAndTheirRefusals`: one simulated host, `claude` with a pinned key
  and `codex` without. claude's own signature is accepted; the **host key claiming to be
  claude** is refused; **claude's key claiming to be codex** is refused; codex on the host key
  is accepted; an agent outside the scope is refused; the operator is unaffected; the daemon's
  own send uses the agent key; `agent list` reports both rows and `on_host_key: 1`.
- `TestRequireAgentKeysRefusesTheKeylessAgentAndSaysHowToEnrol`: with the switch on, the keyless
  agent's envelope cannot be built and the local API send is a **409 refusal** whose sentence
  names `a2a agent keygen --agent codex`; the enrolled agent still sends, and the queued
  envelope carries the agent's key id, not the host's.

Reds: `itemB-red.txt` (host key sufficient again → the "host key claiming to be claude" case
passes through), `item-cli-red.txt` (the batch-eighteen binary: `unknown delegation subcommand
"ledger"`, `unknown command "agent"`).

## What was executed, and what was only asserted

- **Executed on this host**: everything above; all unit, race, cross-build and acceptance runs
  quoted here are from this machine, on this tree.
- **Asserted only** (compiled, not run):
  - **Windows**: the six `windows/*` builds compile. Nothing in this batch touches
    `owner_windows.go`, `volumeID` or the service adapter, and no agent-key or ledger code is
    build-tagged, so the only Windows-specific claim is "it compiles".
  - **macOS**: `darwin/amd64` and `darwin/arm64` compile. The per-agent key path is
    `keys/agent-<name>.ed25519` with no name that is illegal on macOS or Windows, but the
    `launchctl` path, root-daemon file ownership and the Local Network permission are untouched
    by this batch and were not exercised.
  - The roster's `agent_keys` field has not been through a real three-machine ceremony; it is
    exercised by `roster.Sign`/`Install` in the tests and by an installed seq 2 in the daemon
    tests, both on one host.

## What this does not do (named, not hidden)

- **No CLI writes grants or transit records.** The daemon accepts and enforces them; the
  Keeper's tooling signs the grant and the node records it. Documented in
  `docs/operations.md` 11.
- **The pin is a manual roster edit.** `a2a agent keygen` prints the pin; putting it into the
  document is still an operator action. `a2a doctor` warns until it is there.
- **An older node does not enforce pins.** A node running batch eighteen verifies a newer
  roster but ignores `agent_keys`, so it still accepts host-key signatures for agents pinned
  elsewhere. It is a real gap on that node, not on the fleet: the answer is to deploy the same
  build everywhere before relying on the pins.
- **A local agent key outside the roster's scope** is a doctor failure, not a refused start.
  It grants no privilege (peers refuse it), and the start-up check's refusal is kept for the
  case that claims one: a local bearer token for an agent the roster does not give this node.
- **No queryable ledger history by entry.** `delegation ledger` prints the sequence; there is
  no `--entry N` view yet.
