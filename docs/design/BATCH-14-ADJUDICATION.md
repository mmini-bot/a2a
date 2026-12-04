# Batch fourteen — adjudication

Applied in your order: 1 (hard stop), 2 (silent downgrade), 3 (two-party
signing), 4 (rotation). No finding is wrong. Two corrections narrow what the
code actually did, and one step was added to item 3 because the ceremony cannot
work without it.

## 1. An unauthenticated candidate put a live node into a hard stop — AGREE, with a correction

Through a *file*, nothing unauthenticated ever reached the fork comparison:
`Install` runs `Verify` first. What reached it was a document that
authenticates: your one-signature document was signed by the pinned captain
key, so it verified as a v1 roster — and `plan` compared identities, and
recorded the fork, before the transition rule that refuses a v1 roster on a
node holding v2.

While fixing it I found the path where an unauthenticated document really can
raise a fork: `InstallSegment` compared carried versions at or below the
current seq by hash alone, without verifying them. A peer could stop a node
with a garbage document that carried no signature at all. That path now
authenticates first as well.

The fix is one function, `Store.legalityLocked`: the v1-vs-v2 rule (in
`checkTransition`'s own words), then the signer policy for the epoch the
document claims (the base is the version this node holds when the seq is equal,
otherwise the stored predecessor), and only then the hash comparison, in both
install paths. One detail the tests forced: a document identical to one the
node already holds is a no-op *before* the legality check — a fork resolution
offered a second time is legal when it was recorded and illegal when replayed,
and replaying it must stay a no-op rather than become an epoch refusal.

## 2. Signing a v2 document with one key silently produced a v1 roster — AGREE

Reproduced exactly: `--key` alone on a document carrying `roster_v: 2` printed
the DEPRECATED line and wrote a one-signature roster (batch14/item2-red.txt).
That is the document that made the fork above.

As ruled: a document that declares `roster_v` 2 is refused when one key is
offered, naming the second key it needs and the escape hatch. `--downgrade-to
v1` is the only downgrade, it names the version, it requires the captain key
alone, and it is refused outright when `--data-dir` holds a roster. A refusal
writes no file.

## 3. Two-party signing — AGREE; one step added

`--prepare` is the step the ruling needs but does not name. `Sign` fills `seq`,
`prev` and `issued_at` itself, so two machines signing "the same document"
would each produce their own `issued_at` and their signatures would cover
different bytes. `--prepare` fills those fields once and writes the document;
`--partial` signs exactly those bytes; `--combine` verifies, sorts by key id
and assembles. A partial over an unprepared document is refused, naming
`--prepare`.

Each share is `{a2a_signature_v: 1, key_id, doc: sha256:..., sig}`: the document
hash turns "the signers signed different documents" into a named refusal at
combine time instead of a verification failure on every node. Combine verifies
against the public pins of `--data-dir` and reads no private key.

## 4. Key rotation on a live node — AGREE; the wall is exactly where you describe it

Confirmed: `OpenStore` verifies `roster/current.json` against the pins before it
loads anything else, and `Rebaseline` opens the store first — so re-pinning
makes the node refuse to start, and no path exists that does not rebuild the
node.

Implemented as ruled: `coordinator_key_next` / `mate_key_next` /
`recovery_key_next` and `key_rotation_start` in the config; the keyring now
classifies each signature as current, next or retired; a roster the successor
signed installs and retires the old key; from then on the old key signs nothing
that becomes current; an old-key roster is accepted for 24 hours from
`key_rotation_start` and refused after that, and refused immediately when the
start cannot be read (fail closed). All three tests you named pass, plus a
restart test.

Two shape decisions, named because the ruling does not settle them:

1. **Where the retirement lives.** The retirement is recorded in
   `roster/rotation.json` — beside `fork.json` and `baseline.json` — not by
   rewriting `config.json` from the installer. The store is the thing that
   decides acceptance, a restarted node must read the record before it verifies
   its current roster, and a daemon rewriting its own config in the middle of an
   install adds a second failure mode (a half-written config is a node that does
   not start). The config may keep both pins; the record decides which key signs
   new rosters. If you want the config rewritten at install instead, it is a
   small change at the call sites, but the daemon would then have to reload it;
   say the word.
2. **History must keep verifying.** A retired key still verifies the stored
   history at and below the rotation; it only signs nothing that becomes
   current. Without that, a rotation would be a re-baseline, `a2a doctor` would
   fail on every node that has history, and "rotation on a live node" would not
   be true. This is the one place I extended the shape, and the ruling requires
   it: losing the message history and the audit trail was the thing you refused.

Still open, named rather than invented: whether a separate root key should
authorize a successor (that is all that is left of SPEC open item 5), and
whether a `a2a key rotate` command should write the pins and the start time
instead of an operator editing `config.json`. Neither is built.
