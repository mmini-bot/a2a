# Batch thirteen — adjudication

Order applied: delegation (1,2,3), then 7, 5, 6, then 4.

## 1. A roster member can issue a Keeper grant naming itself — AGREE
The ledger deriving the Keeper from the document is circular: any member the
lookup resolves can name itself Keeper and requester and sign with its own
key. Authority is who is allowed to sign, so `AddGrant` now takes the Keeper's
identity as an argument and requires that the document names that Keeper, that
the signature verifies under that Keeper's roster key, and that Keeper and
requester are different nodes. A refusal names the authority problem
(`not_the_keeper` / `keeper_is_requester`), not a signature problem.

## 2. A child hop can outlive/outgrow its parent — AGREE
Five clauses, each its own test: child expiry <= min(grant, parent); slice
containment at the first hop too; purpose inherited exactly; Grant names its
dataset (and the slice it authorizes) and RowRange names its dataset; clearance
compares the message's authoritative label against the worker's roster
clearance and refuses when either is unknown. A record that omits the label
cannot pass a dataset the message says is labelled.
Wire change: `Grant` gains `dataset` and `slice`; each `RowRange` gains
`dataset`; `Record.purpose` becomes required and must equal the grant's.
Comparison policy is still undecided (SPEC 7), so labelled data stays refused
unless the caller supplies the one comparison function; what changes is that
omitting a label can no longer bypass it.

## 3. Persistence reported per chain, audit failures silent — AGREE
Nothing is OR'd. Each hop reports its own `persist`; the chain reports the
final worker's separately. An audit write that does not land cancels the
operation: the file and in-memory entry are rolled back and the caller gets the
error, so a grant/record is never half-recorded.

## 7 (token file) — AGREE
`run/api.token` gets the same group/other-writability check as the agent
tokens, before it is read. A world-writable operator token is refused, naming
the file and why.

## 5 (admission bucket edges) — AGREE
Clock read under the lock; every limit change clamps existing buckets, and
`Allow` clamps regardless of elapsed. Tests drive the real listener: an
unauthenticated request spends no token. Quota refusals: counter per refusal,
at most one durable audit line and one log line per minute, no per-refusal
audit.

## 6 (blob frame reader) — AGREE
A frame read that makes no progress over a bounded number of iterations fails
with a stall message. `LoadPartial` refuses a sidecar whose sender or message
id differ and checks offset bounds, so two senders of the same hash never share
a mixed partial.

## 4 (key retention) — AGREE
`Resolve` refuses a key past its expiry whether or not `Prune` ran. `Retain`
and `Prune` take the same lock. `Prune` removes the in-memory entry only after
both files are gone and returns errors instead of swallowing them. A message
whose key is gone already ends in one audited `undeliverable` answer; the test
pins that.

No finding is wrong. The only place I narrow the ruling is item 2's clearance:
I implement the mechanism (authoritative label + worker clearance + fail-closed)
but do not invent the comparison policy, which SPEC 7 still leaves open; the
comparison is one supplied function, as the spec says.
