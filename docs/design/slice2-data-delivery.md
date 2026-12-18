# Slice 2 data delivery: vault export tickets

Status: accepted design (Mark, 2026-12-18: option A, vault export tickets; TTL default
10 minutes capped by the grant window; pickup endpoint on the secrets host). Implementation
exists: export ticket issuance (`internal/access/export.go`), the vault pickup
server/client (`internal/vaultpickup`) and the separate `cmd/a2a-vaultpickup` service.
The current build issues node-bound tickets and refuses agent-bound tickets fail-closed;
there is no requester pickup CLI, and the pickup service must be built/configured on the
secrets host. It does not change the normative boundary in `a2a-data-boundary.md`: A2A
carries requests, references and receipts, never the L3 value itself.

## Problem

The slice-2 access workflow currently ends at `access.result` with `outcome=granted`,
`delivered=false` and no `data`. The holder has recorded a single-use redemption, but the
requester has no approved way to obtain the bytes. The two obvious options both conflict
with an existing rule:

- **Inline data in `access.result`**: the envelope would hold a copy of the L3 value (up to
  the 256 KiB inline limit), and the value would land in the receiver's A2A data directory,
  journal and tool output. That makes A2A a second L3 data store.
- **`payload_refs` through A2A blobs**: the A2A blob path is explicitly forbidden for L3
  documents, and the blob would still be stored under the A2A data directory.

This design adds a third path that keeps A2A a control plane only.

## Options considered

| | A. Vault export ticket (recommended) | B. Inline encrypted `access.result` | C. A2A blob transfer |
|---|---|---|---|
| L3 bytes stay out of A2A data dir and logs | yes; A2A carries a ticket only | no; ciphertext is stored by A2A and plaintext is produced on receipt | no; blob is stored by A2A |
| Works above 256 KiB | yes; streamed by the vault | no; hard limit | yes, with per-transfer key |
| Fits "vault is the only resolver" | yes; the ticket is valid only at the vault | no; the requester decrypts without the vault | no; A2A resolves the blob |
| New resolution/lifetime mechanism needed | yes: a signed ticket and a vault pickup endpoint | no pickup, but changes the data-boundary decision | yes: blob lifetime and key wrap already partly exist |
| Audit of actual release | vault records who fetched which export | holder audit cannot see the later read | A2A audit can see the blob, not its use |
| Implementation size | medium: ticket payload + vault pickup contract | small in A2A, but requires reversing a normative rule | medium-large and still violates the boundary |

Choose B or C only if we explicitly reverse the data-boundary decision. Option A is
designed below.

## Option A: signed export ticket, vault pickup

### 1. Issue the ticket on the holder, after the existing checks

`access.request`, `access.decision`, `access.redirect`, `access.approval` and the
holder's single-use ledger checks stay unchanged. On a valid `access.redeem`:

1. The holder runs every existing check (issuer, expected requester, expiry, local policy,
   ledger `O_EXCL` redemption). A failed check returns the existing refusal and issues no
   ticket.
2. Before committing the redemption, the holder confirms that its vault pickup endpoint is
   configured and healthy. If it is not, the result is `outcome=granted, delivered=false`
   with a `vault_unavailable` detail and the grant is **not** spent, so the requester can
   retry after the vault returns.
3. The holder builds an export ticket and commits it inside the ledger redemption record
   (`O_EXCL`) before sending anything. The `access.result` carrying the same ticket is then
   enqueued. A crash before the ledger commit spends nothing; a crash after it but before
   the outbox row is written is recovered by the requester retrying `access.redeem`: the
   holder's idempotent path returns the ticket already stored in the redemption record and
   queues the result, so there is no window where a live ticket is unrecorded or an
   outbox-only result exists without a spent grant. The ticket is not a copy of the data:

   | field | purpose |
   |---|---|
   | `export_id` | random UUIDv7; the vault's idempotency and single-use key |
   | `request_id`, `grant_id` | links back to the signed request and the holder's ledger entry |
   | `holder`, `requester` | node ids; optional `requester.agent` narrows it further |
   | `dataset`, `scope_hash` | the exact authorised slice (reference-level metadata; keep out of logs, memory and prompts) |
   | `size`, `content_type` | shape of what the vault will stream (omit if policy treats them as sensitive) |
   | `grant_not_after` | the grant's own expiry, so the vault does not trust only the ticket TTL |
   | `issued_at`, `expires_at` | short validity window |
   | `aud` | the intended vault id/endpoint; a ticket for another vault is refused |
   | `kid` | holder signing key id, for rotation and revocation |
   | `nonce` | uniqueness for the signature |
   | `holder_sig` | canonical-encoding signature by the holder's roster key over the whole ticket |

   `expires_at` is the sooner of the grant's `not_after` and a configured short TTL
   (proposed default: 10 minutes). The ticket contains no L3 value and no vault secret.
   It deliberately carries **no content hash**: a raw `sha256` of a short password or
   credential is an offline guessing oracle in a stored A2A message. The vault returns
   the content digest over the authenticated pickup channel instead, and the requester
   verifies the stream against that.

4. `access.result` carries the ticket in a dedicated `export` object (or a documented
   `data` reference variant) and keeps `delivered=false`. `delivered` continues to mean
   "bytes were attached to this result". The presence of `export` means "authorised for
   pickup"; clients must not report success until the vault fetch completes. A repeated
   `access.redeem` from the same requester for an unexpired, still-undelivered exchange
   returns the original result/ticket and never mints a second `export_id`.

### 2. Pickup at the vault

The vault exposes a single pickup endpoint on the secrets host that holds the vault (if
that is not the holder host, the holder does not parse or store L3 bytes). It requires
both the ticket and proof that the caller is the requester:

1. **Mutual authentication.** The requester authenticates the vault (pinned TLS/SPKI of
   the vault host), so a fake pickup endpoint cannot receive the stream. The vault
   authenticates the requester by proof of possession of the node key: mTLS, or a
   one-time challenge signed over `export_id`, nonce, challenge and the ticket's
   `holder_sig` (binding the proof to the exact signed ticket).
   A signed challenge must be fresh (single-use, bounded clock skew) so replay fails.
   The authenticated node must equal `ticket.requester.node`. The default is node-bound.
   Agent-bound tickets are currently refused fail-closed (`agent_binding_unsupported`) until
   the deployment can prove the named agent key at pickup; the issuer therefore emits
   node-bound tickets even when the grant names an agent.
2. **Ticket and grant checks.** The vault verifies `holder_sig` using canonical encoding
   and `kid` against the roster key for `ticket.holder`, checks `aud` equals itself,
   checks the holder is authorised for the dataset, checks `expires_at` and
   `grant_not_after` against its own clock (bounded clock skew, fail closed), and checks
   the grant has not been revoked. The vault must have an authoritative answer for the
   grant window/revocation (local ledger copy or a holder query); if it cannot reach that
   authority, it refuses.
3. **Consume before output.** The vault atomically marks `export_id` consumed in durable
   storage **before** opening the output stream or sending the first byte. A crash after
   the mark leaves the ticket spent (fail closed); a second fetch, including after a vault
   restart, is refused and audited as a replay.
4. **Stream.** The vault streams the exact authorised slice over the authenticated
   connection directly to the requester's chosen destination. It does not write a copy
   under the A2A data directory. The vault supplies the content digest and size over the
   authenticated channel; the requester verifies them and deletes any partial file on
   mismatch.
5. **Audit.** The vault records who, request, grant, export id, bytes, outcome and time
   (no content). A failure before any byte is served may be retried only if the consume
   mark was not committed; once committed, the ticket is dead.

### 3. Nothing else resolves a handle

- The A2A daemon only records and forwards the signed ticket. It never opens the dataset
  and never calls its own blob API for an export reference.
- The A2A blob/attach path rejects export references and continues to reject L3 blobs.
- The ticket is stored in the requester's A2A message store like any other reference, but
  it is redacted from logs and from responder memory/prompts. It is useless without the
  requester's node key and expires quickly.
- The vault remains the only component that can turn an export reference into bytes and
  the only place that decides whether the caller is authorised at pickup time.

## Failure and concurrency semantics

- **Two concurrent redemptions**: unchanged: exactly one wins the ledger `O_EXCL`; only
  the winner gets a ticket.
- **Crash before the atomic commit**: nothing is spent and no ticket exists.
- **Crash after the atomic commit, before delivery**: the ticket and outbox result are
  both durable, so the result is retried normally; there is no lost-ticket gap.
- **Result lost after delivery**: a repeated `access.redeem` from the same requester for
  the same unexpired exchange returns the original `export_id`/result and does not spend
  a second grant or mint a second ticket.
- **Vault health check race**: the pre-commit health check is not atomic; the vault may
  still fail afterward. Failure never falls back to inline data or A2A blobs.
- **Vault unavailable at pickup**: no fallback to inline or A2A blob. The ticket expires;
  the requester re-requests.
- **Grant expires or is revoked before pickup**: the vault checks `grant_not_after` and
  revocation independently; it refuses even if the ticket TTL has not elapsed.
- **Concurrent pickup**: the vault's durable consume mark is the single winner before any
  byte is written; the loser is refused and audited.
- **Stream interrupted after consume**: the requester deletes the partial file; the vault
  keeps the ticket consumed and audits the failure.
- **Tampered ticket, wrong audience, or wrong requester**: signature/identity/audience
  check fails before any bytes are read, audited with a stable reason code.
- **Digest mismatch**: the vault aborts the stream; the requester deletes the partial file
  and records a local failure.

## Acceptance tests to add when implemented

1. Happy path with a test vault: request -> grant -> redeem -> result carries ticket,
   `delivered=false` -> requester authenticates and fetches -> digest matches; A2A data
   directory, journal, memory database, logs and prompts contain no plaintext canary.
2. Boundary: `a2a blob`/attachment endpoints reject an export reference; `request`/`result`
   payloads contain no inline L3 value; `a2a-data-boundary` scanner checks pass.
3. Replay: second pickup is refused and audited; a vault restart still refuses a consumed
   `export_id`.
4. Identity: a different node cannot use the ticket even with the ticket bytes; if the
   ticket is agent-bound, another agent on the same node also fails.
5. Mutual authentication: a fake vault is rejected before any bytes are sent; a replayed
   signed challenge fails.
6. Expiry/revocation: a ticket past `expires_at` or past `grant_not_after`, or a revoked
   grant, is refused; an expired grant cannot issue a ticket.
7. Low-entropy canary: its hash does not appear in A2A storage, logs, memory or prompts.
8. Vault unavailable before redemption: grant is not spent and the result says so.
9. Vault failure during fetch: no partial file remains; audit records the outcome.
10. Crash before atomic commit leaves nothing spent; crash after it leaves a retryable
    result.
11. Result lost after delivery: repeated redeem returns the same ticket and no second
    ticket/export exists.
12. Concurrent pickup before any byte is emitted has exactly one winner.
13. Integrity: tampering any signed field or audience mismatch is refused and audited
    before bytes are read; a stream interrupted after the first byte leaves no partial
    file and the ticket cannot be reused.

## Grok review (2026-12-18)

Grok reviewed this design and the data-boundary document. Verdict: **choose A**; B and C
would both make A2A a second L3 store. The must-fix items were incorporated above:

- Requester proves possession of the node key and authenticates the vault (mutual auth,
  fresh challenge).
- Consume `export_id` atomically and durably before output; survive vault restart.
- Do not put raw content hashes of low-entropy data in an A2A-stored ticket; deliver the
  digest on the authenticated pickup channel.
- Vault checks the grant window and revocation independently, with bounded clock skew.
- Explicit node/agent binding and confirmation that the pickup endpoint runs on the
  secrets host.
- Atomic ticket + ledger + outbox commit; idempotent result retrieval without a second
  ticket; accept the pre-commit health-check race as fail-closed.
- Extra acceptance tests for low-entropy hashes, fake vault, challenge replay, revoked
  grants, concurrent pickup and partial-stream cleanup.

## Decision (resolved 2026-12-18)

Mark selected **A**: vault export tickets as above; A2A stays reference-only. B and C are
rejected. TTL default is 10 minutes, capped by the grant window. The pickup endpoint runs
on the secrets host; if that is not the holder host, the holder must not parse or store
L3 bytes. Default requester binding is node-level, with optional agent binding when agent
signing keys exist. Implementation is tracked in the implementation ticket.

