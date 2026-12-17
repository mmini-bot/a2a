# Slice 2 data delivery: vault export tickets

Status: proposed design, awaiting a product decision. It does not change the normative
boundary in `a2a-data-boundary.md`: A2A carries requests, references and receipts, never
the L3 value itself.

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
3. After the ledger commits, the holder builds an export ticket and sends it in
   `access.result`. The ticket is not a copy of the data:

   | field | purpose |
   |---|---|
   | `export_id` | random UUIDv7; the vault's idempotency and single-use key |
   | `request_id`, `grant_id` | links back to the signed request and the holder's ledger entry |
   | `holder`, `requester` | node ids (requester may narrow to an agent) |
   | `dataset`, `scope_hash` | the exact authorised slice |
   | `sha256`, `size`, `content_type` | what the vault will stream |
   | `issued_at`, `expires_at` | short validity window |
   | `nonce` | uniqueness for the signature |
   | `holder_sig` | signature by the holder's roster key over the whole ticket |

   `expires_at` is the sooner of the grant's `not_after` and a configured short TTL
   (proposed default: 10 minutes). The ticket contains no L3 value and no vault secret.

4. `access.result` carries the ticket in a dedicated `export` object (or a documented
   `data` reference variant) and keeps `delivered=false`. `delivered` continues to mean
   "bytes were attached to this result". The presence of `export` means "authorised for
   pickup"; clients must not report success until the vault fetch completes.

### 2. Pickup at the vault

The vault exposes a single pickup endpoint on the holder host (or on the holder's
designated secrets host). It requires both the ticket and proof that the caller is the
requester node:

1. The requester node authenticates to the vault with its node identity (TLS pinned to the
   cluster trust material, or a signed challenge over the ticket digest and nonce). The
   authenticated node must equal `ticket.requester.node`.
2. The vault verifies `holder_sig` against the roster key for `ticket.holder`, checks the
   holder is authorised for the dataset, checks `expires_at` against its own clock and
   the grant window, checks the digest/size against the stored dataset, and checks
   `export_id` has not been consumed.
3. The vault streams the exact authorised slice over the authenticated connection directly
   to the requester's chosen destination. It does not write a copy under the A2A data
   directory. The requester verifies `sha256` and `size` and deletes any partial file on
   mismatch.
4. The vault records an audit event (who, request, grant, export id, bytes, outcome, time;
   no content). The export id is consumed when the first byte is served; a second fetch is
   refused and audited as a replay. A failed attempt before any byte is served may be
   retried until expiry, subject to a small bounded retry count.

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
- **Crash after ledger commit, before result send**: the grant is spent; the ticket is
  not in the outbox. The requester must create a new request/grant. This is explicit and
  fail-closed, not silently retried.
- **Crash after result send**: the requester has a valid ticket until `expires_at`; the
  vault's idempotency entry lets a retry before first byte succeed once. After consumption
  the ticket is dead.
- **Vault unavailable at pickup**: no fallback to inline or A2A blob. The ticket expires;
  the requester re-requests.
- **Grant expires before pickup**: the ticket's `expires_at` is capped by the grant, so it
  expires with the grant; the vault refuses it.
- **Tampered ticket or wrong requester**: signature/identity check fails before any bytes
  are read, audited with a stable reason code.
- **Digest mismatch**: the vault aborts the stream; the requester deletes the partial file
  and records a local failure.

## Acceptance tests to add when implemented

1. Happy path with a test vault: request -> grant -> redeem -> result carries ticket,
   `delivered=false` -> requester authenticates and fetches -> digest matches; A2A data
   directory, journal, memory database and logs contain no plaintext canary.
2. Boundary: `a2a blob`/attachment endpoints reject an export reference; `request`/`result`
   payloads contain no inline L3 value; `a2a-data-boundary` scanner checks pass.
3. Replay: second pickup is refused and audited; concurrent pickup has one winner.
4. Identity: a different node cannot use the ticket even with the ticket bytes.
5. Expiry: a ticket past `expires_at` or past the grant `not_after` is refused; an expired
   grant cannot issue a ticket.
6. Vault unavailable before redemption: grant is not spent and the result says so.
7. Vault failure during fetch: no partial file remains; audit records the outcome.
8. Crash between ledger commit and result send leaves no ticket and spends the grant.

## Decision requested

Choose the delivery path:

- **A (recommended)**: vault export ticket as above; A2A stays reference-only.
- **B**: inline encrypted payload in `access.result`, requires reversing the
  data-boundary rule and accepting A2A storage of ciphertext.
- **C**: A2A blob transfer with per-transfer key, also requires reversing the data-boundary
  rule.

With A, confirm the default export ticket TTL (proposed 10 minutes, capped by the grant
window) and that the vault pickup endpoint runs on the holder host (or name the secrets
host if it is a different node). No other decision is needed before implementation.
