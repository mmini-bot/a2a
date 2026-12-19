# Agreed follow-up requirements (2026-12-18)

This document records what was decided, what was rejected, and the hub
choices that were not decided. The normative text is `docs/SPEC.md`. Where a
hub choice below is marked "Open decisions — proposed default", Mark did not
decide it. The code implements the default named here so the pull request is
reviewable.

## Decided

1. Offline and sleeping delivery. Relay is an optional daemon feature and it
   is off by default. The default behaviour stays "no relay".
2. While relay is off:
   - `WAITING_PATH` is shown as waiting for the peer to come online, with the
     deadline and the last dial error, so an operator can see why a message
     is sitting in the sender's outbox (default deadline 24 hours, maximum
     7 days).
   - When the sender wakes from sleep without the process exiting, unexpired
     outbox messages are retried immediately. A restart already returns an
     interrupted `IN_FLIGHT` row to `QUEUED`. The wake path does not, because
     the same process may still be inside that exchange.
   - While the sender is asleep, nobody delivers on its behalf.
3. While relay is on, one node may take the hub role. The hub stores sealed
   envelopes and forwards those bytes unchanged. It does not decrypt them.
   The hub is a role of the daemon, selected by config. It is not part of the
   local MCP server. The MCP tools stay `send`, `inbox`, `ack`, `complete`,
   `guard`, `peers`, and `whoami`, for the local agent.
4. The original "no relay" statement now applies only while relay is off.
5. Interoperability with the public A2A protocol is a separate gateway. It
   exposes an Agent Card and `message/send`, and translates that call into a
   native signed envelope. It does not replace the native protocol. Methods
   and parts it does not implement return a clear error.
6. Broadcast to the other nodes in the roster is allowed. Each copy keeps the
   existing signature, encryption, roster, and loop-guard rules. A broadcast
   is one hop: recipients do not forward it. More than 64 other nodes is
   refused, and nothing is queued. A broadcast cannot be a reply, and it
   cannot use a receipt or an `access.*` kind.
7. Scoped, expiring, revocable credentials for another node's agent are
   allowed. They reuse the idea of a signed window and a revocation marker.
   They do not weaken vault grant checks: a credential is not a vault grant,
   it is not single-use redemption, and check never spends a grant.

## Rejected

Forward secrecy. There is no key rotation whose purpose is to make old
ciphertext unreadable, and there is no delete-after-read. The threat model
does not claim forward secrecy.

## Open decisions — proposed default

These are hub choices Mark did not explicitly decide. Each line is the
default this change implements.

1. Retention. A deposit is kept until the envelope deadline, and never longer
   than 7 days from deposit. A deadline already past, or further out than
   7 days, is refused. A sweep deletes expired deposits.
2. Who may deposit. The authenticated peer must be `envelope.from`, and
   `envelope.to` must be a different node in the current roster.
3. Who may fetch and acknowledge. Only the authenticated node named by
   `envelope.to`. An acknowledgement from anyone else deletes nothing.
4. Hub authentication. The existing `A2A-Auth` header on the peer listener.
   There is no separate hub credential.
5. Hub down. The sender keeps the message in its own outbox as
   `WAITING_PATH` and retries the deposit until one deposit is recorded.
   A later loss of the hub's disk does not deposit that envelope again.
   `send` still succeeds locally. Direct delivery remains the primary path.
   `--require-path` does not deposit; it still fails immediately.
6. Mailbox deletion after pickup. The recipient acknowledges one envelope
   by its sender and message id. Only that copy is deleted. A second sender
   that used the same message id stays in the mailbox. An envelope that fails
   signature verification is refused at deposit and is not stored. A fetch
   that fails the signature check does not delete a copy already stored.
   Until a successful acknowledgement, a fetch can return the copy again.
7. Pull, not push. The hub does not dial recipients. A recipient pulls when
   it is awake, including immediately after a wake from sleep.
8. One hub, no replication. `relay.hub` names one node id. Nodes that leave
   relay disabled do not deposit or fetch, even if other nodes have it on.
9. Capacity. 64 envelopes or 8 MiB per recipient, and 1 MiB per envelope.
   A deposit past the cap is refused. The sender keeps its own copy.
10. Ciphertext. The hub reads `from`, `to`, `msg_id`, `deadline`, and that
    `payload.ct` is a non-empty string. It does not decode `ct` and it does
    not re-encode the envelope. The bytes it returns are the bytes it stored.
11. Broadcast and the hub. A broadcast is N ordinary envelopes. Each one may
    be deposited on its own if that peer has no direct path. The hub does
    not expand one envelope into many.
12. Receipts. The hub does not generate them. The recipient does, on the
    normal path, and that receipt can itself be deposited if the sender is
    offline and relay is on.
13. Blobs. The hub does not store blob bytes. A file whose blob cannot be
    fetched from the sender while the sender is asleep stays incomplete.
14. Selecting the hub. Config only, not a roster field. If `relay.enabled`
    is true and `relay.hub` is empty or not a node id, the daemon refuses
    to start.

## Deliberately not in this change

- Forward secrecy, as rejected above.
- The rest of the public A2A protocol: streaming, `tasks/get`, `tasks/cancel`,
  push notifications, and non-text parts. The gateway answers those with an
  error that names `message/send`.
- A broadcast tool on the MCP server, and any hub tool on the MCP server.
- Using a credential as a vault grant, or checking credentials on the peer
  listener. Check is a local operator call. The subject has to be the agent
  the caller names, and the caller is responsible for having authenticated
  that subject.
- Changing the default send path. With relay off, `UNROUTABLE` and
  `WAITING_PATH` behave as they did before this change.
