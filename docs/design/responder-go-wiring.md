# Local API integration

The Go wiring is reference material for a reviewer to apply against the
real tree. Only the new files apply mechanically. The proposal identifies
the operations in Section 5. The earlier review cites localapi.go:381-383
and local.go:699. Those positions and package paths need tree verification.

## responder_token.go

At the legacy token-read path cited as local.go:699, register
`tokenFile := flags.String("token-file", "", "bearer file")`
in send, ack, complete, status, inbox, and peers and also in whoami.
After request construction and before dispatch, insert
`if err := ResponderBearer(req, *tokenFile, dataDir); err != nil { return err }`.
Keep bearer selection out of diagnostics and preserve response JSON on HTTP
errors. Map status --idem KEY and status MSG to Section 5.3. Map whoami to
GET /local/v1/whoami. Preserve stdin via --text-file - for send.

## responder_claim.go

At localapi.go:381-383, replace the TAKEN fast path and the AVAILABLE update
with the following inside the existing ack store transaction.

```go
if fault := ResponderAck(&claimRow, caller, request.ClaimID, request.ClaimOnly); fault != nil {
    return fault
}
```

Hydrate claimRow under a row lock or equivalent serialized write and save
its three changed fields atomically with ack. Add nullable taken_by and
taken_claim columns and adapt legacy nulls to empty strings. Decode claim_id
and claim_only from JSON. Wire CLI --claim-id and --claim-only to them.
Claim-only performs the ACKING TTL ownership check without acquiring a row.

In the existing complete transaction before changing TAKEN, insert

```go
if fault, err := ResponderComplete(claimRow, caller, request.ClaimID,
    request.Force, request.Reason, appendForceAudit); fault != nil || err != nil {
    return fault, err
}
```

Adapt the transaction return signature to the store. Encode fault with its
HTTP status and JSON fields. Place the force audit in the same commit as the
terminal update, using the existing transactional audit mechanism. Decode
claim_id, force, and reason, and wire CLI --claim-id, --force and --reason.

## responder_identity.go

At the Section 5.3 local router registration, insert

```go
mux.HandleFunc("/local/v1/whoami", ResponderWhoami(responderAuth))
```

`GET /local/v1/status` is the daemon's own `apiStatus`
(`mux.HandleFunc("GET /local/v1/status", n.local(n.apiStatus))`). Do not add a
second status handler: the proposal's `ResponderStatus` was never routed and
has been removed (ARCH-341 O1). The live surface is the contract:

- an operator may resolve any idempotency key; an agent or human may resolve
  only a key of a message it sent (`from_agent` equals the caller's actor). A
  foreign key and an unknown key both answer HTTP 404 with the same body, so
  the surface is not an existence oracle;
- `msg_id` and `idem` resolve in that order and `idem` wins when both are
  given; the daemon does not answer 400 for an ambiguous query;
- a human bearer reading its own row is admitted with 200, as implemented.

Adapt responderAuth to the existing authenticated bearer principal. Keep the
rest of the identity endpoint as written: expose transport results as JSON with
integer status and fixed code on errors. Successful inbox returns rows,
including available_at in epoch seconds and string msg_id, kind, from_agent,
to_agent, thread_id, and text for text rows. Include state and taken_claim for
the operator inventory. Successful send returns msg_id and reply_to. Wire
--reply-to, --thread, --idem, --to and --wait to the corresponding operations.
Verify direct agent lookups by id and key before enabling the worker.

Run the isolated Go tests with go test and the explicit new file names in
each package directory. Review the ack and complete adapters with the
actual migration and transaction code before Stage 1.
