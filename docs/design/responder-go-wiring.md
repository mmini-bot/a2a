# Local API integration

The Go wiring is reference material for a reviewer to apply against the
real tree. Only the new files apply mechanically. The proposal identifies
the operations in Section 5. The earlier review cites localapi.go:381-383
and local.go:699. Those positions and package paths need tree verification.
The claim half below is already applied, and its reference file was deleted
in S5c; the remaining sections are still proposal text.

## responder_token.go

At the legacy token-read path cited as local.go:699, register
`tokenFile := flags.String("token-file", "", "bearer file")`
in send, ack, complete, status, inbox, and peers and also in whoami.
After request construction and before dispatch, insert
`if err := ResponderBearer(req, *tokenFile, dataDir); err != nil { return err }`.
Keep bearer selection out of diagnostics and preserve response JSON on HTTP
errors. Map status --idem KEY and status MSG to Section 5.3. Map whoami to
GET /local/v1/whoami. Preserve stdin via --text-file - for send.

## Claim handling (applied; live in internal/daemon/local.go)

Applied, and the reference helper is gone. `ack` and `complete` decide claims
inline in `internal/daemon/local.go` — `takeClaim` (with `take` for the
claim-less ack) and `completeAnsweredFor` — inside the same durable write that
moves the row. `internal/localapi/responder_claim.go` had no production caller:
it was reference-only, so it and its unit test were deleted rather than wired
(ARCH-341 S5c, the follow-up to O1), along with its gofmt drift. The live
behaviour it was meant to describe:

- `ack` with `claim_id` on a `TAKEN` row is idempotent for the same owner and
  claim; any other caller or claim answers 409 `CONFLICT` (the ack path names
  no `ALREADY_TAKEN` code, contrary to §5.2 of the daemon design). A `TAKEN`
  row whose owner is empty — the pre-claim migration form — is not seizable by
  ack at all: `takeClaim` compares the caller, so an empty owner never matches.
- `ack` takes `AVAILABLE -> TAKEN` and records `taken_by`, `taken_claim` and
  `taken_at` in one write. `claim_only` never takes: it answers 404
  `NOT_FOUND` on an `AVAILABLE` row, and without a claim id it refuses before
  the store is consulted.
- `complete` with `claim_id` requires `TAKEN`, refuses a foreign owner or a
  different claim with 409 `CONFLICT`, and admits the pre-claim migration row
  (empty owner and claim) for the first caller that presents a claim — that
  branch is the only reason rows taken before claims are not stranded, and is
  pinned by `TestCompletePreClaimTakenRow` and the migration-row negative test
  in `TestPreClaimTakenRowIsNotSeizableByAForeignClaim`.
- `complete` on a `COMPLETED` row answers an entitled caller 409
  `ALREADY_COMPLETED` without a rewrite and without a second receipt (S5b D2).

`docs/design/responder-daemon.md` §5.2 and §4.4 used to name `ALREADY_TAKEN`,
`CLAIM_MISMATCH` and `taken_by`/`taken_claim` on ack refusals. They now carry an
as-built note recording the live `CONFLICT` answer (ARCH-341 S5d). The code
above is still the contract; those names were the never-wired helper's
vocabulary.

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
