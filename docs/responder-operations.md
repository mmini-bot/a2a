# Responder operations and peer acceptance

Disable the old job without deleting it. Wait one tick plus 60 seconds,
verify no active run and no fresh TAKEN row, and record the job id. Run
doctor, start the service, and verify heartbeat and the first canary.

Provision two disposable nodes with separate data directories. Supply
their local API endpoints, bearer file paths, and expected scopes to
acceptance.py. Mint a human identity on the sending node and an agent
identity on the receiver. Use stdin for every message. Record arrival,
ack, first send, confirmed answer, completion, and heartbeat timestamps.

1. A1/A2. Send a canary, then send another while a controlled backend holds
   the first prompt for 90 seconds. Verify ack within 30 seconds and
   first-attempt answers within 300 seconds.
2. A3/A4. Send three prompts with the same thread id. Restart before the
   third. Ask for the first conclusion and compare the answer to memory.
3. A5/A6. Replay one inbound id three times and inject process kills after
   daemon ack and after send commit, before the journal update. Restart
   with the same data and count answers and turns by inbound id.
4. A7/A17. Claim a row with a separate UUID before the responder ack.
   Confirm CONFLICT and compare the stored winner. Expire another row
   before ack and release a separate owned row before complete. Confirm
   FAILED and QUARANTINED respectively.
5. A8/A9. Return a provider authentication failure. Confirm failed without
   done. Block the brain, submit 21 messages and one from another peer,
   inspect busy rejections and verify the breaker counts failed calls.
   Then send sequentially to the hourly cap and confirm only answers count.
6. A10/A11. Restart the API during ack and during send, then restore it.
   Inject a journal failure ahead of ack and inspect the shared inbox.
7. A12/A13. Soak for 24 hours with 20 canaries. Check duplicates, unmatched
   ids, and heartbeat gaps under two minutes. Stop within 60 seconds,
   reconcile rollback, then re-enable the old job and send a cron canary.
8. A14. Use a disposable literal in an input and in a controlled backend
   answer. Inspect the prompt snapshot, outbox, memory, and audit for the
   literal. Confirm the guard rejection and the record refusal.
9. A15/A16. Query an own send by id and key and a foreign send by id.
   Expect 200, 200, and 403. Send as an agent and verify PARKED without
   ack. Dismiss one parked row and advance another through TTL.

Keep the second node's auto-answer job disabled during the first node's
seven-day gate. Apply all Section 9.4 criteria again over seven days on
the second node, including the L3 read isolation check.
