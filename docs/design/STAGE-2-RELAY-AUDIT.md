# Stage 2 readiness audit

**Not ready for Stage 2 exit.** Direct retries work in several tested scenarios. A hub deposit alone cannot mark ordinary mail
`ACCEPTED`, `PROCESSED` or `DONE` in the paths reviewed. The main gaps are recovery after interrupted custody or receipt return,
bounded scheduling and retrieval, and proof with three independently available nodes.

Scope is the relay/service code equivalent to `main` after #29 (`b9442d8`), against `docs/ROADMAP.md:221-291` and `docs/SPEC.md:502-528`.
IMPLEMENTED means the mechanism is present, PARTIAL means a requirement or its evidence is incomplete, and MISSING means
no matching mechanism or scenario was found. Section 2.4 rates **relay test coverage**. Direct tests alone earn no credit there.

## 2.1 Direct delivery

| Deliverable | Status | Evidence and remaining risk |
|---|---|---|
| Startup, wake and connectivity recovery | IMPLEMENTED | Startup requeues interrupted sends and starts peer loops (`internal/daemon/daemon.go:495-501,527-533,931-948`). A ≥15 s excess wall-clock gap clears peer, endpoint and unexpired queued/waiting delays, leaving live in-flight work alone (`internal/daemon/wake.go:14-39,62-109`). A good probe wakes sync and path recovery requeues waiting rows (`internal/daemon/net.go:546-557`, `internal/daemon/daemon.go:1098-1110`). |
| Exponential backoff, jitter and configurable ceilings | PARTIAL | Random delay up to min(300 s, 2 s × 2ⁿ), endpoint bounds 1–30 s before server floors, retry answers capped near deadline (`internal/exchange/exchange.go:72-82,122-131`, `internal/daemon/endpoints.go:26-38,206-219`, `internal/daemon/sync.go:1008-1038`). No configurable ceiling in `internal/config/config.go:78-134`. Peer 429/503 floors can exceed the random cap (`internal/daemon/sync.go:186-210`, `internal/daemon/daemon.go:845-855`). Test configuration and excessive floors alongside existing bounds tests (`internal/exchange/exchange_test.go:8-25`, `internal/daemon/storefail_retry_test.go:75-97`). |
| Concurrent reconnects and work per cycle | PARTIAL | Four outbound slots, first batch up to 64 envelopes or 1 MiB, then 256 or 8 MiB (`internal/exchange/exchange.go:77-88`, `internal/daemon/daemon.go:374-378`, `internal/daemon/net.go:400-413`). Wake signals coalesce on existing loops (`internal/daemon/daemon.go:662-689`). Selection scans, clones and sorts before limiting, and wake can rewrite every eligible row (`internal/store/store.go:725-736`, `internal/daemon/sync.go:36-54`, `internal/daemon/wake.go:80-108`). No cycle budget or many-peer wake burst assertion. |
| Identity, deadline and durable retry state | IMPLEMENTED | Per-message ID, envelope, deadline, attempts, retry count and next offer are stored and reloaded (`internal/store/store.go:62-67,85-109,294-304,700-722`). Retries reuse the envelope and update the row (`internal/daemon/sync.go:59-99,1012-1018`). Wake deliberately clears next offer per `docs/SPEC.md:183-188`. Peer and endpoint backoff is in memory (`internal/daemon/daemon.go:188-198,666-671`). Test restart with nonzero counters and a future retry time. |
| Transient versus permanent failures | PARTIAL | Quota, busy and verified terminal answers have distinct handling (`internal/daemon/sync.go:181-211,952-981,1106-1115`). A 401/403 or invalid response signature still enters service backoff, and pin/config failures can look unreachable (`internal/daemon/net.go:431-472,483-521`, `internal/daemon/endpoints.go:19-24,83-89`). Test persistent denial versus timeout, stop futile retries pending remediation and resume on corrected trust/config. Existing tests cover quota and endpoint failover (`internal/daemon/admission_test.go:233-268`, `internal/daemon/reach_test.go:300-352`). |

**Direct acceptance gaps** (`docs/ROADMAP.md:237-243`). Synthetic wake covers expiry, in-flight exclusion and a due row
(`internal/daemon/wake_test.go:14-53,59-134`). Restart preserves ID/deadline and offline expiry produces no evidence
(`test/acceptance/stage0_lifecycle_test.go:68-96,215-235`). Path restoration checks DUPLEX (`test/acceptance/stage6_test.go:92-151`).
Opt-in S5 polls 200 messages after receiver restart but falls through to reporting even on timeout
(`test/acceptance/perf_test.go:35-55,187-232`). Assert full drain, bounded dial rate and workers, and one logical delivery
through repeated same-process sender and receiver wakes. Inject failed startup requeue writes too. Only `ErrNotDurable`
is reported there, and initiator due counts exclude stranded in-flight rows (`internal/daemon/daemon.go:495-501,899-928`).

## 2.2–2.3 Relay qualification

| Slice | Status | Evidence and missing qualification |
|---|---|---|
| R1 Configuration | PARTIAL | Off/empty defaults, syntax check, hub-only routes and guarded exchange (`internal/config/config.go:58-64,126-128`, `internal/daemon/gateway.go:61-69`, `internal/daemon/net.go:45-51`, `internal/daemon/hubwire.go:21-27,150-153`). Remote calls look up the roster peer at use and pin TLS (`internal/daemon/hubwire.go:236-245,260-266`, `internal/daemon/net.go:359-368,400-413`). No explicit route/kind policy or compatibility check found. Test absent/old hubs, bad identity and zero hub requests when disabled. T7 checks no enqueue and connection tests only check addresses (`test/acceptance/acceptance_test.go:155-177`, `test/acceptance/thirdparty_test.go:46-82`). |
| R2 Durable custody | PARTIAL | Remote requests authenticate before dispatch, bind sender, check roster and signature, then sign `stored` after Put (`internal/daemon/net.go:137-167`, `internal/daemon/hubwire.go:55-86`). Mailbox caps are 64 envelopes or 8 MiB per recipient, 1 MiB per envelope. Repeat deposits for the same sender, recipient and ID require matching bytes, readback and sync (`internal/hub/hub.go:24-35,143-214,343-356`). Reopen, conflict and sync failure have unit tests (`internal/hub/hub_test.go:181-203,259-283`). Local admission and crash durability remain blockers below. Test authenticated submission through restart. |
| R3 Retrieval | PARTIAL | Fetch and ack use the authenticated owner. Deletion also matches sender and ID (`internal/daemon/hubwire.go:103-145`, `internal/hub/hub.go:252-285`). List scans the global index, returns every live match, and fetch encodes them all. No cursor or requested page bound (`internal/hub/hub.go:220-236`, `internal/daemon/hubwire.go:108-117,265-284`). Unit tests isolate owners and senders (`internal/hub/hub_test.go:52-79,144-179`). Test wire authorization, stable pagination, bounded reads and progress past bad entries. |
| R4 Receipts | PARTIAL | Custody separation is **IMPLEMENTED** as traced below. Pickup normally queues the destination receipt durably before deletion (`internal/daemon/hubwire.go:310-326`, `internal/daemon/sync.go:1230-1252`). Local tests reject wrong peers and bad signatures and apply genuine evidence (`internal/daemon/receipt_evidence_test.go:192-205,263-295,316-351`). Missing independent return through the hub, including all three stages, forged hub evidence and failed receipt creation. |
| R5 Recovery | PARTIAL | Deadline/7-day window, sweep, 429 and retry exist (`internal/hub/hub.go:148-150,288-316`, `internal/daemon/hubwire.go:19,89-100,171-221`). The 16-deposit limit follows full selection/sort. Failures get 30 s even on a 60 s quota reply. Test restart, ambiguous success, fairness under saturation and loss after custody. The retry test uses a missing hub (`internal/daemon/relay_review_test.go:113-147`). |
| R6 Operations | PARTIAL | Role, sweep and failure logs plus basic guidance exist (`internal/daemon/daemon.go:389-403`, `internal/daemon/hubwire.go:162-167,201-204`, `docs/operations.md:19`). Status omits custody and next deposit, and waiting text claims nobody delivers during sleep even with relay enabled (`internal/daemon/local.go:1089-1120`, `internal/daemon/waiting.go:20-35`). No relay backlog health/metrics, authenticated drain control or safe removal test found. Test depth, oldest age, errors, drain and disable across restart. |

### Custody, confidentiality and recovery blockers

- **Custody is separate from delivery.** Success writes only `HubDeposited` and clears `HubNext`. Direct selection still includes
  waiting mail (`internal/daemon/hubwire.go:214-221`, `internal/daemon/sync.go:41-44`, `internal/envelope/envelope.go:184-187`).
  Ordinary terminal sync answers require matching signed evidence. Receipt envelopes themselves can receive a bare authenticated
  sync answer (`internal/daemon/sync.go:910-940,952-995`). Hub pickup verifies before dedupe. Standalone receipts require the
  node signature, valid payload/stage and corresponding outbox peer and ID before advancement
  (`internal/daemon/hubwire.go:295-310`, `internal/daemon/sync.go:441-484,629-643,686-702,1067-1105`).
  A signed processed or done receipt can advance independently. Neither transition follows from storage.
- **Transit payloads stay opaque on the normal path.** Send seals to the destination roster key. The mailbox stores the entire
  envelope byte-for-byte in base64, including visible parties, kind, timing, plaintext hash and blob metadata
  (`internal/daemon/sync.go:1154-1180`, `internal/envelope/envelope.go:104-146,340-360`, `internal/hub/hub.go:195-214,229-236`).
  No transit decryption or transfer of destination private keys was found. A hub can also act as recipient for its own mail
  (`internal/daemon/hubwire.go:251-258,295-310`, `internal/daemon/sync.go:378-400`). A compromised hub can observe metadata or withhold mail.
  Remote admission checks nonempty `ct` and the signature. It leaves scheme, key binding and ciphertext validation to the recipient
  (`internal/hub/hub.go:61-90`, `internal/daemon/hubwire.go:55-82`, `internal/envelope/envelope.go:267-303`).
  This does not prove every signed input is recipient-encrypted. The fixture checks byte fidelity (`internal/hub/hub_test.go:16-55`).
  Test distinct keys and malformed signed inputs. No kind or attachment filter restricts waiting rows to the recommended inline scope.
  File references can travel, blob bytes still need a separate path (`internal/daemon/local.go:559-575`, `internal/daemon/hubwire.go:171-181`,
  `docs/design/agreed-requirements.md:89-90`, `docs/ROADMAP.md:258-260`).
- **Durability and retry.** Put and duplicate confirmation discard the durability grade. Journal-only platforms can return nil
  despite a rename that may roll back, with no mailbox journal shown (`internal/hub/hub.go:203-214,343-355`,
  `internal/fsutil/fsutil.go:28-32,48-57,67-77`). The client ignores the signed success body's stored ID
  (`internal/daemon/net.go:515-521`, `internal/daemon/hubwire.go:240-245`). Recorded custody suppresses further deposits even
  after disk loss, a documented limitation (`docs/design/agreed-requirements.md:63-66`). Direct delivery or expiry remains.
  A lost reply plus sender restart also risks a 409 because reload can indent raw JSON while Put compares exact bytes
  (`internal/store/store.go:294-304,501-516`, `internal/daemon/hubwire.go:96-97,240-245`, `internal/hub/hub.go:161-165`). Reproduce this before changing duplicate rules.
- **Receipt loss.** If acceptance receipt creation fails, the receiver can return rejection without receipt before commit.
  Pickup only checks durability for nonempty receipts and can then ack/delete the original
  (`internal/daemon/sync.go:714-718,741-744`, `internal/daemon/hubwire.go:310-326`). Separately, processed and outcome transitions
  share one pending receipt slot. A failed promotion can be overwritten, and ordinary promotion accepts `ErrNotDurable`
  (`internal/daemon/local.go:950-961,1068-1081`, `internal/daemon/sync.go:1219-1224,1280-1311`). Test both failures and a sender
  offline beyond the receipt's 24 h lifetime but within the original seven-day limit (`internal/daemon/sync.go:1184-1189`, `internal/daemon/local.go:480-485`).
- **Availability.** With a listening sender and listenerless destination, `THEY_DIAL` holds outgoing mail even if the destination
  never calls. Only `WAITING_PATH` deposits (`internal/pairmode/pairmode.go:96-118`, `internal/daemon/sync.go:131-136`,
  `internal/daemon/daemon.go:919-929,1098-1113`, `internal/daemon/hubwire.go:171-181`). Test the reverse receipt direction too.
  Also, sequential 8 s deposit and pull budgets run inline before deadline enforcement using a pre-exchange timestamp
  (`internal/daemon/daemon.go:1065-1079`, `internal/daemon/hubwire.go:154-161`). A slow hub can delay local expiry.

## 2.4 Failure isolation

**Three independently controlled roles — MISSING.** The acceptance bench builds A and B (`test/acceptance/harness.go:330-355,385-404`).
Pickup tests co-locate the mailbox with B or A (`internal/daemon/relay_review_test.go:65-98`, `internal/daemon/receipt_evidence_test.go:316-345`).
The deposit helper passes a peer ID straight to the handler (`internal/daemon/relay_review_test.go:261-266`). No matching three-node
relay suite was found. All nine cases below still need that suite (`docs/ROADMAP.md:275-291`).

| Required case | Status | Closest evidence and missing assertion |
|---|---|---|
| Endpoints never overlap | MISSING | `test/acceptance/stage0_lifecycle_test.go:68-96` brings both back. Alternate A+H, H+B, H+A and verify offline receipt signatures. |
| Hub fails before/after durable submission | PARTIAL | `internal/hub/hub_test.go:181-203,259-283` covers reopen and sync failure. Kill before write, after commit before reply, and after reply. Check one recoverable copy and no false success. |
| Destination disconnects after persistence before receipt | PARTIAL | `internal/daemon/relay_review_test.go:300-325,430-452` tests receipt queue durability. `test/acceptance/acceptance_test.go:111-153` drops a direct response. Interrupt real pickup between commit, durable queue and ack, then verify redelivery. |
| Direct path returns with relay copy pending | MISSING | `internal/daemon/relay_review_test.go:149-167` guards a state update only. Race both paths in both orders and assert one inbox action and stable evidence (`internal/daemon/sync.go:644-674`). |
| Hub replays, drops, delays or modifies | PARTIAL | `internal/daemon/relay_review_test.go:83-110` and `internal/daemon/receipt_evidence_test.go:326-350` inject bad local entries. Exercise each fault over the wire, including replay of valid bytes, delayed expiry and silent discard. |
| Membership/authorization changes in queue | MISSING | Current signing keys are checked on pickup (`internal/daemon/daemon.go:719-733`, `internal/daemon/hubwire.go:300-309`). Rotation test uses direct sync (`internal/daemon/keyid_test.go:95-145`). Change membership, agent authorization and keys between deposit and fetch. |
| Storage reaches capacity | PARTIAL | `internal/hub/hub_test.go:81-128` checks count, other recipient and expiry. Exercise byte cap, wire 429, retained sender row, freed capacity and eventual drain. |
| Malformed entry precedes valid mail | PARTIAL | Forgery before genuine mail works locally (`internal/daemon/relay_review_test.go:83-110`). Test malformed base64/JSON, bad signature and valid tail across pages, without deleting unverified copies (`internal/daemon/hubwire.go:277-284,295-309`). |
| Remove configuration with work outstanding | MISSING | Disablement gates exchange and sweep (`internal/daemon/hubwire.go:150-168`). Restart with pending and deposited rows, verify direct fallback or visible expiry, retained mailbox cleanup and safe re-enable or hub replacement. |

## SPEC drift and decisions

- **Local deposit bypass.** `docs/SPEC.md:521-525` requires bad signatures to be refused. A hub depositing its own row checks
  claimed sender then calls Put without the remote signature or current-recipient checks
  (`internal/daemon/hubwire.go:60-82,225-235`, `internal/hub/hub.go:61-90,143-150`).
- **Wake and startup.** `docs/SPEC.md:183-188` says retry immediately. Wake clears `NextAttempt`, leaving future `HubNext` in force
  (`internal/daemon/wake.go:93-104`, `internal/daemon/hubwire.go:173-181,204-210`). The first hub poll bypasses direct startup
  jitter (`docs/SPEC.md:139-142`, `internal/daemon/daemon.go:410,931-938,1055-1072`). Clarify whether first contact includes the hub.
- **Routing ambiguity.** `docs/SPEC.md:165-166,509-517` needs an explicit relay-on declared-gap exception. `--require-path`
  rejects an initial gap, but no flag survives enqueue to prevent later deposit after path loss
  (`internal/daemon/local.go:462-479,590-602`, `internal/daemon/daemon.go:1098-1106`, `internal/daemon/hubwire.go:173-181`).
  Decide whether that guarantee lasts for the message lifetime. The existing test covers only submission (`internal/daemon/relay_review_test.go:29-43`).
- **Wire contract.** `docs/SPEC.md:129-136,604-615` requires signed responses. Hub errors use plain HTTP errors, and non-200
  responses bypass verification (`internal/daemon/hubwire.go:89-100`, `internal/daemon/net.go:492-521`). Admission reads the bounded body before checking for auth
  (`internal/daemon/net.go:122-140`), reversing the order in `docs/SPEC.md:723-727`. B.5 ends at blobs
  (`docs/SPEC.md:781-793`), omitting hub formats. The answer and receipt lists omit `undeliverable`
  (`docs/SPEC.md:223-225,755-763`, `internal/daemon/sync.go:707-716,1106-1115`).
- **Retention on disable.** Expired entries are hidden while serving, but disabling the hub stops cleanup of existing files
  (`docs/SPEC.md:519-522`, `internal/daemon/daemon.go:389-402`, `internal/daemon/hubwire.go:150-168`, `internal/hub/hub.go:229-236,288-315`).
  Specify draining and deletion when retiring a hub. Pagination and configurable ceilings are roadmap additions, outside §12.

## Smallest next slices, in order

**Release blockers**

1. Add one three-daemon test with only the hub (H) listening and one encrypted text from A to B. Verify zero hub requests with relay off, then alternate availability,
   restart H after custody, inspect A's unchanged state/history, drain B's receipts through H and verify them offline at A.
2. Add admission and receipt-failure tests. Share local/remote validation, enforce eligible routes and kinds, validate the custody ID,
   and retain ordinary mail at H until B has durably queued its signed answer. Preserve all owed receipt stages.
3. Inject the crash boundaries above. Ensure restart-stable retries and durable custody on supported platforms, handle missing
   custody and one-way routes, and isolate slow hub work from expiry. Complete all nine failure cases, including quota and revocation.
4. Bound mailbox reads by recipient and cursor. Independently gate direct recovery on repeated wakes, bounded queue work,
   configurable backoff within agreed SPEC limits, and permanent-error handling.
5. Expose custody, backlog, age and retry failures. Document and test authenticated operations, safe drain/removal and mixed versions.

**Nice-to-have coverage** after those gates includes longer randomized outage sequences, more backlog sizes and clock-gap boundary sweeps.

## Verification limits

Go 1.26.0 on Linux. Hub and exchange package tests passed. The audit workspace's service fake lagged the branch that adds
`SCM.Update`; with only that test file excluded via a temporary Go overlay, selected wake, retry timing, receipt evidence,
receipt durability, waiting and required-path tests passed. Vet passed for hub and exchange and for daemon with that overlay.
Loopback sockets were denied, blocking three listener-based daemon tests and four acceptance cases (T6, T7, sender restart,
offline expiry) at setup (`test/acceptance/harness.go:271-289,331`). No end-to-end pass is claimed; upstream CI on the same
code covers build/unit/acceptance but not the missing three-node relay suite described here.

## Remediation progress (2026-12-19)

This appendix records work after the audit snapshot; the findings above are kept as written.

Merged slices:

- #31: three-node relay acceptance coverage (disabled, delivery, hub restart).
- #32: shared local/remote admission validation, receipt failure and stage
  preservation, custody ID checks.
- #33: custody crash boundaries, restart-safe retries, slow-hub isolation,
  THEY_DIAL delivery and durability reporting.
- #34: bounded mailbox pagination with recipient cursors and progress past
  malformed entries.
- #35: quota Retry-After handling, capacity/freed-capacity drain, relay
  retirement and visible expiry.
- #36: hub wire faults (tamper, replay, silent discard) and removed-member
  fetch refusal.
- #37: status custody/retry fields and accurate relay waiting text.
- #38: direct vs relay race coverage in both orders.
- #39: custody across recipient encryption-key rotation.
- #40: health relay backlog counters (pending, custody, retry due, age, next
  deposit).
- #41: legacy deposit request compatibility.
- #42: ack failure redelivery without duplicate inbox rows or receipt drift.
- #43: disabled hub mailbox retention and explicit re-enable sweep.
- #45: direct delivery pauses harmful retries on persistent 401/403 or
  unverifiable response signatures; a newer roster sequence or restart resumes
  from clean backoff.
- #47: peer 429/503 Retry-After floors are bounded by the same 300-second
  protocol ceiling as ordinary backoff.
- #48: optional config `backoff_cap_sec` (1..300 s) lowers the direct-retry
  and Retry-After ceiling for that node; defaults to 300 s.
- #49: direct sync selects a bounded prefix of the outbox without cloning or
  sorting the whole backlog; wake from sleep skips rows whose retry time is
  already zero.
- #50: persistent hub mailbox generations reported on opt-in deposit/fetch;
  a generation change clears stale custody for safe idempotent re-deposit,
  while legacy request/reply shapes stay unchanged; journal-only platforms get
  a flushed, replayable mailbox journal covering deposits and deletions; and
  authenticated hub control API/CLI (`a2a relay status|drain|resume|retire`)
  pauses deposits while draining and retires only an empty mailbox. Covered by
  hub/daemon/acceptance tests.

Still open before a Stage 2 exit claim:

- No known blocking items from the original audit remain in this appendix;
  re-audit after the remediation slices for a Stage 2 exit decision.

## Stage 2 exit status (2026-12-20)

Stage 2 relay qualification is complete for the audited scope. The five release
blocker slices above are closed by #31-#50, and the full 10-job CI (build and
unit tests, acceptance, fuzz, English-only, vulnerability check, responder,
and macOS/Windows service lifecycle) is green through #50 on `main`.

- Three-node acceptance with H only online: #31.
- Admission, custody IDs, receipt durability and staged receipts: #32, #33, #42.
- Crash boundaries, wire faults, quota/capacity, membership/key rotation and
  mailbox loss: #33, #35, #36, #38, #39, #43, #50.
- Bounded retrieval and direct recovery: #34, #45, #47, #48, #49.
- Operator visibility, safe removal, drain controls and mixed-version
  compatibility: #37, #40, #41, #43, #50.

The original audit's remaining nice-to-have items (longer randomized outage
sequences, more backlog sizes, clock-gap boundary sweeps) are coverage depth,
not open release blockers.
