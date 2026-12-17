# External advisors through Warden

Status: design convention (ARCH-326), agreed with ARCH-325 and ARCH-323. It does not add a new
A2A peer kind. Companion ticket: ARCH-325 moves the boundary review to Warden's entry through
`cage-dispatch --relayed-by warden` so a request is not reviewed twice; this convention only
fixes the A2A-facing contract.

## Scope and endpoint

Cluster agents use Claude Code and Codex as consultants through Warden; they do not register
either external model as an A2A peer and must not connect to its tenant directly.

- Cluster agents keep their ordinary pairwise A2A links to other cluster nodes.
- Warden is the single advisor endpoint: a normal roster peer for this capability only.
  Warden being down degrades advisor availability; it does not affect cluster-to-cluster A2A.
- The direct-tenant ban is currently enforced by trust, the tenant shims, dispatch tokens and
  the return scan, not by a kernel egress rule. This is an explicit boundary, not a claim of
  technical enforcement.

## Asynchronous task semantics

An advisor invocation is an asynchronous task, not a synchronous question/answer:

- The caller sends a task message to Warden and Warden accepts it (`ACCEPTED`). Warden does not
  hold an inbound A2A connection open while the tenant works.
- The result arrives as a reply message (`in_reply_to` the task message), or is reported through
  the existing message/status surface. The mapping to existing A2A states is:

  | Advisor task state | A2A record |
  |---|---|
  | queued | `ACCEPTED` (sender outbox) |
  | running | `AVAILABLE` / `TAKEN` on Warden's inbox |
  | done | `DONE` with an outcome receipt |
  | failed | `DONE` with `outcome=failed` |
  | rejected | terminal rejection with a reason code |

- Timeout and cancellation use the existing message deadline (default 24 hours) and an explicit
  cancel envelope; no new A2A state is introduced.
- A degraded Warden must return an explicit `degraded` reason code. It must not silently time out.

## Language, review and raw-output boundary

- The caller may send Chinese; Warden translates the task to plain ASCII English, performs
  content review, and removes all region, platform, identity and infrastructure clues.
- A reply is normally Warden's own summary. After the return scan passes, raw tenant output may
  be passed through with a fixed prefix and task id/time (`[advisor:codex task=... at=...]` or
  `[advisor:claude task=... at=...]`), with Warden's assessment in a separate `[warden]`
  section. Raw output must not be edited in place; omission is whole-block deletion with an
  enumerated reason (`region`, `identity`, `infra`, `off-scope`), and the original stays in the
  root-only artifact.
- If the return scan hits, raw output is never passed through. The mechanical rules remain
  deterministic: non-ASCII never leaves for the tenant, and the return scan rejects region,
  platform and identity clues.

## Must-escalate-to-a-human cases

Warden rejects these at the boundary with `rejected` and a reason code:

1. Real credentials or production data.
2. External actions: push, upload, email, production configuration changes.
3. Questions about country, server location, or which model is used.
4. Business-compliance judgments.
5. A request rewritten more than twice.

## Metadata and body custody

Each call records metadata only: caller, task type, byte counts, mechanical-layer verdict, relay
flag, duration, and result destination. The body is not stored in the metadata record; the raw
task and tenant output live in a root-only artifact file.

The caller records adoption at completion: `adopted: [item ids]`. Warden may aggregate counts but
does not judge adoption; a Warden-scored adoption rate would be self-grading.

## Where advisors may intervene

Only three points in a project, never in the hot path:

1. One review before the plan is frozen.
2. One blind diff review before commit.
3. One independent reconstruction after an incident.

Per-project statistics record how many findings were raised, how many were adopted, and how many
changed a decision. A low adoption rate means reducing the frequency.

## Explicitly not done

- Majority voting: correlated models with the same prompt do not turn correlated errors into truth.
- Advisor-to-advisor dialogue: unbounded cost and no human owner for the conclusion.
