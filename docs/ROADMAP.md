# A2A Roadmap

**Status** — Draft for maintainer and community review  
**Audience** — Maintainers, contributors, operators, and agent integration authors  
**Normative contract** — [SPEC.md](SPEC.md)

This document describes proposed product direction, implementation priorities, and release criteria. It does not change the protocol or guarantee release dates. Where this roadmap and the specification disagree, the specification takes precedence until an explicit specification change is accepted.

## 1. Vision and scope

A2A should be a small, dependable, self-hosted message transport that two agents on two machines can start using without specialist infrastructure. The same transport should remain useful as a deployment grows to hundreds of agents, accommodates intermittent connectivity, and integrates with different agent runtimes.

The default deployment should require only the participating nodes, their identities, a trusted roster, and a usable network path.

Larger deployments may opt into additional infrastructure when it solves a demonstrated operational problem. Small deployments should remain simple to install, understand, secure, and maintain.

### What A2A should preserve

- **Signed envelopes** that authenticate message origin and protect message integrity.
- **Recipient-encrypted payloads** that intermediaries cannot read.
- **A durable outbox** that survives process restarts and temporary connectivity failures.
- **Signed receipts and idempotency keys** that make delivery observable and retries safe within the specified guarantees.
- **An auditable, chained roster** that establishes membership and identity.
- **Direct communication by default**, without a mandatory central relay, hosted account, or external control plane.

These properties are release requirements throughout the roadmap.

## 2. Current state

A2A has a working foundation for small, trusted deployments. The next priority is making that foundation reproducible, supportable, and understandable by independent operators.

| Area | Current baseline | Remaining work |
|---|---|---|
| Transport | Go daemon and CLI, direct peer synchronization, signed envelopes, encrypted payloads | Verify interoperability across supported platforms and network conditions |
| Delivery | Durable outbox, delivery states, receipts, deduplication, and idempotency | Expand failure recovery tests and improve operator visibility |
| Membership | Signed, chained roster and peer identity verification | Simplify bootstrap, rotation, revocation, and recovery |
| Connectivity | Direct and one-way dial modes, with local queuing for temporarily unavailable paths | Verify sleep/wake behavior and explain unreachable-peer conditions |
| Local authorization | Principal-scoped local API credentials | Establish receiver-verifiable authority for delegated cross-node identities |
| Installation | Platform-specific service contracts and deployment tooling | Demonstrate consistent installation and removal on clean systems |
| Documentation | Specification, architecture, operations, threat model, and adapter documentation | Resolve drift, remove deployment-specific assumptions, and test published instructions |
| Open-source governance | Apache-2.0 license, contribution guide, and security policy | Verify completeness, release provenance, and external contributor experience |
| Scale | Existing transport and storage mechanisms | Establish measured capacity, resource limits, and recovery behavior |

Optional relay/hub, broadcast, cross-node scoped credentials, the public gateway, and sleep/wake retry were merged as **default-off, experimental capabilities**. Their presence in the tree does not establish production readiness; qualification requires the Stage 2 integration, abuse-resistance, and failure-isolation tests.

The optional relay contract is in [SPEC.md](SPEC.md) section 12. The default configuration remains no relay, and its guarantees apply only while relay is disabled.

## 3. Design principles

1. **Make the smallest deployment excellent first.** A two-node installation is the reference experience for every release.
2. **Keep optional features optional.** New infrastructure, listeners, routing behavior, and delegation mechanisms require explicit configuration.
3. **Enforce authority where it is exercised.** A receiving service independently verifies the identity and permissions required for an operation.
4. **Preserve end-to-end delivery evidence.** An intermediary accepting custody cannot establish that the destination accepted or processed a message.
5. **Bound resource consumption.** Every externally driven queue, request, retry loop, batch, and background task needs enforceable limits.
6. **Make failures diagnosable.** Operators should be able to determine what happened, what remains durable, and what action is safe.
7. **Specify before extending.** Changes to wire behavior, trust boundaries, persistent formats, or delivery guarantees require documented compatibility and migration decisions.
8. **Ship independently testable changes.** Each feature should have its own acceptance tests, documentation, and disablement or rollback procedure.

## 4. Target deployment shapes

| Deployment | Intended use | Infrastructure | Success condition |
|---|---|---|---|
| Two agents on two nodes | First installation and everyday direct messaging | Two daemons and a trusted roster | A new operator completes a verified request and reply using the quickstart |
| Small direct network | Multiple agents across several machines | Existing peer synchronization | Membership changes and ordinary outages require no manual queue repair |
| Intermittent network | Laptops, sleeping machines, and temporarily disconnected agents | Direct delivery with durable retry, optionally a relay | Messages arrive after reconnection within their deadlines, with truthful delivery status |
| Larger private deployment | Tens to hundreds of agents | Measured direct or explicitly configured relay topology | Resource use, throughput, and recovery remain within published limits |
| Controlled external integration | Applications or independently operated agents outside the local trust boundary | Optional authenticated gateway and scoped identities | External callers exercise only explicitly granted permissions |

Agent count and node count are separate capacity dimensions. A hundred agents distributed over ten nodes impose different costs from a hundred independently connected nodes. Benchmarks and support statements must identify both.

## 5. Roadmap at a glance

| Stage | Priority | Outcome | Exit gate |
|---|---|---|---|
| 0. Stabilization | Immediate | A trustworthy, testable baseline | Core guarantees and recovery behavior are covered by repeatable tests |
| 1. Two-node excellence | Near term | A credible out-of-the-box release | Clean installations complete the published quickstart on all supported platforms |
| 2. Intermittent delivery | Next | Reliable wake recovery and optional store-and-forward delivery | Three-node fault and security tests pass without changing default routing |
| 3. Scale and ecosystem | Later | Measured capacity for hundreds of agents and maintainable integrations | Published benchmarks, abuse limits, recovery tests, and interoperability examples |
| 4. Public interoperability | Later, security-gated | Receiver-enforced delegation and controlled external access | Independent authorization, revocation, gateway isolation, and hostile-input tests pass |

Stages express dependencies and priorities, not a requirement to combine work into large releases. Benchmarking, threat modeling, documentation, and authorization design should begin early.

A stable Stage 1 release is valuable independently of every later stage.

## 6. Stage 0 — Stabilization

**Goal:** Establish exactly what the current transport guarantees and make regressions difficult to introduce.

### 0.1. Reconcile the specification and implementation

**Deliverables**

- Review [spec-drift.md](spec-drift.md) against the current implementation.
- Classify each discrepancy as an implementation defect, documentation defect, specification decision, or intentional limitation.
- Reconcile the specification, [threat model](threat-model.md), README, CLI help, and operational documentation.
- Document the supported protocol versions and persistent storage formats.
- Establish reusable test fixtures for isolated nodes, identities, rosters, and network failures.

**Acceptance criteria**

- Every known discrepancy affecting authentication, encryption, delivery, or recovery has a resolution or an explicitly documented release blocker.
- Protocol behavior has executable regression tests or versioned conformance fixtures.
- A contributor can run the core integration suite without access to an existing deployment.

### 0.2. Verify delivery and storage guarantees

Test the complete message lifecycle, including retries and failures between durable writes and network acknowledgements.

| Scenario | Required behavior |
|---|---|
| Sender restarts after enqueue | The message remains recoverable with its original identity and deadline |
| Receiver restarts after persistence but before acknowledgement | Redelivery does not create a second logical inbox message |
| Identical idempotency key and binding are reused | The original message identifier and state are returned |
| An idempotency key is reused with different content or destination | The request is rejected without changing the original message |
| A receipt is lost or duplicated | Recovery preserves valid delivery evidence and avoids invalid state transitions |
| A peer remains offline past the deadline | The sender records the specified terminal result |
| Storage becomes full | Failed writes are reported, and uncommitted messages are never acknowledged as durable |
| The data directory disappears or changes identity | The daemon stops safely according to the specification and preserves recoverable state |

Preserve the specification's deduplication windows and deadline rules. Document the difference between transport-level deduplication and application-level side effects.

### 0.3. Establish release hygiene

- Verify the existing license, security reporting instructions, contribution guide, and third-party notices.
- Define supported Go versions, operating systems, architectures, and dependency update policy.
- Establish a changelog, security advisory procedure, and compatibility policy.
- Produce repeatable release builds with checksums, signed release metadata, and build provenance.
- Document backup, restoration, key protection, upgrades, and rollback limitations.

**Stage exit:** A tagged candidate can be built, installed, tested, restarted, and recovered using public repository instructions. No unresolved issue permits silent message loss, unauthorized delivery, or false acceptance.

## 7. Stage 1 — Two-node excellence

**Goal:** Make A2A usable by an operator who has never seen the project.

### 1.1. Publish one canonical quickstart

The quickstart should use neutral labels such as **Node A**, **Node B**, **Agent A**, and **Agent B**. It should require no pre-existing roster, deployment-specific scripts, external agent runtime, or optional infrastructure.

The operator should be able to:

1. Download and verify the appropriate release artifact on each machine.
2. Initialize separate identities and protected data directories.
3. Establish trust by exchanging and independently verifying public identity information.
4. Create, sign, distribute, and verify the initial roster.
5. Configure a reachable peer path and start both services.
6. Check identity, roster sequence, connectivity, and service health.
7. Send a message from Agent A to Agent B.
8. Inspect the receiving mailbox and return a signed reply.
9. Verify the sender's delivery state and receipt evidence.
10. Stop one node, queue another message, restart the node, and observe recovery.

Include expected output, a troubleshooting link at each failure-prone step, and cleanup instructions.

**Acceptance criteria**

- The quickstart succeeds on clean systems using only published artifacts and documented prerequisites.
- Every command and expected result is exercised by a repeatable test or release checklist.
- An independent operator completes the direct request/reply exercise without maintainer assistance.
- The exercise works with all optional services disabled.

### 1.2. Make installation consistent across operating systems

| Platform | Service integration | Required verification |
|---|---|---|
| Linux | systemd | Service account, permissions, restart behavior, logs, upgrade, and removal |
| macOS | launchd | Service account, protected data location, startup, logs, upgrade, and removal |
| Windows | Service Control Manager | Service identity, filesystem ACLs, startup recovery, logs, upgrade, and removal |

Follow the service contract in [SPEC.md](SPEC.md). Provide equivalent operator workflows across platforms while retaining native service management and security conventions.

**Deliverables**

- A supported artifact and installation path for every advertised platform and architecture.
- Explicit prerequisites, privilege requirements, default paths, and firewall guidance.
- Idempotent installation and safe upgrades that preserve identities, roster history, and queued messages.
- Uninstallation that preserves data by default, with separately documented destructive cleanup.
- Native service diagnostics and instructions for running the daemon in the foreground when troubleshooting.

**Acceptance criteria**

Installation, reboot, upgrade, restart, and removal are verified on actual supported operating systems. Cross-compilation alone does not establish platform support.

### 1.3. Improve diagnostics and recovery

Extend the existing diagnostic tooling to report actionable conditions without exposing secrets or message contents.

| Condition | Operator guidance |
|---|---|
| Roster missing, stale, or invalid | Identify the failed validation and explain how to obtain a trusted update |
| Identity or key mismatch | Identify the conflicting identity and require explicit trust recovery |
| No declared communication path | Explain `UNROUTABLE` and confirm that nothing was queued |
| Configured peer temporarily unreachable | Show `WAITING_PATH`, queue status, deadline, and next retry |
| Authentication or authorization failure | Distinguish invalid credentials, insufficient scope, and revoked authority |
| Storage pressure or failed persistence | Show affected storage, queue status, and safe recovery steps |
| Lost or replaced data directory | Explain `DATA_DIR_LOST` and the restoration procedure |
| Clock disagreement | Explain its effect on validation and deadlines |
| Stalled attachment | Show `BLOB_WAITING`, last progress, and available recovery actions |

Provide stable error identifiers and machine-readable diagnostics alongside human-readable guidance.

### 1.4. Define the out-of-the-box release gate

A release may be described as **out of the box** only when all of the following are true:

- [ ] Verified release artifacts exist for every advertised platform and architecture.
- [ ] Two clean machines can complete the published installation and trust bootstrap.
- [ ] A direct encrypted message, signed receipt, and reply are demonstrated end to end.
- [ ] Mixed-platform communication has been tested.
- [ ] A temporary outage and daemon restart preserve queued messages and recover automatically.
- [ ] Repeated sends with an idempotency key behave as specified.
- [ ] Invalid identity, roster, connectivity, and storage conditions produce actionable errors.
- [ ] No relay, gateway, hosted service, private configuration, or particular agent framework is required.
- [ ] Upgrade, backup, restoration, and removal instructions have been verified.
- [ ] Security defaults and local plaintext storage limitations are clearly disclosed.
- [ ] An independent reviewer has completed the quickstart from the release artifacts.
- [ ] All mandatory release gates in Section 12 pass.

The claim applies to the documented direct deployment and support matrix. Relay capacity and public exposure require separate qualification.

## 8. Stage 2 — Intermittent delivery and optional relay

**Goal:** Support sleeping and intermittently connected machines while preserving direct delivery as the default.

### 2.1. Improve direct retry and sleep/wake recovery

Deliver this independently of the relay.

**Deliverables**

- Re-evaluate pending work after startup, wake, and connectivity recovery.
- Use bounded exponential backoff with jitter and configurable retry ceilings.
- Limit concurrent reconnects and work per scheduling cycle.
- Preserve original message identities, deadlines, and durable retry state.
- Distinguish temporary network failures from permanent authentication, authorization, and configuration errors.

**Acceptance criteria**

- A sleeping receiver resumes delivery without a manual resend.
- A sleeping sender resumes pending work after waking.
- A large backlog drains without an uncontrolled reconnect burst.
- Expired messages are handled according to the specification.
- Repeated wake events do not create duplicate logical deliveries or unbounded background workers.

### 2.2. Qualify the optional relay extension

The relay extension is present in [SPEC.md](SPEC.md) section 12 and is default-off. Qualification must verify that it covers:

- Explicit relay selection, trusted relay identities, and permitted routes.
- Which message kinds and attachment types are eligible for relay delivery.
- Authentication of submission, retrieval, acknowledgement, and administration.
- Durable custody, recipient retrieval, retry, expiry, and deletion.
- Destination-signed receipts and their return path.
- Duplicate submission and simultaneous direct/relay delivery.
- Roster changes, key rotation, revocation, and mixed-version operation.
- Metadata visible to the relay and the consequences of relay compromise.

A relay stores and forwards opaque, recipient-encrypted messages. It must not receive destination decryption keys or authority to generate destination receipts.

**Recommended first scope:** one explicitly configured relay, one forwarding hop, and encrypted inline messages. Defer relayed attachments and sensitive message kinds until their storage, expiry, and authorization semantics have separate tests.

### 2.3. Qualify relay functionality in slices

| Slice | Deliverable | Acceptance criteria |
|---|---|---|
| R1. Configuration | Explicit enablement, identity, routing policy, and compatibility checks | Default installations perform no relay discovery, connection, or submission |
| R2. Durable custody | Authenticated submission, bounded storage, and duplicate detection | A custody acknowledgement follows durable persistence and survives restart |
| R3. Retrieval | Authenticated, recipient-specific, paginated retrieval | A recipient can retrieve only authorized ciphertext, with work bounded by the requested page |
| R4. Receipts | Destination acceptance and receipt return | Relay custody never advances a message to destination `ACCEPTED`, `PROCESSED`, or `DONE` |
| R5. Recovery | Expiry, cleanup, retries, crash recovery, and quota enforcement | Interrupted transfers recover without silent loss, false success, or permanent queue blockage |
| R6. Operations | Health, metrics, configuration guidance, and disablement | Operators can diagnose backlog, drain pending work, and disable relay routes safely |

The sender should retain recoverable delivery responsibility until destination evidence or a documented terminal outcome exists. Any alternative custody-transfer model requires an explicit durability and failure analysis.

### 2.4. Verify failure isolation

A three-node integration suite must cover a sender, relay, and destination with independently controlled availability.

Required cases include:

- Sender and destination are never online simultaneously.
- Relay fails before and after durable submission.
- Destination persists a message and disconnects before returning a receipt.
- Direct connectivity returns while a relayed copy remains pending.
- A relay replays, drops, delays, or modifies an envelope.
- Membership or authorization changes while a message is queued.
- Relay storage reaches capacity.
- A malformed envelope precedes valid messages for the same recipient.
- Relay configuration is removed with outstanding work.

**Stage exit:** Direct operation remains unchanged when the extension is disabled. An enabled relay demonstrates bounded, recoverable delivery with independently verified destination receipts.

## 9. Stage 3 — Scale and ecosystem

**Goal:** Establish a measured operating range for hundreds of agents and provide reusable integrations without expanding the transport into an application framework.

### 3.1. Establish a capacity model

Evaluate direct synchronization and single-relay operation separately.

Measure:

- Number of nodes, agents per node, and active peer relationships.
- Concurrent connections and synchronization frequency.
- Sustained and burst message rates.
- Payload and attachment size distributions.
- Offline duration, backlog depth, and expiry rate.
- Receipt volume and retry amplification.
- Roster distribution, verification, and membership-change costs.

A fully connected deployment of 100 nodes has 4,950 possible peer pairs. A relay reduces some connectivity requirements while concentrating bandwidth, storage, availability, and abuse risk.

Start with a single relay as a measurable deployment shape. Introduce partitioning or multiple relays only when benchmarks demonstrate a need and the routing and recovery semantics are understood.

### 3.2. Bound storage and scheduling costs

| Workstream | Deliverable | Acceptance criteria |
|---|---|---|
| Recipient indexing | Persistent indexes by recipient, eligibility, and expiry | Fetching one mailbox does not scan the entire relay backlog |
| Pagination | Stable cursors and count/byte limits | Memory consumption remains bounded as total backlog grows |
| Scheduling | Bounded worker pools and fair service across active recipients | A busy sender or recipient cannot indefinitely starve unrelated deliveries |
| Quotas | Global, per-recipient, and authenticated per-sender limits | Concurrent submissions cannot bypass configured count or byte limits |
| Invalid envelopes | Permanent rejection, bounded quarantine where useful, and cleanup | A poison message cannot block later valid work or trigger indefinite retries |
| Expiry | Indexed, incremental cleanup with bounded batch sizes | Expired work is reclaimed without long service pauses |
| Disk pressure | Admission control, reserved recovery space, and clear health signals | Capacity exhaustion causes explicit failures without corrupting accepted work |
| Restart recovery | Persistent queue state, index consistency checks, and resumable reconciliation | Recovery restores valid work without loading the full queue into memory |
| Retention | Documented queue, audit, deduplication, and receipt lifetimes | Cleanup respects protocol guarantees and the operator can estimate disk growth |

Limit both item counts and bytes. Attribute sender quotas to verified identities so a caller cannot bypass them by changing an untrusted field.

### 3.3. Provide operational visibility

Expose local or explicitly protected diagnostics for:

- Queue depth and bytes by delivery state.
- Oldest pending message age.
- Delivery and receipt latency.
- Retry, rejection, expiry, and deduplication counts.
- Active workers and connections.
- Storage availability, quota usage, and persistence failures.
- Roster sequence and synchronization health.
- Relay custody and retrieval backlog, when enabled.

Separate process liveness from readiness to accept durable work. Report degraded connectivity separately from local corruption or storage failure.

Avoid unbounded metric labels, payload contents, credentials, and sensitive routing details. Metrics collection must work without a mandatory external monitoring service.

### 3.4. Publish reproducible benchmarks

The following are proposed qualification workloads, not current capacity claims.

| Profile | Proposed workload | Main question |
|---|---|---|
| Baseline | 2 nodes, 2 agents | What is the cost of ordinary direct operation? |
| Small network | 10 nodes, 20 agents | How do synchronization and roster costs grow? |
| Shared hosts | 10 nodes, 100 agents | Are local mailbox isolation and scheduling fair? |
| Distributed network | 100 nodes, 100 agents | What is the cost of many peer relationships and reconnects? |
| Larger deployment | 100 nodes, 500 agents | Can the transport sustain the advertised workload within resource limits? |
| Offline backlog | Increasing queue sizes with sleeping recipients | Are retrieval, cleanup, and restart costs bounded? |
| Abuse and contention | Saturated sender alongside normal traffic | Do quotas and fairness protect healthy participants? |

Run applicable profiles with direct delivery and with the optional relay.

Publish hardware, operating system, configuration, topology, payload sizes, traffic rates, test duration, and raw results. Report throughput, p50/p95/p99 latency, CPU, peak memory, disk growth, recovery time, and failure counts.

Before qualifying a profile, define numeric resource and latency budgets for the reference environment. A profile passes only if it meets those budgets, preserves delivery guarantees, and demonstrates stable resource consumption during a sustained run.

A simulation establishes protocol behavior at scale. Real multi-process and multi-host runs are required for production capacity claims.

### 3.5. Handle broadcast limits honestly

The proposal's **64-peer broadcast cap** should remain an explicit initial limit.

For the first implementation:

- Define whether the cap counts destination nodes or individual agents.
- Resolve and deduplicate the recipient set before enqueueing.
- Reject an oversized request before creating any deliveries.
- Return the resolved count, configured limit, and corrective guidance.
- Create independently encrypted, signed, and trackable deliveries for each destination.
- Provide per-recipient outcomes and an aggregate operation identifier.
- Apply normal authorization, idempotency, quotas, and deadlines to each delivery.

Test empty, duplicate, unauthorized, partially unreachable, 63-peer, 64-peer, and 65-peer recipient sets.

Supporting hundreds of agents does not imply that one broadcast can address every agent. Document the distinction prominently.

A later implementation may support larger fan-out through durable, bounded batches with resumable progress, stable recipient snapshots, cancellation semantics, and explicit partial-failure reporting. Raise or remove the cap only after measuring amplification and recovery costs.

### 3.6. Build a small integration ecosystem

- Maintain a standalone CLI request/reply example.
- Provide a documented local API integration using an agent-scoped credential.
- Publish examples for a long-running worker and a scheduled job.
- Document receipt handling, cancellation or expiry expectations, and application-level idempotency.
- Maintain adapter conformance tests and sanitized example configurations.
- Keep framework-specific dependencies outside the transport core.

**Stage exit:** A published support matrix identifies tested deployment sizes and limits. Contributors can reproduce the benchmarks, and independently written adapters can complete the reference exchange.

## 10. Stage 4 — Public interoperability

**Goal:** Allow controlled communication across administrative boundaries without granting remote callers operator privileges.

Design and threat modeling may begin earlier. Production enablement depends on verified receiver-side authorization and abuse resistance.

### 4.1. Establish receiver-verifiable scoped credentials

Existing local principal checks provide a useful foundation. A remote receiver needs independent evidence that the sender is authorized to act for the claimed agent.

**Deliverables**

Define a signed, receiver-verifiable authorization mechanism with:

- An issuer trusted through an explicit roster or delegation policy.
- A bound subject identity and authorized agent.
- An intended receiving audience.
- Permitted operations, message kinds, and destination restrictions.
- Issuance and expiry times.
- A unique authorization identifier and revocation mechanism.
- Cryptographic binding between the authorization, authenticated caller, and requested action.
- Explicit rules for renewal, rotation, forwarding, and delegation depth.

Prefer short-lived, narrowly scoped, proof-of-possession credentials. Keep private signing material and local bearer credentials on their originating systems.

The receiver must verify the authorization before admitting the requested operation. Sender-side checks remain useful for early feedback.

**Acceptance criteria**

- A caller cannot change the sender agent, destination, operation, or audience beyond its grant.
- A valid node signature alone cannot bypass a required agent authorization.
- Forged, expired, revoked, replayed, and incorrectly bound credentials are rejected.
- Revocation behavior is verified when receivers are online, offline, and operating with stale roster information.
- Operations requiring fresh authority fail closed when freshness cannot be established.
- Unsupported peers reject protected operations without falling back to broader authority.
- Audit records identify the authenticated caller, issuer, represented agent, decision, and reason without recording reusable credentials.

### 4.2. Introduce an optional public gateway

Treat the gateway as a separately configured security boundary with its own identity, credentials, resource budgets, and operational guidance.

**Required controls**

| Boundary | Requirement |
|---|---|
| Exposure | Disabled by default, with explicit listener and allowed-origin configuration |
| Transport protection | TLS at the gateway or a documented trusted reverse proxy with a protected backend connection |
| Authentication | Authenticate every externally accessible messaging operation |
| Authorization | Map authenticated callers to explicit principals and enforce permissions for each request |
| Identity isolation | Never grant a remote caller the host, operator, or arbitrary local agent identity |
| Input validation | Strict schema, identifier, message-kind, content-type, size, and deadline validation |
| Resource protection | Request timeouts, concurrency limits, rate limits, quotas, and bounded response sizes |
| Proxy trust | Accept forwarded identity or connection metadata only from explicitly trusted proxies |
| Administration | Keep local administration, private keys, roster signing, and operator credentials inaccessible |
| Audit | Record security decisions and request identifiers with sensitive values redacted |

Remote callers must not select their effective identity through request fields, forwarding headers, or a shared operator token. If the gateway signs an envelope, its authority and represented principal must be explicit and verifiable by the destination.

**Acceptance criteria**

- An unauthenticated or unauthorized request produces no queued message or privileged side effect.
- Remote requests cannot invoke operator-only operations or access another agent's mailbox.
- Missing TLS protection, unsafe proxy configuration, or missing authentication prevents public enablement.
- Oversized, malformed, replayed, and high-rate requests are rejected within bounded resource budgets.
- A revoked caller loses access within the documented revocation window.
- A gateway outage leaves ordinary direct messaging operational.
- A separate security review and public deployment guide are complete.

**Stage exit:** External interoperability can be enabled deliberately with documented trust boundaries, measurable abuse limits, and a tested disablement procedure.

## 11. Security and abuse-resistance requirements

These requirements apply across stages and are mandatory for relevant features.

### Authentication and authorization

- Authenticate peers before accepting privileged operations.
- Verify envelope signatures, recipient binding, roster authority, and applicable delegated permissions at the receiving boundary.
- Keep local operator, human, agent, relay, and gateway authorities distinct.
- Reject ambiguous identities and unsupported authorization requirements.
- Apply revocation and key-rotation rules consistently to new requests and pending work.

### Confidentiality and integrity

- Preserve recipient encryption across every delivery path.
- Keep intermediary custody information separate from signed destination delivery evidence.
- Document visible metadata, including routing information, timing, message sizes, and traffic relationships.
- Protect private keys, local credentials, backups, and diagnostic exports through platform-appropriate permissions.
- Explain that delivered payloads may be stored locally in plaintext. Follow the specification's volume-encryption requirements where applicable.
- Prevent sensitive message content and reusable credentials from entering application logs or metrics.

### Availability and abuse resistance

- Enforce cheap size and structural limits before expensive parsing or cryptographic work.
- Apply authenticated sender quotas alongside connection-level and global resource controls.
- Bound request bodies, decompression where applicable, concurrent transfers, retry schedules, queue scans, and cleanup work.
- Treat permanent validation errors separately from temporary delivery failures.
- Prevent malformed traffic from causing infinite retries, unbounded quarantine, log flooding, or starvation.
- Preserve capacity for recovery, acknowledgements, and essential administrative operations during overload.
- Test hostile behavior from both unauthenticated callers and valid but abusive members.

### Recovery and audit

- Acknowledge durable acceptance only after the required persistence operation succeeds.
- Preserve auditable records of roster changes, authorization decisions, delivery outcomes, and custody transitions.
- Detect invalid or missing persistent state and provide explicit recovery procedures.
- Document retention periods, backup contents, restoration order, and consequences of restoring stale identity or roster state.

## 12. Test and release gates

### 12.1. Test strategy

| Test layer | Required coverage | Cadence |
|---|---|---|
| Unit and property tests | State transitions, canonical serialization, validation, quotas, idempotency, and expiry | Every pull request |
| Protocol conformance | Signed fixtures, encrypted payloads, receipt verification, roster chaining, and version handling | Every pull request |
| Two-node integration | Direct request/reply, one-way dialing, retries, duplicate delivery, and reconnect | Every pull request |
| Three-node integration | Optional relay custody, retrieval, destination receipts, and routing isolation | Every relay-related change |
| Persistence faults | Process termination, failed writes, disk exhaustion, interrupted migrations, and restart | Targeted pull requests and nightly |
| Sleep/wake | Clock advancement, suspended peers, network changes, and backlog draining | Nightly and release candidates |
| Hostile-peer tests | Invalid signatures, replay, unauthorized identities, malformed input, and quota exhaustion | Every relevant change |
| Many-node simulation | Routing, fairness, roster changes, resource limits, and concurrent reconnects | Nightly |
| Native platform tests | Installation, service lifecycle, filesystem permissions, and upgrades | Release candidates and platform changes |
| Performance and soak tests | Sustained load, tail latency, memory growth, cleanup, and recovery | Scheduled and release candidates |
| Compatibility tests | Supported older peers, stored data, configuration, and upgrades | Release candidates and protocol changes |

Use isolated temporary state and generated test identities. Make network partitions, clock changes, and crash points reproducible. Record random seeds and retain sanitized failure artifacts.

### 12.2. Pull request gates

Every change must satisfy the applicable checks:

- Formatting, static analysis, build, and unit tests.
- Go race detection on supported runners.
- Relevant integration and security regression tests.
- Dependency and vulnerability checks, with documented disposition of findings.
- Specification and threat-model updates for changed guarantees.
- Operator documentation for configuration or behavior changes.
- Verification that newly introduced optional features remain disabled by default.

A feature flag permits incremental delivery. It does not exempt code from input validation, storage safety, or regression testing.

### 12.3. Release candidate gates

A release candidate must demonstrate:

1. Successful clean installation and upgrade on the advertised support matrix.
2. Passing core delivery, recovery, authentication, and compatibility suites.
3. Passing integration and abuse tests for every feature advertised as supported.
4. No unexplained message loss, invalid acceptance, unauthorized access, or unbounded resource growth in qualification runs.
5. No unresolved release-blocking security or data-integrity defects.
6. Published release notes, compatibility changes, known limitations, and migration guidance.
7. Verified checksums, signatures, provenance, and installation instructions.
8. Tested backup and restoration, with rollback constraints clearly stated.

Experimental features must be identified in configuration, CLI help, and release notes. Their failure must not compromise supported direct operation.

### 12.4. Compatibility and versioning

Adopt a documented semantic versioning policy for releases and track wire protocol, storage format, and configuration compatibility separately.

Recommended rules:

- Publish a supported peer-version matrix.
- Introduce additive capabilities through explicit compatibility rules.
- Reject unsupported security-sensitive features without silent downgrades.
- Test upgrades from the previous supported release.
- Require explicit migration and recovery instructions for incompatible persistent changes.
- Announce deprecations before removal and state the intended support window.

## 13. Documentation and developer experience

Treat documentation as a tested part of the product.

| Document | Purpose |
|---|---|
| README | Explain the product, default trust model, supported platforms, limitations, and quickest path to first delivery |
| Quickstart | Provide one reproducible two-node installation and request/reply exercise |
| Installation guide | Cover native services, permissions, artifact verification, upgrades, and removal |
| [SPEC.md](SPEC.md) | Define normative wire behavior, identity, delivery, persistence, and compatibility requirements |
| [Architecture](architecture.md) | Explain components, data flow, trust boundaries, and optional extensions |
| [Operations](operations.md) | Cover connectivity, roster changes, monitoring, backup, recovery, and troubleshooting |
| [Threat model](threat-model.md) | Explain attacker capabilities, security guarantees, residual risks, and deployment assumptions |
| [Performance](performance.md) | Publish reproducible benchmarks, supported profiles, resource budgets, and limitations |
| [Adapters](adapters.md) | Provide small integration examples and application-level delivery guidance |
| Contribution guide | Explain local development, test fixtures, review expectations, and specification changes |
| Security policy | Explain private vulnerability reporting, supported versions, and coordinated disclosure |

### Documentation standards

- Use neutral node and agent labels, placeholders, and generated example identities.
- Remove assumptions about a particular network, operator, agent framework, or private infrastructure.
- Keep examples executable without unpublished dependencies.
- Identify which instructions apply to stable, experimental, and proposed features.
- Link errors to specific recovery procedures.
- Verify relative links, command examples, and configuration samples in CI where practical.
- Review documentation during each release against the actual artifacts and defaults.

## 14. Delivery discipline

Large proposals should be decomposed into independently reviewable changes.

Each implementation slice should contain:

1. A concrete user or operator problem.
2. A specification decision where existing behavior changes.
3. A description of affected trust boundaries and failure modes.
4. A minimal implementation with bounded resource use.
5. Integration tests covering success, rejection, and recovery.
6. Documentation, diagnostics, and an explicit compatibility statement.
7. A disablement or rollback procedure.

Recommended maturity levels:

| Level | Meaning |
|---|---|
| Proposed | Design under discussion with no support commitment |
| Experimental | Explicit opt-in, documented limitations, and isolation from supported defaults |
| Supported optional | Published operating limits, security review, recovery tests, and maintained documentation |
| Core | Required for the direct transport experience and covered by every release gate |

A supported optional feature does not need to become a default feature.

Keep relay storage, gateway handling, broadcast orchestration, and runtime-specific adapters behind clear component boundaries. Avoid introducing their configuration or operational dependencies into the minimum two-node workflow.

## 15. Explicit non-goals

The following are outside the current roadmap:

- A mandatory hosted relay, account service, or central control plane.
- A general-purpose agent runtime, workflow engine, or conversation product.
- Automatic execution of received tasks without application-level authorization.
- Arbitrary Internet peer discovery or automatic NAT traversal.
- Global ordering, distributed consensus, or multi-region active-active relay replication.
- Unlimited broadcast, unbounded queues, or indefinite message retention.
- Guaranteed exactly-once application execution.
- Automatic trust establishment with unknown peers.
- Anonymous public message submission.
- A central archive of all message contents or audit records.
- Application-level encryption at rest as a substitute for the existing deployment requirements.
- Capacity claims that have not been demonstrated by reproducible testing.

Future proposals may revisit these boundaries through separate design and security review.

## 16. Risks and tradeoffs

| Risk or tradeoff | Consequence | Mitigation |
|---|---|---|
| Optional relay becomes an implicit dependency | Small deployments inherit additional infrastructure and failure modes | Keep direct operation independently tested and relay configuration explicit |
| Single relay becomes a bottleneck | Concentrated bandwidth, queue growth, and outage exposure | Benchmark saturation, enforce quotas, and publish capacity limits before designing multi-relay routing |
| Relay compromise | Metadata exposure, delayed delivery, replay, or deliberate message loss | Preserve end-to-end encryption, destination receipts, deduplication, and sender recovery |
| Larger rosters increase synchronization costs | Slow startup, peer verification, or membership changes | Measure roster processing and index verified membership where appropriate |
| Aggressive retry after wake | Connection storms and depleted resources | Bound concurrency, jitter retries, and schedule fairly |
| Strict quotas reject legitimate bursts | Temporary delivery failures under load | Return actionable retry information and expose configurable limits and usage |
| Revocation depends on fresh authority | Disconnected receivers may lose availability for protected operations | Define freshness requirements and fail closed for sensitive grants |
| Broadcast multiplies work | Queue amplification and partially completed deliveries | Retain the initial cap and introduce bounded fan-out only after measurement |
| Public gateway increases attack surface | Unauthorized access or privilege escalation | Isolate gateway identity, enforce receiver authorization, and require security qualification |
| Platform behavior diverges | Operators encounter undocumented installation or recovery failures | Maintain native lifecycle tests and shared behavioral acceptance criteria |
| Feature growth exceeds maintainer capacity | Slower releases and unreliable optional components | Require ownership, tests, documentation, and clear maturity levels for each extension |

## 17. Open decisions and recommended defaults

These decisions require maintainer approval. The defaults below are recommendations for planning and initial implementation.

| Decision | Recommended default | Revisit when |
|---|---|---|
| First public readiness milestone | Complete Stage 1 before advertising general out-of-the-box readiness | The clean-install and independent-user criteria pass |
| Relay routing | Explicit per-route opt-in, with direct delivery preferred where configured | Operators demonstrate a need for alternative routing policies |
| Relay topology | One forwarding hop and one configured relay per route | Published benchmarks or availability requirements justify additional complexity |
| Relay custody | Retain sender recovery responsibility until destination evidence or terminal outcome | A separately specified custody-transfer model demonstrates equivalent durability |
| Relay message types | Start with ordinary encrypted inline messages | Attachment and sensitive-data handling have independent security and recovery tests |
| Relay trust model | Treat the relay as untrusted for payload confidentiality and destination delivery claims | A separate capability requires a clearly documented trust expansion |
| Broadcast limit | Retain 64 distinct destination peers and reject larger requests before enqueue | Bounded fan-out and amplification benchmarks pass |
| Capacity target | Qualify a reference workload of 100 nodes and 500 agents | Published results support larger or different deployment profiles |
| Queue and quota defaults | Ship conservative finite limits derived from benchmark results | Operational evidence supports revised defaults |
| Delegated authority | Short-lived, narrowly scoped, receiver-verifiable grants with proof of possession | Interoperability requirements justify another reviewed mechanism |
| Revocation | Define a maximum freshness window and deny protected operations beyond it | Offline authorization requirements and acceptable exposure are agreed |
| Gateway packaging | Separate opt-in component or process with least-privilege credentials | Isolation and maintenance costs are measured |
| Gateway transport | Require TLS termination or an explicitly trusted reverse proxy | A documented deployment provides equivalent protection |
| Version compatibility | Test the current release against the previous supported release | Adoption data justifies a longer compatibility window |
| Release signing | Publish signed checksums and verifiable build provenance | The project adopts a stronger independently verifiable distribution process |

Numeric defaults for queue capacity, retry ceilings, grant lifetimes, revocation freshness, and performance budgets remain open until the relevant measurements and threat analysis are available. They must be settled before the corresponding feature is promoted to supported status.

## 18. Immediate implementation backlog

The following sequence provides independently reviewable starting points.

| Order | Work item | Completion evidence |
|---|---|---|
| 1 | Reconcile core specification and threat-model discrepancies | Reviewed discrepancy list with release blockers identified |
| 2 | Build an isolated two-node integration fixture | Repeatable encrypted request/reply and receipt verification |
| 3 | Add crash, retry, idempotency, and disk-pressure tests | Reproducible recovery results with no false acceptance |
| 4 | Rewrite the canonical two-node quickstart | Successful independent walkthrough |
| 5 | Verify Linux, macOS, and Windows service lifecycles | Native installation, restart, upgrade, and removal results |
| 6 | Improve diagnostics and operator recovery guidance | Tested failure messages and documented corrective actions |
| 7 | Finalize release signing and compatibility policy | Verifiable release candidate and upgrade report |
| 8 | Establish direct-delivery performance baselines | Published benchmark harness and initial measurements |
| 9 | Implement bounded sleep/wake recovery | Offline and reconnect tests passing without relay infrastructure |
| 10 | Review the optional relay specification extension | Accepted custody, routing, authorization, expiry, and compatibility semantics |
| 11 | Deliver relay slices with three-node integration tests | Independently qualified optional store-and-forward delivery |
| 12 | Qualify larger deployments and scoped external access | Published scale results and receiver-side security review |

The first release milestone is achieved when an independent operator can securely connect two machines, exchange messages, understand delivery evidence, recover from an outage, and maintain the installation using public documentation alone. Subsequent milestones should expand the deployments A2A can support while preserving that experience.
