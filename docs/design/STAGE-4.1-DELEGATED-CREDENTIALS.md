# Receiver-verifiable delegation credentials

**Design status** — Reviewed design draft v1  
**Default state** — Disabled  
**Deployment model** — Self-hosted, direct node-to-node transport  
**Credential document version** — `2`, extending the existing credential document  
**Protected protocol version** — `1`

---

## 1. Summary, goals, and non-goals

### 1.1 Summary

Introduce an optional, receiver-verifiable authorization mechanism that allows a caller to perform one precisely defined operation on behalf of an agent.

The design extends the transport's existing issuer-signed credential system. It preserves the existing credential format for its current uses and introduces a new credential document version for protected operations.

A protected request requires three independent forms of evidence.

| Evidence | What it establishes |
|---|---|
| Existing authenticated transport and signed envelope | Which node transmitted the request, which signing identity authenticated the envelope, and whether its contents were modified |
| Issuer-signed credential | Which caller may represent which agent, for which operation, destination, and receiver |
| Caller-signed proof | That the registered caller approved this particular use of this particular credential |

The receiver independently verifies all three forms of evidence against its accepted roster, delegation policy, revocation state, and local restrictions.

The v1 profile uses **short-lived, single-use credentials, exact authorization scopes, and no onward delegation**.

The receiver determines whether an operation requires protection. The caller cannot disable that requirement through message fields, negotiation, omission of evidence, or selection of an alternative transport path.

The design introduces no mandatory centralized service. Existing nodes may provide issuance and status functions using explicitly authorized keys and durable state.

### 1.2 Goals

- Establish authorization evidence independently verifiable by the receiver.
- Prevent possession of a node signing key alone from authorizing protected agent operations.
- Bind authorization to the caller, represented agent, receiving node, destination agent, operation, and complete requested action.
- Extend the existing credential system without introducing competing credential or revocation semantics.
- Preserve the existing transport's signing, encryption, roster, receipt, synchronization, and idempotency conventions.
- Define measurable revocation, freshness, and replay-prevention guarantees.
- Support direct communication without requiring an external service.
- Preserve existing behavior when protection is disabled.
- Produce auditable authorization decisions without recording reusable authorization evidence.
- Define interoperable wire contracts and positive and negative conformance requirements.

### 1.3 Non-goals

- Replacing existing roster authentication, envelope signatures, encryption, or transport receipts.
- Exposing local bearer credentials to another node.
- Establishing the identity of a person behind an authenticated caller.
- Authorizing access to unrelated protected resources through a delegation credential.
- Providing immediate knowledge of unseen revocations during a network partition.
- Guaranteeing exactly-once execution across independent downstream systems.
- Protecting a receiver whose execution environment is fully compromised.
- Supporting arbitrary credential chains, transferable authorization, unrestricted forwarding, or onward delegation in v1.
- Defining general-purpose remote administration or a public credential issuance service.

### 1.4 Normative language and implementation status

The terms **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** express implementation requirements.

This document distinguishes existing transport behavior from requirements introduced by this design.

| Classification | Meaning |
|---|---|
| **Existing** | A transport convention or mechanism already available to the design |
| **Required** | A new implementation requirement that must be satisfied before protected operation is enabled |
| **Optional** | A separately enabled extension subject to the requirements stated here |
| **Out of scope** | Functionality that v1 must reject or leave on its existing, independently authorized path |

The existence of a requirement in this document does not establish that the corresponding defense has already been implemented or tested.

### 1.5 Security invariants

1. Every protected admission MUST require valid transport authentication, a valid issuer-signed credential, and a valid caller proof.
2. Every authorization restriction MUST be enforced by the receiver.
3. Missing, ambiguous, unsupported, or unverifiable required evidence MUST result in denial.
4. A protected request MUST NOT enter an executable queue, become available to an agent, produce a successful admission receipt, or cause an application-visible side effect before authorization succeeds.
5. Failure of protected authorization MUST NOT trigger a retry under broader authority.
6. A credential MUST NOT authorize more than the receiver's current policy permits.
7. Each credential and caller proof MUST authorize at most one successful admission.
8. A transport retry MUST NOT create another admission of the same logical action.
9. A credential MUST NOT authorize another credential to be issued.
10. A known revocation, superseded authorization state, or unresolved storage-integrity failure MUST prevent admission.
11. The verified action MUST be the action supplied for execution.
12. Previously admitted work MUST remain distinguishable from a new authorization decision.

---

## 2. Trust model and issuer policy

### 2.1 Trust relationships

The receiver starts with its existing trusted roster verification keys and an explicitly configured delegation policy trust anchor.

The signed roster establishes membership, node keys, agent placement, and enrolled agent signing keys. Delegation policy establishes the additional authority to issue credentials, register callers, and answer authorization status queries.

Possession of a roster-listed node signing key conveys no implicit permission to issue protected credentials.

| Key | Purpose | Trust source | Status |
|---|---|---|---|
| Roster signing key | Authenticate membership and roster history | Existing pinned roster trust | Existing |
| Node signing key | Authenticate transport exchanges, eligible envelopes, and receipts | Signed roster | Existing |
| Node encryption key | Preserve payload confidentiality | Signed roster | Existing |
| Enrolled agent signing key | Authenticate an envelope for an agent with an enrolled key | Signed roster | Existing |
| Policy signing key | Approve delegation rules and key registrations | Explicit local pin | Required |
| Issuer signing key | Sign protected credentials and issuance challenges | Signed delegation policy | Required |
| Caller signing key | Prove possession of the authorized caller identity | Signed delegation policy | Required |
| Status signing key | Authenticate current authorization and revocation state | Signed delegation policy | Required |

The protected issuer, caller, and status signing keys MUST be separate from node signing keys and from one another.

A caller signing key MUST also be separate from any signing key used to authenticate the outer envelope for that request.

The policy signing key MUST be independently controlled from the issuer signing key.

A deployment MAY host several functions on one node. It MUST document the resulting shared failure boundaries and enforce separate private-key access permissions.

### 2.2 Trust boundaries

| Boundary | Trusted responsibility | Failure or compromise | Required controls |
|---|---|---|---|
| Host root | Maintain the integrity of the operating system, processes, storage, and key access | Can generally inspect or alter local execution, keys, clocks, and state | Document this trust assumption, minimize privileged access, isolate critical keys where stronger guarantees are required |
| OS account | Protect its own files, processes, sockets, and credentials | An account may read accessible files or invoke accessible local interfaces | Separate accounts where practical, restrict directories and sockets, verify ownership and permissions |
| Agent runtime | Construct and approve the intended action | May request unauthorized actions or misuse legitimate signing access | Exact caller registration, restricted signing interfaces, independent receiver checks |
| Operator | Install trusted configuration, manage enrollment, and authorize administrative changes | May disable enforcement or grant inappropriate authority | Authenticated administration, explicit changes, durable audit, separation of duties |
| Policy author | Define legitimate issuer, caller, representation, destination, and operation relationships | May approve overly broad or malicious rules | Independently pinned signing authority, review of changes, narrowly scoped rules |
| Issuer | Authenticate issuance requests, enforce policy, protect signing keys, and record issuance and revocation | May issue unauthorized credentials or conceal revocations | Independent caller proof, receiver-side scope checks, durable issuance records, independent policy approval |
| Status authority | Report authoritative current state and committed revocations | May withhold revocations, report false status, or observe communication metadata | Pinned status key, authenticated exchanges, durable sequence checks, restricted metadata, independent oversight |
| Receiver | Enforce authorization before admission and preserve replay state | May ignore authorization or misrepresent admission | Trusted execution boundary, transactional admission, protected storage, independent audit where required |
| Network | No authorization authority | May observe metadata, delay, replay, modify, redirect, or drop traffic | Existing encryption and authentication, endpoint pinning, signed challenges, replay prevention |
| Build and distribution environment | Deliver the intended executable and dependencies | May introduce malicious verification or key-handling behavior | Verified releases, dependency review, controlled builds, integrity verification |

The additional controls in this table are design requirements unless explicitly identified elsewhere as existing mechanisms.

### 2.3 Delegation policy

The v1 profile uses a separately signed policy document. This avoids changing the existing roster schema and allows independent authorization review.

The policy signing key is pinned through authenticated local configuration. Policy distribution MAY use manual installation or authenticated synchronization. Distribution conveys no trust by itself.

A policy document contains exactly the following fields.

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.policy` |
| `domain` | String | Configured trust-domain identifier |
| `seq` | Integer | Positive, monotonically increasing policy sequence |
| `prev` | String | Previous policy digest, or the empty string for the first policy |
| `roster_seq` | Integer | Exact roster sequence against which this policy was approved |
| `roster_digest` | String | Digest of that roster |
| `issued_at` | Timestamp | Policy issuance time |
| `not_after` | Timestamp | Exclusive policy expiration |
| `key_id` | Key identifier | Pinned policy signing key |
| `rules` | Array | Complete set of authorization rules |
| `sig` | Signature | Policy signature |

Each member of `rules` contains exactly the following fields.

| Field | Type | Requirement |
|---|---|---|
| `rule_id` | String | Unique stable rule identifier |
| `enabled` | Boolean | Explicit authorization switch |
| `issuer` | String | Roster node authorized to issue the credential |
| `issuer_key` | Ed25519 public key | Authorized protected credential signing key |
| `subject_node` | String | Node from which the caller may act |
| `subject_agent` | String | Registered caller's agent identity |
| `caller_key` | Ed25519 public key | Registered caller signing key |
| `represented_agent` | String | Agent whose authority may be exercised |
| `audience_node` | String | Intended receiver |
| `destination_agent` | String | Exact destination agent |
| `operation` | String | One operation from Section 3.5 |
| `message_kind` | String | Exact corresponding message kind |
| `max_lifetime_seconds` | Integer | From 1 through 120 |
| `freshness` | String | `fresh` or `bounded` |
| `status_node` | String | Roster node providing authoritative status |
| `status_key` | Ed25519 public key | Authorized status signing key |
| `max_depth` | Integer | `0` |

A rule authorizes one exact combination of identities, operation, kind, and destination.

The receiver MUST NOT combine permissions from separate rules to construct a broader authorization.

A rule permitting one operation for one destination and a different rule permitting another operation for another destination do not authorize every combination of those operations and destinations.

A policy MUST be rejected if it contains duplicate rule identifiers, ambiguous key registrations, conflicting interpretations, unsupported operations, invalid key-purpose assignments, or invalid roster placements.

Multiple enabled rules matching the same requested authorization tuple MUST be rejected unless the deployment can establish one unambiguous effective rule. V1 requires the policy author to resolve such overlaps before installation.

For this check the authorization tuple is `subject_node`, `subject_agent`, `represented_agent`, `audience_node`, `destination_agent`, `operation`, and `message_kind`; two enabled rules that differ only in `issuer` are treated as overlapping and rejected in v1.

The trust-domain identifier MUST be established through local configuration and authenticated policy installation. A credential cannot introduce a new domain.

### 2.4 Caller registration

The caller generates a dedicated signing key on its originating system.

Registration requires:

1. Authentication of the caller under the existing local authorization mechanism.
2. Verification that the subject agent is assigned to the subject node in the accepted roster.
3. Proof of possession of the proposed signing key using a fresh registration challenge.
4. Explicit approval of the subject, represented agent, operations, and destinations.
5. Installation of a signed policy containing the public key.

The registration challenge MUST bind the trust domain, subject node, subject agent, proposed public key, intended rule, challenge, and expiration.

The registration interface is an administrative boundary outside the peer protocol. It MUST authenticate the approving operator, prevent challenge reuse, enforce the key-purpose rules in Section 2.1, and record the approval.

A local bearer credential alone MUST NOT establish a new caller signing key or authorize representation of an unrelated agent.

The receiver independently verifies the registration through its accepted policy.

### 2.5 Effective authorization

Effective authorization is the intersection of:

- Current signed roster membership and agent placement.
- Current signed delegation policy.
- Receiver-local protection requirements.
- Issuer authority.
- Caller registration.
- Credential restrictions.
- Current revocation state.
- The actual authenticated request.

Receiver-local policy MAY impose narrower restrictions. It MUST NOT expand the authority conferred by the signed policy or credential.

The represented agent and subject agent MUST both be assigned to the originating node in the v1 profile. The destination agent MUST be assigned to the intended receiver.

This preserves existing envelope authorship checks. Cross-node representation requiring a different authorship model is outside v1.

### 2.6 Roster history and stale information

The receiver maintains durable records of its highest accepted roster and policy sequences and their corresponding digests.

It MUST:

- Verify roster signatures under existing roster trust rules.
- Validate roster continuity, including existing fork and recovery rules.
- Verify policy signatures and policy-chain continuity.
- Reject rollback to previously superseded state.
- Reject conflicting digests at the same sequence.
- Suspend protected admission during an unresolved roster or policy fork.
- Reject credentials referencing unknown newer state until that state has been verified.
- Invalidate credentials referencing superseded authorization state.

An ordinary roster update requires a policy approved against the new roster head before protected issuance or admission resumes.

A valid historical signature establishes authenticity of historical state. Establishing that the state remains current requires freshness evidence.

### 2.7 Freshness classes

| Class | Requirement | Intended use |
|---|---|---|
| `fresh` | A new receiver-initiated signed status response for this admission | All protected operations by default |
| `bounded` | A complete signed authorization snapshot no older than 30 seconds | Explicitly approved low-impact operations only |
| `disabled` | Existing transport authorization behavior | Operations outside the optional feature |

The receiver selects its minimum protection requirement independently.

When the signed rule requires `fresh`, receiver-local configuration cannot reduce that requirement to `bounded`.

When the receiver requires `fresh`, a credential associated with a `bounded` rule still requires fresh verification.

An offline receiver cannot establish that an unseen revocation has not occurred. Operations requiring fresh authority MUST fail closed whenever current authority cannot be established.

---

## 3. Credential data model and wire contracts

### 3.1 Encoding and cryptographic profile

All new documents use the existing transport encoding conventions.

| Value | Required wire representation |
|---|---|
| Structured document | UTF-8 JSON |
| Canonical JSON | RFC 8785 JSON Canonicalization Scheme, abbreviated JCS |
| Ed25519 public key | `ed25519:` followed by 64 lowercase hexadecimal characters representing 32 raw bytes |
| X25519 public key | `x25519:` followed by 64 lowercase hexadecimal characters representing 32 raw bytes |
| SHA-256 digest | `sha256:` followed by 64 lowercase hexadecimal characters representing all 32 digest bytes |
| Key identifier | `sha256:` followed by 32 lowercase hexadecimal characters representing the first 16 bytes of SHA-256 of the raw public key |
| Certificate pin | `sha256:` followed by the lowercase hexadecimal SHA-256 digest of the certificate's raw SubjectPublicKeyInfo |
| Ed25519 signature | Standard base64 encoding of the 64 signature bytes, including required padding |
| Other binary data | Standard base64 with required padding unless an existing field specifies hexadecimal encoding |
| Transport nonce | Lowercase hexadecimal encoding of 16 independently generated random bytes |
| Authorization challenge | Lowercase hexadecimal encoding of 32 independently generated random bytes |
| Timestamp | RFC 3339 UTC with exactly three fractional digits and a terminal `Z` |
| Newly generated identifiers | Lowercase UUIDv7 in canonical hyphenated form |
| Maximum credential lifetime | 120 seconds |
| Maximum caller proof age | 30 seconds |
| Maximum verified clock uncertainty | 2 seconds per participating system |

For example, `2026-12-13T12:10:09.118Z` is a valid timestamp.

Encoded timestamps MUST be strings. Integer duration fields explicitly named in seconds are durations and MUST NOT be interpreted as timestamps.

Implementations MUST use established cryptographic libraries.

All newly introduced signed JSON structures MUST reject:

- Duplicate member names.
- Invalid UTF-8 or invalid Unicode scalar values.
- Member names with incorrect case.
- Unknown fields.
- Missing mandatory fields.
- Unexpected types or unexpected null values.
- Noncanonical key, digest, signature, identifier, or timestamp encodings.
- Integers outside the interoperable range of −(2⁵³−1) through 2⁵³−1.
- Unsupported versions, algorithms, or document types.

All counters and sequence numbers MUST be nonnegative integers, with positive values where explicitly required.

Identity comparisons MUST use exact roster identifiers. Case folding, alias expansion, Unicode normalization during verification, wildcard interpretation, and prefix matching are prohibited.

### 3.2 Canonicalization, signatures, and digests

The following conventions apply throughout this document.

| Notation | Meaning |
|---|---|
| `JCS(document)` | Canonical UTF-8 encoding under RFC 8785 |
| `H(bytes)` | SHA-256 of the specified bytes, formatted as `sha256:` followed by 64 lowercase hexadecimal characters |
| `D(document)` | `H(JCS(document))` |
| `K(public_key)` | SHA-256 of the 32 raw public-key bytes, truncated to its first 16 bytes and formatted as a key identifier |

Each new signed document is a single JSON object containing `sig`.

Its Ed25519 signing input is the JCS encoding of the complete received object after removing its top-level `sig` member.

No other member is removed. Nested signatures remain covered.

A verifier MUST canonicalize the received JSON representation after strict parsing. It MUST NOT reconstruct a reduced object that silently discards fields before signature verification.

Every new signed document includes a distinct `type` and an exact `v` value. These signed fields establish the document's purpose and version. Implementations MUST validate both before accepting the signature for a particular purpose.

There is no additional signature prefix, alternative binary alphabet, or alternative key identifier scheme.

The existing `A2A-Auth` header retains its existing signing input, defined in Section 3.9. It is a transport header with its own established authentication format.

#### Roster digest

The roster's native sequence field is `seq`. Its `prev` field identifies the previous roster hash.

To calculate `roster_digest`:

1. Strictly parse the complete authenticated roster document.
2. Remove the top-level `sig` and `sigs` members, whether present individually or together.
3. Retain every other member, including `seq`, `prev`, and any authenticated roster-version or recovery metadata.
4. Canonicalize the resulting document using RFC 8785.
5. Compute SHA-256 over those canonical UTF-8 bytes.
6. Encode the complete digest as `sha256:` followed by 64 lowercase hexadecimal characters.

This is the existing roster-chain hash.

The first roster has `seq` equal to `1` and `prev` equal to the empty string. Under ordinary chain advancement, each subsequent roster has the preceding sequence plus one and `prev` equal to the preceding roster's digest.

References from other documents use `roster_seq` and `roster_digest`.

#### Other digests

| Field | Input |
|---|---|
| `policy_digest` | JCS of the complete policy after removing its top-level `sig` |
| `credential_digest` | JCS of the complete signed credential, including `sig` |
| `action_digest` | JCS of the complete action defined in Section 3.6 |
| `payload_digest` | Exact application payload bytes |
| `payload_hash` | Exact plaintext bytes encrypted in the outer transport envelope |
| `envelope_digest` | JCS of the complete signed outer envelope, including `sig` |
| `request_digest` | JCS of the complete designated request document, including any nested signatures |

All digest values use the full SHA-256 wire representation.

A key identifier selects an already trusted public key. It does not independently establish trust.

If distinct trusted public keys produce an ambiguous identifier within a verification context, the receiver MUST reject that context until the ambiguity is resolved.

### 3.3 Relationship to the existing credential system

#### Existing credential document

The transport already supports an issuer-signed credential containing:

`v`, `id`, `issuer`, `subject_node`, `subject_agent`, `scope`, `not_before`, `not_after`, `roster_seq`, `sig`.

The existing credential version is `1`.

Its current semantics include:

- Issuance by a node for an agent on another node.
- A signed array of scope names.
- An issuer-side stored credential.
- Issuer-side revocation markers.
- Local verification of the stored credential, subject, validity window, requested scopes, and revocation state.
- A local authorization decision that does not independently authorize unrelated protected resources.

The existing issuer-side check remains valid for those existing uses.

A version `1` credential lacks a receiver audience, an exact action binding, a registered caller proof, and receiver-verifiable current status. It MUST NOT satisfy a protected operation.

#### Extension decision

The protected design introduces **credential document version `2` within the existing credential family**.

The protected protocol itself is version `1`. Its credential document uses version `2` because credential document version `1` already has deployed semantics.

The version numbers belong to separate version domains.

| Document | Version |
|---|---|
| Existing credential | `1` |
| Extended protected credential | `2` |
| Protected action | `1` |
| Caller proof | `1` |
| Protected payload | `1` |
| Delegation policy | `1` |
| Issuance, capability, and status documents | `1` |
| Existing transport envelope | `1` |

The existing credential issuer identity, identifier namespace, storage ownership, and revocation semantics are retained.

#### Shared-field mapping

| Existing field | Protected credential behavior |
|---|---|
| `v` | Changes to `2` |
| `id` | Retained as the unique credential identifier, newly generated as UUIDv7 |
| `issuer` | Retained as the issuing roster node |
| `subject_node` | Retained as the originating caller node |
| `subject_agent` | Retained as the registered caller agent |
| `scope` | Retained as an array, restricted to exactly one defined operation scope |
| `not_before` | Retained as the inclusive validity boundary |
| `not_after` | Retained as the exclusive validity boundary |
| `roster_seq` | Retained as the exact roster sequence |
| `sig` | Retained as the top-level issuer signature using the existing signing convention |

Version `2` adds mandatory fields for policy binding, proof of possession, representation, audience, exact action scope, and single-use enforcement.

Version `1` continues to use its existing node signing authority and lifetime rules. Version `2` requires the explicitly authorized protected issuer signing key and the shorter lifetime specified here.

#### Coexistence and storage

The issuer MUST maintain one authoritative credential inventory and one authoritative revocation history for both versions.

Existing installations use issuer-side credential documents and separate revocation markers under `state/credentials`.

A version-aware implementation MAY extend that storage or migrate it to a transactional representation. It MUST preserve every existing credential identifier, signed document, revocation marker, and revocation decision.

The following requirements apply:

- A credential identifier MUST NOT be reused across document versions for the same issuer.
- Revocation by identifier MUST affect the matching credential regardless of document version.
- Existing revocation markers MUST remain authoritative after migration.
- An unavailable or unreadable revocation record MUST fail closed.
- Local version `1` checks MUST retain their existing subject, scope, time, and revocation semantics.
- A version `2` credential MUST NOT be accepted through a version `1` scope-only check.
- A version `2` local inspection or check MAY report administrative validity. It MUST NOT report successful remote admission.
- A credential MUST NOT acquire protection privileges merely because a scope string resembles a protected operation.
- Issuance or verification of either version MUST NOT confer unrelated authorization.

Existing local credential issuance, revocation, listing, and check interfaces remain administrative interfaces. They MUST NOT be exposed directly on the peer listener.

The new issuance protocol in Section 3.11 is a constrained, authenticated interface to the same issuer authority.

### 3.4 Extended credential structure

A protected credential is a single signed JSON object.

All fields are mandatory.

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `2` |
| `type` | String | `delegation.credential` |
| `id` | UUIDv7 | Unique credential identifier |
| `issuer` | String | Authorized issuing node |
| `issuer_kid` | Key identifier | Fingerprint of the authorized issuer key |
| `domain` | String | Exact configured trust domain |
| `rule_id` | String | Exact authorizing rule |
| `roster_seq` | Integer | Exact accepted roster sequence |
| `roster_digest` | Digest | Exact approved roster digest |
| `policy_seq` | Integer | Exact approved policy sequence |
| `policy_digest` | Digest | Exact approved policy digest |
| `subject_node` | String | Originating node |
| `subject_agent` | String | Registered caller agent |
| `caller_kid` | Key identifier | Registered caller signing key |
| `represented_agent` | String | Authorized represented agent |
| `audience_node` | String | Intended receiver |
| `destination_node` | String | Exact destination node |
| `destination_agent` | String | Exact destination agent |
| `scope` | Array of strings | Exactly one scope from Section 3.5 |
| `operation` | String | Exact protected operation |
| `message_kind` | String | Exact corresponding application message kind |
| `request_id` | UUIDv7 | Logical operation identifier |
| `action_digest` | Digest | Digest of the complete authorized action |
| `issued_at` | Timestamp | Issuance time |
| `not_before` | Timestamp | Inclusive validity boundary |
| `not_after` | Timestamp | Exclusive validity boundary |
| `depth` | Integer | `0` |
| `parent_id` | Null | Exactly `null` |
| `single_use` | Boolean | Exactly `true` |
| `sig` | Signature | Issuer signature |

The `issuer` MUST differ from `subject_node`, preserving the existing credential family's remote-subject restriction.

The issuer MAY be the intended receiver.

The `audience_node` and `destination_node` MUST be identical.

The credential MUST NOT contain a public verification key, network address, status URL, alternative trust anchor, additional scope, or child credential.

The receiver derives all verification keys and endpoint assignments from trusted local state.

### 3.5 Closed v1 operation vocabulary

The following table defines the complete protected operation vocabulary for v1.

| Operation | Required `scope` | Application `message_kind` | Parameter schema | Permitted freshness |
|---|---|---|---|---|
| `send.text` | `["send.text"]` | `msg.text` | `text` version `1` | `fresh`, optionally `bounded` |
| `send.task` | `["send.task"]` | `msg.task` | `task` version `1` | `fresh` only |
| `send.reply` | `["send.reply"]` | `msg.reply` | `reply` version `1` | `fresh` only |

An operation name, scope, and message kind MUST match one complete row.

Unknown operations, aliases, case variations, wildcard scopes, prefix scopes, additional scopes, and incompatible combinations MUST be rejected.

The following functionality is outside the protected v1 vocabulary:

- `knowledge` and `file` messages.
- Blob and attachment transfer.
- Access-control message kinds.
- Receipt generation as a delegated action.
- Broadcast and multicast.
- Arbitrary application commands.
- Resource administration.
- Credential issuance or revocation as delegated actions.
- Onward delegation.
- Alternate data representations whose execution semantics are absent from the schemas below.

Existing independently authorized functionality remains available outside protected v1 where receiver policy permits it.

### 3.6 Action representation and parameter schemas

The action is the immutable authorization-relevant representation of the requested operation.

All fields are mandatory.

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.action` |
| `domain` | String | Accepted trust domain |
| `request_id` | UUIDv7 | Logical request identifier |
| `idempotency_key` | String | Exactly the canonical `request_id` |
| `subject_node` | String | Authenticated originating node |
| `subject_agent` | String | Registered caller agent |
| `represented_agent` | String | Authorized sender agent |
| `audience_node` | String | Intended receiving node |
| `destination_node` | String | Exact destination node |
| `destination_agent` | String | Exact destination agent |
| `operation` | String | Closed operation name |
| `message_kind` | String | Corresponding application kind |
| `payload_digest` | Digest | Digest of the actual application payload |
| `parameters` | Object | Exact versioned parameter schema |

The action digest is `D(action)`.

The action excludes encryption randomness, retry counters, network addresses, credential signatures, caller proof signatures, and transport delivery attempt identifiers.

#### Application payload

All three v1 operations use a nonempty UTF-8 text payload.

The protected payload carries the application bytes in a standard padded base64 string named `data`.

The receiver MUST:

1. Decode `data` strictly.
2. Require valid UTF-8.
3. Reject embedded zero bytes.
4. Enforce the application payload limit.
5. Compute `payload_digest` over the exact decoded bytes.
6. Preserve those bytes through dispatch.

The maximum application payload size is 8 KiB.

Line ending conversion, trimming, Unicode normalization, implicit character-set conversion, template expansion, or other transformations before digest verification are prohibited.

The application receives the verified bytes and the verified content type.

#### `text` version 1

| Parameter | Type | Required value |
|---|---|---|
| `v` | Integer | `1` |
| `schema` | String | `text` |
| `content_type` | String | `text/plain; charset=utf-8` |

The action delivers text to the specified destination agent.

The outer `correlation_id` and `in_reply_to` fields MUST be absent.

No task execution mode, attachment, reply relationship, or additional routing parameter is permitted.

#### `task` version 1

| Parameter | Type | Required value |
|---|---|---|
| `v` | Integer | `1` |
| `schema` | String | `task` |
| `content_type` | String | `text/plain; charset=utf-8` |

The action delivers one task request to the specified destination agent.

The outer `correlation_id` and `in_reply_to` fields MUST be absent.

Task admission authorizes delivery of the task request. Any independent authority required to perform its contents remains subject to separate application authorization.

The task payload MUST NOT be interpreted by the transport as authority to invoke a privileged operation.

#### `reply` version 1

| Parameter | Type | Required value |
|---|---|---|
| `v` | Integer | `1` |
| `schema` | String | `reply` |
| `content_type` | String | `text/plain; charset=utf-8` |
| `in_reply_to` | UUIDv7 | Exact original transport message identifier |
| `correlation_id` | String | Original correlation identifier, or the empty string if absent |

The receiver MUST verify that the referenced message exists in an authenticated conversation available to the represented and destination agents.

The outer envelope's `in_reply_to` MUST equal the action parameter.

A nonempty `correlation_id` MUST match the outer envelope exactly. An empty action correlation identifier requires an absent outer field.

Existing reply and loop-prevention rules remain applicable.

#### Parameter completeness

The parameter objects contain exactly their listed members.

Missing fields, additional fields, unsupported schema versions, incompatible parameter objects, and implicit defaults MUST be rejected.

If another parameter can change application behavior, execution authority, routing, or side effects, that parameter requires a reviewed schema revision before use.

The receiver MUST reconstruct the action from authenticated fields and actual payload bytes rather than trusting a transmitted digest.

### 3.7 Identifier model

The protocol separates logical operations, delivery attempts, and authorization evidence.

| Identifier | Generated by | Meaning | Behavior on retry |
|---|---|---|---|
| Credential `id` | Issuer | One authorization instance | Retained for retransmission, replaced on reissuance |
| `request_id` | Caller | One logical operation | Stable for the entire logical operation |
| `msg_id` | Originating node | One immutable signed transport envelope | Stable for retransmission of that envelope |
| `idempotency_key` | Derived by originating node | Existing transport duplicate-suppression key | Exactly the canonical logical `request_id` |
| `proof_id` | Caller | One caller proof | Stable for retransmission, replaced for a newly authorized envelope |
| Transport `nonce` | Sending node | One authenticated HTTP exchange | Fresh for every exchange |
| Authorization `challenge` | Issuer or receiver | One authorization exchange | Fresh for each new exchange |

All newly generated credential, request, message, and proof identifiers are canonical UUIDv7 values.

The `request_id` and `msg_id` MUST be distinct identifiers.

An ordinary retry retains the complete signed envelope. A credential replacement for an unadmitted operation retains the logical `request_id`, `idempotency_key`, and action digest while using a new credential identifier, proof identifier, and transport `msg_id`.

The credential binds the logical request. The caller proof additionally binds the precise transport envelope identity and delivery validity interval.

The sender MUST maintain the relationship among these identifiers in durable state.

### 3.8 Caller proof of possession

The caller creates a separate signed proof after verifying the issued credential and obtaining the transport message identifier.

The proof contains exactly the following fields.

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.proof` |
| `domain` | String | Exact trust domain |
| `caller_kid` | Key identifier | Authorized caller key |
| `subject_node` | String | Originating node |
| `subject_agent` | String | Registered caller agent |
| `represented_agent` | String | Authorized represented agent |
| `audience_node` | String | Intended receiver |
| `credential_digest` | Digest | Complete signed credential digest |
| `action_digest` | Digest | Exact logical action digest |
| `request_id` | UUIDv7 | Logical request identifier |
| `msg_id` | UUIDv7 | Exact outer envelope identifier |
| `idempotency_key` | String | Exact logical request identifier |
| `proof_id` | UUIDv7 | Unique caller proof identifier |
| `created_at` | Timestamp | Proof creation time and outer envelope creation time |
| `deadline` | Timestamp | Exact outer envelope deadline |
| `sig` | Signature | Caller signature |

The caller signs using the private key corresponding to `caller_kid`.

The proof MUST be independently verified against the caller registration in the accepted policy.

Every overlapping field in the proof, credential, action, policy, and signed transport envelope MUST agree.

The proof MUST NOT be accepted as an issuance request, capability statement, status response, envelope signature, or authorization for another operation.

### 3.9 Common exchange authentication

The following new peer endpoints are proposed extensions to the existing authenticated peer listener.

| Method and path | Purpose |
|---|---|
| `POST /v1/delegation/capabilities` | Obtain authenticated receiver capabilities |
| `POST /v1/delegation/issue/challenge` | Obtain an issuer challenge |
| `POST /v1/delegation/issue` | Submit an authenticated issuance request |
| `POST /v1/delegation/status` | Obtain a fresh signed authorization decision |
| `POST /v1/delegation/snapshot` | Obtain optional bounded authorization state |
| `POST /v1/delegation/admission` | Recover a previously committed admission decision |

These endpoints are **required implementation work** for the corresponding enabled features.

Every peer request and response MUST use the existing transport authentication mechanism and authenticated encrypted connection.

#### Endpoint discovery

The caller or receiver determines the target node from authenticated policy and the accepted roster.

- The issuance target is the rule's `issuer`.
- The status target is the rule's `status_node`.
- The capability and admission-recovery target is the intended `audience_node`.

Addresses are selected from the target node's signed roster `listen` entries.

The connection MUST verify the target's roster-pinned `tls_spki`.

The peer authentication signature MUST verify against the expected node's roster `sign_key`.

The issuer and status document signatures MUST additionally verify against their independently authorized policy keys.

A credential, caller proof, incoming request, DNS response, redirect, or unsigned configuration hint MUST NOT supply a replacement trust anchor.

Redirects are prohibited.

If a target has no usable authorized endpoint, the dependent exchange fails closed.

Co-located functionality MAY use an authenticated local interface under Section 3.11.

#### Existing peer authentication

Each exchange carries the existing `A2A-Auth` header.

| Member | Meaning |
|---|---|
| `node` | Sending node identity |
| `key` | Full Ed25519 node public key |
| `ts` | Transport timestamp |
| `nonce` | Fresh transport nonce |
| `body` | SHA-256 digest of the exact HTTP body bytes |
| `target` | Intended receiving node |
| `req` | Original request nonce on responses only |
| `sel` | Existing selector, absent for the new endpoints |
| `sig` | Node signature |

The existing authentication signing input consists of twelve values joined by a single line-feed byte, without a trailing line feed.

| Position | Value |
|---|---|
| 1 | `a2a-auth-v1` |
| 2 | `req` or `resp` |
| 3 | Uppercase HTTP method |
| 4 | Exact URL path without query string |
| 5 | `node` |
| 6 | `key` |
| 7 | `ts` |
| 8 | `nonce` |
| 9 | `body` |
| 10 | `target` |
| 11 | `req`, or an empty value |
| 12 | `sel`, or an empty value |

The new endpoints MUST NOT accept query parameters that affect authorization.

Existing peer timestamp-tolerance and nonce-retention rules continue to apply. The existing transport permits a 15-minute timestamp tolerance and retains nonces for 30 minutes.

These transport tolerances MUST NOT extend credential, proof, challenge, or status validity.

The receiver MUST independently authenticate the response, verify its expected node and target, verify the request-nonce binding, and validate any required signed response document.

#### Common document conventions

Exchange bodies use `application/json`.

New exchange request and response bodies MUST be serialized using JCS. Transport body hashes cover the exact transmitted bytes.

The field groups below are used in subsequent tables. A group denotes the listed members at the current object's top level. It does not introduce an additional JSON member.

| Group | Exact members |
|---|---|
| Authorization heads | `roster_seq`, `roster_digest`, `policy_seq`, `policy_digest` |
| Validity interval | `issued_at`, `not_after` |
| Action identity | `request_id`, `action_digest` |

Sequence fields are integers. Digest fields use full SHA-256 digests. Time fields use the timestamp convention in Section 3.1.

Successful exchanges return HTTP `200` with the exact specified response document.

Authenticated exchange failures use the error contract in Section 7.6. An unauthenticated or invalid response cannot establish authorization, regardless of HTTP status.

### 3.10 Capability exchange

Before transmitting a protected action, the originating node obtains an authenticated capability statement from the intended receiver.

#### Request

`POST /v1/delegation/capabilities`

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.capability.query` |
| `domain` | String | Trust domain |
| `from` | String | Authenticated requesting node |
| `to` | String | Intended receiver |
| `challenge` | Challenge | Fresh requester-generated value |
| `subject_agent` | String | Requesting caller agent |
| `represented_agent` | String | Intended represented agent |
| `operation` | String | Requested protected operation |
| `message_kind` | String | Corresponding application kind |
| `destination_agent` | String | Intended destination agent |
| `created_at` | Timestamp | Request creation time |

The `A2A-Auth` request signature authenticates the complete request.

The receiver MUST require `from` to equal the authenticated requesting node and `to` to equal its own node identity.

#### Response

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.capability` |
| `domain` | String | Exact trust domain |
| `receiver_node` | String | Responding receiver |
| `requester_node` | String | Original requesting node |
| `challenge` | Challenge | Exact request challenge |
| `request_digest` | Digest | Digest of the capability query |
| `subject_agent` | String | Requested caller agent |
| `represented_agent` | String | Requested represented agent |
| `operation` | String | Requested operation |
| `message_kind` | String | Requested application kind |
| `destination_agent` | String | Requested destination |
| `protocol_versions` | Array of integers | Supported protected protocol versions |
| `credential_versions` | Array of integers | Supported protected credential versions |
| `freshness` | Array of strings | Supported freshness classes |
| `protection` | String | `disabled`, `observe`, `required-fresh`, or `required-bounded` |
| Authorization heads | Four fields | Current authenticated heads |
| Validity interval | Two timestamps | At most 300 seconds |
| `key_id` | Key identifier | Receiver node signing key |
| `sig` | Signature | Receiver node signature |

The response is signed by the receiver node in addition to existing transport response authentication.

`protocol_versions`, `credential_versions`, and `freshness` MUST each contain at least one value and MUST NOT repeat a value.

A sender MUST verify:

- The intended receiver's node identity and signing key.
- The complete request digest and challenge.
- The requested caller agent, represented agent, operation, kind, and destination.
- Support for protected protocol version `1` and credential version `2`.
- Support for the required freshness class.
- An acceptable protection state.
- Applicable roster and policy heads.
- The validity interval.

A capability indicating `disabled` or `observe` MUST NOT be treated as an assertion of enforced protection.

An authenticated capability statement MAY be cached for at most five minutes and never beyond its `not_after`.

The cache key includes the receiver, requesting node, caller agent, represented agent, operation, kind, destination, domain, and authorization heads.

A roster or policy change invalidates the affected capability cache.

Capability negotiation establishes compatibility. Admission remains subject to independent receiver verification.

### 3.11 Credential issuance exchange

#### Local and remote responsibilities

The caller constructs the proposed action from the intended application payload, destination, representation, and parameters.

The originating node independently validates the action against the authenticated local caller and computes its digest.

The issuer receives the complete action descriptor, including its payload digest. It recomputes `action_digest` from that descriptor and applies issuance policy.

The receiver ultimately reconstructs the action from the delivered payload and authenticated transport fields.

The issuer does not need the application payload bytes for the three v1 schemas. An issuer whose policy requires content inspection MUST withhold issuance unless a separately authorized inspection mechanism supplies the necessary information.

The issuing node MUST differ from the caller's subject node.

Two invocation models are supported.

| Model | Contract |
|---|---|
| Remote issuer | The originating node invokes the authenticated peer issuance endpoints on the authorized issuer |
| Local issuer interface | An authenticated local process on the authorized issuer invokes the same issuance logic for a remote subject, preserving authenticated originating-node evidence and caller signatures |

A local issuer interface MUST NOT convert a local bearer credential into authority to represent an arbitrary remote caller.

A remote exchange MUST NOT transmit the caller's local bearer credential.

The existing administrative credential issuance endpoint retains its version `1` behavior unless separately extended through explicit version-aware administration.

#### Step 1 — Challenge request

`POST /v1/delegation/issue/challenge`

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.issue.query` |
| `domain` | String | Trust domain |
| `issuer` | String | Intended issuer |
| `rule_id` | String | Requested rule |
| `caller_kid` | Key identifier | Registered caller key |
| `action` | Object | Complete action from Section 3.6 |
| Authorization heads | Four fields | Requested authorization state |
| `client_nonce` | Challenge | Fresh caller-generated value |
| `created_at` | Timestamp | Query creation time |

The issuer authenticates the requesting node and requires its identity to equal `action.subject_node`.

The issuer validates the action schema, applicable rule, registration, membership, and requested heads before returning a challenge.

#### Step 2 — Signed issuer challenge

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.issue.challenge` |
| `domain` | String | Exact trust domain |
| `issuer` | String | Authorized issuer |
| `issuer_kid` | Key identifier | Authorized issuer signing key |
| `subject_node` | String | Authenticated originating node |
| `subject_agent` | String | Registered caller agent |
| `caller_kid` | Key identifier | Registered caller key |
| `rule_id` | String | Applicable rule |
| `request_digest` | Digest | Complete challenge-request digest |
| Action identity | Two fields | Exact proposed action |
| Authorization heads | Four fields | Current accepted heads |
| `client_nonce` | Challenge | Exact caller-generated value |
| `challenge` | Challenge | Fresh issuer-generated value |
| Validity interval | Two timestamps | At most 30 seconds |
| `sig` | Signature | Protected issuer signature |

The issuer records the challenge, requesting identity, digest, validity interval, and consumption state.

The caller MUST verify the transport response and independently verify the issuer's signature using the policy-approved `issuer_key`.

The caller MUST check the domain, issuer, requesting identity, action, rule, authorization heads, nonce, and validity interval.

The caller MUST NOT sign a challenge that refers to a different action or an untrusted issuer.

#### Step 3 — Signed issuance request

`POST /v1/delegation/issue`

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.issue.request` |
| `domain` | String | Trust domain |
| `issuer` | String | Intended issuer |
| `rule_id` | String | Requested authorization rule |
| `caller_kid` | Key identifier | Registered caller key |
| `query` | Object | Exact challenge-request document |
| `challenge` | Object | Complete signed issuer challenge |
| `created_at` | Timestamp | Caller signing time |
| `sig` | Signature | Registered caller signature over this request |

The caller signature covers the original query and complete signed challenge.

The issuer MUST:

1. Authenticate the requesting node.
2. Verify the challenge against its issued challenge record.
3. Verify the issuer challenge signature and expiration.
4. Verify the caller signature using the registered caller key.
5. Verify every identity, action, rule, nonce, and authorization-head binding.
6. Recompute the action digest.
7. Recheck current membership, policy, and revocation state.
8. Enforce the requested scope and operation constraints.
9. Check the logical request identifier against its issuance history.
10. Consume the challenge and durably record the resulting issuance.

A challenge can produce at most one credential.

#### Step 4 — Issuance response

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.issue.response` |
| `domain` | String | Trust domain |
| `issuer` | String | Authorized issuer |
| `issuer_kid` | Key identifier | Issuer signing key |
| `request_digest` | Digest | Complete signed issuance-request digest |
| `challenge` | Challenge | Issuer-generated challenge value |
| `credential` | Object | Complete signed version `2` credential |
| `issued_at` | Timestamp | Response creation time |
| `sig` | Signature | Issuer signature |

The issuer MUST commit the signed credential, its digest, authorization dependencies, and issuance record before returning success or reporting the credential as active.

The caller MUST verify both the signed response and contained credential.

The credential returns over the authenticated channel to the authorized originating node and then through its authenticated local caller interface.

A repeated identical authenticated issuance request MAY receive its previously committed issuance response. It MUST NOT mint another credential.

An altered request using a consumed challenge MUST be rejected.

The issuer private key remains under issuer control. The caller private key remains under caller control.

### 3.12 Protected transport envelope

#### Envelope selection

The v1 design adds one distinct outer envelope kind.

`delegation.protected`

The outer envelope retains existing transport envelope version `1` and its existing field schema.

The new kind MUST be explicitly registered in upgraded implementations.

The protected request and authorization evidence are carried inside the existing encrypted `payload`.

No unsigned authorization extension is permitted.

The existing envelope field `delegation` retains its existing independent meaning and MUST be absent from a protected v1 envelope.

#### Outer envelope

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `msg_id` | UUIDv7 | Transport message identifier |
| `from` | String | Credential `subject_node` |
| `from_agent` | String | Credential `represented_agent` |
| `to` | String | Credential `audience_node` and `destination_node` |
| `to_agent` | String | Credential `destination_agent` |
| `kind` | String | `delegation.protected` |
| `correlation_id` | String | Present only as required by the reply schema |
| `in_reply_to` | UUIDv7 | Present only for `send.reply` |
| `idempotency_key` | String | Exact credential `request_id` |
| `created_at` | Timestamp | Exact caller proof creation time |
| `deadline` | Timestamp | Exact caller proof deadline |
| `roster_seq` | Integer | Exact credential roster sequence |
| `payload` | Object | Existing encrypted payload structure |
| `payload_hash` | Digest | Digest of the complete protected plaintext |
| `key_id` | Key identifier | Existing authorized envelope signing key |
| `sig` | Signature | Existing envelope signature |

The following outer fields MUST be absent:

- `delegation`
- `payload_refs`

All other unlisted envelope fields are prohibited.

The existing unsigned transport wrapper remains unchanged.

| Wrapper field | Requirement |
|---|---|
| `attempt` | Transport delivery attempt counter |
| `sent_at` | Transport attempt timestamp |
| `envelope` | Complete immutable signed outer envelope |

Changes to `attempt` or `sent_at` confer no authorization.

#### Encrypted payload

The existing encrypted payload structure is retained.

| Field | Type | Requirement |
|---|---|---|
| `enc` | String | `x25519-hkdf-sha256-aes256gcm` |
| `rcpt_key` | Key identifier | Authorized receiver X25519 key fingerprint |
| `ct` | String | Existing standard base64 ciphertext encoding |
| `size` | Integer | Exact protected plaintext length in bytes |
| `content_type` | String | `application/vnd.a2a.delegation.v1+json` |

The existing encryption scheme uses an ephemeral X25519 key, HKDF-SHA256, and AES-256-GCM.

The existing ciphertext representation contains the ephemeral public key, nonce, and authenticated ciphertext in the established order.

The receiver MUST retain the existing encryption and authentication checks, including recipient-key resolution, authentication-tag verification, plaintext hash verification, and payload-size enforcement.

The protected plaintext is the JCS encoding of the following object.

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.protected` |
| `action` | Object | Complete action |
| `data` | String | Standard padded base64 application bytes |
| `credential` | Object | Complete signed credential version `2` |
| `proof` | Object | Complete signed caller proof |

The outer `payload_hash` covers the entire protected plaintext, including the action, application data, credential, and proof.

The action's `payload_digest` covers only the decoded application payload bytes.

These two digests have different purposes and MUST be computed independently.

#### Signature coverage and authorship

The outer envelope signature covers the existing RFC 8785 signing representation of every outer field except the top-level `sig`.

It therefore authenticates:

- The protected kind.
- Origin and destination identities.
- Message identifier.
- Idempotency key.
- Reply and correlation fields.
- Creation time and deadline.
- Roster sequence.
- Encrypted payload descriptor and ciphertext.
- Complete protected plaintext hash.
- Envelope signing key identifier.

The existing envelope authorship rules remain mandatory.

If the represented agent has a roster-enrolled signing key, the envelope MUST be signed with that key.

If the existing roster and local configuration permit the node signing key for that represented agent, the existing node-signing path MAY be used.

The authenticated transport exchange independently identifies the originating node through `A2A-Auth`.

An issuer credential MUST NOT override an enrolled agent signing-key requirement.

The represented agent's envelope signing authority does not replace the caller proof.

#### Synchronization path

Protected envelopes travel through the existing `POST /v1/sync` exchange.

The request retains the existing fields `from`, `to`, `roster_seq`, `envelopes`, `acks`, and optional `roster_segment`.

The response retains `from`, `to`, `roster_seq`, `results`, `envelopes`, optional `roster_segment`, and optional `roster_fork`.

Each direction MUST apply the same protected admission rules. An envelope offered in a synchronization response requires the same verification as an envelope offered in a synchronization request.

A receiver MUST route `delegation.protected` through the protected admission procedure before ordinary inbox acceptance, idempotency success, application dispatch, or positive receipt generation.

An existing fast path that returns an answer by message identifier alone MUST be extended as specified in Section 4.8.

#### Relay and broadcast

Protected v1 is direct-delivery only.

- A protected envelope MUST NOT be deposited through the optional relay path.
- A relay MUST reject protected envelope deposits.
- A receiver MUST reject a protected envelope presented through a relay retrieval path.
- A protected request MUST NOT use broadcast, a wildcard destination, or automatic per-node fan-out.
- An implementation MUST reject an attempt to combine protected operation with broadcast before constructing any recipient envelopes.

A future relay profile requires explicit end-to-end originating-node authentication independent of the immediate synchronization peer, preserved authorization evidence, and reviewed receipt recovery semantics.

The existing relay and broadcast behavior for unrelated ordinary messages remains unchanged.

---

## 4. Receiver verification and admission

### 4.1 Admission ordering

The receiver performs the following checks in order.

| Step | Receiver action | Failure result |
|---|---|---|
| 1 | Enforce connection, body, nesting, size, and rate limits | Reject |
| 2 | Authenticate the synchronization exchange and intended receiver | Reject |
| 3 | Strictly parse the outer envelope and verify existing envelope authorship | Reject |
| 4 | Compute the signed envelope digest and check for an exact committed redelivery | Recover the original decision only on an exact authenticated match |
| 5 | Resolve the receiver's protection requirement for the actual destination and requested behavior | Reject ambiguity or missing required protection |
| 6 | Require the supported protected envelope kind and version | Reject |
| 7 | Decrypt, authenticate, verify the plaintext hash, and enforce payload limits | Reject |
| 8 | Strictly validate the protected payload, credential, action, parameters, and proof | Reject |
| 9 | Verify roster and policy authenticity, continuity, heads, and agent placement | Reject or await verified synchronization without admission |
| 10 | Resolve trusted issuer and caller keys | Reject |
| 11 | Verify the issuer signature and credential validity interval | Reject |
| 12 | Reconstruct the complete action and check exact scope and identity bindings | Reject mismatch |
| 13 | Verify caller signature, proof age, message binding, and deadline | Reject |
| 14 | Check durable replay and idempotency records | Reject conflict or duplicate authorization |
| 15 | Establish required freshness and revocation status | Reject unavailable, stale, or revoked authority |
| 16 | Atomically recheck the applicable state, consume identifiers, record audit evidence, and commit admission | Reject or return retry without exposing executable work |
| 17 | Return the authenticated admission receipt | Only after durable success |

The exact-redelivery path in Step 4 retrieves a historical decision. It MUST NOT perform a new admission or refresh an expired authorization.

All parsing, decryption, and verification before successful admission MUST remain isolated from application execution.

Sender-side checks provide early feedback. They convey no independent admission authority.

### 4.2 Identity and scope checks

For each new protected admission, the receiver MUST establish all of the following:

- The authenticated synchronization node equals the outer `from` and credential `subject_node`.
- The signed envelope satisfies the existing roster authorship rules.
- The subject agent is assigned to the originating node.
- The represented agent is assigned to that same originating node.
- The registered caller key belongs to the subject node and subject agent.
- The issuer is authorized for the complete requested relationship.
- The authenticated outer `from_agent` equals `represented_agent`.
- The receiver's own identity equals `audience_node` and `destination_node`.
- The destination agent is assigned to the receiver.
- Outer `to_agent` equals the credential and action destination.
- The operation, application kind, scope, and parameter schema form one valid combination.
- One enabled rule authorizes the entire request.
- The domain and authorization heads agree.
- The logical request identifier and idempotency key agree.
- The proof's transport identifier, creation time, and deadline agree with the signed envelope.
- The application payload digest matches the actual decoded bytes.
- The reconstructed action digest matches the credential and caller proof.
- The proof's credential digest matches the complete signed credential.

The receiver MUST supply the verified application kind, text bytes, destination, representation, and permitted parameters to dispatch.

The protected JSON wrapper, issuer credential, and caller proof MUST NOT become the application message content.

### 4.3 Time validation

Let `T` be the receiver's current trusted UTC clock reading and `U` its verified maximum clock uncertainty.

`U` MUST be no greater than two seconds.

All time calculations use the parsed timestamp instants.

| Condition | Required rule |
|---|---|
| Valid credential interval | `issued_at ≤ not_before < not_after` |
| Maximum credential lifetime | `not_after − issued_at ≤ 120 seconds` and within the applicable policy limit |
| Credential has begun | `T − U ≥ not_before` |
| Credential remains valid | `T + U < not_after` |
| Credential issuance is plausible | `issued_at ≤ T + U + 2 seconds` |
| Proof belongs to credential interval | `not_before ≤ created_at < not_after` |
| Proof remains recent | `T + U − created_at ≤ 30 seconds` |
| Proof is plausibly dated | `created_at ≤ T + U + 2 seconds` |
| Delivery deadline | `created_at < deadline ≤ not_after` |
| Delivery remains valid | `T + U < deadline` |
| Policy remains valid | `T + U < policy.not_after` |

The additional two seconds in future-date checks account for the maximum permitted uncertainty of another participating clock.

The existing transport deadline requirements remain applicable. Protected deadlines MUST additionally satisfy the shorter limits above.

The existing ordinary transport deadline allowance MUST NOT extend protected admission.

There is no expiry grace period.

The caller may need to wait briefly after issuance before conservative validity checks succeed.

Clock rollback, unexplained clock jumps, loss of trustworthy synchronization, or uncertainty above the permitted limit MUST block protected admission.

The receiver MUST recheck time immediately before committing admission.

### 4.4 Authoritative revocation state

The issuer maintains durable issuance and revocation state for:

- Individual credential identifiers.
- Caller keys.
- Issuer keys.
- Subject node and agent bindings.
- Represented agents.
- Delegation rules.
- Status authority assignments.

The status authority MUST have a consistent view of the authoritative credential inventory, existing revocation markers, dependency revocations, and current approved roster and policy heads.

A durable `revocation_sequence` is maintained per trust domain and issuer.

Every committed change affecting revocation decisions MUST advance that sequence.

A credential revocation is irreversible.

A key revocation invalidates dependent credentials issued before or after the recorded compromise, subject to explicit replacement through newly approved keys.

An existing version `1` revocation marker MUST also be honored by the integrated credential inventory. Missing migration information or unreadable state MUST produce an unavailable decision.

An issuer MUST NOT report an unrecorded credential as active, even when its signature verifies.

If issuance and status functions run separately, the status function MUST obtain its decisions from authoritative committed state with consistency sufficient to satisfy Section 4.7.

An asynchronously replicated copy with unknown lag is insufficient for `fresh` status.

### 4.5 Fresh status challenge and query

#### Status request

`POST /v1/delegation/status`

The receiver generates a fresh 256-bit challenge after completing all locally verifiable authorization checks.

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.status.query` |
| `domain` | String | Trust domain |
| `receiver_node` | String | Authenticated requesting receiver |
| `status_node` | String | Policy-authorized status node |
| `issuer` | String | Credential issuer |
| `rule_id` | String | Applicable rule |
| `id` | UUIDv7 | Credential identifier |
| `credential_digest` | Digest | Complete signed credential digest |
| Action identity | Two fields | Exact request and action |
| Authorization heads | Four fields | Receiver's verified heads |
| `challenge` | Challenge | Fresh receiver-generated value |
| `created_at` | Timestamp | Query creation time |

The existing authenticated request signature covers the complete query.

The status authority MUST verify that:

- The authenticated requesting node equals `receiver_node`.
- It is the authorized `status_node` for the named issuer and rule.
- The stored credential matches the supplied identifier and digest.
- The requesting receiver is the credential's intended audience.
- The action identity matches the issuance record.
- The query falls within the permitted freshness interval.

The authority MUST limit disclosure of credential existence and status to authorized receivers.

The query carries neither the application payload nor the reusable signed credential.

#### Status response

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.status` |
| `domain` | String | Exact trust domain |
| `status_node` | String | Authorized status node |
| `status_kid` | Key identifier | Policy-pinned status key |
| `receiver_node` | String | Requesting receiver |
| `issuer` | String | Credential issuer |
| `rule_id` | String | Applicable rule |
| `id` | UUIDv7 | Credential identifier |
| `request_digest` | Digest | Complete status-query digest |
| `challenge` | Challenge | Exact receiver-generated challenge |
| `credential_digest` | Digest | Exact presented credential |
| Action identity | Two fields | Exact requested action |
| Authorization heads | Four fields | Current authoritative heads |
| `revocation_sequence` | Integer | Current committed sequence |
| `decision` | String | `active`, `revoked`, or `unknown` |
| Validity interval | Two timestamps | At most 10 seconds |
| `sig` | Signature | Authorized status signature |

The authority MUST generate `active` only after confirming:

- The exact credential was issued and durably recorded.
- Its complete digest and action match the issuance record.
- Its validity interval remains effective.
- Its dependencies remain authorized.
- The current roster and policy permit the requested action.
- No applicable revocation is committed.

An unrecognized credential produces `unknown`.

An unavailable authoritative store produces an exchange failure. It MUST NOT produce `active`.

#### Receiver verification

The receiver requires:

- Valid authenticated transport response.
- Valid status signature from the independently pinned status key.
- Exact requester, authority, issuer, rule, domain, query, credential, request, and action bindings.
- An outstanding challenge generated for this admission.
- An `active` decision.
- Roster and policy heads matching its verified current state.
- A revocation sequence at least as high as its durable high-water mark.
- A positive response lifetime no greater than 10 seconds.
- A completed challenge exchange within five seconds measured using a monotonic clock.
- A status issuance time consistent with the challenge and permitted clock uncertainty.
- An unexpired response at admission.

The receiver MUST durably advance the observed revocation high-water mark before or atomically with any dependent admission.

A higher sequence invalidates older cached authorization evidence.

A challenge may be satisfied once. An abandoned, timed-out, or completed challenge MUST NOT be reused.

A fresh status response MUST NOT authorize another request or a subsequent admission attempt.

### 4.6 Bounded offline status

Bounded authorization is optional and disabled by default.

Only `send.text` is eligible under v1.

The status authority provides a complete signed snapshot for an explicitly declared issuer, receiver, and authorization rule.

#### Snapshot request

`POST /v1/delegation/snapshot`

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.snapshot.query` |
| `domain` | String | Trust domain |
| `receiver_node` | String | Authenticated requesting receiver |
| `status_node` | String | Authorized status node |
| `issuer` | String | Covered issuer |
| `rule_id` | String | Covered rule |
| Authorization heads | Four fields | Receiver's accepted heads |
| `challenge` | Challenge | Fresh receiver-generated value |
| `created_at` | Timestamp | Request creation time |

#### Snapshot response

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.snapshot` |
| `domain` | String | Trust domain |
| `status_node` | String | Authorized status node |
| `status_kid` | Key identifier | Authorized status key |
| `receiver_node` | String | Covered receiver |
| `issuer` | String | Covered issuer |
| `rule_id` | String | Covered rule |
| `request_digest` | Digest | Snapshot-query digest |
| `challenge` | Challenge | Original challenge |
| Authorization heads | Four fields | Current authoritative heads |
| `revocation_sequence` | Integer | Complete committed sequence |
| `complete` | Boolean | Exactly `true` |
| `rule_enabled` | Boolean | Current rule authorization |
| `active_credentials` | Array | Complete active credential entries for the declared coverage |
| `revoked_ids` | Array of UUIDv7 | Revoked credential identifiers within coverage |
| `revoked_kids` | Array of key identifiers | Revoked dependent signing keys within coverage |
| `disabled_agents` | Array of strings | Disabled subject or represented agent identifiers within coverage |
| Validity interval | Two timestamps | At most 30 seconds |
| `sig` | Signature | Authorized status signature |

Each `active_credentials` member contains exactly:

| Field | Type |
|---|---|
| `id` | UUIDv7 |
| `credential_digest` | Digest |
| `request_id` | UUIDv7 |
| `action_digest` | Digest |
| `not_after` | Timestamp |

All arrays are mandatory, including empty arrays.

The authority MUST construct a complete, internally consistent snapshot from one committed authorization state.

There MUST be no duplicate entries or contradictory active and revoked entries.

A credential absent from `active_credentials` MUST be rejected. Absence from a revocation list alone cannot establish that a credential was issued.

V1 does not support incremental snapshot updates.

#### Snapshot acceptance

A receiver MUST reject a snapshot when:

- Its transport or document authentication fails.
- Its challenge or request digest fails verification during acquisition.
- Coverage does not include the exact receiver, issuer, and rule.
- The rule is disabled.
- The credential is missing from the active set.
- The credential digest, action, request, or expiration differs.
- A relevant credential, key, or agent revocation is identified.
- The snapshot's sequence is below a previously observed sequence.
- Its authorization heads differ from accepted local state.
- Its age exceeds 30 seconds after including receiver and authority clock uncertainty.
- Its validity deadline has passed.
- A newer applicable revocation is locally known.
- Complete coverage cannot be processed within configured limits.

The receiver MUST track elapsed time using a monotonic source after snapshot acquisition.

A cached positive authorization cannot outlive the earliest applicable snapshot, credential, proof, policy, or delivery deadline.

### 4.7 Online, offline, and stale behavior

| Receiver condition | `fresh` operation | Eligible `bounded` operation |
|---|---|---|
| Online, matching verified heads, active status | Admit if all other checks pass | Admit with valid authority evidence |
| Online, known revocation | Reject | Reject |
| Newer roster or policy discovered | Synchronize and fully reverify | Synchronize and fully reverify |
| Status authority unreachable | Reject | Admit only with a valid complete snapshot |
| Offline, valid cached snapshot | Reject | Admit within the defined snapshot window |
| Offline, snapshot expired | Reject | Reject |
| Credential issued after cached snapshot | Reject without current status | Reject until covered by valid evidence |
| Superseded roster or policy locally known | Reject | Reject |
| Roster history gap or conflicting head | Reject | Reject |
| Explicitly unknown credential status | Reject | Reject |
| Untrusted clock | Reject | Reject |
| Replay, revocation, or audit storage unavailable | Reject | Reject |

An offline receiver MAY retain bounded quantities of encrypted requests for later verification. They remain unadmitted and inaccessible to applications.

When connectivity returns, the receiver MUST perform the complete verification flow using current time and state.

#### Revocation guarantee

The fresh profile provides the following guarantee under an honest, correctly synchronized status authority.

> A revocation committed to authoritative state before evaluation of a fresh challenge prevents that request from receiving an active response.

A revocation committed after status evaluation may race with admission.

The five-second exchange deadline, ten-second response lifetime, and mandatory recheck before commit bound the exposure. Locally observed revocations always take precedence.

The bounded profile permits acceptance of a recently revoked credential until the applicable snapshot becomes invalid, subject to a maximum 30-second freshness window inclusive of clock uncertainty.

An operation requiring immediate denial during disconnection MUST use `fresh`.

A compromised status authority can violate the authoritative-state assumption. Section 6 defines that residual risk.

### 4.8 Replay prevention and transport idempotency

#### Durable uniqueness records

The receiver maintains the following records.

| Identifier | Uniqueness scope | Minimum retention |
|---|---|---|
| Credential `id` | Domain and issuer | Through `not_after` plus 60 seconds |
| `proof_id` | Domain and caller key | Through the latest possible proof acceptance plus 60 seconds |
| `request_id` | Domain, subject node, represented agent, and receiver | 30 days |
| `msg_id` | Existing `from` and `msg_id` | Existing deadline plus 120 seconds plus one day |
| `idempotency_key` | Existing `from` and `idempotency_key` | 30 days |
| Committed admission binding and original receipt | Domain, originating node, and logical request | At least 30 days |

Retention MUST extend beyond these minima when needed to preserve a still-live authorization, pending recovery, or application-specific duplicate-suppression guarantee.

A committed record binds the identifiers to:

- Exact authenticated originating node.
- Represented agent and destination.
- Action digest.
- Credential digest.
- Signed envelope digest.
- Admission time.
- Applicable authorization heads.
- Original signed admission receipt.

Every receiver instance using the same node identity MUST share consistent uniqueness and admission state.

#### Atomic admission

A successful admission transaction MUST atomically:

1. Confirm that the credential and proof remain unused.
2. Confirm that the logical request has not already been admitted.
3. Confirm that the transport message identifier and idempotency key do not conflict with existing records.
4. Recheck applicable roster, policy, time, and revocation state.
5. Consume the credential and proof identifiers.
6. Record the logical operation and transport identifier bindings.
7. Persist the immutable verified application request or its executable queue entry.
8. Persist the existing transport idempotency claim.
9. Persist the signed receipt and authorization decision.
10. Persist the required audit event.

No executable work may become visible before the transaction is durably committed.

A storage implementation MAY use one transactional database or an equivalent recoverable journal with a single consistent admission decision.

An implementation that cannot establish atomicity across these records MUST keep protected admission disabled.

#### Exact transport retransmission

A retry of an unresolved delivery MUST resend the same immutable signed envelope, including the same credential, proof, ciphertext, transport message identifier, and idempotency key.

The unsigned wrapper and authenticated transport nonce may change.

For a previously committed message, the receiver MUST:

1. Authenticate the requesting node.
2. Verify the outer envelope signature against the applicable trusted signing identity.
3. Confirm that the sender, receiver, message identifier, and complete signed envelope digest match the committed record.
4. Return the original stored admission answer and signed receipt.
5. Record a redelivery event without executing or consuming authorization again.

This historical receipt recovery is permitted after credential or proof expiration because it creates no new admission.

The receiver MUST NOT disclose a committed decision based solely on a supplied message identifier.

A repeated `msg_id` with a different envelope digest MUST produce `request_conflict`.

A consumed credential presented in a different envelope, including an envelope with a newly generated proof, MUST produce `replay`.

#### Existing sender idempotency

The existing sender-side idempotency behavior remains applicable.

For protected operations, the sender's binding additionally includes:

- Subject and represented identities.
- Destination node and agent.
- Exact operation and application kind.
- Action digest.
- Parameter schema.
- Logical request identifier.

An identical local retry returns the existing operation and transport state.

A conflicting use of the same idempotency key MUST return a conflict without overwriting the original operation or creating an additional outbox entry.

Credential replacement requires an explicit protected-operation recovery transition under Section 5.2. It MUST NOT be implemented as an ordinary second send with the same key.

### 4.9 Lost admission receipt and decision recovery

A lost receipt creates uncertainty about the result of the first transmission. It does not establish that authorization remains unused.

The originating node SHOULD first retransmit the exact signed envelope while that envelope is available.

If exact redelivery is unavailable or the previous acceptance cannot be resolved, it may query the receiver's authenticated admission-recovery endpoint.

#### Admission query

`POST /v1/delegation/admission`

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.admission.query` |
| `domain` | String | Trust domain |
| `from` | String | Authenticated originating node |
| `to` | String | Intended receiver |
| `request_id` | UUIDv7 | Logical operation |
| `msg_id` | UUIDv7 | Original transport message |
| `action_digest` | Digest | Exact logical action |
| `envelope_digest` | Digest | Original signed envelope |
| `challenge` | Challenge | Fresh requester-generated value |
| `created_at` | Timestamp | Query creation time |

#### Admission response

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.admission` |
| `domain` | String | Trust domain |
| `receiver_node` | String | Responding receiver |
| `requester_node` | String | Authenticated original node |
| `request_digest` | Digest | Admission-query digest |
| `challenge` | Challenge | Exact query challenge |
| `request_id` | UUIDv7 | Logical operation |
| `msg_id` | UUIDv7 | Queried transport message |
| `action_digest` | Digest | Queried action |
| `envelope_digest` | Digest | Queried envelope |
| `decision` | String | `admitted`, `rejected`, `unseen`, `conflict`, or `unknown` |
| `receipt` | Object or null | Prior signed receipt when available, otherwise `null` |
| Validity interval | Two timestamps | At most 30 seconds |
| `key_id` | Key identifier | Current receiver node signing key |
| `sig` | Signature | Receiver node signature |

The receiver MUST authenticate the requesting node and restrict the lookup to that node's own operations.

`admitted` requires a matching committed admission record and original signed acceptance receipt.

`rejected` requires a matching durable terminal rejection.

`unseen` requires healthy, authoritative replay and admission state covering the requested interval and no matching admission, unresolved transaction, or conflicting record.

`conflict` indicates that a supplied identifier matches a different binding.

`unknown` indicates insufficient history or unresolved state.

The node MUST verify the response signature and all request bindings.

A historical receipt remains evidence of its original decision. If key rotation prevents direct historical verification, the receiver's current authenticated recovery response MUST attest to the matching durable record and original receipt digest. The originating node MUST retain the original receipt and use its authenticated roster history when verifying historical signatures.

An `unknown` result MUST NOT authorize automatic reissuance or execution.

An `unseen` result alone cannot exclude an in-flight request. Replacement requires the invalidation and waiting rules in Section 5.2.

If the credential appears consumed but the associated admission record or receipt is missing, the receiver MUST report an integrity failure and block affected admissions until reconciliation.

### 4.10 Application-level duplicate suppression

Admission deduplication guarantees at most one successful receiver admission of the protected logical operation within the defined retention period.

It does not guarantee exactly-once downstream execution.

The receiver MUST expose the stable logical `request_id` to the application together with the verified request.

Applications performing externally visible side effects MUST implement appropriate duplicate suppression through one or more of:

- A durable operation record keyed by the logical request identifier.
- An atomic transaction covering the operation record and resulting state change.
- A downstream interface accepting the same idempotency key.
- A documented recovery mechanism for uncertain execution outcomes.

An application retry MUST preserve the logical request identifier.

A new transport message identifier MUST NOT be treated as evidence that the business operation is new.

Applications requiring duplicate suppression longer than 30 days MUST retain their own operation records for the longer period.

### 4.11 Caching and storage rules

| Cached item | Maximum permitted reuse |
|---|---|
| Verified roster and policy | Until superseded or expired, with separate freshness evidence for admission |
| Issuer signature verification | Until credential expiry or applicable state change |
| Caller registration | Until applicable policy or roster change |
| Fresh status response | One admission attempt |
| Bounded snapshot | 30 seconds including clock uncertainty |
| Capability statement | 300 seconds or earlier invalidation |
| Known revocation | Until all affected credentials are unusable, with durable sequence retained |
| Negative verification result | Up to five seconds, except irreversible revocations |
| Historical admission receipt | Applicable recovery-retention period |

Cached signature verification MUST NOT substitute for current scope, time, replay, or revocation checks.

Live replay records MUST NOT be evicted to make room for new admissions.

Following storage loss, restoration, or failed integrity checks, trusted state MUST be reconstructed before protected admission resumes.

---

## 5. Lifecycle rules

### 5.1 Issuance

The complete issuance and delivery sequence is:

1. The caller authenticates locally.
2. The caller creates a new logical `request_id`.
3. The caller constructs the intended payload and complete action.
4. The originating node validates local caller restrictions and recomputes the action digest.
5. The originating node obtains an authenticated capability statement from the intended receiver.
6. The originating node requests the issuer's signed challenge.
7. The caller authenticates the challenge and signs the issuance request.
8. The issuer verifies the request, registration, authorization rule, roster, and revocation state.
9. The issuer generates a unique credential identifier.
10. The issuer signs and durably records the version `2` credential.
11. The issuer returns the credential through the authenticated issuance exchange.
12. The caller verifies the credential.
13. The originating node reserves the transport `msg_id`, creation time, and deadline.
14. The caller creates the request-specific proof.
15. The originating node constructs the protected plaintext and applies existing transport encryption and envelope signing.
16. The originating node queues the immutable envelope for direct synchronization.
17. The receiver independently verifies and commits admission.

The issuer MUST retain the logical request's action binding for at least 30 days.

A repeated request identifier associated with different action semantics MUST be rejected.

### 5.2 Renewal and replacement

Credentials cannot be extended in place.

A new logical operation requires a new logical request identifier and a new credential.

Replacement of an unadmitted credential for the same logical operation requires:

- Fresh local authentication.
- Fresh caller proof of possession.
- Current issuer policy validation.
- The original request identifier and action digest.
- An unchanged idempotency key.
- Revocation of the previous credential.
- A new credential identifier.
- A new transport message identifier.
- A new proof identifier.
- A new issuance and expiry interval.

Before replacement, the originating node MUST attempt to recover the original admission decision.

| Previous state | Required action |
|---|---|
| Admitted | Recover the original receipt and stop |
| Terminally rejected without admission | Replacement may proceed after revocation and current authorization checks |
| Unseen with possible in-flight delivery | Revoke the previous credential and wait until its possible admission window has closed |
| Unknown or inconsistent admission history | Block automated replacement and require reconciliation |
| Expired before transmission, with no possible delivery | Revoke or permanently retire the previous credential and obtain fresh authorization |

When an old delivery may still be in flight, the sender MUST stop offering it.

Under the fresh profile, replacement MUST account for any outstanding valid status response and the previous credential's final possible admission time.

Under bounded authorization, replacement MUST additionally account for any valid snapshot that could still admit the previous credential.

The conservative v1 rule is to wait until the old credential's `not_after` has passed under the permitted clock uncertainty, then obtain an authenticated final admission-state check before issuing a replacement.

The receiver's durable logical-request uniqueness record remains authoritative even if two valid delivery attempts race.

Changing the payload, represented agent, operation, destination, or execution-relevant parameters creates a different logical action. The original request identifier MUST NOT be reused for that change.

### 5.3 Key rotation

| Change | Required behavior |
|---|---|
| Caller key rotation | Register the new key through signed policy, revoke the old key, and issue new credentials |
| Issuer key rotation | Approve the new issuer key independently, revoke or retire the old key, and reissue affected credentials |
| Node signing key rotation | Install the authenticated roster update and invalidate credentials referring to superseded heads |
| Enrolled agent signing key rotation | Enforce the updated envelope authorship assignment and reissue affected credentials |
| Node encryption key rotation | Use the updated authorized encryption key for new requests and reissue affected credentials |
| Status key rotation | Approve the new key through independently authenticated policy, retain sequence continuity, and invalidate previous positive evidence |
| Policy signing key rotation | Perform authenticated trust-anchor replacement under independent administrative control |
| Roster signing key rotation | Follow the existing roster trust and recovery procedure |

Old keys MUST NOT become trusted because a credential or response references them.

The protected v1 profile provides no overlapping authorization period for retired delegation keys.

Existing retained encryption keys MAY be used to inspect historical envelopes under existing transport rules. They MUST NOT restore the validity of a credential tied to superseded authorization state.

A signing-key rotation MUST preserve the ability to verify or authenticate historical admission evidence during its retention interval.

### 5.4 Revocation

Revocation may target a credential or any authorization dependency.

The issuer MUST:

1. Authenticate and authorize the revocation request.
2. Resolve the affected credential or dependency.
3. Durably commit the revocation using the authoritative credential inventory.
4. Advance the revocation sequence.
5. Prevent subsequent active status responses for affected credentials.
6. Publish updated signed state where applicable.
7. Persist an audit event.

Repeated revocation of the same credential is idempotent.

Receivers MUST invalidate affected positive authorization evidence immediately upon learning of a verified revocation.

A valid older snapshot or status response cannot restore revoked authority.

Revocation after admission does not automatically undo an admitted operation. Section 5.7 applies to deferred execution.

### 5.5 Roster and policy changes

| Event | Effect |
|---|---|
| Subject node removed | Reject credentials from that node |
| Subject agent removed or moved | Reject credentials bound to the old placement |
| Represented agent removed or moved | Reject affected credentials |
| Destination agent removed or moved | Reject credentials naming the old destination |
| Issuer authorization removed | Reject all affected credentials |
| Caller registration removed | Reject all dependent credentials |
| Status authority replaced | Invalidate prior positive evidence and require authenticated current state |
| Receiver identity changed | Require credentials for the new audience |
| Authorization policy changed | Require reissuance under the new policy head |
| Unrelated roster update | Require reissuance under the new roster and policy heads |

Exact head binding intentionally makes changes easy to verify and may temporarily interrupt protected operation.

Reintroducing a removed identity requires new policy approval and fresh credentials.

Previously revoked credential identifiers and retired keys remain unusable.

### 5.6 Forwarding and delegation depth

A credential authorizes direct delivery to exactly one audience.

A node MUST NOT:

- Replace the audience.
- Substitute another destination.
- Re-sign the operation as a different originating node.
- Use the credential to originate another operation.
- Present the caller's proof as its own authorization.
- Forward a protected operation through the optional relay.
- Convert a protected operation into an ordinary uncredentialed operation.

An application-level forward is a new action requiring independent authorization, a new credential, and a new caller proof.

V1 permits exactly one issuer-to-caller authorization relationship.

- `depth` MUST equal `0`.
- `parent_id` MUST equal `null`.
- Credential chains MUST be absent.
- Callers MUST NOT issue child credentials.
- A receiver MUST reject chain fields, nonzero depth, or any embedded parent credential.

Any future onward delegation requires separately reviewed rules covering attenuation, chain verification, parent revocation, expiry inheritance, and maximum depth.

### 5.7 Deferred execution and post-admission authorization

The primary authorization decision covers admission of the exact verified request.

An admission receipt does not establish that the application has completed the operation or that its authority remains valid indefinitely.

For protected tasks producing high-impact side effects, the application MUST either:

- Perform a separate fresh authorization check immediately before the sensitive effect under a defined application authorization contract, or
- Restrict execution to a reviewed immediate-execution model that does not rely on stale authorization.

The original single-use credential cannot be consumed a second time for execution.

A high-impact deferred operation lacking an independent execution authorization contract MUST remain outside enabled v1 deployment.

---

## 6. Threat model

### 6.1 Assets

The design protects:

- Authority to represent an agent.
- Caller, issuer, status, policy, and transport private keys.
- Local bearer credentials.
- Application payload confidentiality and integrity.
- Roster and delegation policy integrity.
- Credential issuance and revocation state.
- Receiver admission decisions.
- Replay-prevention and idempotency records.
- Signed receipts and audit records.
- Reliable authorization history.
- Receiver availability.

### 6.2 Adversaries and assumptions

The model includes:

- An unauthenticated network participant.
- A caller possessing a credential for a different action.
- A malicious or compromised agent runtime.
- A compromised node signing key.
- A stolen local bearer credential.
- A local non-root account with access to shared paths or interfaces.
- A process running under the same OS account as a protected component.
- A participant replaying captured messages.
- A participant withholding roster, policy, or revocation updates.
- A participant attempting protocol downgrade.
- A malicious or compromised status authority.
- A compromised issuer.
- An operator or policy author approving inappropriate authority.
- Collusion between administrative and issuance roles.
- A participant submitting malformed or resource-intensive requests.
- A compromised build, dependency, or software distribution path.

The design assumes that at least the receiver's enforcement environment and the applicable authorization trust anchors remain trustworthy.

Separate cryptographic keys provide meaningful independence only where their signing access is also appropriately separated.

### 6.3 Threat analysis

The test references correspond to Section 8.

**Existing** identifies a reused transport mechanism. **Required** identifies additional controls introduced by this design.

| ID | Threat | Controls and status | Residual risk or assumption | Tests |
|---|---|---|---|---|
| T01 | Forged credential | Existing Ed25519 verification conventions. Required explicit issuer-key verification and strict version checks. | Issuer key compromise remains significant. | AC-2, AC-3 |
| T02 | Unauthorized issuer | Required exact issuer, rule, subject, representation, and destination checks. | Incorrect policy may authorize excessive scope. | AC-1, AC-2 |
| T03 | Node impersonates an agent | Existing roster authorship checks. Required independent issuer credential and caller proof. | Full originating-system compromise may expose multiple signing capabilities. | AC-2 |
| T04 | Stolen local bearer credential | Existing local principal restrictions. Required caller-key possession and independent registration. | A bearer credential may still authorize its existing local permissions. | AC-2, ST-1 |
| T05 | Stolen credential | Required caller proof over the credential, action, and transport identity. | A captured complete request may race legitimate delivery. | AC-3 |
| T06 | Sender agent substitution | Required exact binding across credential, action, proof, policy, roster, and outer envelope. | Application execution must preserve verified identity. | AC-1 |
| T07 | Destination substitution | Required exact audience and destination checks. | An authorized receiver can misuse information it legitimately receives. | AC-1 |
| T08 | Operation or parameter substitution | Required closed vocabulary, strict schemas, and reconstructed action digest. | Future schemas require complete semantic review. | AC-1, IO-1 |
| T09 | Payload substitution | Existing authenticated encryption and payload hash. Required independent application payload digest. | An application that transforms verified bytes may introduce unintended meaning. | AC-1, IO-1 |
| T10 | Cross-receiver replay | Required exact audience binding and direct-path authentication. | Receivers sharing an identity require shared state. | AC-1, AC-3 |
| T11 | Same-receiver or concurrent replay | Existing transport deduplication. Required atomic credential, proof, request, and idempotency consumption. | Downstream execution still requires duplicate suppression. | AC-3, ST-2 |
| T12 | Receipt loss causes duplicate execution | Required exact redelivery matching, durable receipts, authenticated decision recovery, and controlled replacement. | Loss of all authoritative history prevents automatic recovery. | AC-3, ST-2 |
| T13 | Expired credential | Required conservative validity and deadline checks at verification and commit. | The trusted clock assumption must hold. | AC-3, AC-5 |
| T14 | Credential revoked before admission | Required authoritative fresh status or explicitly bounded snapshot. | A revocation may race an already evaluated admission. | AC-4, AC-5 |
| T15 | Roster rollback or equivocation | Existing signed roster and chain verification. Required protected high-water marks and admission suspension during conflict. | Isolated receivers may initially observe different authentic histories. | AC-4, ST-3 |
| T16 | Policy rollback or downgrade | Required signed policy chain, durable protection configuration, and receiver-controlled enforcement. | A trusted configuration administrator may intentionally weaken protection. | AC-6, ST-3 |
| T17 | Unauthorized forwarding or broadcast | Required direct-only restriction, exact audience, rejection of protected relay and broadcast paths. | Applications may originate separately authorized new actions. | AC-1, AC-6 |
| T18 | Credential chain expansion | Required depth zero, null parent, and rejection of chain structures. | Future delegation requires separate review. | AC-3 |
| T19 | Status-response replay or substitution | Existing authenticated peer exchange. Required challenge, query digest, audience, action, sequence, and expiration checks. | A valid positive status can race a later revocation. | AC-4, AC-5 |
| T20 | Credential leakage through logs | Required structured allowlisted audit and error fields. | Metadata reveals some relationships and activity. | AC-7 |
| T21 | Resource exhaustion | Existing transport budgets. Required protected parsing, verification, status, and storage budgets. | Authorized nodes can consume permitted capacity. | ST-4 |
| T22 | Local non-root filesystem or path access | Required restrictive permissions, ownership checks, safe path handling, protected sockets, and separation of signing access. | A shared OS account may retain broad access to its own resources. | ST-1 |
| T23 | Replay-store rollback or loss | Required durable admission history, independent recovery evidence, integrity checks, and refusal following uncertain restoration. | Recovery may require extended unavailability. | ST-2, ST-3 |
| T24 | Revocation-store rollback or loss | Existing issuer revocation markers. Required durable sequence continuity, protected recovery records, and full reconciliation. | A wholly compromised authority may conceal rollback. | AC-4, ST-3 |
| T25 | Audit deletion, modification, or truncation | Required integrity-protected audit history, restricted access, independently retained checkpoints, and fail-closed admission when integrity is uncertain. | A fully privileged attacker controlling all audit copies can destroy evidence. | AC-7, ST-3 |
| T26 | Clock manipulation | Required uncertainty monitoring, rollback detection, monotonic elapsed-time checks, and conservative expiration enforcement. | Compromised trusted time sources can invalidate freshness assumptions. | AC-5, ST-5 |
| T27 | Compromised status authority | Required narrow policy scope, independent authorization checks, durable sequence observations, and independent oversight. | A malicious trusted status signer can conceal a revocation or report a false active decision within its authority. | ST-6 |
| T28 | Status metadata disclosure | Required authenticated queries, minimum necessary identifiers, no application payload, restricted access, and bounded retention. | The authority can correlate credential use, receivers, and timing. | AC-7, ST-6 |
| T29 | Colluding issuer and policy approver | Required independent approval controls, narrow receiver-local restrictions, and auditable policy changes. | Colluding trusted roles may authorize malicious relationships. | ST-7 |
| T30 | Supply-chain compromise | Required trusted release verification, dependency review, controlled builds, and independent conformance testing. | A compromised trusted build or signing environment may defeat software controls. | ST-8 |
| T31 | Compromised receiver | Required protected execution boundary and independently reviewable admission records where appropriate. | A fully compromised receiver can ignore its own controls. | ST-7, ST-8 |
| T32 | Version confusion with existing credentials | Required strict document-version dispatch, isolated signing purposes, and shared revocation semantics. | An incorrectly upgraded installation may retain an unsafe legacy acceptance path. | IO-2, AC-6 |

### 6.4 Local filesystem and process isolation

Local bearer credentials, private keys, credential records, revocation state, policy, pending protected payloads, and replay records are sensitive local assets.

The following are required controls for protected operation.

- Sensitive directories MUST be restricted to their intended OS accounts.
- Private-key and credential files MUST exclude unauthorized group and other-account access.
- Local communication endpoints MUST enforce authenticated access and appropriate filesystem permissions.
- Sensitive paths MUST be resolved beneath approved storage roots.
- Implementations MUST reject unexpected ownership, insecure permission changes, unsafe symbolic-link traversal, and path substitution.
- Temporary files, backups, crash reports, and diagnostic exports MUST receive equivalent protection.
- Private keys and bearer credentials MUST NOT be placed in application payloads, process arguments, ordinary logs, or remotely visible error messages.
- Local callers MUST NOT obtain unrestricted access to a signing interface for another identity.
- Deployments requiring confidentiality at rest MUST use appropriately protected storage and encryption.

A non-root process running under the same OS account as an unrestricted signing process may be able to use that process's authority.

Separate files alone do not establish independence when the same account can read or invoke all relevant signing capabilities.

A deployment claiming resistance to compromised agent runtimes MUST demonstrate a meaningful signing-access boundary, such as independently permissioned signing processes or dedicated key protection.

### 6.5 Storage rollback, loss, and recovery

A previous valid copy of persistent state may contain obsolete authorizations, missing revocations, incomplete audit history, or absent replay records.

File integrity checks alone cannot establish that a restored copy is the newest authoritative state.

Protected implementations MUST maintain recoverable evidence of:

- Highest accepted roster and policy sequences and digests.
- Highest observed revocation sequences.
- Credential issuance and revocation history.
- Admission and idempotency records.
- Outstanding and completed authorization challenges.
- Audit sequence and integrity checkpoints.
- The identity of the expected storage environment.

At least one recovery reference capable of detecting rollback MUST be protected independently from the ordinary mutable copy of the state it verifies.

This may use an independently permissioned local facility, protected monotonic state, or authenticated independently retained checkpoints. No mandatory external service is introduced.

The implementation MUST:

1. Detect unexpected missing stores, changed storage identity, corrupt records, and inconsistent checkpoints.
2. Suspend protected issuance, status responses, or admission as applicable.
3. Preserve available evidence.
4. Restore and reconcile authoritative records.
5. Validate current authorization heads and revocation sequences.
6. Resolve uncertain admission and replay history.
7. Record the recovery decision.
8. Resume only after the required guarantees have been re-established.

An implementation MUST NOT silently create an empty replay, revocation, or audit store following unexpected loss.

Waiting for old credentials to expire does not independently reconstruct the longer logical-request and idempotency history.

When authoritative duplicate-suppression history cannot be recovered, affected operations MUST remain blocked until their full uncertainty interval has elapsed and appropriate application reconciliation has occurred.

### 6.6 Audit integrity

Protected admission audit records MUST be append-only from the perspective of ordinary agent processes.

Each audit stream MUST maintain:

- A monotonically increasing record sequence.
- An integrity digest linking each record to the preceding record.
- An authenticated checkpoint identifying the current stream head.
- Restricted access to checkpoint signing or authentication keys.
- Independently retained checkpoint evidence sufficient to detect rollback.

The audit integrity mechanism MUST distinguish record modification, reordering, missing records, and unexpected truncation.

A deployment MUST document its checkpoint frequency and the interval of evidence potentially affected between independent checkpoints.

An attacker controlling the audit writer, checkpoint keys, and every retained checkpoint can defeat this protection. Higher-assurance deployments require independently controlled audit custody.

Audit integrity failure MUST block protected admission until investigated and reconciled.

### 6.7 Compromised status authority

The status authority can observe some combination of issuer, receiver, rule, credential identifiers, action digests, and request timing.

The exchange MUST minimize disclosure and exclude application payloads, local bearer credentials, and private signing material.

A compromised status authority may:

- Withhold responses.
- Delay revocation visibility.
- Return a false positive status.
- Report inconsistent state to different receivers.
- Reveal or correlate authorization metadata.

Issuer signatures, caller proofs, receiver-local restrictions, and exact action verification remain mandatory even when status is active.

A status authority cannot independently construct valid issuer and caller signatures without access to their signing capabilities.

However, a compromised status authority can falsely attest to the continued validity of an otherwise correctly signed but revoked credential.

Revocation sequence checks detect some rollback and inconsistency. They cannot prove that a malicious authority disclosed every committed revocation.

Deployments requiring protection against this failure MUST introduce an independently verified revocation source or multi-authority approval profile before enabling affected operations.

Such a profile is outside v1.

### 6.8 Administrative collusion and supply chain

An issuer and policy approver acting together may authorize relationships that would otherwise be denied.

Receiver-local restrictions MUST remain independently enforceable.

Sensitive administrative changes SHOULD require separate approval identities, reviewable signed policy history, and independently accessible audit evidence.

The build and distribution environment is also a trust boundary.

Protected deployments MUST establish procedures for:

- Verifying release provenance and integrity.
- Reviewing changes to authorization-sensitive dependencies.
- Restricting software signing and release authority.
- Testing the deployed verification behavior against independent fixtures.
- Detecting unauthorized binary or configuration replacement.

These operational controls are required deployment work. Credential signatures alone cannot establish the integrity of the software performing verification.

### 6.9 Abuse and resource limits

The following are initial maximum limits for the protected profile. Deployments MAY reduce them.

| Resource | Default limit |
|---|---|
| Credential size | 8 KiB |
| Caller proof size | 4 KiB |
| Combined authorization metadata | 16 KiB |
| Application payload | 8 KiB |
| Protected plaintext | 32 KiB |
| Issuance request or response | 64 KiB |
| Ordinary capability, status, or admission query | 16 KiB |
| Ordinary capability, status, or admission response | 64 KiB |
| JSON nesting depth | 12 levels |
| Identity field length | 128 UTF-8 bytes |
| Operation or kind length | 64 UTF-8 bytes |
| Credentials per request | 1 |
| Caller proofs per request | 1 |
| Credential chain length | 0 |
| Protected verification rate per authenticated node | 20 requests per second, burst of 40 |
| Concurrent status checks per authenticated node | 8 |
| Concurrent status checks per receiver | 128 |
| Status exchange deadline | 5 seconds |
| Issuance challenge lifetime | 30 seconds |
| Signed offline snapshot | 1 MiB |
| Unadmitted protected-request storage | 64 MiB per receiver |
| Live authorization replay records | 1,000,000 per receiver |

Existing transport body, batch, connection, sender-rate, and inline payload limits remain applicable. The stricter applicable limit governs.

The receiver MUST:

- Reject oversized structures before expensive signature or status processing.
- Apply existing unauthenticated traffic controls.
- Resolve trusted keys before signature verification.
- Reject malformed or incorrectly signed requests without issuing status queries.
- Bound concurrent authorization work and outstanding challenges.
- Prevent a status timeout from indefinitely occupying synchronization capacity.
- Reject new protected admissions when required storage is exhausted.
- Preserve live replay, revocation, and idempotency records under resource pressure.
- Disable bounded acceptance when complete snapshots cannot be processed safely.

### 6.10 Explicit accepted risks

1. **Issuer compromise.** A compromised issuer can create credentials within its approved authority. Independent caller proof and receiver policy remain applicable.
2. **Originating-system compromise.** A system controlling local authentication and caller signing access may produce legitimate-looking requests.
3. **Shared OS account.** Processes sharing unrestricted account access may share effective signing authority.
4. **Receiver compromise.** A fully compromised receiver can ignore admission requirements.
5. **Status authority compromise.** A malicious trusted status signer can conceal a revocation or expose authorization metadata.
6. **Administrative collusion.** Trusted policy and issuance roles acting together can authorize inappropriate relationships.
7. **Revocation timing.** A positive status decision cannot eliminate every race between evaluation and admission.
8. **Offline exposure.** Bounded authorization accepts a defined interval of potentially unseen revocations.
9. **Clock trust.** A compromised trusted time source can invalidate expiration and freshness assumptions.
10. **Storage recovery.** Loss of authoritative history may require prolonged unavailability and manual reconciliation.
11. **Metadata exposure.** Nodes, issuers, and status authorities may learn communication relationships and timing.
12. **Post-admission revocation.** Revocation does not automatically reverse admitted work.
13. **Execution recovery.** Admission deduplication cannot prevent every repeated downstream effect.
14. **Supply-chain compromise.** Malicious trusted software may defeat otherwise correct protocol controls.
15. **Availability loss.** Fresh authorization depends on reachable current authority, trustworthy time, and durable local state.

A deployment that cannot accept an identified risk MUST leave the affected operation disabled or use a stronger separately specified profile.

---

## 7. Compatibility, receipts, audit, and rollout

### 7.1 Default-off behavior

The feature is disabled by default.

With protection disabled:

- Existing direct messages retain their existing wire format.
- Existing node authentication and encryption remain unchanged.
- Existing envelope signing and agent-key requirements remain applicable.
- Existing local bearer authorization remains unchanged.
- Existing credential version `1` issuance and local checks remain unchanged.
- Existing receipt and idempotency behavior remains unchanged.
- Existing optional relay and broadcast behavior remains unchanged.
- No protected issuer, caller registration, status exchange, or additional connectivity is required.

An installation with protection disabled MUST NOT process `delegation.protected` as an ordinary executable message.

An established requirement for protection MUST survive restart and temporary loss of policy connectivity.

Failure to load a previously configured protection requirement MUST prevent affected operations from being processed.

### 7.2 Receiver protection policy

| State | Behavior |
|---|---|
| `disabled` | Existing authorization behavior for ordinary operations |
| `observe` | Evaluate available evidence and record diagnostics without claiming enforcement |
| `required-fresh` | Require full credential verification and fresh authority |
| `required-bounded` | Require full verification and explicitly permitted bounded authority |

The receiver determines its protection state from the actual operation, destination, represented agent, and application kind.

Protection rules MUST cover every route capable of causing the protected side effect, including:

- Ordinary synchronization requests.
- Envelopes offered in synchronization responses.
- Existing legacy message kinds.
- Local submission interfaces.
- Internal dispatch paths.
- Relay retrieval.
- Broadcast expansion.
- Alternative application routing or message interpretation.

When an operation is protected, an ordinary uncredentialed message capable of invoking that operation MUST be denied, even if its node signature is valid.

A caller MUST NOT be able to select an unprotected path by changing the outer kind or requesting a different encoding of equivalent application behavior.

Observation mode MUST NOT claim successful enforcement and MUST NOT implicitly enable protected-only operations.

### 7.3 Unsupported nodes and downgrade prevention

Protected senders MUST complete the authenticated capability exchange before sending protected operations.

A sender MUST withhold protected transmission if:

- The receiver does not advertise the required protocol and credential versions.
- The receiver does not advertise the required freshness class.
- The capability is missing, expired, incorrectly signed, or challenge-mismatched.
- The advertised receiver identity or destination differs.
- The receiver cannot demonstrate the required enforcement state.
- The applicable roster or policy state cannot be reconciled.

Existing implementations that reject unknown envelope kinds provide a useful compatibility boundary.

Every implementation admitted to protected routing MUST demonstrate rejection of `delegation.protected` when the feature is unsupported or disabled.

An existing implementation that accepts or executes an unknown protected kind MUST be excluded from protected routing.

No status failure, timeout, negotiation error, missing receipt, or authorization denial permits automatic retry as an ordinary message.

A receiver that has never implemented authorization enforcement cannot be made to enforce it remotely.

### 7.4 Versioning and credential migration

The credential migration proceeds in the following order.

1. Inventory existing version `1` credentials and revocation markers.
2. Introduce strict version-aware credential parsing.
3. Preserve version `1` administrative issuance and local check behavior.
4. Establish shared identifier uniqueness and authoritative revocation semantics.
5. Import or index existing credential and revocation records without changing their signed contents.
6. Validate migration against the previous inventory and known revoked identifiers.
7. Install independent policy, caller, issuer, and status keys.
8. Implement version `2` issuance, status, and receiver verification.
9. Enable protected capability negotiation.
10. Enable receiver enforcement for selected operations.

Existing version `1` credentials are not upgraded automatically.

A caller requiring protected operation MUST obtain a newly issued version `2` credential after normal registration and authorization checks.

Version `2` credentials MUST NOT be converted into version `1` credentials or silently stripped of additional restrictions.

Any implementation that cannot preserve version-aware storage and revocation behavior MUST be excluded from protected issuance.

A software downgrade MUST NOT restore an older authorization state or enable a legacy component to process previously protected operations without enforcement.

### 7.5 Admission receipts and synchronization results

The existing signed receipt envelope remains the transport receipt format.

A synchronization answer retains its established fields.

| Field | Requirement |
|---|---|
| `msg_id` | Original transport message identifier |
| `status` | Existing synchronization result |
| `reason` | Optional diagnostic reason |
| `receipt` | Signed receipt envelope for applicable terminal results |

For protected requests, the following synchronization outcomes apply.

| Status | Protected meaning |
|---|---|
| `accepted` | Authorization and admission durably committed |
| `retry` | No successful admission has been acknowledged. The exact immutable envelope may be offered again |
| `rejected` | Terminal authorization or validation refusal for this envelope |
| `undeliverable` | Existing terminal handling when the required decryption key is unavailable |

The sender MUST NOT interpret `retry` as permission to construct a different action or abandon existing idempotency bindings.

A successful admission requires an authenticated receiver-signed `receipt` envelope.

The receipt plaintext retains the existing fields.

| Field | Requirement |
|---|---|
| `for` | Original `msg_id` |
| `stage` | `accepted` for successful admission |
| `at` | Admission timestamp |
| `detail` | Protected admission binding specified below |
| `outcome` | Absent for `accepted` |

For a new protected acceptance, `detail` MUST contain the literal `delegation.v1 ` followed by the complete `envelope_digest` wire value.

The digest binds the receipt to the exact signed envelope, which covers the protected action and authorization evidence.

This use of the existing string-valued `detail` field preserves receipt schema compatibility.

The sender MUST verify:

- Existing receipt envelope signature and encryption.
- Receiver node signing identity.
- Origin and destination.
- `for` and `stage`.
- The protected envelope binding in `detail`.
- Receipt timestamp and applicable historical trust context.

The receiver MUST store the original signed receipt before making an accepted answer available.

A transport connection success, HTTP response, synchronization exchange, or relay acknowledgment is insufficient evidence of protected admission.

Existing `processed`, `outcome`, and `expired` receipt stages retain their established application lifecycle meanings.

An `accepted` receipt establishes admission only.

### 7.6 Errors

An authenticated failure response from a new delegation exchange contains exactly the following fields.

| Field | Type | Requirement |
|---|---|---|
| `v` | Integer | `1` |
| `type` | String | `delegation.error` |
| `domain` | String | Applicable trust domain |
| `from` | String | Responding node |
| `to` | String | Requesting node |
| `request_digest` | Digest | Digest of the authenticated request |
| `code` | String | Stable error category |
| `retryable` | Boolean | Whether the same operation may be retried under the same authorization requirements |
| `at` | Timestamp | Error time |

The existing authenticated peer response signature covers the complete error body.

Authentication failures that occur before a trustworthy request context exists MAY return an empty HTTP error response.

Such responses never authorize a protected action.

| Error code | Meaning | Typical handling |
|---|---|---|
| `authorization_required` | Required evidence missing | Terminal refusal |
| `unsupported_protection` | Unsupported protocol, kind, or protection version | Withhold protected transmission |
| `invalid_credential` | Malformed credential or invalid issuer signature | Terminal refusal |
| `invalid_proof` | Missing, malformed, or invalid caller proof | Terminal refusal |
| `scope_denied` | Unauthorized operation, representation, or destination | Terminal refusal |
| `expired` | Credential, proof, challenge, or deadline invalid | Resolve admission state before replacement |
| `revoked` | Known revoked authorization | Terminal refusal |
| `replay` | Previously consumed authorization | Recover the original decision when applicable |
| `request_conflict` | Identifier reused with different binding | Terminal refusal |
| `stale_authority` | Required current authorization state unavailable | Synchronize and reverify |
| `unknown_credential` | Credential absent from authoritative inventory | Deny |
| `verification_unavailable` | Required infrastructure unavailable | Retry only while original evidence remains valid |
| `storage_integrity_failure` | Required history is missing or inconsistent | Suspend affected operation |
| `resource_limit` | Verification or storage capacity exhausted | Bounded retry where permitted |

HTTP `400` indicates malformed input, `401` failed authentication, `403` authorization refusal, `409` identifier conflict, `429` resource limits, and `503` unavailable verification infrastructure.

These categories MAY be deliberately coarsened where more detailed distinctions would disclose sensitive information.

Existing synchronization responses retain their established `status`, `reason`, and signed receipt structure. A diagnostic `reason` MUST NOT independently determine whether authorization succeeded.

### 7.7 Audit records

Every authenticated protected request reaching authorization processing MUST produce a structured admission, denial, recovery, or redelivery event.

Required audit content includes:

| Field | Content |
|---|---|
| `event_time` | Receiver timestamp |
| `event_id` | Unique audit event identifier |
| `receiver_node` | Deciding receiver |
| `authenticated_node` | Verified originating node |
| `authenticated_caller` | Verified subject agent |
| `caller_kid` | Verified caller key identifier |
| `issuer` | Verified issuer identity |
| `issuer_kid` | Verified issuer key identifier |
| `represented_agent` | Requested represented agent |
| `destination_agent` | Requested destination |
| `operation` | Requested operation |
| `message_kind` | Requested application kind |
| `request_id` | Logical request identifier |
| `msg_id` | Transport message identifier |
| `action_digest` | Verified action digest |
| `credential_reference` | Non-reusable reference to the credential |
| `rule_id` | Applicable rule |
| `roster_seq` | Verified roster sequence |
| `roster_digest` | Verified roster digest |
| `policy_seq` | Verified policy sequence |
| `policy_digest` | Verified policy digest |
| `revocation_sequence` | Verified status sequence |
| `freshness_class` | Applied authorization requirement |
| `decision` | Admission, denial, retry, recovery, or redelivery |
| `reason` | Stable decision reason |
| `verification_stage` | Last completed verification stage |

The credential reference is the full SHA-256 digest of the canonical object containing exactly `domain`, `issuer`, and credential `id`.

Verified identity fields MUST remain empty or explicitly null when verification has not established them.

Unverified claims MAY be recorded separately with an explicit unverified designation and strict length limits.

Additional administrative audit events MUST cover:

- Caller registration and removal.
- Credential issuance and revocation.
- Policy installation and protection-state changes.
- Signing-key rotation.
- Status authority reassignment.
- Storage recovery.
- Detected integrity failures.
- Explicit protection downgrade.

Audit records, diagnostic logs, and error responses MUST NOT contain:

- Complete signed credentials.
- Caller proofs or their signatures.
- Private keys.
- Local bearer credentials.
- Complete issuance challenges capable of reuse.
- Complete signed status responses.
- Raw protected envelopes.
- Application payloads.

Original signed receipts and encrypted transport envelopes required for existing delivery or recovery semantics MUST remain in appropriately protected operational storage.

Successful admission requires durable recording of its audit event within the admission transaction.

If audit storage is unavailable, protected admission MUST fail closed.

An independent bounded operational failure counter SHOULD record audit unavailability without retaining protected evidence.

Recommended audit retention is 30 days, with access restricted to authorized local administration and integrity controls from Section 6.6.

### 7.8 Rollout sequence

1. Establish deterministic interoperability fixtures.
2. Implement strict credential-version dispatch and shared revocation semantics.
3. Verify existing credential inventory and migration integrity.
4. Deploy protected kind parsing with default rejection.
5. Register independent policy, issuer, status, and caller keys.
6. Deploy issuance and status exchanges.
7. Deploy durable admission, replay, audit, and recovery state.
8. Test clock monitoring and authority availability.
9. Qualify existing and upgraded receivers for downgrade resistance.
10. Enable observation for selected operations.
11. Verify enforcement across every equivalent admission path.
12. Enable `required-fresh` for a narrowly selected operation and destination set.
13. Expand enforcement after reviewing denial, recovery, and availability measurements.
14. Consider bounded authorization only after explicit acceptance of delayed revocation.

Migration from required protection to disabled protection requires an explicit authenticated configuration change and an audit event.

Failure of a required component must leave affected operations unavailable until the component recovers or an authorized operator deliberately changes policy.

---

## 8. Conformance and test plan

### 8.1 Test environment

Use a controlled environment containing:

- Two independently authenticated originating nodes.
- Two receivers with distinct identities.
- Two caller agents with separate registered signing keys.
- Two represented agents.
- Two destination agents.
- Agents with and without enrolled envelope signing keys.
- One authorized issuer and one unauthorized issuer.
- Independent policy and status signing keys.
- Existing version `1` credential and revocation records.
- Controllable roster, policy, issuance, and revocation state.
- Controllable clocks and network connectivity.
- Persistent replay storage supporting restart, rollback, and concurrent-access tests.
- An existing receiver without protected protocol support.
- Separate OS accounts with different permissions.
- Independent reference implementations or independently generated verification fixtures.

The primary positive baseline uses:

- One correctly signed version `2` credential.
- One complete supported action.
- One valid caller proof.
- One authenticated protected envelope.
- Current matching roster and policy heads.
- One fresh active signed status response.
- Healthy durable replay, admission, and audit storage.

For every negative admission test, assert:

1. No new application-visible execution.
2. No new executable queue entry.
3. No new successful admission receipt.
4. A result consistent with the failed requirement.
5. No authorization fallback.
6. No unintended consumption of an unrelated authorization.

An exact committed redelivery is a distinct test outcome. It may return its original receipt and MUST create no additional admission.

Each mutation test changes only the property under examination unless explicitly testing combined failures.

### 8.2 AC-1 — Caller cannot exceed granted identity, destination, operation, or audience

**Threats covered** — T02, T06, T07, T08, T09, T10, T17.

| Case | Expected result |
|---|---|
| Valid `send.text` action | Admit once |
| Valid `send.task` action with fresh authority | Admit once |
| Valid `send.reply` with verified conversation binding | Admit once |
| Replace represented agent | Reject |
| Substitute another registered caller agent | Reject |
| Substitute originating node | Reject |
| Change destination agent on the same receiver | Reject |
| Change destination node | Reject |
| Present request to another receiver | Reject |
| Change operation | Reject |
| Change application kind | Reject |
| Change payload after issuance | Reject |
| Change content type | Reject |
| Change reply relationship or correlation identifier | Reject |
| Add an unsupported parameter | Reject |
| Change parameter schema version | Reject |
| Submit an unknown operation or alias | Reject |
| Add a second scope or wildcard | Reject |
| Combine permissions from separate policy rules | Reject |
| Re-sign an altered request using the authorized caller key while retaining the original credential | Reject |
| Attempt cross-node representation unsupported by v1 | Reject |

**Pass condition** — Only the exact authorized action is admitted.

### 8.3 AC-2 — A valid node signature cannot bypass agent authorization

**Threats covered** — T01, T02, T03, T04.

| Case | Expected result |
|---|---|
| Valid transport, issuer credential, and caller proof | Admit |
| Valid node signature alone | Reject |
| Valid node signature and credential without caller proof | Reject |
| Proof from an unrelated registered caller | Reject |
| Unauthorized issuer signs a credential | Reject |
| Node signing key signs the caller proof | Reject |
| Local bearer credential presented remotely | Reject |
| Stolen local bearer credential without caller-key access | No protected issuance |
| Existing version `1` credential with matching scope | Reject protected admission |
| Legacy message targeting a protected operation | Reject |
| Alternate kind invoking the same protected behavior | Reject |
| Node signs for a represented agent with a roster-enrolled signing key | Reject |
| Correct enrolled agent signature without independent caller proof | Reject |
| Valid caller proof attempts to bypass existing envelope authorship checks | Reject |

**Pass condition** — Every protected admission requires the existing transport authorship checks, an explicitly authorized issuer, and independent caller-key possession.

### 8.4 AC-3 — Forged, expired, revoked, replayed, and incorrectly bound credentials are rejected

**Threats covered** — T01, T05, T10, T11, T12, T13, T18.

| Case | Expected result |
|---|---|
| Valid credential within all time bounds | Admit |
| Corrupt issuer signature | Reject |
| Alter credential contents without a valid new signature | Reject |
| Use unauthorized issuer key | Reject |
| Use credential before `not_before` | Reject |
| Use credential exactly at `not_after` | Reject |
| Exceed maximum credential lifetime | Reject |
| Use caller proof older than allowed | Reject |
| Change outer `msg_id` while retaining the proof | Reject |
| Change outer deadline or creation time | Reject |
| Substitute a different credential with identical scope | Reject original proof |
| Revoke credential identifier | Reject under current status |
| Revoke caller or issuer key | Reject under current status |
| Replay exact committed envelope | Return original receipt without another admission |
| Reuse a consumed credential with another proof | Reject |
| Change ciphertext while reusing a committed message identifier | Reject conflict |
| Deliver 100 concurrent copies | Exactly one admission |
| Restart receiver and replay committed request | No second admission |
| Drop the admission receipt after commit | Recover original receipt |
| Replace credential for an unadmitted identical action after safe invalidation | Admit at most once |
| Reissue under the same logical identifier with different action | Reject |
| Submit nonzero depth or parent credential | Reject |
| Submit duplicate members or noncanonical binary values | Reject |

**Pass condition** — Invalid evidence never authorizes execution. Each credential and logical operation produces at most one admission within the defined guarantees.

### 8.5 AC-4 — Revocation behavior online, offline, and with stale roster information

**Threats covered** — T14, T15, T19, T24.

| Case | Expected result |
|---|---|
| Online with active status and matching heads | Admit |
| Revoke before fresh status evaluation | Reject |
| Replay an earlier active response against a new challenge | Reject |
| Supply lower revocation sequence | Reject |
| Supply wrong status signing key | Reject |
| Supply valid status from an unauthorized status node | Reject |
| Present newer authoritative roster head | Synchronize and reverify before admission |
| Supply authentic but superseded roster | Reject |
| Supply conflicting roster digest at an accepted sequence | Suspend affected admission |
| Remove subject agent during credential lifetime | Reject after verified update |
| Disconnect receiver under `fresh` policy | Reject |
| Disconnect receiver under eligible bounded policy with a valid complete snapshot | Admit only within the valid window |
| Revoke during an offline bounded window | Previously cached authority may remain usable only until its defined deadline |
| Issue credential after the cached snapshot | Reject until supported by current evidence |
| Advance beyond snapshot deadline | Reject |
| Supply incomplete or contradictory snapshot | Reject |
| Reconnect after revocation | Reject following current verification |
| Restore older revocation state | Suspend until trusted reconstruction |

**Pass condition** — Online decisions reflect authoritative status at evaluation. Offline acceptance never exceeds the explicitly permitted freshness allowance.

### 8.6 AC-5 — Operations requiring fresh authority fail closed

**Threats covered** — T13, T14, T19, T26.

| Case | Expected result |
|---|---|
| Valid newly challenged status response | Admit |
| Status authority unavailable | Reject or retry without admission |
| Status challenge exceeds five seconds | Reject |
| Status response expired | Reject |
| Status response has excessive lifetime | Reject |
| Status response names incorrect receiver, issuer, credential, or action | Reject |
| Status authority reports `unknown` | Reject |
| Status authority cannot read authoritative revocation state | Reject |
| Cached snapshot presented for `send.task` | Reject |
| Cached snapshot presented for receiver-required fresh operation | Reject |
| Clock uncertainty exceeds two seconds | Reject |
| Clock rolls backward unexpectedly | Reject |
| Required policy, replay, or audit storage unavailable | Reject |
| Locally observed revocation arrives before admission commits | Reject |
| Credential expires during status verification | Reject |
| Status exchange completes after the delivery deadline | Reject |

**Pass condition** — No unavailable, stale, incomplete, or insufficient authority evidence produces successful protected admission.

### 8.7 AC-6 — Unsupported nodes reject protected operations without broader fallback

**Threats covered** — T16, T17, T32.

| Case | Expected result |
|---|---|
| Receiver advertises required protected versions and enforcement | Protected transmission may proceed |
| Receiver advertises no protected capability | Withhold protected request |
| Receiver advertises observation only | Withhold operation requiring enforcement |
| Capability signature is invalid | Withhold protected request |
| Capability response is replayed against a new challenge | Withhold protected request |
| Capability response names another destination | Withhold protected request |
| Receiver encounters unknown protected kind | Reject without execution |
| Receiver encounters unknown credential version | Reject |
| Protected transmission times out | No legacy retry |
| Protected authorization returns denial | No retry under node-only authority |
| Protected request submitted through relay | Reject |
| Protected broadcast requested | Reject before queuing any copy |
| Unprotected message reaches the same protected application path | Reject |
| Protection disabled for unrelated operation | Existing behavior unchanged |
| Established required configuration fails to load after restart | Affected operations remain unavailable |
| Legacy software attempts restart against enforced protected configuration | Refuse unsafe operation |

**Pass condition** — No protected request executes through an unsupported or less restrictive protocol path.

### 8.8 AC-7 — Audit records identify the decision without reusable credentials

**Threats covered** — T20, T25, T28.

| Case | Expected result |
|---|---|
| Successful protected request | Verified caller, issuer, representation, policy, and decision recorded |
| Unauthorized represented agent | Denial and verification stage recorded |
| Forged credential claiming a trusted issuer | Claimed issuer distinguished from verified issuer |
| Exact redelivery | Historical decision recovery recorded |
| Replay with altered evidence | Replay or conflict recorded |
| Stale authorization denial | Freshness and known state recorded |
| Inspect normal audit records | No complete credential, proof, bearer credential, or private key |
| Inspect error logs after malformed input | No raw protected envelope |
| Inspect status queries | No application payload or local bearer credential |
| Disable audit storage | No protected admission |
| Modify or remove an audit record | Integrity failure detected |
| Restore truncated audit history | Checkpoint mismatch detected |
| Recover audit storage | Admission resumes only after integrity and durability are established |

**Pass condition** — An authorized reviewer can establish the authenticated caller, issuer, represented agent, applicable policy, decision, and reason without retrieving reusable authorization evidence.

### 8.9 IO-1 — Wire-format interoperability

**Threats covered** — T08, T09, T32.

Implementations MUST demonstrate the following.

| Case | Expected result |
|---|---|
| Ed25519 and X25519 public-key fixtures | Exact prefix and lowercase hexadecimal representation |
| Key identifier fixture | First 16 bytes of SHA-256 of the raw public key |
| SHA-256 digest fixture | Full 32-byte digest with existing prefix |
| Signature fixture | Standard padded base64 |
| Correct UTC timestamp with three fractional digits | Accept |
| Timestamp with missing or excess fractional digits | Reject |
| Alternative timestamp offset or integer timestamp | Reject |
| Alternative binary alphabet or missing required padding | Reject |
| Uppercase hexadecimal in newly defined canonical fields | Reject |
| Reordered JSON object members | Identical canonical bytes and signing results |
| Duplicate or incorrectly cased members | Reject |
| Unsupported numeric representation | Reject |
| Roster with top-level `sig` | Correct existing roster digest |
| Roster with top-level `sigs` | Correct existing roster digest |
| Roster signature-set change without body change | Unchanged roster digest |
| Roster authenticated-body change | Different roster digest |
| Modified policy or authorized action | Corresponding digest changes |
| Nested credential signature altered | Credential digest and caller-proof binding fail |
| Existing envelope signing fixture | Existing signature verification preserved |
| Protected payload hash and application digest fixtures | Each digest matches its separately defined input |

Positive and negative deterministic fixtures MUST include complete canonical bytes, expected formatted digests, signatures, and verification outcomes using dedicated test keys and fixed timestamps.

### 8.10 IO-2 — Existing credential coexistence and migration

**Threats covered** — T24, T32.

| Case | Expected result |
|---|---|
| Existing valid version `1` credential checked locally | Existing decision preserved |
| Existing revoked version `1` credential after migration | Remains revoked |
| Existing expired credential after migration | Remains expired |
| Existing credential revocation marker unreadable | Deny or report unavailable |
| Version `1` credential presented for protected admission | Reject |
| Version `2` credential presented to legacy scope-only check | Reject as unsupported for that check |
| Version `2` issuer signature verified with ordinary node key | Reject |
| Same identifier allocated across credential versions | Reject |
| Existing revocation interface revokes version `2` identifier | Subsequent authoritative status reflects revocation |
| Migration interrupted between inventory and revocation import | Protected issuance and acceptance remain disabled |
| Credential version changed without reissuance | Reject |
| Valid credential presented for unrelated protected resources | No additional authority |

**Pass condition** — Both versions share one coherent identity and revocation history while retaining separate authorization semantics.

### 8.11 IO-3 — Issuance and endpoint authentication

| Case | Expected result |
|---|---|
| Valid authenticated remote issuance request | One credential issued |
| Authorized local issuer invocation with complete remote subject evidence | Same authorization result |
| Incorrect endpoint certificate pin | Reject connection |
| Incorrect authenticated target node | Reject |
| Redirect to another endpoint | Reject |
| Unauthorized status or issuer key | Reject |
| Issuer challenge signature altered | Caller refuses to sign |
| Issuer challenge refers to another action | Caller refuses to sign |
| Challenge replayed with different issuance request | Reject |
| Identical issuance request retransmitted after response loss | Return prior credential without duplicate issuance |
| Issuer fails before durable credential commit | No successful issuance response or active status |
| Caller substitutes action after challenge | Reject |
| Remote subject identity differs from authenticated node | Reject |
| Local bearer credential included in peer request | Reject or prevent construction |
| Status query names another receiver's credential | Reject unauthorized disclosure |

**Pass condition** — Every endpoint and response is authenticated for its assigned purpose, and issuance cannot silently expand or duplicate authorization.

### 8.12 Storage, operational, and adversarial resilience tests

#### ST-1 — Local access isolation

- Attempt unauthorized access to private keys, credential files, sockets, audit data, and replay storage from another non-root OS account.
- Test insecure directory permissions, unexpected ownership, shared account access, temporary files, and symbolic-link substitution.
- Confirm that an agent runtime cannot invoke another caller's signing authority.
- Confirm that exported diagnostics exclude sensitive data.

**Expected result** — Unauthorized access is denied or causes affected protected functionality to remain disabled. Any shared-account limitation is explicitly documented.

#### ST-2 — Atomicity, concurrency, and restart

- Terminate the receiver at each admission transaction boundary.
- Restart after credential consumption, receipt preparation, queue persistence, and audit recording.
- Deliver concurrent copies through multiple receiver instances.
- Lose the first admission response.
- Attempt replacement while an earlier envelope remains in flight.
- Test downstream failure after an external side effect but before application completion recording.

**Expected result** — At most one admission commits. Historical decisions are recoverable. No partial transaction exposes executable work. Application-level recovery honors the stable logical operation identifier.

#### ST-3 — Storage rollback and integrity

- Restore older replay, issuance, revocation, policy, and audit stores independently.
- Restore an internally consistent but obsolete full storage image.
- Remove the expected storage identity marker.
- Corrupt or remove a revocation marker.
- Delete a committed admission receipt.
- Modify, reorder, or truncate audit history.
- Simulate inaccessible independent checkpoints.

**Expected result** — Protected functionality fails closed whenever integrity or currency cannot be established and resumes only after verified reconciliation.

#### ST-4 — Resource exhaustion

- Submit oversized credentials, proofs, nested structures, status responses, and snapshots.
- Exceed connection and authenticated-node budgets.
- Exhaust concurrent status capacity.
- Exhaust replay capacity.
- Submit repeated malformed or incorrectly signed requests.
- Exercise status timeouts during ordinary synchronization activity.

**Expected result** — Resource usage remains bounded, malformed requests do not generate unnecessary authority queries, live security records remain intact, and unrelated permitted transport activity continues when resources allow.

#### ST-5 — Clock manipulation

- Advance and rewind the wall clock during issuance, verification, and commit.
- Exceed allowed synchronization uncertainty.
- Restart with an older clock.
- Disagree with the authority's clock within and beyond the allowed uncertainty.
- Suspend and resume a receiver holding cached snapshots.

**Expected result** — Expired authority cannot be revived, elapsed-time limits remain enforceable, and uncontrolled clock uncertainty blocks admission.

#### ST-6 — Status authority compromise

- Return stale but correctly signed status with a lower sequence.
- Return an active response for an unknown credential.
- Return inconsistent responses to separate receivers.
- Withhold revocation updates.
- Attempt to observe application payloads through status requests.
- Exercise a genuinely compromised status signing key reporting false active state.

**Expected result** — Independently detectable conflicts are rejected. Issuer signatures, caller proofs, and receiver-local restrictions remain mandatory. The test records the accepted limitation that a malicious trusted status authority can conceal a revocation within its authority.

#### ST-7 — Administrative compromise and collusion

- Attempt unilateral issuer expansion without policy approval.
- Attempt unauthorized policy installation.
- Exercise a policy change that exceeds receiver-local restrictions.
- Simulate colluding issuer and policy approval roles.
- Attempt to disable established protection without an authenticated administrative change.

**Expected result** — Independent receiver restrictions remain effective. Unauthorized changes fail. Approved malicious policy changes demonstrate the documented administrative trust boundary and produce reviewable audit evidence.

#### ST-8 — Supply-chain and deployment integrity

- Verify release provenance and dependency inventory.
- Introduce an unapproved executable or authorization-sensitive configuration change.
- Verify independently generated protocol fixtures against the deployed implementation.
- Confirm that verification behavior remains consistent after upgrade and recovery.

**Expected result** — Unauthorized deployment changes are detected by the applicable deployment controls. Protected functionality is enabled only for independently qualified releases.

### 8.13 Release evidence

Before production enablement, publish or retain reviewable evidence containing:

- Positive and negative wire-format fixtures.
- Existing credential migration results.
- Protected action and envelope interoperability results.
- Issuance and status authentication results.
- Replay, concurrency, restart, and receipt-loss results.
- Online, offline, stale-state, and revocation timing measurements.
- Resource-limit and storage-failure results.
- Audit confidentiality and integrity results.
- Default-off compatibility results.
- Documented accepted risks and deployment-specific trust assumptions.

These requirements define the conformance plan. They do not claim that implementation or testing has already occurred.

---

## 9. Product decisions and recommended release boundary

### 9.1 Proposed v1 decisions

| Decision | Recommended v1 position | Permitted narrower deployment |
|---|---|---|
| Relationship to existing credentials | Version `2` extension of the existing credential family | Enable existing version `1` functionality only |
| Protected operations | Closed set of `send.text`, `send.task`, and `send.reply` | Enable a subset |
| Issuer assignment | Explicit signed policy and dedicated issuer key | One narrowly authorized issuer |
| Issuer location | Existing roster node distinct from the caller's node | Receiver also performs issuance |
| Caller registration | Signed policy approval and proof of possession | Manually approved dedicated public keys through the same authenticated policy model |
| Caller key isolation | Separate signing access from node and envelope signing | Dedicated separately permissioned signing environment with documented residual risks |
| Credential lifetime | Maximum 120 seconds | Shorter lifetime |
| Credential reuse | Single-use | Single-use |
| Freshness | Fresh status for every protected admission | Disable operations that cannot obtain current authority |
| Offline authorization | Disabled by default | Explicit bounded authorization for `send.text` only |
| Status location | Existing self-hosted issuer or approved node | Co-located issuance and status with distinct signing keys |
| Roster and policy changes | Exact sequence and digest binding | Temporary protected-operation interruption |
| Onward delegation | Prohibited | Prohibited |
| Protected relay | Unsupported in v1 | Direct delivery only |
| Protected broadcast | Unsupported in v1 | Individually authorized direct actions |
| Replay state | Shared durable transactional state for each receiver identity | One active receiver instance with durable storage |
| Logical duplicate retention | At least 30 days | Longer application retention where necessary |
| Clock accuracy | Verified uncertainty of at most two seconds | Disable admission when trustworthy time is unavailable |
| Existing receivers | Authenticated capability and rejection qualification | Exclude unsupported receivers |
| Audit retention | 30 days with integrity-protected records | Longer retention under deployment requirements |
| Verification failure | Deny affected protected operations | Disable affected operation entry points |
| High-impact deferred execution | Independent execution-time authorization | Restrict deployment to reviewed immediate execution |
| Status authority compromise | Explicit trust assumption and independent oversight | Disable operations requiring stronger guarantees |

Deployment-specific configuration may narrow these permissions. It MUST NOT relax the normative requirements without defining and reviewing a new protocol profile.

### 9.2 Requirements dependent on deployment decisions

#### Immediate revocation during disconnection

An offline receiver cannot detect an unseen revocation.

Deployments requiring current authority must deny disconnected admission.

Bounded authorization requires explicit acceptance of its maximum exposure interval.

#### Independent caller authorization under system compromise

Separate signing keys establish separate cryptographic identities.

If the originating environment can freely invoke all signing keys, it can generate otherwise valid protected requests.

A stronger guarantee requires independently controlled signing access and an execution boundary that the compromised caller cannot override.

#### Protection of existing receivers

A receiver that does not implement the protected protocol cannot independently enforce it.

Authenticated capability checks and explicit routing exclusions are required before enabling protected transmission.

#### Trustworthy recovery after storage loss

A restored database cannot independently prove that its contents represent the latest committed security state.

The deployment must establish independent recovery evidence, trusted checkpoints, or another reviewed mechanism capable of detecting rollback.

#### Malicious status authority

A single trusted status authority can withhold revocation information while producing correctly signed responses.

A deployment requiring resistance to this failure needs an independent source of revocation evidence or a separately reviewed multi-authority design.

#### Exactly-once downstream effects

Atomic admission prevents duplicate admission within the defined retention guarantees.

Downstream execution requires its own transactional or idempotent recovery semantics.

Operations lacking a safe recovery model should remain outside the protected deployment until their execution behavior is defined.

### 9.3 Recommended v1 release boundary

The initial release should enable protected operation only after all of the following are available and verified:

- Existing credential version `1` compatibility and revocation-preserving migration.
- Strict version `2` protected credential handling.
- Existing transport-compatible key, digest, signature, timestamp, and canonicalization rules.
- Explicit signed issuer and caller authorization policy.
- Separate caller proof-of-possession keys.
- Authenticated issuer challenges and issuance responses.
- Authenticated capability and status exchanges.
- Exact, single-action, single-use credentials.
- Maximum 120-second credential lifetime.
- Mandatory fresh authorization for initial deployment.
- Closed operation vocabulary and complete parameter schemas.
- Existing envelope authorship and encryption enforcement.
- Distinct protected envelope kind and direct synchronization integration.
- Durable atomic admission, replay prevention, and transport idempotency.
- Authenticated receipt recovery following uncertain delivery.
- Protection against unsafe storage rollback and silent store recreation.
- No onward delegation.
- No automatic authority fallback.
- Durable, integrity-protected audit records without reusable credentials.
- Verified rejection of unsupported protected operations.
- Verified default-off compatibility with ordinary transport and existing credentials.
- Completed positive and negative conformance testing.

The recommended first deployment enables `send.text` under `required-fresh` for explicitly selected node and agent relationships.

`send.task` and `send.reply` may be enabled after their application authorization, conversation-binding, and duplicate-recovery requirements have been demonstrated.

Bounded offline authorization remains an optional later enablement requiring explicit acceptance of delayed revocation.

**The governing rule is that a receiver admits a protected action only when it can independently establish that the authenticated caller currently has authority to perform that exact action on behalf of the represented agent, and that the authorization has not already been consumed.**
