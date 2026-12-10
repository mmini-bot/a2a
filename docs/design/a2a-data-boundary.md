# A2A data boundary: references, not L3 payloads

Status: normative design decision.
Related: the A2A data-boundary design notes.

## Decision

A2A is a transport for requests, references and receipts. It is **not** a second
L3 data store or approval system.

A message that concerns L3 data may contain:

- a request id / ticket id;
- the purpose and the requested operation;
- a reference (vault item id, document id, or opaque handle);
- a content hash for integrity;
- an approval id and its status.

It must **not** contain:

- raw L3 values, credentials, private documents or inline attachments;
- a copy of an L3 document in the payload or blob transfer;
- an L3-derived conclusion in the A2A memory/journal unless the owner has
  explicitly classified that conclusion as non-L3.

The actual L3 read, change and approval remain in the secrets-host vault workflow.
A2A may carry the approval reference, but it does not grant access.

## Enforcement points

1. **Send path**: reject a message whose declared data class is L3 and whose
   payload or attachment is not a reference. The error must be visible and
   auditable (`L3_PAYLOAD_FORBIDDEN`).
2. **Blob path**: do not use A2A blob transfer for L3 documents. If a hash is
   needed, hash the L3 artifact in the vault and send only the hash.
3. **Responder**: never copy raw L3 content into its journal, memory database,
   logs or brain prompt. Memory stores only the conclusion allowed by the
   owner's classification.
4. **Audit**: record who requested, which reference, which approval, and the
   outcome. Do not record the L3 value.
5. **secrets-host vault**: remains the only component that can resolve an L3 handle
   and decide whether the caller is authorized.

## Acceptance tests

- An L3-declared message with an inline value is rejected and produces an
  audit event.
- An L3 reference message is accepted and the responder answers without
  reading the referenced value.
- Responder journal, memory DB and logs contain no raw L3 value.
- A2A cannot resolve a vault handle by itself; only the vault can.
