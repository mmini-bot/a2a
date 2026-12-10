"""Receiver-side validation of the two L3 documents (design v0.1 section 4.2).

The send path validates a reference or an outcome with Go's internal/l3scan.
The responder receives what a peer sent and must validate it again before it
touches the journal, memory, a prompt or a log. This module is that second
check. It mirrors l3scan's rules exactly, deliberately including the strictness
the design calls out:

  * every key is required except sha256, which may be omitted;
  * a missing key, an unknown key, a present-but-wrong-typed key and an empty
    sha256 are all refused, never defaulted, trimmed or ignored;
  * duplicate JSON members, invalid UTF-8 and non-object documents are refused;
  * every string field is passed through the same secret-shape pattern file the
    Go scanner embeds (internal/l3scan/patterns.json).

The canonical bytes are RFC 8785 JCS. The subset this module accepts is ASCII
only (the schemas, identifiers, purpose codes, operations, outcomes, approval
statuses, vault handles and hex digests are all ASCII by grammar), so sorting
keys and emitting compact JSON with json.dumps is exactly JCS for these
documents. Non-ASCII is refused before canonicalisation, which keeps the two
implementations from diverging on string escaping.

This is not a classifier: a grammar-valid identifier can still carry a value.
The design names that residual in section 4.8 and the only complete fix is a
vault-issued signed handle, which is post-gate work.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

# The responder and its tests import this module from tools/responder; the
# memory CLI (a2a_mem) lives beside it. Insert the path here too so a test can
# import l3doc directly without having to import a2a_responder first.
_MEMORY = Path(__file__).resolve().parents[1] / "memory"
if str(_MEMORY) not in sys.path:
    sys.path.insert(0, str(_MEMORY))

SPACE = " \t\r\n\v\f"

MEDIA_REF = "application/vnd.a2a.l3-ref+json"
MEDIA_OUTCOME = "application/vnd.a2a.l3-outcome+json"

SCHEMA_REF = "a2a.l3-ref/1"
SCHEMA_OUTCOME = "a2a.l3-outcome/1"

OPERATIONS = frozenset({"read", "update", "delete", "export"})
APPROVAL_STATUSES = frozenset({"pending", "approved", "denied", "expired"})
OUTCOME_CODES = frozenset({
    "done", "ref_unavailable", "approval_pending", "approval_denied", "out_of_scope",
})

# Fixed reasons a refusal is audited with. They are constants, never built from
# input, so a refusal cannot echo a candidate value into the log.
REASON_NOT_A_DOCUMENT = "not_a_document"
REASON_BAD_SCHEMA = "bad_schema"
REASON_MISSING_KEY = "missing_key"
REASON_UNKNOWN_KEY = "unknown_key"
REASON_BAD_FIELD = "bad_field"
REASON_BAD_APPROVAL = "bad_approval"
REASON_SECRET_SHAPE = "secret_shape"
REASON_PURPOSE_NOT_ALLOWED = "purpose_not_allowed"
REASON_MEDIA_TYPE_VARIANT = "media_type_variant"
REASON_ATTACHMENT = "attachment"

REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PURPOSE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
REF_RE = re.compile(r"^vault://[a-z0-9-]{1,32}/items/[A-Za-z0-9_-]{1,64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class L3Error(ValueError):
    """A document or marker that must not be treated as L3 traffic.

    reason is one of the fixed constants in this module. field names a member
    of this module's own schema (a constant), never a value the sender wrote.
    """

    def __init__(self, reason, field=""):
        super().__init__(reason + ((" (" + field + ")") if field else ""))
        self.reason = reason
        self.field = field


def _is_ascii(value):
    try:
        value.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def _pairs(pairs):
    """JSON object hook: duplicate members are refused, not last-one-wins."""
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise L3Error(REASON_NOT_A_DOCUMENT)
        seen.add(key)
    return dict(pairs)


def _reject_constant(_value):
    raise L3Error(REASON_NOT_A_DOCUMENT)


def document(raw):
    """Decode one JSON object strictly; anything else is not a document."""
    if isinstance(raw, str):
        try:
            data = raw.encode("utf-8")
        except UnicodeEncodeError:
            raise L3Error(REASON_NOT_A_DOCUMENT) from None
    else:
        data = bytes(raw)
    try:
        text = data.decode("utf-8", "strict")
    except (UnicodeDecodeError, ValueError):
        raise L3Error(REASON_NOT_A_DOCUMENT) from None
    try:
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_reject_constant)
    except L3Error:
        raise
    except (ValueError, RecursionError):
        raise L3Error(REASON_NOT_A_DOCUMENT) from None
    if not isinstance(value, dict):
        raise L3Error(REASON_NOT_A_DOCUMENT)
    return value


def _check_keys(value, required, optional=()):
    for key in required:
        if key not in value:
            raise L3Error(REASON_MISSING_KEY, key)
    allowed = set(required) | set(optional)
    for key in value:
        if key not in allowed:
            raise L3Error(REASON_UNKNOWN_KEY, key)


def _string(value, key):
    item = value.get(key)
    if not isinstance(item, str):
        raise L3Error(REASON_BAD_FIELD, key)
    if not _is_ascii(item):
        raise L3Error(REASON_BAD_FIELD, key)
    return item


def _secret_scan(fields):
    """Run the shared pattern file over every string a document carries."""
    try:
        from a2a_mem import load_secret_patterns
        patterns = load_secret_patterns()
    except Exception:
        # A scanner that cannot load its patterns must not silently allow
        # traffic. The refusal names the scanner, not the sender's value.
        raise L3Error(REASON_SECRET_SHAPE, "scanner_unavailable") from None
    for name, value in fields:
        for pattern_name, pattern in patterns:
            if pattern.search(value or ""):
                raise L3Error(REASON_SECRET_SHAPE, name + "/" + pattern_name)


def canonical(value):
    """The JCS bytes of a document in the ASCII-only subset this module accepts."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def marker_of(content_type):
    """Classify a content type: 'ref', 'outcome', None, or raise on a variant.

    Exact matching is what this node accepts. A marker with parameters, another
    letter case, surrounding white space, or any other near-miss of the
    vnd.a2a.l3 family is refused rather than normalised: the boundary is not
    widened by a spelling the sender chose, and not evaded by one either.
    """
    if content_type in (None, ""):
        return None
    if not isinstance(content_type, str):
        raise L3Error(REASON_MEDIA_TYPE_VARIANT, "content_type")
    base = content_type.split(";", 1)[0]
    has_params = ";" in content_type
    trimmed = base.strip(SPACE)
    lower = trimmed.lower()
    if lower == MEDIA_REF:
        if base != lower or has_params:
            raise L3Error(REASON_MEDIA_TYPE_VARIANT, "content_type")
        return "ref"
    if lower == MEDIA_OUTCOME:
        if base != lower or has_params:
            raise L3Error(REASON_MEDIA_TYPE_VARIANT, "content_type")
        return "outcome"
    if lower.startswith("application/vnd.a2a.l3"):
        raise L3Error(REASON_MEDIA_TYPE_VARIANT, "content_type")
    return None


def stored_is_l3(content_type):
    """A stored row belongs to the L3 family, variants included."""
    try:
        return marker_of(content_type) is not None
    except L3Error:
        return True


def validate_reference(raw, purposes):
    """Validate a reference document; return (typed dict, canonical bytes)."""
    value = document(raw)
    _check_keys(value,
                ["schema", "request_id", "operation", "purpose", "ref", "approval"],
                ["sha256"])
    schema = _string(value, "schema")
    if schema != SCHEMA_REF:
        raise L3Error(REASON_BAD_SCHEMA, "schema")
    approval = value.get("approval")
    if not isinstance(approval, dict):
        raise L3Error(REASON_BAD_APPROVAL, "approval")
    try:
        _check_keys(approval, ["id", "status"])
    except L3Error as exc:
        raise L3Error(exc.reason, "approval." + exc.field) from None

    request_id = _string(value, "request_id")
    operation = _string(value, "operation")
    purpose = _string(value, "purpose")
    ref = _string(value, "ref")
    approval_id = _string(approval, "id")
    approval_status = _string(approval, "status")

    if not REQUEST_ID_RE.match(request_id):
        raise L3Error(REASON_BAD_FIELD, "request_id")
    if operation not in OPERATIONS:
        raise L3Error(REASON_BAD_FIELD, "operation")
    if not PURPOSE_RE.match(purpose):
        raise L3Error(REASON_BAD_FIELD, "purpose")
    if purpose not in purposes:
        raise L3Error(REASON_PURPOSE_NOT_ALLOWED, "purpose")
    if not REF_RE.match(ref):
        raise L3Error(REASON_BAD_FIELD, "ref")
    if not REQUEST_ID_RE.match(approval_id):
        raise L3Error(REASON_BAD_APPROVAL, "approval.id")
    if approval_status not in APPROVAL_STATUSES:
        raise L3Error(REASON_BAD_APPROVAL, "approval.status")
    if "sha256" in value:
        digest = value["sha256"]
        if not isinstance(digest, str) or not SHA256_RE.match(digest):
            raise L3Error(REASON_BAD_FIELD, "sha256")

    # Rebuild the typed document in schema order. Nothing is defaulted; a
    # member is present here only because it was present and valid above.
    typed = {
        "schema": schema,
        "request_id": request_id,
        "operation": operation,
        "purpose": purpose,
        "ref": ref,
        "approval": {"id": approval_id, "status": approval_status},
    }
    if "sha256" in value:
        typed["sha256"] = value["sha256"]

    fields = [("schema", schema), ("request_id", request_id),
              ("operation", operation), ("purpose", purpose), ("ref", ref),
              ("approval.id", approval_id), ("approval.status", approval_status)]
    if "sha256" in typed:
        fields.append(("sha256", typed["sha256"]))
    _secret_scan(fields)
    return typed, canonical(typed)


def validate_outcome(raw):
    """Validate an outcome document; return (typed dict, canonical bytes)."""
    value = document(raw)
    _check_keys(value, ["schema", "request_id", "outcome"])
    schema = _string(value, "schema")
    request_id = _string(value, "request_id")
    outcome = _string(value, "outcome")
    if schema != SCHEMA_OUTCOME:
        raise L3Error(REASON_BAD_SCHEMA, "schema")
    if not REQUEST_ID_RE.match(request_id):
        raise L3Error(REASON_BAD_FIELD, "request_id")
    if outcome not in OUTCOME_CODES:
        raise L3Error(REASON_BAD_FIELD, "outcome")
    typed = {"schema": schema, "request_id": request_id, "outcome": outcome}
    _secret_scan([("schema", schema), ("request_id", request_id), ("outcome", outcome)])
    return typed, canonical(typed)


# The pointer sentence is rendered from the code at read time and never stored
# (design section 4.5). It names the request, which is a pointer, and nothing
# that could be a value: no handle, no digest, no prose from the sender.
POINTER_SENTENCES = {
    "done": "The reference request was completed.",
    "ref_unavailable": "The referenced item is not available.",
    "approval_pending": "The reference is waiting for approval.",
    "approval_denied": "Approval for the reference was denied.",
    "out_of_scope": "The reference is outside this responder's scope.",
}


def pointer_sentence(outcome, request_id):
    sentence = POINTER_SENTENCES.get(outcome)
    if sentence is None:
        raise L3Error(REASON_BAD_FIELD, "outcome")
    return "Reference %s: %s" % (request_id, sentence)


def _row_field(row, name):
    try:
        return row[name]
    except (KeyError, IndexError, TypeError):
        return None


def pointer_for(row):
    """Render the pointer sentence for one journal row, at read time.

    The row is an outcome receipt when l3_kind is "outcome"; its stored fields
    are only request_id and the outcome code. Nothing is stored that could name
    a value, and a row without a valid pair renders as empty rather than an
    error.
    """
    if _row_field(row, "l3_kind") != "outcome":
        return ""
    request_id = _row_field(row, "request_id")
    outcome = _row_field(row, "l3_outcome")
    if not isinstance(request_id, str) or not REQUEST_ID_RE.match(request_id):
        return ""
    try:
        return pointer_sentence(outcome, request_id)
    except L3Error:
        return ""


def memory_conclusion(reference):
    """The only conclusion an L3 turn may store: ref, operation, outcome."""
    return canonical({"ref": reference["ref"], "operation": reference["operation"],
                      "outcome": "done"})


def purposes_from_env(value):
    """Parse the operator's purpose allow-list. A malformed entry empties it.

    An empty list allows nothing: a typo must not silently allow traffic, and
    the entry is not echoed because it could itself be a sensitive value.
    """
    result = set()
    for entry in (value or "").split(","):
        entry = entry.strip(SPACE)
        if not entry:
            continue
        if not PURPOSE_RE.match(entry) or not _is_ascii(entry):
            return set()
        result.add(entry)
    return result
