"""A11 bench fixtures, cases 19-22, and the Go case 23 inventory."""
import json
import time

from . import stubs
from .a11_base import MARKER_BODY, MARKER_TYPE, Context
from .killpoints import Crash, KillPoint
from .node import HUMAN

FIXTURES = []

MEDIA_REF = "application/vnd.a2a.l3-ref+json"
MEDIA_OUTCOME = "application/vnd.a2a.l3-outcome+json"


def fixture(case, name, mode, expected, literal=True, nodes=None, roster=None,
            clock_start=None, node_kwargs=None):
    def register(fn):
        FIXTURES.append({"case": case, "name": name, "mode": mode,
                         "expected": expected, "literal": literal, "nodes": nodes,
                         "roster": roster, "clock_start": clock_start,
                         "node_kwargs": node_kwargs, "run": fn})
        return fn
    return register


def _guard(ctx, rc=3, rule="R5", out=None):
    if out is None:
        out = json.dumps({"verdict": "deny" if rc == 3 else "allow",
                          "rule": rule, "reason": "agent", "facts": {}})
    stubs.write_mem_control(ctx.root, {"scan": {"rc": 0, "out": ""},
                                       "guard": {"rc": rc, "out": out}})


def _crash(ctx, window, parent="parent-0001"):
    ctx.parent(parent)
    ctx.io.add_receipt("c1", parent, content_type=MARKER_TYPE, text=MARKER_BODY)
    point = KillPoint(window).install(ctx.node.r)
    try:
        ctx.node.r.receive(ctx.io.inbox_item("c1"), ctx.node.r.members())
    except Crash:
        pass
    finally:
        point.remove()


def _literal_reconciling(ctx, parent="parent-0001"):
    ctx.parent(parent)
    ctx.io.add_receipt("c1", parent, content_type="", text="ACK")
    original = ctx.io.api
    ctx.io.api = lambda command, *args, **kwargs: (
        {"status": 0} if command == "ack" else original(command, *args, **kwargs))
    try:
        ctx.node.r.receive(ctx.io.inbox_item("c1"), ctx.node.r.members())
    finally:
        ctx.io.api = original


def _reconciling(ctx):
    original = ctx.io.api
    ctx.io.api = lambda command, *args, **kwargs: (
        {"status": 0} if command == "ack" else original(command, *args, **kwargs))
    ctx.clock.advance(100)
    ctx.node.r.maintenance()
    ctx.io.api = original


def _restart(ctx, **overrides):
    ctx.node.close()
    ctx.clock.advance(200)
    ctx.node.open(**overrides)
    ctx.node.startup()
    ctx.node.r.maintenance()


# -- case 19: rollback, one expectation per input -------------------------

@fixture("19", "ACKING + AVAILABLE with off", "marker", "receipt_autoclose_off")
def case_19_off_available(ctx):
    _crash(ctx, "after-insert-before-ack")
    _restart(ctx, A2A_RECEIPT_AUTOCLOSE="off")
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_autoclose_off")


@fixture("19", "ACKING + our TAKEN with off", "marker", "COMPLETED")
def case_19_off_taken(ctx):
    _crash(ctx, "after-ack-before-local")
    _restart(ctx, A2A_RECEIPT_AUTOCLOSE="off")
    ctx.expect_closed("c1")


@fixture("19", "narrowed marker+literal to marker", "marker+literal",
         "receipt_autoclose_policy")
def case_19_narrowed(ctx):
    _literal_reconciling(ctx)
    ctx.result.check("reconciling first", ctx.node.state("c1"), "RECONCILING")
    _restart(ctx, A2A_RECEIPT_AUTOCLOSE="marker")
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_autoclose_policy")


@fixture("19", "pair removed", "marker", "receipt_autoclose_policy")
def case_19_pair_removed(ctx):
    _crash(ctx, "after-insert-before-ack")
    ctx.node.write_nodes({})
    _restart(ctx)
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_autoclose_policy")


@fixture("19", "literal grant revoked", "marker+literal",
         "receipt_autoclose_policy")
def case_19_grant_revoked(ctx):
    _literal_reconciling(ctx)
    ctx.node.write_nodes({"a": {"agents": ["op"]}})
    _restart(ctx, A2A_RECEIPT_AUTOCLOSE="marker+literal")
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_autoclose_policy")


@fixture("19", "parent now REJECTED", "marker", "receipt_link_unverified")
def case_19_parent_rejected(ctx):
    _crash(ctx, "after-insert-before-ack")
    ctx.io.outbox["parent-0001"]["state"] = "REJECTED"
    _restart(ctx)
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_link_unverified")


@fixture("19", "parent not found", "marker", "receipt_link_unverified")
def case_19_parent_absent(ctx):
    _crash(ctx, "after-insert-before-ack")
    del ctx.io.outbox["parent-0001"]
    _restart(ctx)
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_link_unverified")


@fixture("19", "parent read fails", "marker", "RECONCILING")
def case_19_parent_read_fails(ctx):
    _crash(ctx, "after-insert-before-ack")
    ctx.io.status_mode = "error"
    _restart(ctx)
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")


@fixture("19", "guard exit 2", "marker", "RECONCILING")
def case_19_guard_exit2(ctx):
    _crash(ctx, "after-insert-before-ack")
    _guard(ctx, rc=2, out="")
    _restart(ctx)
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")


@fixture("19", "guard missing", "marker", "RECONCILING")
def case_19_guard_missing(ctx):
    _crash(ctx, "after-insert-before-ack")
    ctx.io.guard_missing = True
    _restart(ctx)
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")


@fixture("19", "guard timeout", "marker", "RECONCILING")
def case_19_guard_timeout(ctx):
    _crash(ctx, "after-insert-before-ack")
    ctx.io.guard_timeout = True
    _restart(ctx)
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")


@fixture("19", "guard ALLOW", "marker", "receipt_guard_allow")
def case_19_guard_allow(ctx):
    _crash(ctx, "after-insert-before-ack")
    _guard(ctx, rc=0, out=json.dumps({"verdict": "allow", "rule": ""}))
    _restart(ctx)
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_guard_allow")


@fixture("19", "scanner unavailable", "marker", "RECONCILING")
def case_19_scanner_unavailable(ctx):
    _crash(ctx, "after-insert-before-ack")
    ctx.io.mem_missing = True
    _restart(ctx)
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")


@fixture("19", "scan rule added by the restart refuses the carrier", "marker",
         "scan_refused")
def case_19_scan_refuses(ctx):
    _crash(ctx, "after-insert-before-ack")
    stubs.write_mem_control(ctx.root, {"scan": {"rc": 3, "out": "secret: anthropic_key"},
                                       "guard": {"rc": 3, "out": json.dumps(
                                           {"verdict": "deny", "rule": "R5",
                                            "reason": "agent", "facts": {}})}})
    _restart(ctx)
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "scan_refused")


@fixture("19", "waiting row retried after the age gate", "marker",
         "no ack before the gate, then completes once the input answers")
def case_19_retry_after_gate(ctx):
    _crash(ctx, "after-insert-before-ack")
    _reconciling(ctx)
    ctx.result.check("reconciling", ctx.node.state("c1"), "RECONCILING")
    before = len(ctx.io.ack_calls)
    ctx.clock.advance(50)
    ctx.node.r.maintenance()
    ctx.result.check("no ack before the gate", len(ctx.io.ack_calls), before)
    row = ctx.node.row("c1")
    ctx.io.claims["c1"] = row["claim"]
    ctx.io.inbox["c1"]["state"] = "TAKEN"
    ctx.clock.advance(100)
    ctx.node.r.maintenance()
    ctx.expect_closed("c1", require_ack=False)


# -- case 20: budget -------------------------------------------------------

@fixture("20", "twenty counted, twenty-first refused", "marker",
         "21st receipt_budget, autoclose=0, no parent slot taken")
def case_20_twenty_first(ctx):
    for index in range(20):
        parent = "p-%02d" % index
        ctx.parent(parent)
        ctx.receipt("c-%02d" % index, parent, content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.parent("p-20")
    ctx.receipt("c-20", "p-20", content_type=MARKER_TYPE, text=MARKER_BODY)
    row = ctx.expect_parked("c-20", "receipt_budget")
    ctx.result.check("receipt_budget autoclose", (row or {}).get("autoclose"), 0)
    slots = ctx.node.r.query("SELECT count(*) FROM messages WHERE parent_msg_id=? "
                             "AND autoclose=1", ("p-20",))[0][0]
    ctx.result.check("no parent slot taken", slots, 0)


@fixture("20", "a RECONCILING row occupies its budget slot", "marker",
         "19 closes + 1 reconciling; the next is receipt_budget")
def case_20_reconciling_slot(ctx):
    for index in range(19):
        parent = "p-%02d" % index
        ctx.parent(parent)
        ctx.receipt("c-%02d" % index, parent, content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.parent("p-19")
    original = ctx.io.api
    ctx.io.api = lambda command, *args, **kwargs: (
        {"status": 0} if command == "ack" else original(command, *args, **kwargs))
    try:
        ctx.io.add_receipt("c-19", "p-19", content_type=MARKER_TYPE, text=MARKER_BODY)
        ctx.node.r.receive(ctx.io.inbox_item("c-19"), ctx.node.r.members())
    finally:
        ctx.io.api = original
    ctx.result.check("reconciling holds a slot", ctx.node.state("c-19"), "RECONCILING")
    ctx.parent("p-20")
    ctx.receipt("c-20", "p-20", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c-20", "receipt_budget")


@fixture("20", "a second peer Q is unaffected", "marker", "Q closes",
         nodes={"a": {"agents": ["op"], "literal": ["op"]},
                "c": {"agents": ["other"], "literal": ["other"]}},
         roster=json.dumps({"humans": [HUMAN],
                            "nodes": {"a": {"agents": ["op"]},
                                      "b": {"agents": ["responder-test"]},
                                      "c": {"agents": ["other"]}}}).encode())
def case_20_other_peer(ctx):
    for index in range(20):
        parent = "p-%02d" % index
        ctx.parent(parent)
        ctx.receipt("c-%02d" % index, parent, content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.parent("q-1", peer="c")
    ctx.io.add_receipt("cq", "q-1", node="c", sender="other",
                       content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.node.r.receive(ctx.io.inbox_item("cq"), ctx.node.r.members())
    ctx.expect_closed("cq", single_event=False)


@fixture("20", "reconciling row completes after 70 minutes and stays counted",
         "marker", "21st refused before; the row completes later; Q unaffected")
def case_20_after_70(ctx):
    for index in range(19):
        parent = "p-%02d" % index
        ctx.parent(parent)
        ctx.receipt("c-%02d" % index, parent, content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.parent("p-19")
    original = ctx.io.api
    ctx.io.api = lambda command, *args, **kwargs: (
        {"status": 0} if command == "ack" else original(command, *args, **kwargs))
    try:
        ctx.io.add_receipt("c-19", "p-19", content_type=MARKER_TYPE, text=MARKER_BODY)
        ctx.node.r.receive(ctx.io.inbox_item("c-19"), ctx.node.r.members())
    finally:
        ctx.io.api = original
    ctx.result.check("reconciling holds a slot", ctx.node.state("c-19"), "RECONCILING")
    ctx.parent("p-20")
    ctx.receipt("c-20", "p-20", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c-20", "receipt_budget")
    ctx.clock.advance(70 * 60)
    ctx.node.r.maintenance()
    ctx.result.check("the reconciling row completes", ctx.node.state("c-19"),
                     "COMPLETED")


# -- case 21: vetoes -------------------------------------------------------

@fixture("21", "marker with payload_refs", "marker", "non-human sender")
def case_21_blobs(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY,
                blobs=["blob-1"])
    ctx.expect_parked("c1", "non-human sender")


@fixture("21", "marker with kind=file", "marker", "non-human sender")
def case_21_file_kind(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", kind="file", content_type=MARKER_TYPE,
                text=MARKER_BODY)
    ctx.expect_parked("c1", "non-human sender")


@fixture("21", "well-formed L3-typed row injected", "marker", "non-human sender")
def case_21_l3_row(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MEDIA_OUTCOME,
                text=json.dumps({"schema": "a2a.l3-outcome/1",
                                 "request_id": "ARCH-342", "outcome": "done"}))
    ctx.result.check("state", ctx.node.state("c1"), "PARKED")
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "non-human sender")
    ctx.result.check("no acks", len(ctx.io.ack_calls), 0)
    ctx.result.check("no completes", len(ctx.io.complete_calls), 0)


@fixture("21", "marker reply whose parent is L3", "marker", "receipt_l3_parent")
def case_21_l3_parent(ctx):
    ctx.parent("parent-0001", content_type=MEDIA_REF)
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_l3_parent")


@fixture("21", "parent row written before the migration", "marker",
         "receipt_l3_parent")
def case_21_premigration_parent(ctx):
    ctx.parent("parent-0001", content_type="", known=False)
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_l3_parent")


# -- case 22: the watch ----------------------------------------------------

def _close(ctx, msg="c1", parent="parent-0001"):
    ctx.parent(parent)
    ctx.receipt(msg, parent, content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_closed(msg)


def _audit_lines(ctx):
    return ctx.node.audit_lines()


def _rewrite_audit(ctx, mutate):
    path = ctx.node.c["state"] / "audit.jsonl"
    out = []
    for line in path.read_text(encoding="ascii").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            out.append(line)
            continue
        entry = mutate(entry)
        out.append(json.dumps(entry, sort_keys=True))
    path.write_text("\n".join(out) + "\n", encoding="ascii")


@fixture("22", "one event deleted", "marker", "missing_event names the msg")
def case_22_missing_event(ctx):
    _close(ctx)
    ctx.clock.advance(400)
    path = ctx.node.c["state"] / "audit.jsonl"
    keep = []
    for line in path.read_text(encoding="ascii").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            keep.append(line)
            continue
        if entry.get("event") == "receipt_autoclose" and entry.get("msg_id") == "c1":
            continue
        keep.append(line)
    path.write_text("\n".join(keep) + "\n", encoding="ascii")
    report = ctx.node.verify()
    ctx.result.check("missing_event", report["missing_event"], ["c1"])


@fixture("22", "close with no close_meaning", "marker", "close_meaning_missing")
def case_22_meaning_absent(ctx):
    _close(ctx)
    ctx.clock.advance(400)
    with ctx.node.r.mutex, ctx.node.r.db:
        ctx.node.r.db.execute("UPDATE messages SET close_meaning=NULL WHERE id='c1'")
    report = ctx.node.verify()
    ctx.result.check("close_meaning_missing", report["close_meaning_missing"], ["c1"])


@fixture("22", "event with a different close_meaning", "marker",
         "close_meaning_missing")
def case_22_meaning_wrong(ctx):
    _close(ctx)
    ctx.clock.advance(400)
    _rewrite_audit(ctx, lambda e: dict(e, close_meaning="other")
                   if e.get("event") == "receipt_autoclose" else e)
    report = ctx.node.verify()
    ctx.result.check("close_meaning_missing", report["close_meaning_missing"], ["c1"])


@fixture("22", "two logical events with one parent after pruning", "marker",
         "duplicate_parent")
def case_22_duplicate_parent(ctx):
    _close(ctx)
    ctx.clock.advance(90000)
    ctx.node.r.maintenance()
    ctx.result.check("first row pruned", ctx.node.state("c1"), None)
    ctx.parent("parent-0001")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_closed("c2", single_event=False)
    report = ctx.node.verify()
    ctx.result.check("duplicate_parent", report["duplicate_parent"], ["parent-0001"])


@fixture("22", "legitimate single event pruned after the horizon", "marker",
         "not an orphan; the run does not fail")
def case_22_pruned_legitimate(ctx):
    _close(ctx)
    ctx.clock.advance(90000)
    ctx.node.r.maintenance()
    report = ctx.node.verify()
    ctx.result.check("not orphan", report["orphan_event"], [])
    ctx.result.check("no missing event", report["missing_event"], [])
    ctx.result.check("no duplicate", report["duplicate_parent"], [])


@fixture("22", "event with no row younger than the horizon", "marker",
         "orphan_event names only the young one")
def case_22_orphan(ctx):
    _close(ctx)
    _rewrite_audit(ctx, lambda e: e)
    path = ctx.node.c["state"] / "audit.jsonl"
    with path.open("a", encoding="ascii") as out:
        out.write(json.dumps({"event": "receipt_autoclose", "msg_id": "ghost",
                              "close_meaning": "acknowledged", "ts": ctx.clock.now()},
                             sort_keys=True) + "\n")
    report = ctx.node.verify()
    ctx.result.check("orphan_event", report["orphan_event"], ["ghost"])


@fixture("22", "one pair missing", "marker",
         "pair_evidence unverified; the peer recorder shows the gap")
def case_22_pair_missing(ctx):
    _close(ctx)
    path = ctx.node.data / "recorder" / "peer.jsonl"
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines()
             if '"completed"' not in ln]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = ctx.node.verify()
    ctx.result.check("pair evidence", report["pair_evidence"], "unverified")
    missing = not any(r.get("op") == "completed" and r.get("msg_id") == "c1"
                      for r in ctx.node.peer_records())
    ctx.result.truth("peer recorder shows the missing pair", missing)


@fixture("22", "--since inside the retention horizon", "marker",
         "since_inside_retention=true and the duplicate check is partial")
def case_22_since(ctx):
    _close(ctx)
    report = ctx.node.verify(since=ctx.clock.now() - 100)
    ctx.result.check("since_inside_retention", report["since_inside_retention"], True)
    ctx.result.check("duplicate_partial", report["duplicate_partial"], True)


# -- case 23: Go assertions ------------------------------------------------

GO_CASES = [
    {"case": "23", "name": "receipt ingest: no inbox row, outbox advances, no receipt emitted",
     "package": "./internal/opview", "test": "TestReceiptKindIsNeverAnInboxRow",
     "expected": "PASS"},
    {"case": "23", "name": "status projection for a sent row carries the class",
     "package": "./internal/daemon", "test": "TestOrdinarySendStoresTheWireClass",
     "expected": "PASS"},
    {"case": "23", "name": "pre-migration row reads unknown and is rewritten",
     "package": "./internal/store", "test": "TestPreMigrationRowReadsUnknownAndIsRewritten",
     "expected": "PASS"},
    {"case": "23", "name": "S1-promoted reply stores the wire class",
     "package": "./internal/daemon",
     "test": "TestPromotedReplyStoresTheWireClassNotTheCallersInput",
     "expected": "PASS"},
    {"case": "23", "name": "inbox projection publishes no claim value",
     "package": "./internal/opview", "test": "TestInboxProjectionPublishesNoClaim",
     "expected": "PASS"},
]
