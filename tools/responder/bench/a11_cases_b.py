"""A11 bench fixtures, cases 12-23 (design 3.6.8).

Case 12 uses the real bundled ``a2a-mem`` guard against a real daemon store,
not the stub.  Case 23 is Go: the runner executes the named Go tests and records
each assertion separately.
"""
import json
import os
import time

from . import stubs
from .a11_base import (MARKER_BODY, MARKER_TYPE, Context, close_counts)
from .killpoints import Crash, KillPoint, WINDOWS, lost_append
from .node import HUMAN

FIXTURES = []


def fixture(case, name, mode, expected, literal=True, nodes=None, roster=None,
            clock_start=None, node_kwargs=None):
    def register(fn):
        FIXTURES.append({"case": case, "name": name, "mode": mode,
                         "expected": expected, "literal": literal, "nodes": nodes,
                         "roster": roster, "clock_start": clock_start,
                         "node_kwargs": node_kwargs, "run": fn})
        return fn
    return register


# -- shared drivers --------------------------------------------------------

def _crash(ctx, window, msg="c1", parent="parent-0001", **kw):
    ctx.parent(parent)
    ctx.io.add_receipt(msg, parent, content_type=kw.pop("content_type", MARKER_TYPE),
                       text=kw.pop("text", MARKER_BODY), **kw)
    point = KillPoint(window).install(ctx.node.r)
    try:
        ctx.node.r.receive(ctx.io.inbox_item(msg), ctx.node.r.members())
    except Crash:
        pass
    finally:
        point.remove()
    return point


def _reconciling(ctx, msg="c1"):
    """Drive a decided row into RECONCILING: the ack answer never arrives."""
    original = ctx.io.api

    def api(command, *args, **kwargs):
        if command == "ack":
            return {"status": 0}
        return original(command, *args, **kwargs)

    ctx.io.api = api
    ctx.clock.advance(100)
    ctx.node.r.maintenance()
    ctx.io.api = original
    return ctx.node.row(msg)


def _advance_to_recovery(ctx, seconds=200):
    ctx.node.close()
    ctx.clock.advance(seconds)
    ctx.node.open()
    ctx.node.startup()
    ctx.node.r.maintenance()


# -- case 12: the real a2a-mem guard --------------------------------------

def _real_store(ctx, msg="c1", parent="parent-0001", sender="op",
                content_type=MARKER_TYPE, text=MARKER_BODY):
    ctx.parent(parent)
    ctx.write_store(parent, {"msg_id": parent, "from": "b", "to": "a",
                             "kind": "msg.text", "text": "informational parent",
                             "created_at": "2026-12-07T00:00:00Z"}, where="outbox")
    ctx.write_store(msg, {"msg_id": msg, "from": "a", "to": "b",
                          "from_agent": sender, "kind": "msg.text",
                          "text": text, "in_reply_to": parent,
                          "content_type": content_type,
                          "created_at": "2026-12-07T00:00:00Z"})
    ctx.use_real_mem()


@fixture("12", "real guard: agent + marker document", "marker",
         "exit 3 R5, close expected (a park is a FAIL)")
def case_12_agent_marker(ctx):
    _real_store(ctx)
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    row = ctx.expect_closed("c1")
    if row is not None:
        ctx.result.truth("licensed by a deny rule", row["guard_rule"] in ("R2", "R5"),
                         "rule=%r" % row["guard_rule"])


@fixture("12", "real guard: agent + literal ACK from a granted pair",
         "marker+literal", "exit 3 R2 or R5, close expected")
def case_12_agent_literal(ctx):
    _real_store(ctx, content_type="", text="ACK")
    ctx.receipt("c1", "parent-0001", content_type="", text="ACK")
    row = ctx.expect_closed("c1", carrier="literal", value="ACK")
    if row is not None:
        ctx.result.truth("licensed by a deny rule", row["guard_rule"] in ("R2", "R5"),
                         "rule=%r" % row["guard_rule"])


@fixture("12", "real guard: operator + marker", "marker", "close expected",
         nodes={"a": {"agents": ["op", "operator"], "literal": ["op"]}})
def case_12_operator(ctx):
    _real_store(ctx, sender="operator")
    ctx.receipt("c1", "parent-0001", sender="operator", content_type=MARKER_TYPE,
                text=MARKER_BODY)
    ctx.expect_closed("c1")


def _authorization_parent(ctx, arm):
    parent = "parent-auth-0001"
    before = dict(ctx.io.add_parent(parent))
    ctx.write_store(parent, {"msg_id": parent, "from": "b", "to": "a",
                             "kind": "msg.text",
                             "text": "Please authorize the export.",
                             "created_at": "2026-12-07T00:00:00Z"}, where="outbox")
    if arm == "literal":
        ctx.write_store("c1", {"msg_id": "c1", "from": "a", "to": "b",
                               "from_agent": "op", "kind": "msg.text",
                               "text": "ACK", "in_reply_to": parent,
                               "content_type": "",
                               "created_at": "2026-12-07T00:00:00Z"})
        ctx.receipt("c1", parent, content_type="", text="ACK")
        ctx.expect_closed("c1", carrier="literal", value="ACK")
    else:
        ctx.write_store("c1", {"msg_id": "c1", "from": "a", "to": "b",
                               "from_agent": "op", "kind": "msg.text",
                               "text": MARKER_BODY, "in_reply_to": parent,
                               "content_type": MARKER_TYPE,
                               "created_at": "2026-12-07T00:00:00Z"})
        ctx.receipt("c1", parent, content_type=MARKER_TYPE, text=MARKER_BODY)
        ctx.expect_closed("c1")
    ctx.expect_parent_unchanged(parent, before)


@fixture("12b", "same reply, authorization parent, literal arm", "marker+literal",
         "close acknowledged, zero approval records, parent unchanged")
def case_12b_auth_literal(ctx):
    ctx.use_real_mem()
    _authorization_parent(ctx, "literal")


@fixture("12b", "same reply, authorization parent, marker arm", "marker",
         "close acknowledged, zero approval records, parent unchanged")
def case_12b_auth_marker(ctx):
    ctx.use_real_mem()
    _authorization_parent(ctx, "marker")


# -- case 13: six crash windows -------------------------------------------

WINDOW_STATE = {
    "after-insert-before-ack": ("ACKING", "AVAILABLE"),
    "after-ack-before-local": ("ACKING", "TAKEN"),
    "after-ack-before-complete": ("COMPLETING", "TAKEN"),
    "after-daemon-complete": ("COMPLETING", "COMPLETED"),
    "after-completed-before-event": ("COMPLETED", "COMPLETED"),
    "after-sync-before-flag": ("COMPLETED", "COMPLETED"),
}


def _crash_fixture(window):
    @fixture("13", "crash window: " + window, "marker",
             "one COMPLETED, one pair, one event, brain 0")
    def run(ctx, window=window):
        _crash(ctx, window)
        state, inbox = WINDOW_STATE[window]
        ctx.result.check("durable state at kill", ctx.node.state("c1"), state)
        ctx.result.check("inbox state at kill", ctx.io.inbox["c1"]["state"], inbox)
        if window == "after-sync-before-flag":
            # The line was written, the flag was not: the re-export repeats a
            # raw line and the reader still sees one logical event.
            ctx.result.truth("event written", "c1" in ctx.node.events())
            ctx.result.check("flag not set", (ctx.node.row("c1") or {}).get("audited"), 0)
            path = ctx.node.c["state"] / "audit.jsonl"
            line = [ln for ln in path.read_text(encoding="ascii").splitlines()
                    if '"receipt_autoclose"' in ln][0]
            with path.open("a", encoding="ascii") as out:
                out.write(line + "\n")
            ctx.result.check("duplicate raw line is still one event",
                             len(ctx.node.events()), 1)
        _advance_to_recovery(ctx)
        ctx.expect_closed("c1")
    return run


for _window in WINDOWS:
    _crash_fixture(_window)


@fixture("13", "lost append after the flag", "marker",
         "maintenance re-exports the event")
def case_13_lost_append(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    removed = lost_append(ctx.node.r, "c1")
    ctx.result.check("line removed", removed, 1)
    ctx.result.check("event absent before maintenance", "c1" in ctx.node.events(), False)
    ctx.node.r.maintenance()
    ctx.expect_closed("c1")


# -- case 14: recovery ambiguity ------------------------------------------

@fixture("14", "a: ack landed, local ACKED lost", "marker", "COMPLETED")
def case_14a_ack_landed(ctx):
    _crash(ctx, "after-ack-before-local")
    _advance_to_recovery(ctx)
    ctx.expect_closed("c1")


@fixture("14", "b: ALREADY_COMPLETED with done", "marker", "COMPLETED")
def case_14b_already_done(ctx):
    _crash(ctx, "after-daemon-complete")
    _advance_to_recovery(ctx)
    ctx.expect_closed("c1")


@fixture("14", "c: ALREADY_COMPLETED with rejected", "marker",
         "RECONCILING and an alert")
def case_14c_already_rejected(ctx):
    ctx.parent("parent-0001")
    ctx.io.add_receipt("c1", "parent-0001")
    ctx.io.inbox["c1"]["state"] = "COMPLETED"
    ctx.io.done["c1"] = ("rejected", "no")
    ctx.node.r._insert({"msg_id": "c1", "from": "a", "from_agent": "op",
                        "kind": "msg.text", "content_type": MARKER_TYPE,
                        "text": MARKER_BODY, "in_reply_to": "parent-0001"},
                       "RECONCILING", reason="receipt_auto_closed", autoclose=1,
                       claim="stored-claim", close_meaning="acknowledged",
                       parent_msg_id="parent-0001", carrier="marker")
    ctx.clock.advance(100)
    ctx.node.r.maintenance()
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")
    ctx.result.truth("alert", "receipt reconcile" in ctx.alert_reasons())


@fixture("14", "d: claim-only CONFLICT", "marker",
         "receipt_claim_conflict and an alert")
def case_14d_claim_conflict(ctx):
    _crash(ctx, "after-ack-before-local")
    ctx.io.claims["c1"] = "someone-else"
    _advance_to_recovery(ctx)
    ctx.result.check("reason", (ctx.node.row("c1") or {}).get("reason"),
                     "receipt_claim_conflict")
    ctx.result.truth("alert", "receipt claim conflict" in ctx.alert_reasons())


@fixture("14", "e: row expired", "marker", "RECONCILING and an alert, no new pair")
def case_14e_expired(ctx):
    _crash(ctx, "after-ack-before-local")
    ctx.io.inbox["c1"]["state"] = "EXPIRED"
    _advance_to_recovery(ctx)
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")
    ctx.result.truth("alert", "receipt reconcile" in ctx.alert_reasons())


@fixture("14", "f: row hidden as rejected", "marker", "RECONCILING and an alert")
def case_14f_hidden(ctx):
    _crash(ctx, "after-ack-before-local")
    ctx.io.inbox["c1"]["state"] = "REJECTED"
    _advance_to_recovery(ctx)
    ctx.result.check("state", ctx.node.state("c1"), "RECONCILING")
    ctx.result.truth("alert", "receipt reconcile" in ctx.alert_reasons())


@fixture("14", "g: operator park keeps the slot", "marker",
         "PARKED with the audit event and the slot still held")
def case_14g_operator_park(ctx):
    _crash(ctx, "after-insert-before-ack")
    _reconciling(ctx)
    ctx.result.check("state before verb", ctx.node.state("c1"), "RECONCILING")
    ctx.node.r.park_manual("c1", "receipt_park_manual")
    row = ctx.node.row("c1")
    ctx.result.check("state", row["state"], "PARKED")
    ctx.result.check("slot held", row["slot_released"], 0)
    ctx.result.truth("audit reason",
                     any("receipt_park_manual" in json.dumps(e)
                         for e in ctx.node.audit_lines()))


@fixture("14", "h: late ack reverses a pre-ack park", "marker",
         "end state COMPLETED, reversal audited, slot refuses a second carrier")
def case_14h_late_ack(ctx):
    _crash(ctx, "after-insert-before-ack")
    _reconciling(ctx)
    ctx.node.r.park_manual("c1", "receipt_park_manual")
    # A second carrier issued during the margin is refused by the slot, before
    # the late ack reverses the park, so the reversal cannot lose the race.
    ctx.parent("parent-0001")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.result.check("second carrier refused", (ctx.node.row("c2") or {}).get("reason"),
                     "receipt_parent_held")
    row = ctx.node.row("c1")
    ctx.io.claims["c1"] = row["claim"]
    ctx.io.inbox["c1"]["state"] = "TAKEN"
    # The late ack is a daemon event the peer would observe.
    ctx.io._peer("acked", msg_id="c1")
    ctx.clock.advance(100)
    ctx.node.r.reversal_pass()
    ctx.expect_closed("c1")
    ctx.result.truth("reversal audited",
                     any("receipt_late_ack_reversal" in json.dumps(e)
                         for e in ctx.node.audit_lines()))


# -- case 15: overdue reconcile -------------------------------------------

@fixture("15", "RECONCILING row with the clock advanced 25 h", "marker",
         "overdue alert, re-fires on cadence, status shows it, verify non-zero",
         clock_start=time.time() - 90000)
def case_15_overdue(ctx):
    ctx.parent("parent-0001")
    ctx.io.add_receipt("c1", "parent-0001")
    ctx.node.r._insert({"msg_id": "c1", "from": "a", "from_agent": "op",
                        "kind": "msg.text", "content_type": MARKER_TYPE,
                        "text": MARKER_BODY, "in_reply_to": "parent-0001"},
                       "RECONCILING", reason="receipt_auto_closed", autoclose=1,
                       claim="stored-claim", close_meaning="acknowledged",
                       parent_msg_id="parent-0001", carrier="marker")
    # Keep the row in RECONCILING: an expired inbox row is a fact that parks
    # nothing and completes nothing, so recover() re-reconciles it.
    ctx.io.inbox["c1"]["state"] = "EXPIRED"
    ctx.clock.advance(91000)
    ctx.node.r.maintenance()
    ctx.result.check("overdue alert", "receipt reconcile overdue" in ctx.alert_reasons(), True)
    first = ctx.alert_reasons().count("receipt reconcile overdue")
    ctx.clock.advance(6 * 3600 + 1)
    ctx.node.r.maintenance()
    ctx.result.check("re-fired on cadence",
                     ctx.alert_reasons().count("receipt reconcile overdue"), first + 1)
    report = ctx.node.verify()
    ctx.result.truth("verify shows the row in reconcile",
                     any(row.get("msg_id") == "c1" for row in report["reconcile"]))
    ctx.result.truth("status view has the row",
                     any(row.get("id") == "c1" for row in _status_rows(ctx)))


def _status_rows(ctx):
    import sys
    from pathlib import Path
    cli = Path(__file__).resolve().parents[1] / "a2a_responder_cli.py"
    env_file = ctx.root / "b" / "responder.env"
    env_file.write_text("\n".join("%s=%s" % (k, v) for k, v in ctx.node.base_env.items()),
                        encoding="utf-8")
    import subprocess
    proc = subprocess.run([sys.executable, str(cli), "--config", str(env_file), "status"],
                          capture_output=True, text=True, encoding="utf-8")
    try:
        return json.loads(proc.stdout)["rows"]
    except (ValueError, KeyError):
        return []


# -- case 16: replay -------------------------------------------------------

@fixture("16", "same msg_id three times", "marker", "one close, one event, one pair")
def case_16_same_id(ctx):
    ctx.parent("parent-0001")
    item = ctx.io.add_receipt("c1", "parent-0001", content_type=MARKER_TYPE,
                              text=MARKER_BODY)
    for _ in range(3):
        ctx.node.r.receive(item, ctx.node.r.members())
    ctx.expect_closed("c1")


@fixture("16", "signed wrapper three times", "marker",
         "one close, one event, one pair")
def case_16_wrapper(ctx):
    ctx.parent("parent-0001")
    ctx.io.add_receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    for _ in range(3):
        item = dict(ctx.io.inbox_item("c1"))
        ctx.node.r.receive(item, ctx.node.r.members())
    ctx.expect_closed("c1")


# -- case 17: the parent slot ---------------------------------------------

@fixture("17", "(i) second carrier concurrent with an ACKING holder", "marker",
         "receipt_parent_held")
def case_17i_acking_holder(ctx):
    _crash(ctx, "after-insert-before-ack")
    ctx.parent("parent-0001")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c2", "receipt_parent_held")


@fixture("17", "(ii) second carrier after the first closed", "marker",
         "receipt_duplicate_parent")
def case_17ii_after_closed(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_closed("c1")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c2", "receipt_duplicate_parent")


@fixture("17", "(iii) second carrier after the holder parked", "marker",
         "receipt_parent_held")
def case_17iii_holder_parked(ctx):
    _crash(ctx, "after-insert-before-ack")
    _reconciling(ctx)
    ctx.node.r.park_manual("c1", "receipt_park_manual")
    ctx.parent("parent-0001")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c2", "receipt_parent_held")


@fixture("17", "(iv) after reconcile --release-parent", "marker",
         "the second closes and verify stays clean")
def case_17iv_released(ctx):
    _crash(ctx, "after-insert-before-ack")
    _reconciling(ctx)
    ctx.node.r.park_manual("c1", "receipt_park_manual")
    ctx.node.r.release_parent("parent-0001", "receipt_park_manual", "fresh read")
    ctx.parent("parent-0001")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_closed("c2")
    report = ctx.node.verify()
    ctx.result.check("verify duplicate_parent", report["duplicate_parent"], [])


@fixture("17", "(v) pruned COMPLETED holder, later second close", "marker",
         "the second closes; verify reports duplicate_parent from two events")
def case_17v_pruned_holder(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_closed("c1")
    ctx.clock.advance(90000)
    ctx.node.r.maintenance()
    ctx.result.check("holder pruned", ctx.node.state("c1"), None)
    ctx.parent("parent-0001")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_closed("c2", single_event=False)
    report = ctx.node.verify()
    ctx.result.check("verify duplicate_parent", report["duplicate_parent"], ["parent-0001"])


# -- case 18: mode off -----------------------------------------------------

@fixture("18", "unrecognised mode value", "markerish",
         "one start-up alert, receipt-shaped row is non-human")
def case_18_unknown_mode(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "non-human sender")
    ctx.receipt("c2", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.result.check("one start-up alert", ctx.alert_reasons().count("receipt mode"), 1)


@fixture("18", "receipt-shaped row with the mode off", "off", "non-human sender")
def case_18_receipt_row(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "non-human sender")


@fixture("18", "non-human row at scan exit 3 with the mode off", "off",
         "scan_refused, empty body")
def case_18_scan_refused(ctx):
    stubs.write_mem_control(ctx.root, {"scan": {"rc": 3, "out": "secret: anthropic_key"},
                                       "guard": {"rc": 3, "out": json.dumps(
                                           {"verdict": "deny", "rule": "R5",
                                            "reason": "agent", "facts": {}})}})
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "scan_refused")


@fixture("18", "non-human row at scan exit 2 with the mode off", "off",
         "scan_unevaluable, empty body")
def case_18_scan_unevaluable(ctx):
    stubs.write_mem_control(ctx.root, {"scan": {"rc": 2, "out": ""},
                                       "guard": {"rc": 3, "out": json.dumps(
                                           {"verdict": "deny", "rule": "R5",
                                            "reason": "agent", "facts": {}})}})
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "scan_unevaluable")


@fixture("18", "non-human row at scan exit 4 with the mode off", "off",
         "no ack, parks non-human sender")
def case_18_scan_exit4(ctx):
    stubs.write_mem_control(ctx.root, {"scan": {"rc": 4, "out": "acknowledgement"},
                                       "guard": {"rc": 3, "out": json.dumps(
                                           {"verdict": "deny", "rule": "R5",
                                            "reason": "agent", "facts": {}})}})
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type="", text="thanks")
    ctx.expect_parked("c1", "non-human sender")
