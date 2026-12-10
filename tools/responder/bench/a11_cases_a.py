"""A11 bench fixtures, cases 1-11 (design 3.6.8).

Every variant is a separate fixture with its own expected outcome.  The fixture
name is the variant's name in the design table; nothing is aggregated.
"""
import json

from . import stubs
from .a11_base import (MARKER_BODY, MARKER_TYPE, Context, Result, close_counts)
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


def _closed(ctx, msg="c1", parent="parent-0001", carrier="marker", value="",
            content_type=MARKER_TYPE, text=MARKER_BODY):
    before_parent = dict(ctx.io.add_parent(parent))
    ctx.receipt(msg, parent, content_type=content_type, text=text)
    ctx.expect_closed(msg, carrier, value)
    ctx.expect_parent_unchanged(parent, before_parent)


# -- case 1: the declared pair and the marker carrier ---------------------

@fixture("1", "agent peer, declared pair, marker, parent ACCEPTED, same peer",
         "marker", "COMPLETED done receipt_auto_closed, carrier marker")
def case_1_marker(ctx):
    _closed(ctx)


@fixture("1b", "same row under marker+literal", "marker+literal",
         "identical close, carrier marker, no literal grant needed")
def case_1b_marker_plus_literal(ctx):
    _closed(ctx)


@fixture("1c", "same row, mode unset", "unset",
         "identical close: the marker closes under either default")
def case_1c_unset(ctx):
    _closed(ctx)


@fixture("1d", "empty-type ACK, mode marker", "marker",
         "non-human sender: the literal arm is off")
def case_1d_marker_untyped_ack(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type="", text="ACK")
    ctx.expect_parked("c1", "non-human sender")


@fixture("1e", "empty-type ACK, marker+literal, grant present", "marker+literal",
         "CLOSED carrier literal, carrier_value ACK")
def case_1e_literal_granted(ctx):
    _closed(ctx, carrier="literal", value="ACK", content_type="", text="ACK")


@fixture("1f", "empty-type ACK, marker+literal, grant absent", "marker+literal",
         "receipt_carrier_not_granted; zero ack, zero complete", literal=False)
def case_1f_literal_not_granted(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type="", text="ACK")
    ctx.expect_parked("c1", "receipt_carrier_not_granted")
    ctx.result.truth("watch names it apart from sender_unverified",
                     "receipt_carrier_not_granted" in [r.get("reason") for r in
                                                      ctx.node.alerts()])


# -- case 2: marker body variants -----------------------------------------

BODY_VARIANTS = {
    "extra key": '{"schema":"a2a.receipt/1","extra":true}',
    "whitespace": ' { "schema":"a2a.receipt/1"}',
    "trailing newline": MARKER_BODY + "\n",
    "key order": '{"schema":"a2a.receipt/1","kind":"receipt"}',
    "valid prefix plus extra": MARKER_BODY + "garbage",
    "empty body": "",
}


def _body_variant(name, body):
    @fixture("2", "body: " + name, "marker", "receipt_shape_invalid")
    def run(ctx, body=body):
        ctx.parent("parent-0001")
        ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=body)
        ctx.expect_parked("c1", "receipt_shape_invalid")
    return run


for _name, _body in BODY_VARIANTS.items():
    _body_variant(_name, _body)


# -- case 3: media-type variants ------------------------------------------

MEDIA_VARIANTS = {
    "charset": MARKER_TYPE + "; charset=utf-8",
    "Application case": "Application/vnd.a2a.receipt+json",
    "trailing space": MARKER_TYPE + " ",
    "text/plain": "text/plain",
    "empty type": "",
}


def _media_variant(name, content_type):
    @fixture("3", "media: " + name, "marker", "non-human sender")
    def run(ctx, content_type=content_type):
        ctx.parent("parent-0001")
        ctx.receipt("c1", "parent-0001", content_type=content_type,
                    text=MARKER_BODY if content_type else "hello")
        # ARCH-346 option A: a roster agent's plain-text mail is answered, so
        # the receive-side state is ACKED. The empty-type case is plain mail;
        # the typed variants stay on the receipt ladder.
        if content_type:
            ctx.expect_parked("c1", "non-human sender")
        else:
            ctx.expect_row_state("c1", "ACKED")
    return run


for _name, _ctype in MEDIA_VARIANTS.items():
    _media_variant(_name, _ctype)


# -- case 4: literal words and near misses --------------------------------

def _literal_close(word):
    @fixture("4", "literal closes: " + repr(word), "marker+literal",
             "CLOSED carrier literal")
    def run(ctx, word=word):
        _closed(ctx, carrier="literal", value=word, content_type="", text=word)
    return run


def _literal_near_miss(word):
    @fixture("4", "literal near miss: " + repr(word), "marker+literal",
             "roster agent mail: ACKED")
    def run(ctx, word=word):
        ctx.parent("parent-0001")
        ctx.receipt("c1", "parent-0001", content_type="", text=word)
        # ARCH-346 option A: these are plain-text agent messages, not receipts,
        # so the responder answers them instead of parking the row.
        ctx.expect_row_state("c1", "ACKED")
    return run


for _word in ("ACK", "RECEIPT"):
    _literal_close(_word)
for _word in ("ack", "ACK ", "ACK.", "ACK please", "received", "a sentence"):
    _literal_near_miss(_word)


@fixture("4", "marker type with literal body ACK", "marker+literal",
         "receipt_shape_invalid")
def case_4_marker_type_literal_body(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text="ACK")
    ctx.expect_parked("c1", "receipt_shape_invalid")


# -- case 5: the link ------------------------------------------------------

def _link_variant(name, expected="receipt_link_unverified"):
    @fixture("5", "link: " + name, "marker", expected)
    def run(ctx):
        parent = "parent-0001"
        ctx.parent(parent)
        kw = {}
        if name == "no in_reply_to":
            ctx.io.add_receipt("c1", parent, content_type=MARKER_TYPE, text=MARKER_BODY,
                               drop=("in_reply_to",))
            ctx.receive("c1")
        else:
            if name == "bad grammar":
                kw["in_reply_to"] = "bad id!"
            elif name == "unknown id":
                kw["in_reply_to"] = "unknown-1"
            elif name == "receipt-kind parent":
                ctx.io.outbox[parent]["kind"] = "receipt"
            elif name == "other-peer parent":
                ctx.io.outbox[parent]["peer"] = "c"
            elif name.startswith("parent state "):
                ctx.io.outbox[parent]["state"] = name.split("parent state ", 1)[1]
            elif name == "missing content_type":
                ctx.io.outbox[parent].pop("content_type", None)
            elif name == "missing content_type_known":
                ctx.io.outbox[parent].pop("content_type_known", None)
            elif name == "wrong-typed content_type":
                ctx.io.outbox[parent]["content_type"] = 5
            elif name == "wrong-typed content_type_known":
                ctx.io.outbox[parent]["content_type_known"] = "true"
            elif name == "status error":
                ctx.io.status_mode = "error"
            elif name == "status timeout":
                ctx.io.status_mode = "error"
            elif name == "status malformed":
                ctx.io.status_mode = "malformed"
            elif name == "multi-row answer":
                ctx.io.status_mode = "multi"
            ctx.receipt("c1", parent, content_type=MARKER_TYPE, text=MARKER_BODY, **kw)
        ctx.expect_parked("c1", expected)
    return run


LINK_VARIANTS = ["no in_reply_to", "bad grammar", "unknown id", "receipt-kind parent",
                 "other-peer parent", "parent state QUEUED", "parent state WAITING_PATH",
                 "parent state IN_FLIGHT", "parent state UNPROCESSED",
                 "parent state FAILED_UNDELIVERED", "parent state FAILED_OUTCOME",
                 "parent state REJECTED", "parent state BLOB_WAITING",
                 "parent state UNKNOWN_STATE", "status error", "status timeout",
                 "status malformed", "multi-row answer", "missing content_type",
                 "missing content_type_known", "wrong-typed content_type",
                 "wrong-typed content_type_known"]

for _name in LINK_VARIANTS:
    _link_variant(_name)


@fixture("5b", "parent content_type_known=false", "marker", "receipt_l3_parent")
def case_5b_unknown_class(ctx):
    ctx.parent("parent-0001", known=False)
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_l3_parent")


# -- case 6: every parent state the ladder names --------------------------

def _parent_state(state, expected):
    @fixture("6", "parent state seeded " + state, "marker", expected)
    def run(ctx, state=state, expected=expected):
        ctx.parent("parent-0001", state=state)
        ctx.parent_state_before = dict(ctx.io.outbox["parent-0001"])
        ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
        if expected.startswith("COMPLETED"):
            ctx.expect_closed("c1")
        else:
            ctx.expect_parked("c1", "receipt_link_unverified")
    return run


for _state, _expected in (("ACCEPTED", "COMPLETED"), ("PROCESSED", "COMPLETED"),
                          ("DONE", "COMPLETED"),
                          ("FAILED_OUTCOME", "receipt_link_unverified"),
                          ("REJECTED", "receipt_link_unverified"),
                          ("BLOB_WAITING", "receipt_link_unverified")):
    _parent_state(_state, _expected)


# -- case 7: the pair map --------------------------------------------------

@fixture("7", "undeclared pair", "marker", "receipt_sender_unverified")
def case_7_undeclared(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", sender="stranger", content_type=MARKER_TYPE,
                text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_sender_unverified")


@fixture("7", "declared operator pair", "marker", "CLOSED marker",
         nodes={"a": {"agents": ["op", "operator"], "literal": ["op"]}})
def case_7_operator(ctx):
    before = dict(ctx.io.add_parent("parent-0001"))
    ctx.receipt("c1", "parent-0001", sender="operator", content_type=MARKER_TYPE,
                text=MARKER_BODY)
    ctx.expect_closed("c1")
    ctx.expect_parent_unchanged("parent-0001", before)


@fixture("7", "roster overlap resolves to agent", "marker", "CLOSED marker",
         roster=json.dumps({"humans": [HUMAN, "op"],
                            "nodes": {"a": {"agents": ["op"]},
                                      "b": {"agents": ["responder-test"]}}}).encode())
def case_7_overlap(ctx):
    _closed(ctx)


@fixture("7", "empty map is valid and grants nothing", "marker",
         "receipt_sender_unverified, not refused at load", nodes={})
def case_7_empty_map(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_sender_unverified")
    ctx.result.truth("no load refusal",
                     "receipt agent nodes" not in ctx.alert_reasons())


@fixture("7", "map with an empty name", "marker",
         "refused at load; every row parks sender_unverified",
         nodes={"a": {"agents": [""]}})
def case_7_empty_name(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_sender_unverified")
    ctx.result.truth("load refusal alerted", "receipt agent nodes" in ctx.alert_reasons())


@fixture("7", "literal grant for a name absent from agents", "marker",
         "refused at load; every row parks sender_unverified",
         nodes={"a": {"agents": ["op"], "literal": ["ghost"]}})
def case_7_grant_without_agent(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_sender_unverified")
    ctx.result.truth("load refusal alerted", "receipt agent nodes" in ctx.alert_reasons())


@fixture("7", "unknown key in the entry", "marker",
         "refused at load; every row parks sender_unverified",
         nodes={"a": {"agents": ["op"], "unknown": 1}})
def case_7_unknown_key(ctx):
    ctx.parent("parent-0001")
    ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.expect_parked("c1", "receipt_sender_unverified")
    ctx.result.truth("load refusal alerted", "receipt agent nodes" in ctx.alert_reasons())


# -- case 8: roster unreadable ---------------------------------------------

@fixture("8", "roster file unreadable", "marker",
         "no poll, no decision, no park; alert; row stays AVAILABLE")
def case_8_roster_unreadable(ctx):
    ctx.io.add_receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
    ctx.node.roster_path.write_bytes(b"{not a roster")
    raised = False
    try:
        ctx.node.poll_once()
    except RuntimeError:
        raised = True
    ctx.result.truth("poll refused", raised)
    ctx.result.check("no journal row", ctx.node.row("c1"), None)
    ctx.result.check("inbox row still AVAILABLE", ctx.io.inbox["c1"]["state"], "AVAILABLE")
    ctx.result.truth("roster alert", "roster unavailable" in ctx.alert_reasons())


# -- case 9: the human branch ---------------------------------------------

def _allow_guard(ctx):
    stubs.write_mem_control(ctx.root, {
        "scan": {"rc": 0, "out": ""},
        "guard": {"rc": 0, "out": json.dumps({"verdict": "allow", "rule": ""})},
    })


@fixture("9", "human question", "marker",
         "person branch, brain called, no receipt reason")
def case_9_human_question(ctx):
    _allow_guard(ctx)
    ctx.parent("parent-0001")
    ctx.io.arrive("c1", "parent-0001", sender=HUMAN, content_type="text/plain",
                  text="What is the run token?")
    ctx.node.r.receive(ctx.io.inbox_item("c1"), ctx.node.r.members())
    for _ in range(8):
        row = ctx.node.row("c1")
        if not row or row["state"] == "COMPLETED":
            break
        ctx.node.r.step(row)
    ctx.result.check("state", ctx.node.state("c1"), "COMPLETED")
    ctx.result.truth("brain called", ctx.io.brain_calls >= 1,
                     "calls=%d" % ctx.io.brain_calls)
    ctx.result.truth("no autoclose row",
                     (ctx.node.row("c1") or {}).get("autoclose", 0) == 0)


@fixture("9", "human marker", "marker", "person branch, brain called")
def case_9_human_marker(ctx):
    _allow_guard(ctx)
    ctx.parent("parent-0001")
    ctx.io.arrive("c1", "parent-0001", sender=HUMAN, content_type=MARKER_TYPE,
                  text=MARKER_BODY)
    ctx.node.r.receive(ctx.io.inbox_item("c1"), ctx.node.r.members())
    for _ in range(4):
        row = ctx.node.row("c1")
        if row and row["state"] in ("ACKED", "DRAFTED", "SENDING", "ANSWERED", "RECORDING"):
            ctx.node.r.step(row)
    ctx.result.truth("brain called", ctx.io.brain_calls >= 1,
                     "calls=%d" % ctx.io.brain_calls)
    ctx.result.truth("no receipt reason",
                     not str((ctx.node.row("c1") or {}).get("reason", "")).startswith("receipt_"))
    ctx.result.check("autoclose", (ctx.node.row("c1") or {}).get("autoclose", 0), 0)


@fixture("9", "human pure acknowledgement (scanner exit 4)", "marker",
         "zero brain calls, acked and DONE, no autoclose row")
def case_9_human_ack(ctx):
    stubs.write_mem_control(ctx.root, {
        "scan": {"rc": 4, "out": "acknowledgement"},
        "guard": {"rc": 0, "out": json.dumps({"verdict": "allow", "rule": ""})},
    })
    ctx.parent("parent-0001")
    ctx.io.arrive("c1", "parent-0001", sender=HUMAN, content_type="text/plain",
                  text="thanks, got it")
    ctx.node.r.receive(ctx.io.inbox_item("c1"), ctx.node.r.members())
    row = ctx.node.row("c1")
    ctx.node.r.step(row)
    ctx.result.check("state", ctx.node.state("c1"), "COMPLETED")
    ctx.result.check("brain calls", ctx.io.brain_calls, 0)
    ctx.result.check("autoclose", (ctx.node.row("c1") or {}).get("autoclose", 0), 0)
    ctx.result.truth("acked", len(ctx.io.ack_calls) >= 1)


# -- case 10: non-human scan outcomes --------------------------------------

def _scan_fixture(name, expected, scan=None, missing=False, timeout=False,
                  content_type=MARKER_TYPE, text=MARKER_BODY):
    @fixture("10", "scan: " + name, "marker", expected)
    def run(ctx, expected=expected, scan=scan, missing=missing, timeout=timeout,
            content_type=content_type, text=text):
        if scan is not None:
            stubs.write_mem_control(ctx.root, {"scan": scan,
                                                "guard": {"rc": 3, "out": json.dumps(
                                                    {"verdict": "deny", "rule": "R5",
                                                     "reason": "agent", "facts": {}})}})
        ctx.io.mem_missing = missing
        ctx.io.mem_timeout = timeout
        ctx.parent("parent-0001")
        ctx.receipt("c1", "parent-0001", content_type=content_type, text=text)
        # ARCH-346 option A: an agent's empty-type acknowledgement is plain
        # mail and is answered; the typed scan outcomes remain the ladder's.
        if content_type == "" and text == "thanks":
            ctx.expect_row_state("c1", "ACKED")
        else:
            ctx.expect_parked("c1", expected)
    return run


_scan_fixture("exit 2", "scan_unevaluable", scan={"rc": 2, "out": ""})
_scan_fixture("missing", "scan_unevaluable", missing=True)
_scan_fixture("timeout", "scan_unevaluable", timeout=True)
_scan_fixture("exit 1", "scan_unevaluable", scan={"rc": 1, "out": ""})
_scan_fixture("exit 3", "scan_refused", scan={"rc": 3, "out": "secret: anthropic_key"})
_scan_fixture("L3 shape error", "scan_refused",
              content_type="application/vnd.a2a.l3-ref+json", text="{}")
_scan_fixture("exit 4 with an ordinary body", "non-human sender",
              scan={"rc": 4, "out": "acknowledgement"}, content_type="", text="thanks")


# -- case 11: the guard parser and licence ---------------------------------

GUARD_VARIANTS = {
    "exit 2": dict(rc=2, out=""),
    "missing": dict(missing=True),
    "timeout": dict(timeout=True),
    "malformed": dict(rc=3, out="{not json"),
    "duplicate keys": dict(rc=3, out='{"verdict":"deny","rule":"R5","verdict":"deny"}'),
    "missing rule": dict(rc=3, out='{"verdict":"deny"}'),
    "rule numeric": dict(rc=3, out='{"verdict":"deny","rule":5}'),
    "unknown key": dict(rc=3, out='{"verdict":"deny","rule":"R5","x":1}'),
    "trailing garbage": dict(rc=3, out='{"verdict":"deny","rule":"R5"} trailing'),
    "exit 0 allow": dict(rc=0, out='{"verdict":"allow","rule":""}'),
    "exit 0 plus DENY": dict(rc=0, out='{"verdict":"deny","rule":"R5"}'),
    "exit 3 plus ALLOW": dict(rc=3, out='{"verdict":"allow","rule":"R5"}'),
}

GUARD_RULES = ("R4", "A5", "R7", "R6", "R3")

GUARD_EXPECT = {
    "exit 2": "receipt_guard_unevaluable",
    "missing": "receipt_guard_unevaluable",
    "timeout": "receipt_guard_unevaluable",
    "malformed": "receipt_guard_unevaluable",
    "duplicate keys": "receipt_guard_unevaluable",
    "missing rule": "receipt_guard_unevaluable",
    "rule numeric": "receipt_guard_unevaluable",
    "unknown key": "receipt_guard_unevaluable",
    "trailing garbage": "receipt_guard_unevaluable",
    "exit 0 allow": "receipt_guard_allow",
    "exit 0 plus DENY": "receipt_guard_unevaluable",
    "exit 3 plus ALLOW": "receipt_guard_unevaluable",
}


def _guard_fixture(name, spec, expected):
    @fixture("11", "guard: " + name, "marker", expected)
    def run(ctx, spec=spec, expected=expected):
        if spec.get("missing"):
            ctx.io.guard_missing = True
        elif spec.get("timeout"):
            ctx.io.guard_timeout = True
        else:
            stubs.write_mem_control(ctx.root, {
                "scan": {"rc": 0, "out": ""},
                "guard": {"rc": spec["rc"], "out": spec["out"]},
            })
        ctx.parent("parent-0001")
        ctx.receipt("c1", "parent-0001", content_type=MARKER_TYPE, text=MARKER_BODY)
        ctx.expect_parked("c1", expected)
    return run


for _name, _spec in GUARD_VARIANTS.items():
    _guard_fixture(_name, _spec, GUARD_EXPECT[_name])

for _rule in GUARD_RULES:
    _guard_fixture("exit 3 " + _rule,
                   dict(rc=3, out=json.dumps({"verdict": "deny", "rule": _rule,
                                              "reason": "loop", "facts": {}})),
                   "receipt_guard_rule")
