#!/usr/bin/env python3
"""Batch thirty-six red evidence.

Two kinds of red, under batch36/:

  pre-change  The tree as it was before the batch (batch36/pre-change, copied
              before any edit), with one probe test added that uses only the
              pre-change API: it drives the pull-only pair over loopback and
              prints the peer row a2a peers --json would print, then asserts
              what the batch requires of it. The row is shown in full, so the
              red is the document, not a sentence.

  revert      The post-change tree with one rule put back at a time by a
              literal string replacement; the batch's own tests must fail. A
              revert whose pattern no longer occurs is a hard failure of this
              script (the tree moved under it), never a skip.

Usage: batch36-red.py pre ITEM   |   batch36-red.py revert ITEM
"""

import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MOD = os.path.dirname(HERE)                       # .../a2a-design/a2a
ROOT = os.path.dirname(MOD)                       # .../a2a-design
OUT = os.path.join(ROOT, "batch36")
PRE = os.path.join(OUT, "pre-change")
GOCACHE = os.path.join(ROOT, ".gocache")
TREES = "/tmp/a2a-red36"

# The probe for the pre-change tree. Only pre-change identifiers: the new
# fields are read from the JSON object, where their absence is the finding.
PRE_PROBE = r'''package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"a2a/internal/roster"
)

func TestBatch36PreChangeProbe(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, nothingListening(t)),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)
	if _, err := b.apiSend(httptest.NewRequest(http.MethodPost, "/v1/send",
		strings.NewReader(`{"to":"a","text":"collected by pull"}`))); err != nil {
		t.Fatal(err)
	}
	p, _ := a.peer("b")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.syncOnce(ctx, p); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range a.st.ListIn(nil) {
		if r.From == "b" {
			n++
			t.Logf("a's inbox: msg %s from b, path=%s, first_seen=%s", r.MsgID, r.Path, r.FirstSeen)
		}
	}
	res, _ := a.apiPeers(httptest.NewRequest(http.MethodGet, "/local/v1/peers", nil))
	raw, _ := json.MarshalIndent(res, "", "  ")
	t.Logf("a2a peers --json on a (the local API's own bytes):\n%s", raw)
	var rows []map[string]any
	_ = json.Unmarshal(raw, &rows)
	for _, row := range rows {
		if row["peer"] != "b" {
			continue
		}
		reason, _ := row["reason"].(string)
		if _, ok := row["last_rx"]; !ok {
			t.Errorf("RED: a's inbox holds %d message(s) from b, but the row has no last_rx", n)
		}
		if v, _ := row["msgs_rx"].(float64); v < 1 {
			t.Errorf("RED: a's inbox holds %d message(s) from b, but the row has msgs_rx=%v", n, row["msgs_rx"])
		}
		if strings.Contains(reason, "for ever") {
			t.Errorf("RED: the reason says %q while a's inbox holds b's mail", reason)
		}
	}
}
'''

PRE_PROBE_ROSTER = r'''package roster

import (
	"encoding/json"
	"testing"
)

// The pre-change roster.Node has no outbound_only member: the strict reader
// refuses a document that states it, so no deployment can say it at all.
func TestBatch36PreChangeOutboundOnlyProbe(t *testing.T) {
	doc := []byte(`{"id":"b","sign_key":"x","enc_key":"y","tls_spki":"z","listen":["https://10.0.0.7:7443"],"outbound_only":true}`)
	var n Node
	err := json.Unmarshal(doc, &n)
	raw, _ := json.Marshal(n)
	t.Logf("node entry after a round trip through roster.Node: %s (err %v)", raw, err)
	var back map[string]any
	_ = json.Unmarshal(raw, &back)
	if _, ok := back["outbound_only"]; !ok {
		t.Errorf("RED: roster.Node cannot carry outbound_only; the entry still advertises listen %v and every reader "+
			"believes the node can be dialled", back["listen"])
	}
}
'''


def run(cmd, cwd):
    e = dict(os.environ, GOCACHE=GOCACHE)
    p = subprocess.run(cmd, cwd=cwd, env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.returncode, p.stdout


def copy_tree(src, dest):
    if os.path.exists(dest):
        shutil.rmtree(dest)
    shutil.copytree(src, dest, symlinks=True, ignore=shutil.ignore_patterns(".gocache", "a2a.exe"))


def replace_one(tree, rel, old, new, want=1):
    path = os.path.join(tree, rel)
    with open(path) as f:
        s = f.read()
    n = s.count(old)
    if n != want:
        raise SystemExit("revert pattern occurs %d times in %s (want %d): the tree moved under the script" % (n, rel, want))
    with open(path, "w") as f:
        f.write(s.replace(old, new))


def write(name, text):
    path = os.path.join(OUT, name)
    with open(path, "w") as f:
        f.write(text)
    print("wrote", os.path.relpath(path, ROOT))


# The rule each item adds, and how to put it back.
REVERTS = {
    "1": [("internal/daemon/sync.go", "\tif !fresh.IsZero() {\n\t\tn.noteRx(peerID, fresh)\n\t}\n", "\t_ = fresh\n")],
    "2": [("internal/pairmode/pairmode.go", "\treceived := ev.Received()\n", "\treceived := false\n")],
    "3": [("internal/roster/roster.go", "\treturn len(n.Listen) > 0 && !n.OutboundOnly\n", "\treturn len(n.Listen) > 0\n")],
}
TESTS = {
    "1": ("./internal/daemon/", "TestBatch36"),
    "2": ("./internal/pairmode/ ./internal/daemon/", "TestBatch36|TestDecideBatch36"),
    "3": ("./internal/roster/ ./internal/pairmode/ ./internal/daemon/ ./internal/doctor/", "Batch36"),
}


def pre(item):
    tree = os.path.join(TREES, "pre-" + item)
    copy_tree(PRE, tree)
    if item == "3":
        with open(os.path.join(tree, "internal/roster/batch36_pre_test.go"), "w") as f:
            f.write(PRE_PROBE_ROSTER)
        pkg, pat = "./internal/roster/", "TestBatch36PreChange"
    else:
        with open(os.path.join(tree, "internal/daemon/batch36_pre_test.go"), "w") as f:
            f.write(PRE_PROBE)
        pkg, pat = "./internal/daemon/", "TestBatch36PreChange"
    cmd = ["go", "test", "-count=1", "-v", "-run", pat, pkg]
    rc, out = run(cmd, tree)
    head = "# batch36 item %s red, pre-change tree (batch36/pre-change + one probe test)\n# $ %s\n# exit %d\n" % (
        item, " ".join(cmd), rc)
    write("item%s-red.txt" % item, head + out)
    if rc == 0:
        raise SystemExit("the probe passed on the pre-change tree: no red")


def revert(item):
    tree = os.path.join(TREES, "revert-" + item)
    copy_tree(MOD, tree)
    for rel, old, new in REVERTS[item]:
        replace_one(tree, rel, old, new)
    pkgs, pat = TESTS[item]
    cmd = ["go", "test", "-count=1", "-v", "-run", pat] + pkgs.split()
    rc, out = run(cmd, tree)
    head = "# batch36 item %s red, post-change tree with the rule reverted: %s\n# $ %s\n# exit %d\n" % (
        item, "; ".join("%s: %r -> %r" % r for r in REVERTS[item]), " ".join(cmd), rc)
    write("item%s-red-revert.txt" % item, head + out)
    if rc == 0:
        raise SystemExit("the tests passed with the rule reverted: they do not bite")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("pre", "revert"):
        raise SystemExit(__doc__)
    {"pre": pre, "revert": revert}[sys.argv[1]](sys.argv[2])
