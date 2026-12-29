package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

func installSuccessorRoster(t *testing.T, n *provisioningNode, mutate func([]roster.Node)) (int64, []byte, []byte) {
	t.Helper()
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	cur, curRaw := rs.Current()
	if cur == nil || len(curRaw) == 0 {
		t.Fatal("no current roster")
	}
	nodes := make([]roster.Node, len(cur.Nodes))
	for i := range cur.Nodes {
		nodes[i] = cur.Nodes[i]
		nodes[i].Listen = append([]string(nil), cur.Nodes[i].Listen...)
		nodes[i].Observer = append([]string(nil), cur.Nodes[i].Observer...)
		nodes[i].Agents = append([]string(nil), cur.Nodes[i].Agents...)
		if cur.Nodes[i].AgentKeys != nil {
			nodes[i].AgentKeys = make(map[string]string, len(cur.Nodes[i].AgentKeys))
			for k, v := range cur.Nodes[i].AgentKeys {
				nodes[i].AgentKeys[k] = v
			}
		}
	}
	if mutate != nil {
		mutate(nodes)
	}
	nextRaw, err := roster.Sign(&roster.Roster{Nodes: nodes}, n.rosterSigners, curRaw, nil)
	if err != nil {
		t.Fatalf("sign successor roster: %v", err)
	}
	if ok, err := rs.Install(nextRaw, nil); err != nil || !ok {
		t.Fatalf("install successor roster: ok=%v err=%v", ok, err)
	}
	cur2, _ := rs.Current()
	return int64(cur2.Seq), curRaw, nextRaw
}

func TestDaemonStartupAcceptsPureRosterRenewal(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	pinnedSeq := n.policy.RosterSeq
	nextSeq, _, nextRaw := installSuccessorRoster(t, n, nil)
	if nextSeq != pinnedSeq+1 {
		t.Fatalf("renewed roster seq = %d, want %d", nextSeq, pinnedSeq+1)
	}
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := rs.Current(); got == nil || got.Seq != uint64(nextSeq) {
		t.Fatalf("current roster = %+v, want seq %d", got, nextSeq)
	}
	// The pinned raw comes from authenticated store history.
	if pinnedRaw := authenticatedPinnedRosterRaw(rs, n.policy); len(pinnedRaw) == 0 {
		t.Fatal("authenticated pinned roster history is unavailable")
	}
	if err := checkDelegationRosterBinding(n.dir, n.cfg, n.keys, rs, n.policy); err != nil {
		t.Fatalf("roster binding after pure renewal: %v", err)
	}
	if err := n.check(); err != nil {
		t.Fatalf("startup provisioning after pure renewal: %v", err)
	}
	node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, delegationPolicy: n.policy}
	if !node.policyRosterCurrent() {
		t.Fatal("policyRosterCurrent false after pure renewal")
	}
	// In-memory pins stay at the original sequence and digest.
	if n.policy.RosterSeq != pinnedSeq || n.policy.RosterDigest == "" {
		t.Fatalf("policy pins changed in memory: %+v", n.policy)
	}
	_ = nextRaw
}

func recordForkAfterPureRenewal(t *testing.T, n *provisioningNode, rs *roster.Store, parentRaw []byte) {
	t.Helper()
	cur, _ := rs.Current()
	if cur == nil {
		t.Fatal("no current roster")
	}
	nodes := make([]roster.Node, len(cur.Nodes))
	for i := range cur.Nodes {
		nodes[i] = cur.Nodes[i]
		nodes[i].Listen = append([]string(nil), cur.Nodes[i].Listen...)
		nodes[i].Observer = append([]string(nil), cur.Nodes[i].Observer...)
		nodes[i].Agents = append([]string(nil), cur.Nodes[i].Agents...)
		if cur.Nodes[i].AgentKeys != nil {
			nodes[i].AgentKeys = make(map[string]string, len(cur.Nodes[i].AgentKeys))
			for k, v := range cur.Nodes[i].AgentKeys {
				nodes[i].AgentKeys[k] = v
			}
		}
		if nodes[i].ID == "hub1" {
			nodes[i].Agents = append(nodes[i].Agents, "fork-agent")
		}
	}
	rivalRaw, err := roster.Sign(&roster.Roster{Nodes: nodes}, n.rosterSigners, parentRaw, nil)
	if err != nil {
		t.Fatalf("sign competing roster: %v", err)
	}
	ok, err := rs.Install(rivalRaw, nil)
	if ok || !errors.Is(err, roster.ErrFork) {
		t.Fatalf("competing seq %d: ok=%v err=%v, want ErrFork", cur.Seq, ok, err)
	}
	if rs.Fork() == nil {
		t.Fatal("no unresolved fork recorded")
	}
	if got, _ := rs.Current(); got == nil || got.Seq != cur.Seq {
		t.Fatalf("current roster moved to %+v, want seq %d", got, cur.Seq)
	}
}

func TestDaemonPureRenewalBlockedByUnresolvedFork(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	pinnedSeq := n.policy.RosterSeq
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	exactNode := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, delegationPolicy: n.policy}
	if !exactNode.policyRosterCurrent() {
		t.Fatal("policyRosterCurrent false for the exact pinned roster")
	}
	nextSeq, parentRaw, _ := installSuccessorRoster(t, n, nil)
	if nextSeq != pinnedSeq+1 {
		t.Fatalf("renewed roster seq = %d, want %d", nextSeq, pinnedSeq+1)
	}
	rs, err = roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, delegationPolicy: n.policy}
	if !node.policyRosterCurrent() {
		t.Fatal("policyRosterCurrent false after a valid pure renewal")
	}
	if pinnedRaw := authenticatedPinnedRosterRaw(rs, n.policy); len(pinnedRaw) == 0 {
		t.Fatal("authenticated pinned roster history unavailable after pure renewal")
	}

	recordForkAfterPureRenewal(t, n, rs, parentRaw)
	if rs.Fork() == nil {
		t.Fatal("fork record missing")
	}
	if node.policyRosterCurrent() {
		t.Fatal("policyRosterCurrent true after pure renewal under an unresolved fork")
	}
	if pinnedRaw := authenticatedPinnedRosterRaw(rs, n.policy); len(pinnedRaw) != 0 {
		t.Fatal("authenticated pinned roster raw returned under an unresolved fork")
	}
	if err := checkDelegationRosterBinding(n.dir, n.cfg, n.keys, rs, n.policy); err == nil {
		t.Fatal("roster binding accepted a pure renewal under an unresolved fork")
	}
	if err := n.check(); err == nil {
		t.Fatal("startup provisioning accepted a pure renewal under an unresolved fork")
	}

	// Paths that gate on policyRosterCurrent must refuse the fork too.
	cfg := *n.cfg
	cfg.DelegationStatusEnabled = true
	cfg.DelegationIssuerEnabled = true
	cfg.DelegationReceiverEnabled = true
	node = &Node{
		dataDir: n.dir, cfg: &cfg, keys: n.keys, rs: rs,
		delegationPolicy: n.policy, protection: &runtimeProtection{},
		delegationMode: delegationprovisioning.ModeNormal,
	}
	if err := node.loadDelegationReceiver(); err == nil {
		t.Fatal("receiver loader accepted a pure renewal under an unresolved fork")
	}
	if status, err := node.loadDelegationStatus(); err == nil || status != nil {
		t.Fatalf("status loader accepted a pure renewal under an unresolved fork: %v", err)
	}
	if iss, rule, err := node.loadDelegationIssuance(); err == nil || iss != nil || rule != nil {
		t.Fatalf("issuance loader accepted a pure renewal under an unresolved fork: %v", err)
	}
	q := &delegationexchange.CapabilityQuery{
		V: 1, Type: delegationexchange.CapabilityQueryType, Domain: "example.test",
		From: "peer1", To: n.cfg.NodeID, Challenge: strings.Repeat("ab", 32),
		SubjectAgent: "rep-peer2", RepresentedAgent: "rep-peer2",
		Operation: "send.text", MessageKind: "msg.text", DestinationAgent: "dest-peer1",
		CreatedAt: ids.Now(),
	}
	body, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, capabilityPath, bytes.NewReader(body))
	node.handleDelegationCapabilities(w, req, "peer1", body, nil)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "stale_heads\n" {
		t.Fatalf("capability under a fork = %d %q, want 503 stale_heads", w.Code, w.Body.String())
	}
}

func TestDaemonPureRenewalContentChangeRefused(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	installSuccessorRoster(t, n, func(nodes []roster.Node) {
		for i := range nodes {
			if nodes[i].ID == "hub1" {
				nodes[i].Agents = append(nodes[i].Agents, "extra-agent")
			}
		}
	})
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	err = checkDelegationRosterBinding(n.dir, n.cfg, n.keys, rs, n.policy)
	if err == nil || (!errors.Is(err, delegationprovisioning.ErrPolicyKeyChanged) && !errors.Is(err, delegationprovisioning.ErrInconsistent)) {
		t.Fatalf("content-changed renewal binding = %v, want policy_key_changed or inconsistent", err)
	}
	err = n.check()
	if err == nil || (!errors.Is(err, delegationprovisioning.ErrPolicyKeyChanged) && !errors.Is(err, delegationprovisioning.ErrInconsistent)) {
		t.Fatalf("content-changed renewal startup = %v, want policy_key_changed or inconsistent", err)
	}
	node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, delegationPolicy: n.policy}
	if node.policyRosterCurrent() {
		t.Fatal("policyRosterCurrent true after roster content change")
	}
}

func TestProtectedSendSurvivesPureRosterRenewalViaHistory(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	pinnedSeq := uint64(f.policy.RosterSeq)
	pinnedDigest := f.policy.RosterDigest
	current, _ := f.s.rs.Current()
	if current == nil || current.Seq != pinnedSeq {
		t.Fatalf("fixture roster seq = %+v, want pinned seq %d", current, pinnedSeq)
	}
	// Pure renewal to N+1 on every node: same roster content, only envelope
	// fields change.
	f.rosterSigner.publish(current.Nodes, f.s, f.i, f.r)
	for _, node := range []*reachNode{f.s, f.i, f.r} {
		if node.rs.Seq() != pinnedSeq+1 {
			t.Fatalf("%s roster seq = %d, want %d", node.cfg.NodeID, node.rs.Seq(), pinnedSeq+1)
		}
		if !node.policyRosterCurrent() {
			t.Fatalf("%s policyRosterCurrent false after pure renewal", node.cfg.NodeID)
		}
		if node.delegationPolicy.RosterSeq != int64(pinnedSeq) || node.delegationPolicy.RosterDigest != pinnedDigest {
			t.Fatalf("%s policy pins changed in memory", node.cfg.NodeID)
		}
	}
	rid := ids.UUIDv7()
	res := f.send(f.agentToken, rid, "protected after renewal", 30)
	if res.Code != 200 || res.Resp.State != delegationintents.StateQueued || res.Resp.Attempt != 1 {
		t.Fatalf("send after pure renewal = %d %s", res.Code, res.Body)
	}
	f.syncWait()
	st, resp, e := f.status(f.agentToken, rid, "")
	if st != 200 || resp.State != delegationintents.StateAccepted || resp.ReceiptDigest == "" {
		row, _ := f.s.st.GetOut(res.Resp.MsgID)
		t.Fatalf("status after pure renewal = %d %+v %+v row=%+v protected=%+v", st, resp, e, row, row.Protected)
	}
	row := f.row(res.Resp.MsgID)
	env, err := envelope.Parse(row.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if env.RosterSeq != pinnedSeq {
		t.Fatalf("protected envelope roster_seq = %d, want pinned %d", env.RosterSeq, pinnedSeq)
	}
	if row.Protected == nil || row.Protected.RosterDigest != pinnedDigest {
		t.Fatalf("protected row binding = %+v, want pinned digest %s", row.Protected, pinnedDigest)
	}
	// The receiver is at N+1 and resolves the envelope's pinned N only from
	// authenticated history.
	if f.r.rs.Seq() != pinnedSeq+1 {
		t.Fatalf("receiver current seq = %d, want %d", f.r.rs.Seq(), pinnedSeq+1)
	}
	histRaw, err := f.r.rs.Get(env.RosterSeq)
	if err != nil {
		t.Fatalf("receiver authenticated history lookup for seq %d: %v", env.RosterSeq, err)
	}
	if got, err := roster.Hash(histRaw); err != nil || got != pinnedDigest {
		t.Fatalf("receiver history seq %d digest = %q (%v), want %s", env.RosterSeq, got, err, pinnedDigest)
	}
}
