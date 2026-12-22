package delegationpath

import (
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"

	p "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
)

func selector(t *testing.T, state p.State, rules ...p.Rule) *p.Selector {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := p.Sign(&p.Change{
		V: 1, Type: p.ChangeType, Domain: "example", ReceiverNode: "node", Revision: 1,
		PrevDigest: p.GenesisDigest, DefaultState: state, Rules: append([]p.Rule{}, rules...),
		IssuedAt: "2026-12-01T12:00:00.000Z", KeyID: identity.Fingerprint(pub),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := p.CreateStore(filepath.Join(dir, "state"), filepath.Join(dir, "protected", "head"), key, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, s, err := store.Current()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func request(s *p.Selector) Request {
	return Request{
		Path: SyncRequest, OuterKind: "msg.text", Operation: "send.text", MessageKind: "msg.text",
		RepresentedAgent: "alice", DestinationAgent: "bob", Selector: s,
	}
}

func check(t *testing.T, r Request, want Decision, wantErr error) {
	t.Helper()
	got, err := Evaluate(r)
	if wantErr != nil {
		want.Action = Reject
		want.Reason = got.Reason
	}
	if !errors.Is(err, wantErr) || got != want || got.ClaimsEnforcement() != want.Enforced {
		t.Fatalf("%+v: got %+v, %v; want %+v, %v", r, got, err, want, wantErr)
	}
}

func TestEquivalentPaths(t *testing.T) {
	paths := map[Path]error{
		SyncRequest: nil, SyncResponse: nil, RelayDeposit: ErrRelayForbidden, RelayRetrieval: ErrRelayForbidden,
		BroadcastExpansion: ErrBroadcastForbidden, FastPath: ErrFastPathForbidden,
		LegacyKind: ErrProtectedKindRejected, LocalSubmission: ErrProtectedKindRejected,
		InternalDispatch: ErrProtectedKindRejected, AlternativeRoute: ErrProtectedKindRejected, DirectInbox: ErrProtectedKindRejected,
	}
	for _, state := range []p.State{p.Disabled, p.Observe, p.RequiredFresh, p.RequiredBounded} {
		s := selector(t, state)
		enforced := state == p.RequiredFresh || state == p.RequiredBounded
		if RequiresProtectedOperation(state) != enforced {
			t.Fatal(state)
		}
		for path, forbidden := range paths {
			t.Run(string(state)+"/"+string(path), func(t *testing.T) {
				t.Parallel()
				r := request(s)
				r.Path = path
				for flags := 0; flags < 8; flags++ {
					r.Broadcast = flags&1 != 0
					r.WildcardDestination = flags&2 != 0
					r.SignatureVerified = flags&4 != 0
					r.ProtectedKind = false
					for _, outer := range []string{"msg.text", "msg.task", "msg.reply"} {
						r.OuterKind = outer
						switch state {
						case p.Disabled:
							check(t, r, Decision{Action: Ordinary, State: state}, nil)
						case p.Observe:
							check(t, r, Decision{Action: Observe, State: state, Reason: "observation"}, nil)
						default:
							check(t, r, Decision{State: state}, ErrProtectedRequired)
						}
					}
					r.OuterKind = "delegation.protected"
					r.ProtectedKind = true
					switch {
					case forbidden != nil:
						check(t, r, Decision{State: state}, forbidden)
					case r.Broadcast:
						check(t, r, Decision{State: state}, ErrBroadcastForbidden)
					case r.WildcardDestination:
						check(t, r, Decision{State: state}, ErrWildcardForbidden)
					case !enforced:
						check(t, r, Decision{State: state}, ErrNotEnforced)
					default:
						reason := map[p.State]string{p.RequiredFresh: "fresh", p.RequiredBounded: "bounded"}[state]
						check(t, r, Decision{Action: ProtectedAdmission, State: state, Reason: reason, Enforced: true, AllowsProtectedOnly: true}, nil)
					}
				}
			})
		}
	}
}

func TestActualTuple(t *testing.T) {
	for _, kind := range []string{"task", "reply"} {
		r := request(selector(t, p.Disabled, p.Rule{Operation: "send." + kind, MessageKind: "msg." + kind, RepresentedAgent: "alice", DestinationAgent: "bob", State: p.RequiredFresh}))
		r.Operation = "send." + kind
		r.MessageKind = "msg." + kind
		check(t, r, Decision{State: p.RequiredFresh}, ErrProtectedRequired)
		r.DestinationAgent = "carol"
		check(t, r, Decision{Action: Ordinary, State: p.Disabled}, nil)
		r.DestinationAgent = "bob"
		r.RepresentedAgent = "carol"
		check(t, r, Decision{Action: Ordinary, State: p.Disabled}, nil)
		r.RepresentedAgent = "alice"
		r.ProtectedKind = true
		r.OuterKind = "delegation.protected"
		check(t, r, Decision{Action: ProtectedAdmission, State: p.RequiredFresh, Enforced: true, AllowsProtectedOnly: true, Reason: "fresh"}, nil)
		r.Selector = selector(t, p.RequiredBounded)
		check(t, r, Decision{}, ErrInvalid)
	}
}

func TestInvalid(t *testing.T) {
	base := request(selector(t, p.Disabled))
	for _, change := range []func(*Request){
		func(r *Request) { r.Path = "other" },
		func(r *Request) { r.Selector = nil },
		func(r *Request) { r.Selector = &p.Selector{} },
		func(r *Request) { r.Operation = "send.other" },
		func(r *Request) { r.MessageKind = "msg.other" },
		func(r *Request) { r.MessageKind = "msg.task" },
		func(r *Request) { r.RepresentedAgent = "bad name" },
		func(r *Request) { r.DestinationAgent = "*" },
		func(r *Request) { r.OuterKind = "unknown" },
	} {
		r := base
		change(&r)
		check(t, r, Decision{}, ErrInvalid)
	}
	r := base
	r.ProtectedKind = true
	check(t, r, Decision{}, ErrKindMismatch)
	r = base
	r.OuterKind = "delegation.protected"
	check(t, r, Decision{}, ErrKindMismatch)
	if RequiresProtectedOperation("unknown") || (Decision{Action: ProtectedAdmission, Enforced: true, State: p.Observe}).ClaimsEnforcement() {
		t.Fatal("unexpected enforcement")
	}
}
