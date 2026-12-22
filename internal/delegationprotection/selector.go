package delegationprotection

import "github.com/mmini-bot/a2a/internal/identity"

type State string

const (
	Disabled        State = "disabled"
	Observe         State = "observe"
	RequiredFresh   State = "required-fresh"
	RequiredBounded State = "required-bounded"
)

func IsEnforced(s State) bool { return s == RequiredFresh || s == RequiredBounded }

func ClaimsEnforcement(s State) bool { return IsEnforced(s) }

func AllowsProtectedOnly(s State) bool { return IsEnforced(s) }

func IsObservation(s State) bool { return s == Observe }

var strength = map[State]int{Disabled: 1, Observe: 2, RequiredBounded: 3, RequiredFresh: 4}
var kinds = map[string]string{"send.text": "msg.text", "send.task": "msg.task", "send.reply": "msg.reply"}

type Tuple struct{ Operation, MessageKind, RepresentedAgent, DestinationAgent string }

func (r Rule) tuple() Tuple {
	return Tuple{r.Operation, r.MessageKind, r.RepresentedAgent, r.DestinationAgent}
}

func (t Tuple) valid() bool {
	return t.MessageKind != "" && kinds[t.Operation] == t.MessageKind &&
		t.RepresentedAgent != "" && t.DestinationAgent != "" &&
		identity.ValidAgentName(t.RepresentedAgent) && identity.ValidAgentName(t.DestinationAgent)
}

// Selector is an immutable snapshot. Observation permits diagnostics only.
type Selector struct {
	fallback State
	rules    map[Tuple]State
}

func newSelector(c *Change) (*Selector, error) {
	if c == nil || strength[c.DefaultState] == 0 || c.Rules == nil {
		return nil, ErrInvalid
	}
	s := &Selector{c.DefaultState, make(map[Tuple]State)}
	for _, r := range c.Rules {
		t := r.tuple()
		if !t.valid() || strength[r.State] == 0 || s.rules[t] != "" || r.State == RequiredBounded && r.Operation != "send.text" {
			return nil, ErrInvalid
		}
		s.rules[t] = r.State
	}
	return s, nil
}

func (s *Selector) effective(t Tuple) State {
	if v, ok := s.rules[t]; ok {
		return v
	}
	return s.fallback
}

// Resolve refuses a bounded default for non-text operations.
func (s *Selector) Resolve(op, kind, represented, destination string) (State, error) {
	t := Tuple{op, kind, represented, destination}
	if s == nil || !t.valid() {
		return "", ErrInvalid
	}
	v := s.effective(t)
	if v == "" || v == RequiredBounded && op != "send.text" {
		return "", ErrInvalid
	}
	return v, nil
}

// Resolve selects from an already authenticated change.
func Resolve(c *Change, op, kind, represented, destination string) (State, error) {
	s, err := newSelector(c)
	if err != nil {
		return "", err
	}
	return s.Resolve(op, kind, represented, destination)
}

type Weakening struct {
	Default  bool
	Tuple    Tuple
	From, To State
}

type DowngradeNotice struct {
	Revision uint64
	Changes  []Weakening
}

// Downgrade compares verified snapshots in stable order, including tuples
// that enter or leave the explicit rule set.
func Downgrade(prev, next *Change) *DowngradeNotice {
	a, err := newSelector(prev)
	if err != nil {
		return nil
	}
	b, err := newSelector(next)
	if err != nil {
		return nil
	}
	d := &DowngradeNotice{Revision: next.Revision}
	compare := func(t Tuple) {
		from, to := a.effective(t), b.effective(t)
		if strength[from] > strength[to] {
			d.Changes = append(d.Changes, Weakening{t == Tuple{}, t, from, to})
		}
	}
	compare(Tuple{})
	for _, r := range prev.Rules {
		compare(r.tuple())
	}
	for _, r := range next.Rules {
		if _, ok := a.rules[r.tuple()]; !ok {
			compare(r.tuple())
		}
	}
	if len(d.Changes) == 0 {
		return nil
	}
	return d
}
