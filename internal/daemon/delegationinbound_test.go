package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	receiver "github.com/mmini-bot/a2a/internal/delegationreceiver"
)

func TestPrepareDelegationInboundUnavailable(t *testing.T) {
	_, b, _, _, _, _, _ := receiverFixture(t)
	if _, err := b.prepareDelegationInbound(receiver.Inbound{Plaintext: []byte("{")}); err == nil || errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("malformed should reach parser: %v", err)
	}
	b.cfg.DelegationReceiverEnabled = false
	if _, err := b.prepareDelegationInbound(receiver.Inbound{}); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("disabled: %v", err)
	}
	b.cfg.DelegationReceiverEnabled = true
	policy := b.delegationPolicy
	b.delegationPolicy = nil
	if _, err := b.prepareDelegationInbound(receiver.Inbound{}); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("missing policy: %v", err)
	}
	b.delegationPolicy = policy
}

func TestDelegationEnvelopeDigest(t *testing.T) {
	a, err := delegationEnvelopeDigest([]byte(`{"b":1,"a":2}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := delegationEnvelopeDigest([]byte(`{"a":2,"b":1}`))
	if err != nil || a != b {
		t.Fatalf("not canonical: %q %q %v", a, b, err)
	}
	if len(a) != len("sha256:")+64 || a[:7] != "sha256:" {
		t.Fatalf("bad digest %q", a)
	}
	if _, err := delegationEnvelopeDigest([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("duplicate keys accepted")
	}
	if _, err := delegationEnvelopeDigest([]byte(`{`)); err == nil {
		t.Fatal("malformed accepted")
	}
}

func TestAdmitDelegationInboundUnavailable(t *testing.T) {
	_, b, _, _, _, _, _ := receiverFixture(t)
	if _, _, err := b.admitDelegationInbound(nil, receiver.Inbound{}, nil, delegationclock.TrustedTime{}, true, false, nil, nil); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("nil ctx: %v", err)
	}
	if _, _, err := b.admitDelegationInbound(context.Background(), receiver.Inbound{Plaintext: []byte("{")}, nil, delegationclock.TrustedTime{Now: time.Now()}, true, false, nil, nil); err == nil || errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatalf("malformed should reach parser: %v", err)
	}
}
