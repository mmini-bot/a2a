package daemon

import (
	"errors"
	"testing"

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
