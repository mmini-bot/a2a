package delegationexchange

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
)

func TestDelegationErrorStrict(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	digest := "sha256:" + strings.Repeat("ab", 32)
	e, err := NewDelegationError("example.test", "issuer", "sender", digest, ErrorCodeRevoked, false, at)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseDelegationError(raw)
	if err != nil {
		t.Fatal(err)
	}
	if *parsed != *e || parsed.V != 1 || parsed.Type != "delegation.error" || parsed.Code != "revoked" || parsed.Retryable || parsed.At != ids.Format(at) {
		t.Fatalf("parsed = %+v", parsed)
	}
	if parsed.Error() == "" {
		t.Fatal("empty error string")
	}
	if err := parsed.CheckBindings("example.test", "issuer", "sender", digest); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ domain, from, to, digest string }{
		{"other", "issuer", "sender", digest},
		{"example.test", "other", "sender", digest},
		{"example.test", "issuer", "other", digest},
		{"example.test", "issuer", "sender", "sha256:" + strings.Repeat("cd", 32)},
	} {
		if err := parsed.CheckBindings(tc.domain, tc.from, tc.to, tc.digest); !errors.Is(err, ErrInvalid) {
			t.Fatalf("binding %+v: %v", tc, err)
		}
	}
	// Strict shape, exact members, validation, and canonical time.
	for _, bad := range []func(*DelegationError){
		func(x *DelegationError) { x.V = 2 },
		func(x *DelegationError) { x.Type = "delegation.other" },
		func(x *DelegationError) { x.Domain = "bad domain" },
		func(x *DelegationError) { x.From = "bad/node" },
		func(x *DelegationError) { x.To = "" },
		func(x *DelegationError) { x.RequestDigest = "bad" },
		func(x *DelegationError) { x.Code = "Bad-Code" },
		func(x *DelegationError) { x.At = "2026-12-20T10:00:00Z" },
	} {
		x := *e
		bad(&x)
		if _, err := x.Canonical(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid %+v: %v", x, err)
		}
	}
	for _, bad := range [][]byte{
		[]byte("{"),
		bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":1,"extra":1`), 1),
		bytes.Replace(raw, []byte(`"retryable":false`), []byte(`"retryable":null`), 1),
		bytes.Replace(raw, []byte(`"retryable":false,`), nil, 1),
		bytes.Replace(raw, []byte(`"type"`), []byte(`"Type"`), 1),
	} {
		if _, err := ParseDelegationError(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("bad shape %s: %v", bad, err)
		}
	}
	var nilErr *DelegationError
	if _, err := nilErr.Canonical(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil canonical: %v", err)
	}
}
