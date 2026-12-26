package publicgateway

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestRegistrySchema(t *testing.T) {
	f := newAuthFixture(t)
	original, err := os.ReadFile(f.path())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{`"revision":1`, `"revision":1,"revision":2`},
		{`"revision":1`, `"revision":0`},
		{`"schema_version":1`, `"schema_version":2`},
		{`"keys"`, `"KEYS"`},
		{`"revoked":false,`, ""},
		{`"revoked":false`, `"revoked":null`},
		{`"revoked":false`, `"revoked":false,"other":true`},
		{`"key_id":"k1"`, `"key_id":"*"`},
		{f.doc.Callers[0].Keys[0].PublicKey, base64.StdEncoding.EncodeToString(make([]byte, 32))},
		{f.doc.Callers[0].Keys[0].PublicKey, "invalid"},
		{f.doc.Callers[0].Keys[0].NotBefore, f.doc.Callers[0].Keys[0].NotAfter},
		{`"burst":2`, `"burst":0`},
		{`"max_pending":2`, `"max_pending":99999`},
		{`"gateway_agent":"` + f.cfg.GatewayAgent + `"`, `"gateway_agent":"operator"`},
		{`"node":"` + f.cfg.GatewayID + `"`, `"node":"*"`},
	} {
		changed := strings.Replace(string(original), change[0], change[1], 1)
		if changed == string(original) {
			t.Fatalf("fixture missing %s", change[0])
		}
		if err := os.WriteFile(f.path(), []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.openRegistry(f.clock); err == nil {
			t.Errorf("accepted change to %s", change[0])
		}
	}
	c := &f.doc.Callers[0]
	other, _ := f.newKey("k1")
	c.Keys = append(c.Keys, other)
	f.writeRegistry()
	if _, err := readRegistry(f.dir, f.cfg); err == nil {
		t.Fatal("accepted duplicate key identifier")
	}
	c.Keys[1] = c.Keys[0]
	c.Keys[1].KeyID = "k2"
	f.writeRegistry()
	if _, err := readRegistry(f.dir, f.cfg); err == nil {
		t.Fatal("accepted public key alias")
	}
	c.Keys = c.Keys[:1]
	c.DefaultDestination.Agent = f.cfg.GatewayAgent
	f.writeRegistry()
	if _, err := readRegistry(f.dir, f.cfg); err == nil {
		t.Fatal("accepted unlisted default")
	}
}

func TestScheduledRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAuthFixture(t)
		r, err := f.openRegistry(time.Now)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go r.Run(ctx)
		synctest.Wait()
		if _, err := r.lookup("k1", time.Now()); err != nil {
			t.Fatal(err)
		}
		f.doc.Revision++
		f.doc.Callers[0].Enabled = false
		f.writeRegistry()
		time.Sleep(r.interval)
		synctest.Wait()
		if _, err := r.lookup("k1", time.Now()); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("revocation missed: %v", err)
		}
	})
}

func TestRegistryRotation(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	c := &f.doc.Callers[0]
	next, priv := f.newKey("k2")
	next.NotBefore = f.now.Add(time.Second).Format(timestampLayout)
	c.Keys = append(c.Keys, next)
	c.Keys[0].NotAfter = f.now.Add(2 * time.Second).Format(timestampLayout)
	reload := func() {
		f.doc.Revision++
		f.writeRegistry()
		if err := a.Registry.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	check := func(id string, want bool) {
		t.Helper()
		_, err := a.Registry.lookup(id, f.now)
		if (err == nil) != want {
			t.Fatalf("key %s, want valid %v, got %v", id, want, err)
		}
	}
	reload()
	check("k1", true)
	check("k2", false)
	f.now = f.now.Add(time.Second)
	check("k1", true)
	check("k2", true)
	f.now = f.now.Add(time.Second)
	check("k1", false)
	c.Keys = c.Keys[1:]
	f.signer = priv
	reload()
	check("k1", false)
	if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
		t.Fatal(err)
	}
	c.Keys[0].Revoked = true
	reload()
	if _, err := a.Authenticate(f.signed(2, f.now, "a")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked key: %v", err)
	}
	c.Keys[0].Revoked = false
	c.Keys[0].Enabled = false
	reload()
	check("k2", false)
	f.doc.Callers = []RegistryCaller{}
	reload()
	check("k2", false)
}

func TestRegistryUnavailableAndRecovery(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	r := a.Registry
	unavailable := func() {
		t.Helper()
		if !errors.Is(r.Ready(), ErrRegistryUnavailable) {
			t.Fatal("stale registry reported ready")
		}
		if _, err := a.Authenticate(f.signed(1, f.now, "a")); !errors.Is(err, ErrRegistryUnavailable) {
			t.Fatalf("stale registry: %v", err)
		}
	}
	f.now = f.now.Add(r.maxAge)
	unavailable()
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func() error{
		func() error { return os.Chmod(f.path(), 0o644) },
		func() error { return os.WriteFile(f.path(), []byte("{"), 0o600) },
		func() error { return os.Remove(f.path()) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if err := r.Reload(); err == nil {
			t.Fatal("accepted unreadable or invalid registry")
		}
		unavailable()
		f.writeRegistry()
		if err := r.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	f.doc.Callers[0].Enabled = false
	f.writeRegistry()
	if r.Reload() == nil {
		t.Fatal("accepted changed content at same revision")
	}
	unavailable()
	f.doc.Revision++
	f.writeRegistry()
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	f.doc.Revision--
	f.doc.Callers[0].Enabled = true
	f.writeRegistry()
	if r.Reload() == nil {
		t.Fatal("accepted rollback")
	}
	unavailable()
}

func TestRegistryConcurrentReload(t *testing.T) {
	f := newAuthFixture(t)
	r := f.auth().Registry
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				k, err := r.lookup("k1", f.now)
				if err == nil && k.caller.Revision%2 == 0 {
					t.Error("accepted disabled revision")
				}
			}
		})
	}
	for range 8 {
		f.doc.Revision++
		f.doc.Callers[0].Enabled = f.doc.Revision%2 != 0
		f.writeRegistry()
		if err := r.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}

func TestGatewayStartupRefusesInvalidRegistry(t *testing.T) {
	f := newAuthFixture(t)
	if err := os.WriteFile(f.path(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var diag *ValidationError
	if err := f.validate(); !errors.As(err, &diag) || !diag.HasField("auth.caller_registry_file") {
		t.Fatalf("expected registry diagnostic, got %v", err)
	}
	f.cfg.Enabled = false
	if err := f.validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.openAuth(f.cfg); err == nil {
		t.Fatal("constructed disabled authenticator")
	}
	if _, err := NewServerTLS(f.dir, f.cfg, f.clock); err == nil {
		t.Fatal("constructed disabled TLS")
	}
	if _, err := f.openStore(f.cfg); err == nil {
		t.Fatal("opened disabled ledger")
	}
	entries, err := os.ReadDir(filepath.Join(f.dir, f.cfg.Auth.ReplayStoreDir))
	if err != nil || len(entries) != 0 {
		t.Fatal("disabled gateway wrote replay state")
	}
}

func TestRegistryReloadAfterDataRootReplacement(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	// Leave a revocation in the pinned directory, then put a newer valid
	// registry authorizing the same key at the original pathname.
	f.doc.Revision++
	f.doc.Callers[0].Enabled = false
	f.writeRegistry()
	if err := os.Rename(f.dir, f.dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(f.path()), 0o700); err != nil {
		t.Fatal(err)
	}
	f.doc.Revision++
	f.doc.Callers[0].Enabled = true
	f.writeRegistry()
	if err := a.Registry.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Registry.lookup("k1", f.now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("reload missed revocation in pinned root: %v", err)
	}
}
