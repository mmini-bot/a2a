package credential

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func recoveryKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func recoveryPaths(t *testing.T) (dir, cp string, priv ed25519.PrivateKey) {
	t.Helper()
	root := t.TempDir()
	return filepath.Join(root, "credentials"), filepath.Join(root, "protected", "credentials.head"), recoveryKey(t)
}

func TestRecoveryLifecycleAndLegacyBehavior(t *testing.T) {
	dir, cp, priv := recoveryPaths(t)
	st, err := InitRecovery(dir, cp, priv)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("store dir mode: %v %v", fi, err)
	}
	if fi, err := os.Stat(cp); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint mode: %v %v", fi, err)
	}
	legacy, raw1 := storeV1(t, "legacy")
	v2, raw2 := signedFixtureV2(t)
	for _, raw := range [][]byte{raw1, raw2} {
		if err := st.Put(raw); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(1700000000, 0).Add(time.Minute)
	signPriv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := signPriv.Public().(ed25519.PublicKey)
	if d := st.Check(legacy.ID, legacy.Issuer, legacy.SubjectNode, legacy.SubjectAgent, legacy.Scope, pub, now); !d.Allow || d.Code != CodeAllow {
		t.Fatalf("allowed check: %+v", d)
	}
	if err := st.Revoke(v2.ID, now); err != nil {
		t.Fatal(err)
	}
	if d := st.Check(v2.ID, v2.Issuer, v2.SubjectNode, v2.SubjectAgent, v2.Scope, pub, now); d.Allow || d.Code != CodeRevoked {
		t.Fatalf("revoked check: %+v", d)
	}
	if revoked, err := st.RevocationState(v2.ID); err != nil || !revoked {
		t.Fatalf("revocation state: %v %v", revoked, err)
	}
	if all, err := st.ListAll(); err != nil || len(all) != 2 || !all[0].Revoked && !all[1].Revoked {
		t.Fatalf("ListAll = %+v, %v", all, err)
	}
	// Same identity and contents reopen cleanly.
	reopened, err := OpenRecovery(dir, cp, priv)
	if err != nil {
		t.Fatal(err)
	}
	if d := reopened.Check(v2.ID, v2.Issuer, v2.SubjectNode, v2.SubjectAgent, v2.Scope, pub, now); d.Allow || d.Code != CodeRevoked {
		t.Fatalf("reopened revoked check: %+v", d)
	}
}

func TestRecoveryAdoptsExistingLegacyDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "credentials")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(root, "protected", "credentials.head")
	priv := recoveryKey(t)
	legacy, raw := storeV1(t, "legacy")
	revoked, revokedRaw := storeV1(t, "revoked")
	if err := os.WriteFile(filepath.Join(dir, "legacy.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "revoked.json"), revokedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	marker := []byte(`{"id":"revoked","revoked_at":"2023-11-14T22:13:20.000Z"}`)
	if err := os.WriteFile(filepath.Join(dir, "revoked.json.revoked"), marker, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := InitRecovery(dir, cp, priv)
	if err != nil {
		t.Fatal(err)
	}
	signPriv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := signPriv.Public().(ed25519.PublicKey)
	now := time.Unix(1700000000, 0).Add(time.Second)
	if d := st.Check(legacy.ID, legacy.Issuer, legacy.SubjectNode, legacy.SubjectAgent, legacy.Scope, pub, now); !d.Allow {
		t.Fatalf("legacy allow: %+v", d)
	}
	if d := st.Check(revoked.ID, revoked.Issuer, revoked.SubjectNode, revoked.SubjectAgent, revoked.Scope, pub, now); d.Allow || d.Code != CodeRevoked {
		t.Fatalf("legacy revoked: %+v", d)
	}
	// Init refuses to overwrite state that already exists.
	if _, err := InitRecovery(dir, cp, priv); !errors.Is(err, os.ErrExist) {
		t.Fatalf("re-init with checkpoint: %v", err)
	}
}

func TestRecoveryMissingAndIdentityFailures(t *testing.T) {
	dir, cp, priv := recoveryPaths(t)
	if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrMissing) {
		t.Fatalf("open missing store: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("OpenRecovery created %s", dir)
	}
	if _, err := InitRecovery(dir, cp, priv); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRecovery(dir, cp, recoveryKey(t)); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("wrong key: %v", err)
	}
	// Removing the identity marker, checkpoint, or store is not silently healed.
	identity := filepath.Join(dir, ".storage-identity")
	for _, tc := range []struct {
		name string
		path string
		want error
	}{
		{"identity", identity, ErrMissing},
		{"checkpoint", cp, ErrMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(tc.path); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, tc.want) {
				t.Fatalf("missing %s: %v", tc.name, err)
			}
			if err := os.WriteFile(tc.path, saved, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	}
	// A changed identity marker is refused as an identity mismatch, not a rollback.
	saved, err := os.ReadFile(identity)
	if err != nil {
		t.Fatal(err)
	}
	otherID := []byte(`{"v":1,"kind":"credential","store_id":"0192f1a0-0001-7000-8000-000000000001"}`)
	if err := os.WriteFile(identity, otherID, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrStorageIdentity) {
		t.Fatalf("identity mismatch: %v", err)
	}
	if err := os.WriteFile(identity, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	// An existing identity without a checkpoint refuses re-initialization.
	if err := os.Remove(cp); err != nil {
		t.Fatal(err)
	}
	if _, err := InitRecovery(dir, cp, priv); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("init over orphan identity: %v", err)
	}
}

func TestRecoveryDetectsRollbackAndTamper(t *testing.T) {
	setup := func(t *testing.T) (string, string, ed25519.PrivateKey, Credential, []byte) {
		t.Helper()
		dir, cp, priv := recoveryPaths(t)
		st, err := InitRecovery(dir, cp, priv)
		if err != nil {
			t.Fatal(err)
		}
		c, raw := storeV1(t, "one")
		if err := st.Put(raw); err != nil {
			t.Fatal(err)
		}
		if err := st.Revoke(c.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
		return dir, cp, priv, c, raw
	}
	t.Run("removed revocation marker", func(t *testing.T) {
		dir, cp, priv, c, _ := setup(t)
		st, err := OpenRecovery(dir, cp, priv)
		if err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, c.ID+".json.revoked")
		saved, err := os.ReadFile(marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(marker); err != nil {
			t.Fatal(err)
		}
		if _, err := st.RevocationState(c.ID); !errors.Is(err, ErrStorageRollback) {
			t.Fatalf("live marker removal: %v", err)
		}
		if d := st.Check(c.ID, c.Issuer, c.SubjectNode, c.SubjectAgent, c.Scope, nil, time.Now()); d.Allow || d.Code != CodeUnavailable {
			t.Fatalf("check after marker removal: %+v", d)
		}
		if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrStorageRollback) {
			t.Fatalf("reopen after marker removal: %v", err)
		}
		if err := os.WriteFile(marker, saved, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("removed credential", func(t *testing.T) {
		dir, cp, priv, c, raw := setup(t)
		if err := os.Remove(filepath.Join(dir, c.ID+".json")); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrStorageRollback) {
			t.Fatalf("reopen after document removal: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, c.ID+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("modified credential", func(t *testing.T) {
		dir, cp, priv, c, raw := setup(t)
		if err := os.WriteFile(filepath.Join(dir, c.ID+".json"), append([]byte(" "), raw...), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("reopen after document tamper: %v", err)
		}
	})
	t.Run("modified revocation marker", func(t *testing.T) {
		dir, cp, priv, c, _ := setup(t)
		marker := filepath.Join(dir, c.ID+".json.revoked")
		raw, err := os.ReadFile(marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(marker, append(raw, ' '), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("reopen after marker tamper: %v", err)
		}
	})
	t.Run("unexpected file", func(t *testing.T) {
		dir, cp, priv, _, _ := setup(t)
		if err := os.WriteFile(filepath.Join(dir, "stray"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("reopen with stray file: %v", err)
		}
	})
	t.Run("tampered checkpoint", func(t *testing.T) {
		dir, cp, priv, _, _ := setup(t)
		raw, err := os.ReadFile(cp)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cp, bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":2`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRecovery(dir, cp, priv); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("tampered checkpoint: %v", err)
		}
	})
	t.Run("checkpoint path inside store", func(t *testing.T) {
		dir, cp, priv := recoveryPaths(t)
		if _, err := InitRecovery(dir, filepath.Join(dir, "head"), priv); !errors.Is(err, ErrInvalid) {
			t.Fatalf("nested checkpoint path: %v", err)
		}
		_ = cp
	})
}
