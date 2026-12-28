package cli

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

func assertNoBytesChanged(t *testing.T, dir string, inspect func()) {
	t.Helper()
	before := cliSnapshot(t, dir)
	inspect()
	after := cliSnapshot(t, dir)
	if len(before) != len(after) {
		t.Fatalf("inspection changed file count: %d -> %d", len(before), len(after))
	}
	for name, want := range before {
		if after[name] != want {
			t.Fatalf("inspection mutated %s", name)
		}
	}
}

func TestInspectAPIsNeverChangeBytes(t *testing.T) {
	t.Run("receiver stores manifest pending", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		// Add a promotable .next manifest and a pending lifecycle record.
		m, err := delegationprovisioning.Open(f.dir, "n1", keys.Sign)
		if err != nil {
			t.Fatal(err)
		}
		origCur, _ := os.ReadFile(delegationprovisioning.ManifestPath(f.dir))
		origEntries := m.Entries()
		last := origEntries[len(origEntries)-1]
		lastDigest, _ := last.Digest()
		prepared, err := delegationprovisioning.PrepareLifecycleEntry(m, delegationprovisioning.Entry{
			Kind: delegationprovisioning.KindRetired,
		})
		if err != nil {
			t.Fatal(err)
		}
		ev, _ := delegationprovisioning.DeterministicLifecycleEvent(prepared, last.Kind)
		rawEv, _ := ev.Canonical()
		entryDigest, _ := prepared.Digest()
		loc := delegationwriteahead.Locator{
			Type: delegationwriteahead.LocatorLifecycle, Kind: string(prepared.Kind),
			Sequence: int64(len(origEntries) + 1), Prev: lastDigest, EntryDigest: entryDigest,
		}
		rec, recRaw, err := delegationwriteahead.NewRecord(rawEv, loc, keys.Sign)
		if err != nil {
			t.Fatal(err)
		}
		if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: "rule-one"}); err != nil {
			t.Fatal(err)
		}
		nextRaw, _ := os.ReadFile(delegationprovisioning.ManifestPath(f.dir))
		_ = os.WriteFile(delegationprovisioning.ManifestPath(f.dir), origCur, 0o600)
		_ = os.WriteFile(delegationprovisioning.ManifestNextPath(f.dir), nextRaw, 0o600)
		assertNoBytesChanged(t, f.dir, func() {
			sw := delegationprovisioning.SwitchesFromConfig(f.cfg)
			if _, err := delegationprovisioning.InspectManifest(f.dir, "n1", keys.Sign, sw); err != nil {
				t.Fatal(err)
			}
			if _, err := delegationprovisioning.InspectMode(f.dir, "n1", keys.Sign, sw); err != nil {
				// InspectMode refuses pending .next by design; either way no bytes change.
				_ = err
			}
			adminDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
			adminCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
			if _, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			polDir := filepath.Join(f.dir, "state", "delegation-policy")
			polCP := filepath.Join(f.dir, "protected", "delegation-policy.head")
			if _, err := delegationpolicy.InspectRecovery(polDir, polCP, keys.Sign, f.policyPub); err != nil {
				t.Fatal(err)
			}
			protDir := filepath.Join(f.dir, "state", "protection")
			protCP := filepath.Join(f.dir, "protected", "protection.head")
			if _, err := delegationprotection.InspectRecovery(protDir, protCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			if _, _, err := delegationprotection.InspectHead(protDir, protCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			auditDir := filepath.Join(f.dir, "state", "delegation-audit")
			auditCP := filepath.Join(f.dir, "protected", "delegation-audit.head")
			if _, err := delegationaudit.InspectRecovery(auditDir, auditCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			admDir := filepath.Join(f.dir, "state", "delegation-admission")
			admCP := filepath.Join(f.dir, "protected", "delegation-admission.head")
			if _, err := delegationadmission.InspectRecovery(admDir, admCP, keys.Sign, nil); err != nil {
				t.Fatal(err)
			}
			avDir := filepath.Join(f.dir, "state", "delegation-availability")
			avCP := filepath.Join(f.dir, "protected", "delegation-availability.head")
			if _, err := delegationavailability.InspectRecovery(avDir, avCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			clkDir := filepath.Join(f.dir, "state", "delegation-clock")
			clkCP := filepath.Join(f.dir, "protected", "delegation-clock.head")
			if _, err := delegationclock.InspectRecovery(clkDir, clkCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			if _, err := delegationwriteahead.Inspect(f.dir, keys.Sign); err != nil {
				t.Fatal(err)
			}
			_ = delegationcaller.InspectActivations
		})
	})
	t.Run("issuer status issuance and sender intents", func(t *testing.T) {
		f := newProtectedInitFixture(t)
		kid := identity.Fingerprint(f.policyPub)
		code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer,sender",
			"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("init issuer,sender: code %d out %q err %q", code, out, errs)
		}
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		assertNoBytesChanged(t, f.dir, func() {
			protDir := filepath.Join(f.dir, "state", "protection")
			protCP := filepath.Join(f.dir, "protected", "protection.head")
			if _, _, err := delegationprotection.InspectGenesis(protDir, protCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			stDir := filepath.Join(f.dir, "state", "delegation-status")
			stCP := filepath.Join(f.dir, "protected", "delegation-status.head")
			if _, _, _, err := delegationstatus.InspectGenesis(stDir, stCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			if _, err := delegationstatus.InspectRecovery(stDir, stCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			issDir := filepath.Join(f.dir, "state", "delegation-issuance")
			issCP := filepath.Join(f.dir, "protected", "delegation-issuance.head")
			if _, err := delegationissuance.InspectGenesis(issDir, issCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			if _, err := delegationissuance.InspectRecovery(issDir, issCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			inDir := filepath.Join(f.dir, "state", "delegation-intents")
			inCP := filepath.Join(f.dir, "protected", "delegation-intents.head")
			if _, err := delegationintents.InspectGenesis(inDir, inCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
			if _, err := delegationintents.InspectRecovery(inDir, inCP, keys.Sign); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("caller requests and activations", func(t *testing.T) {
		f := newCallerFixture(t)
		fl := f.prepareFlow(t, "agent-a", "rule-send")
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		kr, err := cfg.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := roster.OpenStoreReadOnly(f.dir, kr)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := rs.Current()
		policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
		if err != nil {
			t.Fatal(err)
		}
		opts := delegationcaller.VerifyRequestOptions{NodeID: "n1", NodeKey: keys.Sign, Roster: r, Policy: policy, Now: time.Now().UTC()}
		assertNoBytesChanged(t, f.dir, func() {
			staged, published, err := delegationcaller.InspectRequests(f.dir, opts)
			if err != nil {
				t.Fatal(err)
			}
			_ = staged
			if len(published) != 1 {
				t.Fatalf("published requests = %d, want 1", len(published))
			}
			if _, err := delegationcaller.InspectActivations(f.dir, keys.Sign, f.policyPub); err != nil {
				t.Fatal(err)
			}
		})
		code, out, errs := runCLI(t, "protected", "caller", "activate", "--approval", fl.approvalPath,
			"--reason", "register", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("activate: code %d out %q err %q", code, out, errs)
		}
		assertNoBytesChanged(t, f.dir, func() {
			acts, err := delegationcaller.InspectActivations(f.dir, keys.Sign, f.policyPub)
			if err != nil || len(acts) != 1 {
				t.Fatalf("activations = %d, %v", len(acts), err)
			}
			if _, _, err := delegationcaller.InspectRequests(f.dir, opts); err != nil {
				t.Fatal(err)
			}
		})
	})
	_ = ed25519.PrivateKey(nil)
}
