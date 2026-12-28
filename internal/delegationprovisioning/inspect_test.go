package delegationprovisioning

import (
	"os"
	"testing"
)

func TestInspectManifestReadOnlyStates(t *testing.T) {
	sw := Switches{}
	t.Run("normal", func(t *testing.T) {
		n := newTestNode(t, "a")
		if _, err := Init(n.initOpts(RoleSender)); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, n.dir)
		insp, err := InspectManifest(n.dir, n.nodeID, n.key, sw)
		if err != nil || !insp.Present || insp.Mode != ModeNormal || insp.NextPresent {
			t.Fatalf("inspect = %+v, %v", insp, err)
		}
		assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
	})
	t.Run("promotable_next", func(t *testing.T) {
		n := newTestNode(t, "a")
		if _, err := Init(n.initOpts(RoleSender)); err != nil {
			t.Fatal(err)
		}
		m, err := Open(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		orig, err := os.ReadFile(ManifestPath(n.dir))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(Entry{Kind: KindContainment, RuleID: "rule-one"}); err != nil {
			t.Fatal(err)
		}
		nextRaw, err := os.ReadFile(ManifestPath(n.dir))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ManifestPath(n.dir), orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ManifestNextPath(n.dir), nextRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, n.dir)
		insp, err := InspectManifest(n.dir, n.nodeID, n.key, sw)
		if err != nil || !insp.Present || !insp.NextPresent || insp.NextAction != "promote_existing" ||
			insp.Mode != ModeNormal || insp.EffectiveMode != ModeContained {
			t.Fatalf("inspect = %+v, %v", insp, err)
		}
		// InspectMode reports the effective mode read-only but must never
		// promote .next either.
		if mode, err := InspectMode(n.dir, n.nodeID, n.key, sw); err != nil || mode != ModeContained {
			t.Fatalf("InspectMode = %s, %v", mode, err)
		}
		assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
	})
	t.Run("stray_next", func(t *testing.T) {
		n := newTestNode(t, "a")
		if _, err := Init(n.initOpts(RoleSender)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ManifestNextPath(n.dir), []byte(`{"stray":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, n.dir)
		insp, err := InspectManifest(n.dir, n.nodeID, n.key, sw)
		if err != nil || insp.NextAction != "remove" || len(insp.Warnings) == 0 {
			t.Fatalf("inspect = %+v, %v", insp, err)
		}
		assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
	})
	t.Run("lone_next", func(t *testing.T) {
		n := newTestNode(t, "a")
		m, err := NewManifest(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(beginEntry(n, []string{"S"})); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(ManifestPath(n.dir))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(ManifestPath(n.dir)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ManifestNextPath(n.dir), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, n.dir)
		insp, err := InspectManifest(n.dir, n.nodeID, n.key, sw)
		if err != nil || insp.Present || !insp.NextPresent || insp.NextAction != "promote_lone" || insp.Mode != ModeProvisioning {
			t.Fatalf("inspect = %+v, %v", insp, err)
		}
		assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
	})
}
