//go:build !windows

package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A row written before the hub fields existed omits them; a row written by
// builds that serialized zero hub times includes them explicitly. Both must
// pass ConfirmOutboxDurable, and tampered content must still be refused.
func TestConfirmOutboxDurableAcceptsLegacyAndInterimHubForms(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutOut(testRow("legacy-hub")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state", "outbox", "legacy-hub.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hub_deposited") || strings.Contains(string(raw), "hub_next") {
		t.Fatalf("canonical row still writes zero hub times: %s", raw)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.ConfirmOutboxDurable(); err != nil {
		t.Fatalf("legacy row refused: %v", err)
	}
	interim := strings.Replace(string(raw), "\n  \"history\": [",
		"\n  \"hub_deposited\": \"0001-01-01T00:00:00Z\",\n  \"hub_next\": \"0001-01-01T00:00:00Z\",\n  \"history\": [", 1)
	if interim == string(raw) {
		t.Fatal("test row has no history field to anchor the interim encoding")
	}
	if err := os.WriteFile(path, []byte(interim), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh2.ConfirmOutboxDurable(); err != nil {
		t.Fatalf("interim row refused: %v", err)
	}
	// The running store still holds the interim row; rewriting the file with
	// different content must be detected against memory.
	tampered := strings.Replace(interim, `"peer": "b"`, `"peer": "c"`, 1)
	if tampered == interim {
		t.Fatal("test row has no peer field to tamper with")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fresh2.ConfirmOutboxDurable(); err == nil {
		t.Fatal("tampered row accepted")
	}
}

func TestConfirmOutboxDurableRejectsIncompleteRow(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutOut(testRow("incomplete")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state", "outbox", "incomplete.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	missing := strings.Replace(string(raw), "  \"attempts\": 0,\n", "", 1)
	if missing == string(raw) {
		t.Fatal("test row has no attempts field to remove")
	}
	if err := os.WriteFile(path, []byte(missing), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.ConfirmOutboxDurable(); err == nil {
		t.Fatal("row missing a required serialized field was accepted")
	}
}

func TestOutboxWireKeepsHistoricalNextAttemptAndRoundTripsHub(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	row := testRow("hub-values")
	row.HubDeposited = time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	row.HubNext = time.Date(2026, 12, 29, 6, 5, 0, 0, time.UTC)
	if err := st.PutOut(row); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state", "outbox", "hub-values.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\"next_attempt\": \"0001-01-01T00:00:00Z\"") {
		t.Fatalf("zero next_attempt is no longer serialized historically: %s", raw)
	}
	if !strings.Contains(string(raw), "\"hub_deposited\": \"2026-12-29T06:00:00Z\"") {
		t.Fatalf("nonzero hub_deposited missing: %s", raw)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.ConfirmOutboxDurable(); err != nil {
		t.Fatalf("round-tripped hub values refused: %v", err)
	}
}

func TestOutboxWireTreatsZeroInstantInZoneAsZeroAndRoundTripsHubNext(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	row := testRow("zone-zero")
	row.HubDeposited = time.Time{}.In(time.FixedZone("UTC", 0))
	row.HubNext = time.Time{}
	if err := st.PutOut(row); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state", "outbox", "zone-zero.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hub_deposited") || strings.Contains(string(raw), "hub_next") {
		t.Fatalf("zero instant in a zone was serialized: %s", raw)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.ConfirmOutboxDurable(); err != nil {
		t.Fatalf("zone-zero round trip refused: %v", err)
	}
	row2 := testRow("hub-pair")
	row2.HubDeposited = time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	row2.HubNext = time.Date(2026, 12, 29, 6, 7, 0, 0, time.UTC)
	if err := st.PutOut(row2); err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(filepath.Join(dir, "state", "outbox", "hub-pair.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw2), "\"hub_next\": \"2026-12-29T06:07:00Z\"") {
		t.Fatalf("nonzero hub_next missing: %s", raw2)
	}
	fresh2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := fresh2.GetOut("hub-pair")
	if !ok || !got.HubNext.Equal(row2.HubNext) || !got.HubDeposited.Equal(row2.HubDeposited) {
		t.Fatalf("hub values did not round-trip: %+v", got)
	}
	if err := fresh2.ConfirmOutboxDurable(); err != nil {
		t.Fatalf("hub pair round trip refused: %v", err)
	}
}
