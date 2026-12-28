package delegationauditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

func exportFixture(t *testing.T, admin, receiver bool) (string, *roster.Roster, []byte) {
	t.Helper()
	dir := t.TempDir()
	keys, err := identity.Init(dir, "n1")
	if err != nil {
		t.Fatal(err)
	}
	pub := keys.Public()
	capPub, capPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	matePub, matePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{{
		ID: "n1", SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI,
	}}}, []roster.Signer{{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Parse(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	_ = capPub
	_ = matePub
	adminDir := filepath.Join(dir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(dir, "protected", "delegation-admin-audit.head")
	for _, p := range []string{adminDir, filepath.Dir(adminCP)} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	as, err := delegationadminaudit.Create(adminDir, adminCP, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if admin {
		ev, err := delegationadminaudit.NewStatusChangeEvent("n1", keys.KeyID(), "example.test", "", "", "status:n1",
			"set_heads", 1, "sha256:"+strings.Repeat("a", 64), ids.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := as.Append(*ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := as.Close(); err != nil {
		t.Fatal(err)
	}
	recDir := filepath.Join(dir, "state", "delegation-audit")
	recCP := filepath.Join(dir, "protected", "delegation-audit.head")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rs, err := delegationaudit.Create(recDir, recCP, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if receiver {
		ev := delegationaudit.Event{
			EventTime: ids.Now(), EventID: ids.UUIDv7(), ReceiverNode: "n1",
			Decision: "recovery", VerificationStage: "commit", Reason: "test_recovery",
		}
		if _, err := rs.Append(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := rs.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, r, rawRoster
}

func mutateExport(t *testing.T, raw []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	v, err := jcs.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	mutate(m)
	out, err := jcs.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExportVerifyRejectsOmittedOrNullAttestationFields(t *testing.T) {
	for _, stream := range []string{StreamAdmin, StreamReceiver} {
		t.Run(stream, func(t *testing.T) {
			dir, r, _ := exportFixture(t, false, false)
			raw, err := Build(dir, stream)
			if err != nil {
				t.Fatal(err)
			}
			if rep, err := Verify(raw, r); err != nil || !rep.OK || rep.Records != 0 || rep.Seq != 0 {
				t.Fatalf("empty stream export verify = %+v, %v", rep, err)
			}
			cases := map[string]func(map[string]any){
				"attestation_seq_omitted": func(m map[string]any) {
					delete(m["attestation"].(map[string]any), "seq")
				},
				"attestation_seq_null": func(m map[string]any) {
					m["attestation"].(map[string]any)["seq"] = nil
				},
				"attestation_time_omitted": func(m map[string]any) {
					delete(m["attestation"].(map[string]any), "time")
				},
				"attestation_time_null": func(m map[string]any) {
					m["attestation"].(map[string]any)["time"] = nil
				},
				"attestation_link_omitted": func(m map[string]any) {
					delete(m["attestation"].(map[string]any), "link")
				},
				"attestation_sig_omitted": func(m map[string]any) {
					delete(m["attestation"].(map[string]any), "sig")
				},
				"records_omitted": func(m map[string]any) {
					delete(m, "records")
				},
				"records_null": func(m map[string]any) {
					m["records"] = nil
				},
				"attestation_v_omitted": func(m map[string]any) {
					delete(m["attestation"].(map[string]any), "v")
				},
				"attestation_stream_omitted": func(m map[string]any) {
					delete(m["attestation"].(map[string]any), "stream")
				},
			}
			for name, mutate := range cases {
				t.Run(name, func(t *testing.T) {
					tampered := mutateExport(t, raw, mutate)
					if rep, err := Verify(tampered, r); err == nil || rep.OK {
						t.Fatalf("tampered export %s verified: %+v", name, rep)
					}
				})
			}
		})
	}
}

func TestExportVerifyRejectsPerRecordFieldOmission(t *testing.T) {
	dir, r, _ := exportFixture(t, true, true)
	raw, err := Build(dir, StreamAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := Verify(raw, r); err != nil || !rep.OK || rep.Records != 1 {
		t.Fatalf("valid export verify = %+v, %v", rep, err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"record_prev_omitted": func(m map[string]any) {
			delete(m["records"].([]any)[0].(map[string]any), "prev")
		},
		"record_event_omitted": func(m map[string]any) {
			delete(m["records"].([]any)[0].(map[string]any), "event")
		},
		"event_receiver_node_omitted": func(m map[string]any) {
			ev := m["records"].([]any)[0].(map[string]any)["event"].(map[string]any)
			delete(ev, "receiver_node")
		},
	} {
		t.Run(name, func(t *testing.T) {
			tampered := mutateExport(t, raw, mutate)
			if rep, err := Verify(tampered, r); err == nil || rep.OK {
				t.Fatalf("tampered export %s verified: %+v", name, rep)
			}
		})
	}
}

func TestExportVerifyRejectsEventReceiverNodeMismatch(t *testing.T) {
	for _, stream := range []string{StreamAdmin, StreamReceiver} {
		t.Run(stream, func(t *testing.T) {
			dir, r, _ := exportFixture(t, false, false)
			keys, err := identity.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if stream == StreamAdmin {
				store, err := delegationadminaudit.Open(
					filepath.Join(dir, "state", "delegation-admin-audit"),
					filepath.Join(dir, "protected", "delegation-admin-audit.head"), keys.Sign)
				if err != nil {
					t.Fatal(err)
				}
				ev, err := delegationadminaudit.NewStatusChangeEvent("n2", keys.KeyID(), "example.test", "", "", "status:n2",
					"set_heads", 1, "sha256:"+strings.Repeat("a", 64), ids.Now())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.Append(*ev); err != nil {
					t.Fatal(err)
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				store, err := delegationaudit.Open(
					filepath.Join(dir, "state", "delegation-audit"),
					filepath.Join(dir, "protected", "delegation-audit.head"), keys.Sign)
				if err != nil {
					t.Fatal(err)
				}
				ev := delegationaudit.Event{
					EventTime: ids.Now(), EventID: ids.UUIDv7(), ReceiverNode: "n2",
					Decision: "recovery", VerificationStage: "commit", Reason: "test_recovery",
				}
				if _, err := store.Append(ev); err != nil {
					t.Fatal(err)
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := Build(dir, stream)
			if err != nil {
				t.Fatal(err)
			}
			if rep, err := Verify(raw, r); err == nil || rep.OK {
				t.Fatalf("export with mismatched receiver_node verified: %+v", rep)
			}
		})
	}
}

func TestExportVerifyRejectsOversizedDocument(t *testing.T) {
	dir, r, _ := exportFixture(t, false, false)
	raw, err := Build(dir, StreamAdmin)
	if err != nil {
		t.Fatal(err)
	}
	_ = dir
	oversized := append(append([]byte{}, raw...), make([]byte, MaxExportBytes)...)
	if rep, err := Verify(oversized, r); err == nil || rep.OK {
		t.Fatalf("oversized export verified: %+v", rep)
	}
	_ = json.RawMessage{}
}

func sizeBoundaryDoc(t *testing.T, eventBytes int) Export {
	t.Helper()
	if eventBytes < 2 {
		t.Fatalf("event bytes %d too small", eventBytes)
	}
	event := json.RawMessage(`"` + strings.Repeat("a", eventBytes-2) + `"`)
	return Export{
		V: ExportVersion, Type: ExportType, Stream: StreamAdmin,
		Records: []Record{{
			Seq: 1, Prev: delegationadminaudit.GenesisLink, Event: event,
			Link: "sha256:" + strings.Repeat("0", 64),
		}},
		Attestation: Attestation{
			V: AttestationVersion, Type: AttestationType, Node: "n1", Stream: StreamAdmin,
			Seq: 1, Link: "sha256:" + strings.Repeat("0", 64),
			Time: ids.Format(timeFromUnix(0)), Sig: "sig",
		},
	}
}

func timeFromUnix(sec int64) time.Time {
	return time.Unix(sec, 0).UTC()
}

func TestExportBuildAndVerifyAgreeOnSizeBoundary(t *testing.T) {
	// Determine the fixed canonical framing overhead around the event bytes.
	const probeEventBytes = 32
	probe, err := jcs.Marshal(sizeBoundaryDoc(t, probeEventBytes))
	if err != nil {
		t.Fatal(err)
	}
	overhead := len(probe) - probeEventBytes
	exactEventBytes := MaxExportBytes - overhead
	doc := sizeBoundaryDoc(t, exactEventBytes)

	raw, err := encodeExportBounded(doc, MaxExportBytes)
	if err != nil {
		t.Fatalf("exact-limit export: %v", err)
	}
	if len(raw) != MaxExportBytes {
		t.Fatalf("exact-limit export size = %d, want %d", len(raw), MaxExportBytes)
	}
	if _, err := encodeExportBounded(doc, MaxExportBytes-1); !errors.Is(err, ErrExportTooLarge) || !errors.Is(err, ErrInvalidExport) {
		t.Fatalf("one-byte-over export error = %v, want ErrExportTooLarge/ErrInvalidExport", err)
	}
	if _, err := encodeExportBounded(sizeBoundaryDoc(t, exactEventBytes+1), MaxExportBytes); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("oversized export error = %v, want ErrExportTooLarge", err)
	}

	// The real Build path enforces the same boundary and returns an explicit
	// error instead of a produced artifact.
	dir, r, _ := exportFixture(t, true, false)
	built, err := Build(dir, StreamAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := Verify(built, r); err != nil || !rep.OK {
		t.Fatalf("fixture export verify = %+v, %v", rep, err)
	}
	if got, err := buildExport(dir, StreamAdmin, len(built)); err != nil || !bytes.Equal(got, built) {
		t.Fatalf("buildExport at exact limit = %d bytes, %v", len(got), err)
	}
	if _, err := buildExport(dir, StreamAdmin, len(built)-1); !errors.Is(err, ErrExportTooLarge) || !errors.Is(err, ErrInvalidExport) {
		t.Fatalf("buildExport over limit error = %v, want ErrExportTooLarge/ErrInvalidExport", err)
	}
}
