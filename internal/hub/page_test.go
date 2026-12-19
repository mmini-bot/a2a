package hub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestListPageStableAcrossChanges(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	put := func(id, to string, at time.Time) json.RawMessage {
		t.Helper()
		raw := sealed(t, id, "a", to, "YQ", now.Add(time.Hour))
		if err := m.Put(raw, at); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first := put("z", "b", now)
	put("other", "c", now)
	second := put("y", "b", now)
	put("x", "b", now)
	tail := put("w", "b", now)
	page, err := m.ListPage("b", now, 2, "")
	if err != nil || len(page.Envelopes) != 2 || !bytes.Equal(page.Envelopes[0], first) ||
		!bytes.Equal(page.Envelopes[1], second) || page.NextCursor == "" {
		t.Fatalf("first page: %+v, %v", page, err)
	}
	page.Envelopes[0][0] = '!'
	replay, err := m.ListPage("b", now, 2, "")
	if err != nil || replay.NextCursor != page.NextCursor || !bytes.Equal(replay.Envelopes[0], first) {
		t.Fatalf("unstable page or aliased envelope: %+v, %v", replay, err)
	}
	if _, err := m.ListPage("c", now, 1, page.NextCursor); !errors.Is(err, ErrCursorOwner) {
		t.Fatalf("foreign cursor: %v", err)
	}
	// Remove the boundary itself and a pending entry. A new deposit with
	// an earlier wall time must still follow the surviving pending entry.
	if err := m.Ack("b", []Ref{{"a", "y"}, {"a", "x"}}); err != nil {
		t.Fatal(err)
	}
	added := put("a", "b", now.Add(-time.Minute))
	m, err = Open(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	last, err := m.ListPage("b", now, 2, page.NextCursor)
	if err != nil || len(last.Envelopes) != 2 || !bytes.Equal(last.Envelopes[0], tail) ||
		!bytes.Equal(last.Envelopes[1], added) || last.NextCursor != "" {
		t.Fatalf("after reopen: %+v, %v", last, err)
	}
}

func TestListPageLegacyFilesAndExpiry(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	for _, id := range []string{"one", "two", "three"} {
		dl := now.Add(time.Hour)
		at := now
		if id == "one" {
			dl = now
			at = now.Add(-time.Minute)
		}
		raw := sealed(t, id, "a", "b", "YQ", dl)
		body, err := json.Marshal(record{From: "a", To: "b", MsgID: id, DepositedAt: at, Deadline: dl, EnvelopeB64: base64.StdEncoding.EncodeToString(raw)})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(m.file("a", "b", id), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := Open(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	live, err := m.List("b", now)
	if err != nil || len(live) != 2 {
		t.Fatalf("legacy listing: %d, %v", len(live), err)
	}
	p, err := m.ListPage("b", now, 1, "")
	if err != nil || len(p.Envelopes) != 0 || p.NextCursor == "" {
		t.Fatalf("expired page: %+v, %v", p, err)
	}
	if n, err := m.Sweep(now.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("sweep: %d, %v", n, err)
	}
	for i, want := range live {
		m, err = Open(m.dir)
		if err != nil {
			t.Fatal(err)
		}
		p, err = m.ListPage("b", now, 1, p.NextCursor)
		if err != nil || len(p.Envelopes) != 1 || !bytes.Equal(p.Envelopes[0], want) || (p.NextCursor == "") != (i == 1) {
			t.Fatalf("legacy page %d: %+v, %v", i, p, err)
		}
	}
}

func TestListPageBounds(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	for _, cursor := range []string{"!", "e30", strings.Repeat("A", 513)} {
		if _, err := m.ListPage("b", now, 1, cursor); !errors.Is(err, ErrCursor) {
			t.Errorf("bad cursor: %v", err)
		}
	}
	if _, err := m.ListPage("b", now, 0, ""); !errors.Is(err, ErrLimit) {
		t.Errorf("zero limit: %v", err)
	}
	// Exactly fill the byte budget, with a tail that cannot fit.
	for i := range MaxPageEntries + 3 {
		raw := sealed(t, fmt.Sprintf("m-%d", i), "a", "b", "YQ", now.Add(time.Hour))
		if i < 2 {
			raw = append(raw, bytes.Repeat([]byte(" "), MaxEnvelopeBytes-len(raw))...)
		}
		if err := m.Put(raw, now); err != nil {
			t.Fatal(err)
		}
	}
	all, err := m.List("b", now)
	if err != nil || len(all) != MaxPageEntries+3 {
		t.Fatalf("legacy: %d, %v", len(all), err)
	}
	p, err := m.ListPage("b", now, 999, "")
	if err != nil || len(p.Envelopes) != 2 || len(p.Envelopes[0])+len(p.Envelopes[1]) != MaxPageBytes || p.NextCursor == "" {
		t.Fatalf("byte bound: %d, %v", len(p.Envelopes), err)
	}
	p, err = m.ListPage("b", now, 999, p.NextCursor)
	if err != nil || len(p.Envelopes) != MaxPageEntries || !bytes.Equal(p.Envelopes[0], all[2]) || p.NextCursor == "" {
		t.Fatalf("after byte bound: %d, %v", len(p.Envelopes), err)
	}
	p, err = m.ListPage("b", now, 999, p.NextCursor)
	if err != nil || len(p.Envelopes) != 1 || !bytes.Equal(p.Envelopes[0], all[len(all)-1]) || p.NextCursor != "" {
		t.Fatalf("after entry bound: %d, %v", len(p.Envelopes), err)
	}
}
