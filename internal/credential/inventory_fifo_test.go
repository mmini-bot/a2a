//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package credential

import (
	"crypto/ed25519"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestVerifyInventoryFIFOReplacement(t *testing.T) {
	st := openStore(t)
	path := st.path("legacy")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	root, entries := inventoryListing(t, st)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("FIFO unavailable: %v", err)
	}
	done := make(chan InventoryReport, 1)
	go func() {
		var got InventoryReport
		got.scanDirectory(root, entries, nil, make(ed25519.PublicKey, ed25519.PublicKeySize), time.Now())
		done <- got
	}()
	select {
	case got := <-done:
		if len(got.Documents) != 0 || len(got.Problems) != 1 || got.Problems[0].Kind != ProblemReadDocument {
			t.Fatalf("FIFO: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("inventory blocked on a FIFO")
	}
}
