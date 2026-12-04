package acceptance

// Batch twenty-nine, item 3, through the real binary: a ceremony run from a
// shell that has a test fault armed must not hand that fault to the daemons it
// starts. The fault's whole effect is a real outbound connection; if a child
// inherits it, the ceremony can pass while traffic leaves the machine - the one
// thing the ceremony exists to disprove.

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCeremonyChildrenCannotDialOut(t *testing.T) {
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	// A non-loopback address of this host, so the observer is really off
	// loopback: a connection to it is exactly what the ceremony must never
	// produce.
	lan := nonLoopbackAddr(t)
	obs, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer obs.Close()
	accepted := make(chan string, 8)
	go func() {
		for {
			c, err := obs.Accept()
			if err != nil {
				return
			}
			accepted <- c.RemoteAddr().String()
			c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(obs.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	observer := net.JoinHostPort(lan, port)

	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	nodeWithARoster(t, dir, data)
	work := filepath.Join(dir, "work")

	cmd := exec.Command(binPath, "selftest", "--ceremony", "--data-dir", data, "--work", work, "--keep")
	cmd.Env = append(os.Environ(), "A2A_FAULT_THIRD_PARTY=1", "A2A_FAULT_THIRD_PARTY_ADDR="+observer)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("a2a selftest --ceremony with a fault armed in the shell: %v\n%s", runErr, out)
	}

	// The deterministic assertion: no daemon the ceremony started armed the
	// fault. The daemon logs "test fault armed" at start-up when it sees the
	// variable, and its own log is kept with --keep.
	armed := 0
	err = filepath.Walk(work, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".log") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		if strings.Contains(string(b), "test fault armed") && strings.Contains(string(b), "third_party_connection") {
			armed++
			t.Errorf("%s: a ceremony daemon armed the parent's outbound fault", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// And nothing connected to the observer. (A daemon killed before its
	// jittered first contact would not dial anyway; the assertion above is the
	// one that does not depend on timing.)
	select {
	case from := <-accepted:
		t.Fatalf("a ceremony child connected to the non-loopback observer at %s from %s", observer, from)
	default:
	}
	if armed != 0 {
		t.Fatalf("%d ceremony daemon(s) armed the parent's outbound fault", armed)
	}
}

// nonLoopbackAddr is a non-loopback IPv4 address of this host.
func nonLoopbackAddr(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() || ipnet.IP.To4() == nil {
			continue
		}
		return ipnet.IP.String()
	}
	t.Skip("this host has no non-loopback IPv4 address, so a non-loopback connection cannot be observed")
	return ""
}
