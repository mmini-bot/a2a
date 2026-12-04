// Command observer is the T5 third party. It imports no A2A code: standard
// library only. It listens on one loopback port for the whole traffic window
// and writes one JSON line per connection anyone makes to it, so an A2A node
// that used it as a relay or proxy would be caught at the far end as well as
// in the packet capture. It never dials anything.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "loopback address to listen on")
	logPath := flag.String("log", "", "file to append one JSON line per event to")
	flag.Parse()
	lf, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "observer:", err)
		os.Exit(2)
	}
	var mu sync.Mutex
	enc := json.NewEncoder(lf)
	write := func(m map[string]string) {
		mu.Lock()
		defer mu.Unlock()
		m["time"] = time.Now().UTC().Format(time.RFC3339Nano)
		enc.Encode(m)
		lf.Sync()
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "observer:", err)
		os.Exit(2)
	}
	write(map[string]string{"event": "ready", "addr": ln.Addr().String(), "pid": fmt.Sprint(os.Getpid())})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			write(map[string]string{"event": "accepted", "remote": c.RemoteAddr().String(), "local": c.LocalAddr().String()})
			c.Close()
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	ln.Close()
	<-done
	write(map[string]string{"event": "stopped"})
	lf.Close()
}
