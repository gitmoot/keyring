package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDublinPeerIsolation(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "orders.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		uid := uint32(os.Geteuid())
		if !allowed {
			uid++
		}
		gate := sessionListener{ln, uid}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if conn, err := gate.Accept(); err == nil {
				conn.Write([]byte("ok"))
				conn.Close()
			}
		}()
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		raw, err := io.ReadAll(conn)
		conn.Close()
		ln.Close()
		<-done
		if err != nil || allowed && string(raw) != "ok" || !allowed && len(raw) != 0 {
			t.Fatalf("allowed=%v: reply %q err %v", allowed, raw, err)
		}
	}
}

func TestDublinOwnerRequiresTerminal(t *testing.T) {
	var out bytes.Buffer
	args := []string{"session-owner", "--action", "revoke", "--config", "unused", "--store", "unused", "--service", "wallet"}
	if code := run(args, strings.NewReader("untrusted\n"), &out, &out); code == 0 || !strings.Contains(out.String(), "owner terminal required") || strings.Contains(out.String(), "untrusted") {
		t.Fatal("piped owner input was not rejected before opening store")
	}
}
