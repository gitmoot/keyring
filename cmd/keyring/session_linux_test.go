package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDublinNoDebugHeaders(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	tr := sessionTransport()
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.ForceAttemptHTTP2 = true // custom TLS config otherwise disables automatic negotiation
	client := &http.Client{Transport: tr}
	defer client.CloseIdleConnections()
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Fatal("session headers exposed to HTTP/2 debug logging")
	}
}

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

func TestDublinOneBuyOwnerInput(t *testing.T) {
	base := []string{"session-owner", "--action", "authorize", "--config", "unused", "--store", "unused", "--service", "wallet",
		"--control", "unused", "--bindings", "unused", "--side", "BUY", "--token", "23", "--exchange", "position",
		"--tick", "0.001", "--limit", "0.495", "--max-size", "10"}
	for _, tc := range []struct {
		args  []string
		valid bool
	}{
		{[]string{"--one-buy-cents", "500", "--fixed-costs-cents", "2", "--max-fee-cents", "3"}, true},
		{[]string{"--one-buy-cents", "495", "--fixed-costs-cents", "0", "--max-fee-cents", "0"}, true},
		{[]string{"--one-buy-cents", "500"}, false},
		{[]string{"--one-buy-cents", ""}, false},
		{[]string{"--fixed-costs-cents", "2", "--max-fee-cents", "3"}, false},
		{[]string{"--one-buy-cents", "500", "--fixed-costs-cents", "2", "--max-fee-cents", "4"}, false},
	} {
		var out bytes.Buffer
		code := run(append(base, tc.args...), strings.NewReader("untrusted\n"), &out, &out)
		want := "one BUY requires"
		if tc.valid {
			want = "owner terminal required"
		}
		if code == 0 || !strings.Contains(out.String(), want) {
			t.Fatalf("%v: %s", tc.args, out.String())
		}
	}
}

func TestHostedOwnerAdmission(t *testing.T) {
	base := []string{"session-owner", "--action", "authorize", "--config", "unused", "--store", "unused", "--service", "wallet",
		"--control", "unused", "--bindings", "unused", "--side", "BUY", "--token", "23", "--exchange", "position",
		"--tick", "0.001", "--limit", "0.495", "--max-size", "10", "--polygon-quicknode"}
	budget := []string{"--one-buy-cents", "500", "--fixed-costs-cents", "2", "--max-fee-cents", "3"}
	pinned := append(budget, "--implementation", "0x0000000000000000000000000000000000000001", "--implementation-hash", "0x"+strings.Repeat("a", 64))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "one-buy authorization"},
		{budget, "runtime pins"},
		{append(pinned, "--polygon-socket", "/tmp/rpc"), "exactly one Polygon source"},
		{pinned, "owner terminal required"},
	} {
		var out bytes.Buffer
		if run(append(base, tc.args...), strings.NewReader(""), &out, &out) == 0 || !strings.Contains(out.String(), tc.want) {
			t.Errorf("want %q before store access, got %q", tc.want, out.String())
		}
	}
}

func TestHostedRecoveryGuidance(t *testing.T) {
	for _, action := range []string{"revoke", "inspect", "withdraw"} {
		args := []string{"session-owner", "--action", action, "--config", "unused", "--store", "unused", "--service", "wallet",
			"--wallet", "0x0000000000000000000000000000000000000001", "--signer", "0x0000000000000000000000000000000000000002"}
		var out bytes.Buffer
		if run(append(args, "--polygon-quicknode"), strings.NewReader(""), &out, &out) == 0 || !strings.Contains(out.String(), "remove --polygon-quicknode") {
			t.Fatalf("%s: missing recovery guidance: %s", action, out.String())
		}
		out.Reset()
		if run(args, strings.NewReader(""), &out, &out) == 0 || !strings.Contains(out.String(), "owner terminal required") {
			t.Fatalf("%s: failed to reach terminal check without a reader: %s", action, out.String())
		}
	}
}

func TestDublinOwnerRequiresTerminal(t *testing.T) {
	t.Run("no fallback when private verifier is unavailable", func(t *testing.T) {
		var out, diag bytes.Buffer
		if run([]string{"session-verify"}, strings.NewReader("0x0000000000000000000000000000000000000001\n"), &out, &diag) != 1 || out.String() != "unknown\n" || diag.Len() != 0 {
			t.Fatalf("unexpected verification response %q %q", out.String(), diag.String())
		}
	})
	var out bytes.Buffer
	for _, action := range []string{"revoke", "inspect", "withdraw"} {
		out.Reset()
		args := []string{"session-owner", "--action", action, "--config", "unused", "--store", "unused", "--service", "wallet"}
		if code := run(args, strings.NewReader("untrusted\n"), &out, &out); code == 0 || !strings.Contains(out.String(), "owner terminal required") || strings.Contains(out.String(), "untrusted") {
			t.Fatalf("%s: piped owner input was not rejected before opening store: %s", action, out.String())
		}
	}
}
