package relay

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelaySentKeyringDownNo(t *testing.T) {
	addr := reserveClosedAddr(t)
	rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  80 * time.Millisecond,
		initial: 15 * time.Millisecond,
		maxWait: 30 * time.Millisecond,
	})
	front := httptest.NewServer(rl)
	defer front.Close()

	// POST with body: fails immediately with 502, X-Keyring-Relay-Sent: no.
	resp, err := front.Client().Post(front.URL+"/phobos/svc/charge", "application/json", strings.NewReader(`{"amount":42}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("POST status = %d, want 502; body=%q", resp.StatusCode, body)
	}
	if got := resp.Header.Get(SentHeader); got != SentNo {
		t.Fatalf("POST %s = %q, want %q", SentHeader, got, SentNo)
	}
	for _, want := range []string{"keyring unreachable", "the call was not sent", "never fall back to local keys"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("POST body %q missing %q", body, want)
		}
	}

	// GET after the dial-retry wait: 502, X-Keyring-Relay-Sent: no.
	start := time.Now()
	resp, err = front.Client().Get(front.URL + "/phobos/svc/items")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("GET status = %d, want 502; body=%q", resp.StatusCode, body)
	}
	if elapsed < 60*time.Millisecond {
		t.Fatalf("GET elapsed %v < 60ms; did not wait for retry window", elapsed)
	}
	if got := resp.Header.Get(SentHeader); got != SentNo {
		t.Fatalf("GET %s = %q, want %q", SentHeader, got, SentNo)
	}
	for _, want := range []string{"keyring unreachable", "the call was not sent", "never fall back to local keys"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("GET body %q missing %q", body, want)
		}
	}

	// Health answer unchanged: 502 without X-Keyring-Relay-Sent.
	resp, err = front.Client().Get(front.URL + HealthPath)
	if err != nil {
		t.Fatalf("health GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("health status = %d, want 502", resp.StatusCode)
	}
	if got := resp.Header.Get(SentHeader); got != "" {
		t.Fatalf("health %s = %q, want empty", SentHeader, got)
	}
	if !strings.Contains(string(body), "keyring unreachable") {
		t.Fatalf("health body = %q, want keyring unreachable", body)
	}
}

func TestRelaySentServerReadsPostAndClosesMaybe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var sawBody atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		b, _ := io.ReadAll(req.Body)
		if strings.Contains(string(b), `"charge"`) {
			sawBody.Store(true)
		}
		// Close without writing any response.
	}()

	rl := newRelay(mustUpstream(t, "http://"+ln.Addr().String()), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  80 * time.Millisecond,
		initial: 15 * time.Millisecond,
		maxWait: 30 * time.Millisecond,
	})
	front := httptest.NewServer(rl)
	defer front.Close()

	resp, err := front.Client().Post(front.URL+"/phobos/svc/charge", "application/json", strings.NewReader(`{"action":"charge"}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	<-done

	if !sawBody.Load() {
		t.Fatal("upstream server did not read POST body")
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body=%q", resp.StatusCode, body)
	}
	if got := resp.Header.Get(SentHeader); got != SentMaybe {
		t.Fatalf("%s = %q, want %q", SentHeader, got, SentMaybe)
	}
	if !strings.Contains(string(body), "the call may have been sent") {
		t.Fatalf("body = %q, want 'the call may have been sent'", body)
	}
}

func TestRelaySentReusedIdleConnRetryEndsInDialErrorMaybe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	var secondSeen atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted.Add(1)
		defer conn.Close()

		br := bufio.NewReader(conn)
		// First request succeeds and leaves the TCP connection open (idle).
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		req1, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req1.Body)
		req1.Body.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

		// Second request arrives on the same reused connection. Read it, then
		// close the listener AND the connection so Go's Transport retries the
		// idempotent GET on a fresh dial and fails with ECONNREFUSED.
		req2, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req2.Body)
		req2.Body.Close()
		if req2.URL.Path == "/svc/second" {
			secondSeen.Store(true)
		}
		_ = ln.Close()
		_ = conn.Close()
	}()

	rl := newRelay(mustUpstream(t, "http://"+ln.Addr().String()), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  60 * time.Millisecond,
		initial: 15 * time.Millisecond,
		maxWait: 30 * time.Millisecond,
	})
	front := httptest.NewServer(rl)
	defer front.Close()

	// Warm up an idle connection in the relay's upstream transport.
	resp1, err := front.Client().Get(front.URL + "/phobos/svc/first")
	if err != nil {
		t.Fatalf("first GET: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || string(body1) != "ok" {
		t.Fatalf("first GET = %d %q, want 200 ok", resp1.StatusCode, body1)
	}

	// Second GET reuses the idle connection; server reads it, closes listener + conn.
	resp2, err := front.Client().Get(front.URL + "/phobos/svc/second")
	if err != nil {
		t.Fatalf("second GET: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	<-done

	if accepted.Load() != 1 {
		t.Fatalf("accepted %d connections, want 1", accepted.Load())
	}
	if !secondSeen.Load() {
		t.Fatal("server did not receive second GET on the reused connection")
	}
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("second GET status = %d, want 502; body=%q", resp2.StatusCode, body2)
	}
	if got := resp2.Header.Get(SentHeader); got != SentMaybe {
		t.Fatalf("second GET %s = %q, want %q (body=%q)", SentHeader, got, SentMaybe, body2)
	}
	if !strings.Contains(string(body2), "the call may have been sent") {
		t.Fatalf("second GET body = %q, want 'the call may have been sent'", body2)
	}
}

func TestRelaySentIdleConnClosedBeforePost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	closeNow := make(chan struct{})
	closed := make(chan struct{})
	var sawSecondBytes atomic.Bool
	go func() {
		defer close(closed)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			conn.Close()
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		req.Body.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

		<-closeNow
		// Close listener and idle connection before the next POST is sent.
		_ = ln.Close()
		_ = conn.Close()
	}()

	rl := newRelay(mustUpstream(t, "http://"+ln.Addr().String()), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  60 * time.Millisecond,
		initial: 15 * time.Millisecond,
		maxWait: 30 * time.Millisecond,
	})
	front := httptest.NewServer(rl)
	defer front.Close()

	resp1, err := front.Client().Get(front.URL + "/phobos/svc/warm")
	if err != nil {
		t.Fatalf("warm GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("warm GET status = %d, want 200", resp1.StatusCode)
	}

	close(closeNow)
	<-closed

	// Because the server already closed the idle conn and listener before this
	// POST starts, no bytes can reach the server's application layer. Depending
	// on whether the transport's readLoop has already processed FIN:
	// - if evicted before POST, dial fails with ECONNREFUSED -> "no" (nothing written);
	// - if POST races FIN and begins writing to the closing socket -> "maybe".
	// Either is sound; "no" is never allowed if the server saw bytes.
	resp2, err := front.Client().Post(front.URL+"/phobos/svc/charge", "application/json", strings.NewReader(`{"amount":1}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()

	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("POST status = %d, want 502; body=%q", resp2.StatusCode, body2)
	}
	got := resp2.Header.Get(SentHeader)
	if got != SentNo && got != SentMaybe {
		t.Fatalf("POST %s = %q, want %q or %q (body=%q)", SentHeader, got, SentNo, SentMaybe, body2)
	}
	if sawSecondBytes.Load() && got == SentNo {
		t.Fatalf("server saw POST bytes but relay answered %s: %s", SentHeader, SentNo)
	}
}

func TestRelaySentUpstream502PassthroughAndHeaderStripping(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/svc/provider502":
			w.Header().Set(SentHeader, SentNo) // spoofed from keyring/provider side
			w.Header().Set("X-Upstream-Tag", "from-provider")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "provider bad gateway")
		case "/svc/ok":
			w.Header().Set(SentHeader, SentMaybe) // spoofed from keyring/provider side
			if got := r.Header.Get(SentHeader); got != "" {
				w.Header().Set("X-Got-Sent", got)
			}
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	rl := New(mustUpstream(t, upstream.URL), map[string]string{"phobos": tokenPhobos})
	front := httptest.NewServer(rl)
	defer front.Close()

	// Provider 502 passes through unchanged, without X-Keyring-Relay-Sent.
	resp, err := front.Client().Get(front.URL + "/phobos/svc/provider502")
	if err != nil {
		t.Fatalf("provider502 GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || string(body) != "provider bad gateway" {
		t.Fatalf("provider502 = %d %q, want 502 'provider bad gateway'", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Upstream-Tag") != "from-provider" {
		t.Fatalf("X-Upstream-Tag = %q, want from-provider", resp.Header.Get("X-Upstream-Tag"))
	}
	if vals := resp.Header.Values(SentHeader); len(vals) != 0 {
		t.Fatalf("provider502 %s = %v, want stripped", SentHeader, vals)
	}

	// Spoofed X-Keyring-Relay-Sent on both request and response is stripped.
	req, err := http.NewRequest(http.MethodGet, front.URL+"/phobos/svc/ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(SentHeader, SentNo)
	resp, err = front.Client().Do(req)
	if err != nil {
		t.Fatalf("ok GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ok status = %d, want 200", resp.StatusCode)
	}
	if vals := resp.Header.Values(SentHeader); len(vals) != 0 {
		t.Fatalf("ok response %s = %v, want stripped", SentHeader, vals)
	}
	if got := resp.Header.Get("X-Got-Sent"); got != "" {
		t.Fatalf("upstream saw caller %s = %q, want stripped", SentHeader, got)
	}
}

func TestRelaySentWebSocketHandshakeFailed(t *testing.T) {
	sendUpgrade := func(t *testing.T, addr string) (*http.Response, string) {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.WriteString(conn,
			"GET /phobos/svc/ws HTTP/1.1\r\n"+
				"Host: "+addr+"\r\n"+
				"Connection: Upgrade\r\n"+
				"Upgrade: websocket\r\n"+
				"Sec-WebSocket-Version: 13\r\n"+
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	t.Run("keyring_down_no", func(t *testing.T) {
		addr := reserveClosedAddr(t)
		rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
			window:  60 * time.Millisecond,
			initial: 15 * time.Millisecond,
			maxWait: 30 * time.Millisecond,
		})
		front := httptest.NewServer(rl)
		defer front.Close()

		resp, body := sendUpgrade(t, front.Listener.Addr().String())
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%q", resp.StatusCode, body)
		}
		if got := resp.Header.Get(SentHeader); got != SentNo {
			t.Fatalf("%s = %q, want %q", SentHeader, got, SentNo)
		}
		if !strings.Contains(body, "the call was not sent") {
			t.Fatalf("body = %q, want 'the call was not sent'", body)
		}
	})

	t.Run("keyring_reads_upgrade_and_closes_maybe", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var sawUpgrade atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
				sawUpgrade.Store(true)
			}
		}()

		rl := newRelay(mustUpstream(t, "http://"+ln.Addr().String()), map[string]string{"phobos": tokenPhobos}, dialRetry{
			window:  60 * time.Millisecond,
			initial: 15 * time.Millisecond,
			maxWait: 30 * time.Millisecond,
		})
		front := httptest.NewServer(rl)
		defer front.Close()

		resp, body := sendUpgrade(t, front.Listener.Addr().String())
		<-done
		if !sawUpgrade.Load() {
			t.Fatal("upstream did not receive websocket upgrade request")
		}
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%q", resp.StatusCode, body)
		}
		if got := resp.Header.Get(SentHeader); got != SentMaybe {
			t.Fatalf("%s = %q, want %q", SentHeader, got, SentMaybe)
		}
		if !strings.Contains(body, "the call may have been sent") {
			t.Fatalf("body = %q, want 'the call may have been sent'", body)
		}
	})
}
