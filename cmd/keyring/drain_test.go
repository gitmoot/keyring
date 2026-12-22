package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func drainTestTokenHash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func startDrainServer(t *testing.T, services map[string]policy.Service, keys map[string]string, limits drainLimits) (addr string, cancel context.CancelFunc, waitDone func() error, audit, stderr *syncBuf) {
	t.Helper()
	const tok = "drain-test-token-0123456789abcdef"
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{"127.0.0.1/32"},
			AuditLog:     filepath.Join(t.TempDir(), "audit.log"),
		},
		AccessList: policy.AccessList{
			Services: services,
			Roles: map[string]policy.Role{
				"worker": {
					TokenSHA256: drainTestTokenHash(tok),
					Access:      map[string]policy.Access{},
				},
			},
		},
	}
	for name := range services {
		cfg.Roles["worker"].Access[name] = policy.Access{
			Methods: []string{"GET", "POST"},
			Paths:   []string{"/"},
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	audit = &syncBuf{}
	stderr = &syncBuf{}
	h := server.New(cfg, keys, audit)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	var serveErr error
	go func() {
		defer close(finished)
		serveErr = serveTracked(ctx, cancel, ln, h, limits, stderr)
	}()
	waitDone = func() error {
		<-finished
		return serveErr
	}
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	return ln.Addr().String(), cancel, waitDone, audit, stderr
}

func TestDrainPostCompletesAndIsAudited(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	entered := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-time.After(300 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "full-paid-answer")
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	limits := drainLimits{body: 800 * time.Millisecond, bodyless: 150 * time.Millisecond}
	addr, cancel, done, audit, stderr := startDrainServer(t,
		map[string]policy.Service{
			"paid": {Base: upstream.URL, Key: "PAID_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"PAID_KEY": "secret-paid-key-123456"},
		limits,
	)

	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/paid/v1/complete", strings.NewReader(`{"prompt":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(server.TokenHeader, tok)
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()

	select {
	case <-entered:
	case err := <-errCh:
		t.Fatalf("POST failed before reaching upstream: %v", err)
	case resp := <-respCh:
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("POST returned %d %q before reaching upstream", resp.StatusCode, body)
	}
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("POST failed during drain: %v", err)
	case resp := <-respCh:
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read POST body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "full-paid-answer" {
			t.Fatalf("POST = %d %q, want 200 full-paid-answer", resp.StatusCode, body)
		}
	}

	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
	if !strings.Contains(audit.String(), `"service":"paid"`) || !strings.Contains(audit.String(), `"status":200`) {
		t.Fatalf("audit missing completed POST: %s", audit.String())
	}
	gotErr := stderr.String()
	if !strings.Contains(gotErr, "stopping: waiting up to 800ms for 1 running calls") {
		t.Fatalf("stderr missing stopping line: %q", gotErr)
	}
	if !strings.Contains(gotErr, "stopped: 1 finished, 0 cut") {
		t.Fatalf("stderr missing stopped summary: %q", gotErr)
	}
}

func TestDrainEndlessGetStreamCutAtShortLimit(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "chunk1\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()

	limits := drainLimits{body: 900 * time.Millisecond, bodyless: 150 * time.Millisecond}
	addr, cancel, done, audit, stderr := startDrainServer(t,
		map[string]policy.Service{
			"stream": {Base: upstream.URL, Key: "STREAM_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"STREAM_KEY": "secret-stream-key-123456"},
		limits,
	)

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/stream/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(server.TokenHeader, tok)
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()

	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "chunk1\n" {
		t.Fatalf("first chunk = %q, %v", line, err)
	}

	start := time.Now()
	cancel()
	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond {
		t.Fatalf("GET stream cut too early: %v < 100ms", elapsed)
	}
	if elapsed > 550*time.Millisecond {
		t.Fatalf("GET stream delayed exit past short limit: %v > 550ms", elapsed)
	}
	if _, err := io.ReadAll(br); err == nil {
		t.Fatal("cut GET stream ended cleanly instead of breaking")
	}
	if !strings.Contains(audit.String(), `"service":"stream"`) {
		t.Fatalf("audit missing cut GET stream: %s", audit.String())
	}
	gotErr := stderr.String()
	if !strings.Contains(gotErr, "stopping: waiting up to 900ms for 1 running calls") {
		t.Fatalf("stderr missing stopping line: %q", gotErr)
	}
	if !strings.Contains(gotErr, "stopped: 0 finished, 1 cut") {
		t.Fatalf("stderr missing stopped summary: %q", gotErr)
	}
}

func TestDrainSlowPostCutAtLongLimit(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	entered := make(chan struct{})
	stopUpstream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(entered)
		select {
		case <-r.Context().Done():
		case <-stopUpstream:
		}
	}))
	defer func() {
		close(stopUpstream)
		upstream.Close()
	}()

	limits := drainLimits{body: 400 * time.Millisecond, bodyless: 100 * time.Millisecond}
	addr, cancel, done, audit, stderr := startDrainServer(t,
		map[string]policy.Service{
			"paid": {Base: upstream.URL, Key: "PAID_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"PAID_KEY": "secret-paid-key-123456"},
		limits,
	)

	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/paid/v1/slow", strings.NewReader(`{"prompt":"forever"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(server.TokenHeader, tok)
	postDone := make(chan struct{})
	go func() {
		defer close(postDone)
		resp, err := (&http.Client{}).Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()

	<-entered
	start := time.Now()
	cancel()
	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 350*time.Millisecond {
		t.Fatalf("slow POST cut too early: %v < 350ms", elapsed)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("slow POST delayed exit too long: %v > 1200ms", elapsed)
	}
	<-postDone
	if !strings.Contains(audit.String(), `"service":"paid"`) {
		t.Fatalf("audit missing cut POST: %s", audit.String())
	}
	gotErr := stderr.String()
	if !strings.Contains(gotErr, "stopping: waiting up to 400ms for 1 running calls") {
		t.Fatalf("stderr missing stopping line: %q", gotErr)
	}
	if !strings.Contains(gotErr, "stopped: 0 finished, 1 cut") {
		t.Fatalf("stderr missing stopped summary: %q", gotErr)
	}
}

func TestDrainWebSocketDoesNotBlockAndIsTracked(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	wsAccept := func(key string) string {
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		c, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
			wsAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
		_ = brw.Flush()
		// Hold the socket open until the keyring closes it.
		_, _ = io.Copy(io.Discard, brw.Reader)
	}))
	defer upstream.Close()

	limits := drainLimits{body: 900 * time.Millisecond, bodyless: 150 * time.Millisecond}
	addr, cancel, done, audit, stderr := startDrainServer(t,
		map[string]policy.Service{
			"ws": {Base: upstream.URL, Key: "WS_KEY", Auth: policy.AuthBearer, WebSocket: true},
		},
		map[string]string{"WS_KEY": "secret-ws-key-123456"},
		limits,
	)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(conn,
		"GET /ws/live HTTP/1.1\r\n"+
			"Host: "+addr+"\r\n"+
			server.TokenHeader+": "+tok+"\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read 101: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}

	start := time.Now()
	cancel()
	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond {
		t.Fatalf("WebSocket was not tracked during drain: exited in %v < 100ms", elapsed)
	}
	if elapsed > 550*time.Millisecond {
		t.Fatalf("WebSocket delayed exit past short limit: %v > 550ms", elapsed)
	}
	// Reading to EOF confirms the keyring closed the hijacked client socket.
	_, _ = io.ReadAll(br)
	if !strings.Contains(audit.String(), `"service":"ws"`) || !strings.Contains(audit.String(), "server stopping") {
		t.Fatalf("audit missing closed WebSocket: %s", audit.String())
	}
	gotErr := stderr.String()
	if !strings.Contains(gotErr, "stopping: waiting up to 900ms for 1 running calls") {
		t.Fatalf("stderr missing stopping line: %q", gotErr)
	}
	if !strings.Contains(gotErr, "stopped: 0 finished, 1 cut") {
		t.Fatalf("stderr missing stopped summary: %q", gotErr)
	}
}

func TestDrainRefusesNewConnectionsDuringDrain(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	entered := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-release:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "done")
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	limits := drainLimits{body: 2 * time.Second, bodyless: 200 * time.Millisecond}
	addr, cancel, done, _, _ := startDrainServer(t,
		map[string]policy.Service{
			"paid": {Base: upstream.URL, Key: "PAID_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"PAID_KEY": "secret-paid-key-123456"},
		limits,
	)

	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/paid/v1/work", strings.NewReader(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(server.TokenHeader, tok)
	postResp := make(chan int, 1)
	go func() {
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			postResp <- -1
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		postResp <- resp.StatusCode
	}()

	select {
	case <-entered:
	case code := <-postResp:
		t.Fatalf("POST returned %d before reaching upstream", code)
	}
	cancel()

	// Listener must refuse new TCP connections while the POST is still running.
	var refused bool
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				refused = true
				break
			}
		} else {
			c.Close()
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(release)

	if !refused {
		t.Fatal("new connection was not refused during drain")
	}
	if code := <-postResp; code != http.StatusOK {
		t.Fatalf("in-flight POST status = %d, want 200", code)
	}
	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
}

func TestDrainImmediateWhenIdle(t *testing.T) {
	limits := drainLimits{body: 2 * time.Second, bodyless: 500 * time.Millisecond}
	_, cancel, done, _, stderr := startDrainServer(t, map[string]policy.Service{}, map[string]string{}, limits)

	start := time.Now()
	cancel()
	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("idle drain took %v, want immediate exit", elapsed)
	}
	gotErr := stderr.String()
	if !strings.Contains(gotErr, "stopping: waiting up to 2s for 0 running calls") {
		t.Fatalf("stderr missing stopping line: %q", gotErr)
	}
	if !strings.Contains(gotErr, "stopped: 0 finished, 0 cut") {
		t.Fatalf("stderr missing stopped summary: %q", gotErr)
	}
}

func TestInstallScriptExitTimeoutAndWait(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "mac", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)

	// Extract the keyring's LaunchDaemon plist heredoc.
	start := strings.Index(s, `cat >"$PLIST" <<EOF`)
	if start < 0 {
		t.Fatal("install.sh missing keyring plist heredoc")
	}
	rest := s[start:]
	end := strings.Index(rest, "\nEOF\n")
	if end < 0 {
		t.Fatal("install.sh missing end of keyring plist heredoc")
	}
	plist := rest[:end]
	if !strings.Contains(plist, "<key>ExitTimeOut</key><integer>30</integer>") {
		t.Fatalf("keyring plist missing ExitTimeOut 30:\n%s", plist)
	}

	// restart_daemon must wait longer than ExitTimeOut (40s > 30s).
	if !strings.Contains(s, "while launchctl print \"system/$1\" >/dev/null 2>&1 && [ $n -lt 40 ]; do") {
		t.Fatal("restart_daemon wait limit is not 40s")
	}
}
