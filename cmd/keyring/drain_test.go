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
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/relay"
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
	addr, cancel, waitDone, audit, stderr, _ = startDrainServerFull(t, services, keys, limits, 0)
	return addr, cancel, waitDone, audit, stderr
}

func startDrainServerFull(t *testing.T, services map[string]policy.Service, keys map[string]string, limits drainLimits, dailyRequests int) (addr string, cancel context.CancelFunc, waitDone func() error, audit, stderr *syncBuf, h *server.Handler) {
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
			Methods:       []string{"GET", "POST", "DELETE"},
			Paths:         []string{"/"},
			DailyRequests: dailyRequests,
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	audit = &syncBuf{}
	stderr = &syncBuf{}
	h = server.New(cfg, keys, audit)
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
		select {
		case <-finished:
		case <-time.After(3 * time.Second):
		}
	})
	return ln.Addr().String(), cancel, waitDone, audit, stderr, h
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

	limits := drainLimits{long: 800 * time.Millisecond, short: 150 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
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

	limits := drainLimits{long: 900 * time.Millisecond, short: 150 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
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

	limits := drainLimits{long: 400 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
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

	limits := drainLimits{long: 900 * time.Millisecond, short: 150 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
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

	limits := drainLimits{long: 2 * time.Second, short: 200 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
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
	limits := drainLimits{long: 2 * time.Second, short: 500 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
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

func TestDrainTimingsMatchInstallScript(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "mac", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)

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

	exitRe := regexp.MustCompile(`<key>ExitTimeOut</key><integer>(\d+)</integer>`)
	m := exitRe.FindStringSubmatch(plist)
	if m == nil {
		t.Fatalf("keyring plist missing ExitTimeOut:\n%s", plist)
	}
	exitSec, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	exitTimeout := time.Duration(exitSec) * time.Second

	waitRe := regexp.MustCompile(`launchctl print "system/\$1" >/dev/null 2>&1 && \[ \$n -lt (\d+) \]`)
	m = waitRe.FindStringSubmatch(s)
	if m == nil {
		t.Fatal("install.sh missing restart_daemon wait limit")
	}
	waitSec, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	restartWait := time.Duration(waitSec) * time.Second

	worstCaseDrain := defaultDrainLimits.long + defaultDrainLimits.grace + defaultDrainLimits.final
	if worstCaseDrain >= exitTimeout {
		t.Fatalf("worst-case drain %v must be < install.sh ExitTimeOut %v", worstCaseDrain, exitTimeout)
	}
	if exitTimeout >= restartWait {
		t.Fatalf("install.sh ExitTimeOut %v must be < restart_daemon wait %v", exitTimeout, restartWait)
	}
}

func TestDrainCutPostThroughRelayReportsMaybeKeepsCountAndAudits(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	entered := make(chan struct{})
	var enterOnce sync.Once
	releaseUpstream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		enterOnce.Do(func() { close(entered) })
		select {
		case <-releaseUpstream:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(releaseUpstream)
		upstream.Close()
	}()

	limits := drainLimits{long: 250 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
	addr, cancel, done, audit, _, h := startDrainServerFull(t,
		map[string]policy.Service{
			"paid": {Base: upstream.URL, Key: "PAID_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"PAID_KEY": "secret-paid-key-123456"},
		limits,
		1, // DailyRequests = 1 so a second call proves whether the count was kept
	)

	upURL, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	rl := relay.New(upURL, map[string]string{"worker": tok})
	rlSrv := httptest.NewServer(rl)
	defer rlSrv.Close()

	req, err := http.NewRequest(http.MethodPost, rlSrv.URL+"/worker/paid/v1/charge", strings.NewReader(`{"amount":10}`))
	if err != nil {
		t.Fatal(err)
	}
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

	<-entered
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("relay request error: %v", err)
	case resp := <-respCh:
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("relay status = %d %q, want 502", resp.StatusCode, body)
		}
		if got := resp.Header.Get(relay.SentHeader); got != relay.SentMaybe {
			t.Fatalf("%s = %q, want %q (body: %q)", relay.SentHeader, got, relay.SentMaybe, body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cut POST through relay")
	}

	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}

	// Audit must record the cut note, not "upstream unreachable".
	gotAudit := audit.String()
	if !strings.Contains(gotAudit, "cut: keyring stopping, the call may have been sent") {
		t.Fatalf("audit missing drain cut note: %s", gotAudit)
	}
	if strings.Contains(gotAudit, "upstream unreachable") {
		t.Fatalf("audit falsely says upstream unreachable: %s", gotAudit)
	}

	// Daily limit (1) must NOT have been refunded.
	probe := httptest.NewRequest(http.MethodPost, "http://"+addr+"/paid/v1/charge", strings.NewReader(`{}`))
	probe.RemoteAddr = "127.0.0.1:50000"
	probe.Header.Set(server.TokenHeader, tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, probe)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second call after cut got %d %q, want 429 (daily count must not be refunded)", rec.Code, rec.Body.String())
	}

	// Final usage save must succeed and persist the recorded call.
	usageFile := filepath.Join(t.TempDir(), "usage.json")
	if err := saveUsage(usageFile, h.Usage()); err != nil {
		t.Fatalf("saveUsage: %v", err)
	}
	saved, err := os.ReadFile(usageFile)
	if err != nil {
		t.Fatalf("read usage file: %v", err)
	}
	if !strings.Contains(string(saved), `"service": "paid"`) {
		t.Fatalf("saved usage missing paid call: %s", saved)
	}
}

func TestDrainStalledReaderDoesNotBlockExit(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	started := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		close(started)
		chunk := bytes.Repeat([]byte("A"), 64<<10)
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			default:
			}
		}
	}))
	defer upstream.Close()

	limits := drainLimits{long: 600 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 300 * time.Millisecond}
	addr, cancel, done, audit, stderr, h := startDrainServerFull(t,
		map[string]policy.Service{
			"stream": {Base: upstream.URL, Key: "STREAM_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"STREAM_KEY": "secret-stream-key-123456"},
		limits,
		0,
	)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = io.WriteString(conn, "GET /stream/big HTTP/1.1\r\nHost: "+addr+"\r\n"+server.TokenHeader+": "+tok+"\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	// Read only a few bytes and then stop reading so the server blocks on w.Write.
	var first [16]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		t.Fatalf("read initial response bytes: %v", err)
	}
	<-started
	time.Sleep(50 * time.Millisecond)

	cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- done() }()

	select {
	case err := <-doneCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("serveTracked error: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("drain hung on client that stopped reading")
	}
	if strings.Contains(stderr.String(), "still running") {
		t.Fatalf("stalled reader handler did not exit after connection close: %q", stderr.String())
	}
	if !strings.Contains(audit.String(), `"service":"stream"`) {
		t.Fatalf("audit missing cut stream after connection close: %s", audit.String())
	}

	usageFile := filepath.Join(t.TempDir(), "usage.json")
	if err := saveUsage(usageFile, h.Usage()); err != nil {
		t.Fatalf("saveUsage: %v", err)
	}
	saved, err := os.ReadFile(usageFile)
	if err != nil {
		t.Fatalf("read usage file: %v", err)
	}
	if !strings.Contains(string(saved), `"service": "stream"`) {
		t.Fatalf("saved usage missing stream call: %s", saved)
	}
}

func TestDrainStalledUploadDoesNotBlockExit(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	entered := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer upstream.Close()

	limits := drainLimits{long: 200 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 300 * time.Millisecond}
	addr, cancel, done, audit, stderr, h := startDrainServerFull(t,
		map[string]policy.Service{
			"paid": {Base: upstream.URL, Key: "PAID_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"PAID_KEY": "secret-paid-key-123456"},
		limits,
		0,
	)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = io.WriteString(conn,
		"POST /paid/upload HTTP/1.1\r\n"+
			"Host: "+addr+"\r\n"+
			server.TokenHeader+": "+tok+"\r\n"+
			"Content-Length: 1000\r\n\r\nabc")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream never received stalled upload headers")
	}

	cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- done() }()

	select {
	case err := <-doneCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("serveTracked error: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("drain hung on client that stopped sending its body")
	}
	if strings.Contains(stderr.String(), "still running") {
		t.Fatalf("stalled upload handler did not exit after connection close: %q", stderr.String())
	}
	if !strings.Contains(audit.String(), `"service":"paid"`) {
		t.Fatalf("audit missing cut upload: %s", audit.String())
	}

	usageFile := filepath.Join(t.TempDir(), "usage.json")
	if err := saveUsage(usageFile, h.Usage()); err != nil {
		t.Fatalf("saveUsage: %v", err)
	}
	saved, err := os.ReadFile(usageFile)
	if err != nil {
		t.Fatalf("read usage file: %v", err)
	}
	if !strings.Contains(string(saved), `"service": "paid"`) {
		t.Fatalf("saved usage missing paid upload call: %s", saved)
	}
}

func TestDrainStalledKeyedWebSocketDoesNotBlockExit(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	wsAccept := func(key string) string {
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	// Build a single 60 KiB unmasked text WebSocket frame (server->client).
	payload := bytes.Repeat([]byte("x"), 60<<10)
	frame := make([]byte, 4+len(payload))
	frame[0] = 0x81 // FIN + text
	frame[1] = 126  // 16-bit extended length
	frame[2] = byte(len(payload) >> 8)
	frame[3] = byte(len(payload))
	copy(frame[4:], payload)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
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
		// Flood frames so the keyring's writeClient blocks on the unread client socket.
		for {
			if _, err := c.Write(frame); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	limits := drainLimits{long: 600 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 300 * time.Millisecond}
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
	_, err = io.WriteString(conn,
		"GET /ws/flood HTTP/1.1\r\n"+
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
	// Stop reading so writeClient fills the TCP send buffer and blocks.
	time.Sleep(100 * time.Millisecond)

	cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- done() }()

	select {
	case err := <-doneCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("serveTracked error: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("drain hung on keyed WebSocket with blocked client write")
	}
	if strings.Contains(stderr.String(), "still running") {
		t.Fatalf("stalled WebSocket handler did not exit after connection close: %q", stderr.String())
	}
	if !strings.Contains(audit.String(), `"service":"ws"`) {
		t.Fatalf("audit missing closed WebSocket: %s", audit.String())
	}
}

func TestDrainBodylessPostAndDeleteGetLongLimit(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	var mu sync.Mutex
	enteredCount := 0
	allEntered := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		enteredCount++
		if enteredCount == 2 {
			close(allEntered)
		}
		mu.Unlock()
		select {
		case <-time.After(350 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok-"+r.Method)
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	limits := drainLimits{long: 900 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 100 * time.Millisecond}
	addr, cancel, done, _, _ := startDrainServer(t,
		map[string]policy.Service{
			"api": {Base: upstream.URL, Key: "API_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"API_KEY": "secret-api-key-123456"},
		limits,
	)

	type result struct {
		method string
		code   int
		body   string
		err    error
	}
	resCh := make(chan result, 2)
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		m := method
		go func() {
			req, err := http.NewRequest(m, "http://"+addr+"/api/v1/item", nil)
			if err != nil {
				resCh <- result{method: m, err: err}
				return
			}
			req.Header.Set(server.TokenHeader, tok)
			resp, err := (&http.Client{}).Do(req)
			if err != nil {
				resCh <- result{method: m, err: err}
				return
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			resCh <- result{method: m, code: resp.StatusCode, body: string(b), err: err}
		}()
	}

	<-allEntered
	cancel()

	for range 2 {
		r := <-resCh
		if r.err != nil {
			t.Fatalf("bodyless %s failed during drain: %v", r.method, r.err)
		}
		if r.code != http.StatusOK || r.body != "ok-"+r.method {
			t.Fatalf("bodyless %s = %d %q, want 200 ok-%s", r.method, r.code, r.body, r.method)
		}
	}
	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
}

func TestDrainStuckStreamClosedWhilePostCompletes(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	streamStarted := make(chan struct{})
	postEntered := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.WriteHeader(http.StatusOK)
			close(streamStarted)
			chunk := bytes.Repeat([]byte("S"), 64<<10)
			for {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				default:
				}
			}
		}
		close(postEntered)
		select {
		case <-time.After(500 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "post-survived")
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	limits := drainLimits{long: 1500 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 300 * time.Millisecond}
	addr, cancel, done, _, stderr := startDrainServer(t,
		map[string]policy.Service{
			"api": {Base: upstream.URL, Key: "API_KEY", Auth: policy.AuthBearer},
		},
		map[string]string{"API_KEY": "secret-api-key-123456"},
		limits,
	)

	// Start stuck GET stream (client stops reading).
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = io.WriteString(conn, "GET /api/big HTTP/1.1\r\nHost: "+addr+"\r\n"+server.TokenHeader+": "+tok+"\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	var first [16]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		t.Fatalf("read stream start: %v", err)
	}
	<-streamStarted

	// Start POST that needs 500ms (longer than short+grace, shorter than long).
	postReq, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/work", strings.NewReader(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	postReq.Header.Set(server.TokenHeader, tok)
	postCh := make(chan string, 1)
	postErrCh := make(chan error, 1)
	go func() {
		resp, err := (&http.Client{}).Do(postReq)
		if err != nil {
			postErrCh <- err
			return
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			postErrCh <- err
			return
		}
		if resp.StatusCode != http.StatusOK {
			postErrCh <- errors.New("status " + resp.Status)
			return
		}
		postCh <- string(b)
	}()

	<-postEntered
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-postErrCh:
		t.Fatalf("POST failed while stuck stream was closed: %v", err)
	case body := <-postCh:
		if body != "post-survived" {
			t.Fatalf("POST body = %q, want post-survived", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for POST")
	}

	doneCh := make(chan error, 1)
	go func() { doneCh <- done() }()
	select {
	case err := <-doneCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("serveTracked error: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("drain hung after POST completed")
	}
	if strings.Contains(stderr.String(), "still running") {
		t.Fatalf("stuck stream handler did not exit after connection close: %q", stderr.String())
	}
}

func TestDrainCutPoolDoesNotFailValueOrRetry(t *testing.T) {
	const tok = "drain-test-token-0123456789abcdef"
	var mu sync.Mutex
	var seenKeys []string
	entered := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenKeys = append(seenKeys, r.Header.Get("Authorization"))
		n := len(seenKeys)
		mu.Unlock()
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer func() {
		close(release)
		upstream.Close()
	}()

	limits := drainLimits{long: 200 * time.Millisecond, short: 100 * time.Millisecond, grace: 100 * time.Millisecond, final: 300 * time.Millisecond}
	addr, cancel, done, _, _, h := startDrainServerFull(t,
		map[string]policy.Service{
			"pooled": {Base: upstream.URL, Key: "POOL_KEY", Auth: policy.AuthBearer, KeyPool: true},
		},
		map[string]string{
			"POOL_KEY.a": "secret-pool-key-a-123456",
			"POOL_KEY.b": "secret-pool-key-b-123456",
		},
		limits,
		0,
	)
	h.SetValueOrder(map[string][]string{"POOL_KEY": {"a", "b"}})

	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/pooled/v1/work", strings.NewReader(`{"x":1}`))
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
	cancel()
	if err := done(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serveTracked error: %v", err)
	}
	<-postDone

	mu.Lock()
	afterCut := append([]string(nil), seenKeys...)
	mu.Unlock()
	if len(afterCut) != 1 {
		t.Fatalf("drain cut started extra pool attempts: got %d (%v), want 1", len(afterCut), afterCut)
	}

	// A subsequent call must still pick POOL_KEY.a first (not marked failing).
	probe := httptest.NewRequest(http.MethodPost, "http://"+addr+"/pooled/v1/work", strings.NewReader(`{"x":2}`))
	probe.RemoteAddr = "127.0.0.1:50001"
	probe.Header.Set(server.TokenHeader, tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, probe)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe status = %d %q, want 200", rec.Code, rec.Body.String())
	}
	mu.Lock()
	secondKey := seenKeys[1]
	mu.Unlock()
	if secondKey != "Bearer secret-pool-key-a-123456" {
		t.Fatalf("probe used %q, want POOL_KEY.a (cut must not mark pool value failing)", secondKey)
	}
}
