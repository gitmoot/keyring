package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
)

const (
	tokenPhobos = "phobos-token-0123456789abcdef"
	tokenJoltra = "joltra-token-0123456789abcdef"
	apiKey      = "sk-live-relay-test-key-0123456789"
)

type recorder struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (r *recorder) add(req *http.Request) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req.Clone(req.Context()))
	r.mu.Unlock()
}

func (r *recorder) all() []*http.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*http.Request(nil), r.reqs...)
}

func mustUpstream(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := CheckUpstream(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func do(h http.Handler, method, target string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader("body"))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRelayAddsTheRolesTokenAndStripsPrefix(t *testing.T) {
	seen := &recorder{}
	keyring := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		_, _ = io.WriteString(w, "answer")
	}))
	defer keyring.Close()
	rl := New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos, "joltra": tokenJoltra})
	w := do(rl, "POST", "/joltra/openrouter/api/v1/chat?stream=1", map[string]string{TokenHeader: "caller-chosen", "X-Other": "kept"})
	if w.Code != 200 || w.Body.String() != "answer" {
		t.Fatalf("response %d %q", w.Code, w.Body.String())
	}
	got := seen.all()[0]
	if got.URL.Path != "/openrouter/api/v1/chat" || got.URL.RawQuery != "stream=1" {
		t.Fatalf("keyring saw %s?%s", got.URL.Path, got.URL.RawQuery)
	}
	if v := got.Header.Values(TokenHeader); len(v) != 1 || v[0] != tokenJoltra {
		t.Fatalf("token header %v, want only joltra's token", v)
	}
	if got.Header.Get("X-Other") != "kept" {
		t.Fatal("caller header dropped")
	}
}

func TestRelayRefusesUnknownRolesAndBadPaths(t *testing.T) {
	seen := &recorder{}
	keyring := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen.add(r) }))
	defer keyring.Close()
	rl := New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos})
	for target, want := range map[string]int{
		"/nobody/openrouter/x": http.StatusForbidden,
		"/phobos":              http.StatusBadRequest,
		"/phobos/":             http.StatusBadRequest,
		"/..%2f/openrouter/x":  http.StatusBadRequest,
	} {
		if w := do(rl, "GET", target, nil); w.Code != want {
			t.Errorf("%s: status %d, want %d", target, w.Code, want)
		}
	}
	if n := len(seen.all()); n != 0 {
		t.Fatalf("keyring called %d times", n)
	}
}

func TestUnreachableKeyringGivesAClearError(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	base := dead.URL
	dead.Close()
	rl := newRelay(mustUpstream(t, base), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  60 * time.Millisecond,
		initial: 15 * time.Millisecond,
		maxWait: 30 * time.Millisecond,
	})
	w := do(rl, "GET", "/phobos/openrouter/x", nil)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "never fall back to local keys") {
		t.Fatalf("status %d %q", w.Code, w.Body.String())
	}
	if w := do(rl, "GET", HealthPath, nil); w.Code != http.StatusBadGateway {
		t.Fatalf("health with keyring down: %d", w.Code)
	}
}

func TestCheckUpstream(t *testing.T) {
	for raw, ok := range map[string]bool{
		"http://100.64.0.10:7701":   true,
		"http://127.0.0.1:7701":     true,
		"https://keyring.example":   true,
		"http://192.168.1.5:7701":   false, // LAN in clear
		"http://keyring.example":    false, // hostname in clear
		"http://100.64.0.10:7701/x": false,
		"ftp://100.64.0.10":         false,
	} {
		if _, err := CheckUpstream(raw); (err == nil) != ok {
			t.Errorf("CheckUpstream(%q) err = %v, want ok=%v", raw, err, ok)
		}
	}
}

func TestLoadTokensRequiresPrivateFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tokens")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "phobos.token"), []byte(tokenPhobos+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokens, err := LoadTokens(dir)
	if err != nil || tokens["phobos"] != tokenPhobos {
		t.Fatalf("tokens %v, err %v", tokens, err)
	}
	if err := os.Chmod(filepath.Join(dir, "phobos.token"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(dir); err == nil {
		t.Fatal("token file readable by others accepted")
	} else if strings.Contains(err.Error(), tokenPhobos) {
		t.Fatal("error leaks the token")
	}
	_ = os.Chmod(filepath.Join(dir, "phobos.token"), 0o600)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(dir); err == nil {
		t.Fatal("token directory readable by others accepted")
	}
}

// The whole path: caller -> relay -> keyring -> API. The key exists only on
// the keyring side, and the caller sees the API's answer.
func TestRelayThroughRealKeyringEndToEnd(t *testing.T) {
	apiSeen := &recorder{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiSeen.add(r)
		_, _ = io.WriteString(w, "model says hi")
	}))
	defer api.Close()
	sum := sha256.Sum256([]byte(tokenPhobos))
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{"127.0.0.1"},
			AuditLog:     "audit.log",
		},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{"openrouter": {Base: api.URL, Key: "OPENROUTER_API_KEY", Auth: policy.AuthBearer}},
			Roles: map[string]policy.Role{"phobos": {TokenSHA256: hex.EncodeToString(sum[:]),
				Access: map[string]policy.Access{"openrouter": {Paths: []string{"/api/v1"}}}}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	audit := &bytes.Buffer{}
	keyring := httptest.NewServer(server.New(cfg, map[string]string{"OPENROUTER_API_KEY": apiKey}, audit))
	defer keyring.Close()
	rl := httptest.NewServer(New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos}))
	defer rl.Close()

	resp, err := http.Post(rl.URL+"/phobos/openrouter/api/v1/chat", "application/json", strings.NewReader(`{"q":1}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "model says hi" {
		t.Fatalf("response %d %q", resp.StatusCode, body)
	}
	got := apiSeen.all()[0]
	if got.URL.Path != "/api/v1/chat" || got.Header.Get("Authorization") != "Bearer "+apiKey || got.Header.Get(TokenHeader) != "" {
		t.Fatalf("API saw path %q auth %q token %q", got.URL.Path, got.Header.Get("Authorization"), got.Header.Get(TokenHeader))
	}
	if !strings.Contains(audit.String(), `"role":"phobos"`) {
		t.Fatalf("audit %q", audit.String())
	}
	resp, err = http.Get(rl.URL + "/phobos/openrouter/api/v2/other")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(apiSeen.all()) != 1 {
		t.Fatalf("path outside the role's rules: status %d, API calls %d", resp.StatusCode, len(apiSeen.all()))
	}
	resp, err = http.Get(rl.URL + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("health %d", resp.StatusCode)
	}
}

func writeTokenDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tokens")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "phobos.token"), []byte(tokenPhobos+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadTokensRefusesSymlinks(t *testing.T) {
	dir := writeTokenDir(t)
	link := filepath.Join(t.TempDir(), "tokens-link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(link); err == nil {
		t.Fatal("symlinked token directory accepted")
	}
	outside := filepath.Join(t.TempDir(), "elsewhere.token")
	if err := os.WriteFile(outside, []byte(tokenJoltra), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "joltra.token")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(dir); err == nil {
		t.Fatal("symlinked token file accepted")
	}
}

func TestLoadTokensRefusesADirectoryOwnedBySomeoneElse(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to hand the directory to another user")
	}
	dir := writeTokenDir(t)
	if err := os.Chown(dir, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(dir); err == nil || !strings.Contains(err.Error(), "owned by uid 65534") {
		t.Fatalf("err = %v, want refusal naming the owner", err)
	}
}

func TestLoadTokensRefusesAFIFOWithoutHanging(t *testing.T) {
	dir := writeTokenDir(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "joltra.token"), 0o600); err != nil {
		t.Skip("no mkfifo here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := LoadTokens(dir); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO token file accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("LoadTokens hung on a FIFO")
	}
}

func TestLoadTokensRefusesAParentOthersCanWrite(t *testing.T) {
	dir := writeTokenDir(t)
	if err := os.Chmod(filepath.Dir(dir), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(dir); err == nil {
		t.Fatal("token directory under a world-writable parent accepted")
	}
}

func TestReloadSwapsTokensForNewAndRemovedRoles(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get(TokenHeader))
	}))
	defer upstream.Close()

	rl := New(mustUpstream(t, upstream.URL), map[string]string{"phobos": tokenPhobos})

	if w := do(rl, "GET", "/phobos/svc/ping", nil); w.Code != http.StatusOK || w.Body.String() != tokenPhobos {
		t.Fatalf("before reload phobos = %d %q, want 200 %q", w.Code, w.Body.String(), tokenPhobos)
	}
	if w := do(rl, "GET", "/joltra/svc/ping", nil); w.Code != http.StatusForbidden {
		t.Fatalf("before reload joltra = %d, want 403", w.Code)
	}

	// Reload replaces phobos with joltra.
	rl.Reload(map[string]string{"joltra": tokenJoltra})

	if w := do(rl, "GET", "/joltra/svc/ping", nil); w.Code != http.StatusOK || w.Body.String() != tokenJoltra {
		t.Fatalf("after reload joltra = %d %q, want 200 %q", w.Code, w.Body.String(), tokenJoltra)
	}
	if w := do(rl, "GET", "/phobos/svc/ping", nil); w.Code != http.StatusForbidden {
		t.Fatalf("after reload removed phobos = %d, want 403", w.Code)
	}

	// Exercise concurrent ServeHTTP and Reload under -race.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 20 {
			rl.Reload(map[string]string{"phobos": tokenPhobos, "joltra": tokenJoltra})
			rl.Reload(map[string]string{"joltra": tokenJoltra})
		}
	}()
	go func() {
		defer wg.Done()
		for range 20 {
			w := do(rl, "GET", "/joltra/svc/ping", nil)
			if w.Code != http.StatusOK {
				t.Errorf("concurrent joltra = %d, want 200", w.Code)
			}
		}
	}()
	wg.Wait()
}

func TestReloadKeepsOpenWebSocketAlive(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isWebSocketUpgrade(r) {
			_, _ = io.WriteString(w, r.Header.Get(TokenHeader))
			return
		}
		if r.Header.Get(TokenHeader) != tokenPhobos {
			http.Error(w, "wrong token", http.StatusForbidden)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		accept := wsAcceptFor(r.Header.Get("Sec-WebSocket-Key"))
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
		for {
			op, payload, err := readWS(brw.Reader)
			if err != nil {
				return
			}
			writeWS(conn, true, op, payload, false)
		}
	}))
	defer upstream.Close()

	rl := New(mustUpstream(t, upstream.URL), map[string]string{"phobos": tokenPhobos})
	relaySrv := httptest.NewServer(rl)
	defer relaySrv.Close()

	u, err := url.Parse(relaySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="
	_, err = io.WriteString(conn, "GET /phobos/svc/stream HTTP/1.1\r\nHost: "+u.Host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "+wsKey+"\r\nSec-WebSocket-Version: 13\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d, want 101", resp.StatusCode)
	}

	writeWS(conn, true, 1, []byte("before-reload"), true)
	op, got, err := readWS(br)
	if err != nil || op != 1 || string(got) != "before-reload" {
		t.Fatalf("before reload frame = (%d, %q, %v), want (1, %q, nil)", op, got, err, "before-reload")
	}

	// Reload swaps phobos out and joltra in; the open WebSocket must keep working.
	rl.Reload(map[string]string{"joltra": tokenJoltra})

	writeWS(conn, true, 1, []byte("after-reload"), true)
	op, got, err = readWS(br)
	if err != nil || op != 1 || string(got) != "after-reload" {
		t.Fatalf("after reload frame = (%d, %q, %v), want (1, %q, nil)", op, got, err, "after-reload")
	}

	// New requests use the reloaded map.
	if w := do(rl, "GET", "/phobos/svc/ping", nil); w.Code != http.StatusForbidden {
		t.Fatalf("new request for removed role = %d, want 403", w.Code)
	}
	if w := do(rl, "GET", "/joltra/svc/ping", nil); w.Code != http.StatusOK || w.Body.String() != tokenJoltra {
		t.Fatalf("new request for added role = %d %q, want 200 %q", w.Code, w.Body.String(), tokenJoltra)
	}
}

// reserveClosedAddr returns a loopback host:port that is currently refusing TCP connections.
func reserveClosedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestDialRetrySucceedsWhenKeyringReturns(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
	}{
		{name: "GET", method: http.MethodGet},
		{name: "bodyless-POST", method: http.MethodPost},
		{name: "DELETE", method: http.MethodDelete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := reserveClosedAddr(t)
			var hits atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != tc.method {
					t.Errorf("upstream method = %s, want %s", r.Method, tc.method)
				}
				_, _ = io.WriteString(w, "ok-"+tc.name)
			}))

			rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
				window:  2 * time.Second,
				initial: 10 * time.Millisecond,
				maxWait: 40 * time.Millisecond,
			})
			relaySrv := httptest.NewServer(rl)
			defer relaySrv.Close()

			started := make(chan error, 1)
			go func() {
				time.Sleep(45 * time.Millisecond)
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					started <- err
					return
				}
				srv.Listener = ln
				srv.Start()
				started <- nil
			}()

			req, err := http.NewRequest(tc.method, relaySrv.URL+"/phobos/svc/call", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := relaySrv.Client().Do(req)
			if err != nil {
				t.Fatalf("client Do: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}

			if err := <-started; err != nil {
				t.Fatalf("start delayed keyring: %v", err)
			}
			defer srv.Close()

			if resp.StatusCode != http.StatusOK || string(body) != "ok-"+tc.name {
				t.Fatalf("status=%d body=%q, want 200 ok-%s", resp.StatusCode, string(body), tc.name)
			}
			if n := hits.Load(); n != 1 {
				t.Fatalf("keyring received %d requests, want exactly 1", n)
			}
		})
	}
}

func TestDialRetryPostWithBodyFailsAtOnce(t *testing.T) {
	addr := reserveClosedAddr(t)
	var hits atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "charged")
	}))

	rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  2 * time.Second,
		initial: 10 * time.Millisecond,
		maxWait: 40 * time.Millisecond,
	})
	relaySrv := httptest.NewServer(rl)
	defer relaySrv.Close()

	started := make(chan error, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			started <- err
			return
		}
		upstream.Listener = ln
		upstream.Start()
		started <- nil
	}()

	start := time.Now()
	resp, err := relaySrv.Client().Post(relaySrv.URL+"/phobos/svc/charge", "application/json", strings.NewReader(`{"action":"charge","amount":42}`))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("client Post: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if err := <-started; err != nil {
		t.Fatalf("start delayed keyring: %v", err)
	}
	defer upstream.Close()
	time.Sleep(100 * time.Millisecond)

	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "never fall back to local keys") {
		t.Fatalf("status=%d body=%q, want 502 unreachable", resp.StatusCode, string(body))
	}
	if elapsed > 120*time.Millisecond {
		t.Fatalf("POST with body took %v while keyring was down, want immediate 502", elapsed)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("keyring received %d requests after POST failed, want 0", n)
	}
}

func TestDialRetryChunkedPostDoesNotWait(t *testing.T) {
	addr := reserveClosedAddr(t)
	var hits atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "charged")
	}))

	rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  2 * time.Second,
		initial: 10 * time.Millisecond,
		maxWait: 40 * time.Millisecond,
	})
	relaySrv := httptest.NewServer(rl)
	defer relaySrv.Close()

	started := make(chan error, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			started <- err
			return
		}
		upstream.Listener = ln
		upstream.Start()
		started <- nil
	}()

	// io.NopCloser hides *strings.Reader so http.Client sends Transfer-Encoding: chunked
	// and the relay sees r.ContentLength == -1.
	req, err := http.NewRequest(http.MethodPost, relaySrv.URL+"/phobos/svc/charge", io.NopCloser(strings.NewReader(`{"action":"charge"}`)))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := relaySrv.Client().Do(req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("client Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if err := <-started; err != nil {
		t.Fatalf("start delayed keyring: %v", err)
	}
	defer upstream.Close()
	time.Sleep(100 * time.Millisecond)

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status=%d body=%q, want 502", resp.StatusCode, string(body))
	}
	if elapsed > 120*time.Millisecond {
		t.Fatalf("chunked POST took %v while keyring was down, want immediate 502", elapsed)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("keyring received %d requests after chunked POST failed, want 0", n)
	}
}

func TestDialRetryGetClientDisconnectNeverSent(t *testing.T) {
	addr := reserveClosedAddr(t)
	var hits atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))

	rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  2 * time.Second,
		initial: 10 * time.Millisecond,
		maxWait: 40 * time.Millisecond,
	})
	tr := rl.client.Transport.(*http.Transport)
	origDial := tr.DialContext
	dialStarted := make(chan struct{}, 1)
	dialDone := make(chan struct{}, 1)
	tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
		select {
		case dialStarted <- struct{}{}:
		default:
		}
		defer func() { dialDone <- struct{}{} }()
		return origDial(ctx, network, a)
	}

	relaySrv := httptest.NewServer(rl)
	defer relaySrv.Close()

	u, err := url.Parse(relaySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET /phobos/svc/call HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n"); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	select {
	case <-dialStarted:
	case <-time.After(time.Second):
		conn.Close()
		t.Fatal("relay never started dialing upstream")
	}
	// Disconnect the real TCP client while the relay is waiting on ECONNREFUSED.
	conn.Close()

	select {
	case <-dialDone:
	case <-time.After(time.Second):
		t.Fatal("relay kept retrying after real TCP client disconnected")
	}

	// Bring the keyring up after the disconnect; nothing may arrive.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	upstream.Listener = ln
	upstream.Start()
	defer upstream.Close()

	time.Sleep(100 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Fatalf("keyring received %d requests after GET client disconnected, want 0", n)
	}
}

func TestDialRetryGivesUpWith502AfterWindow(t *testing.T) {
	addr := reserveClosedAddr(t)
	rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  120 * time.Millisecond,
		initial: 15 * time.Millisecond,
		maxWait: 40 * time.Millisecond,
	})
	start := time.Now()
	w := httptest.NewRecorder()
	rl.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/phobos/svc/call", nil))
	elapsed := time.Since(start)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "never fall back to local keys") {
		t.Fatalf("status=%d body=%q, want 502 unreachable", w.Code, w.Body.String())
	}
	if elapsed < 100*time.Millisecond {
		t.Fatalf("elapsed %v < 100ms; did not wait for the retry window", elapsed)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("elapsed %v exceeded retry window limit", elapsed)
	}
}

func TestDialRetryDoesNotRetryAfterConnectionOpened(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			// Read the start of the request, then drop the connection without replying.
			buf := make([]byte, 64)
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			_, _ = conn.Read(buf)
			conn.Close()
		}
	}()

	rl := newRelay(mustUpstream(t, "http://"+ln.Addr().String()), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  500 * time.Millisecond,
		initial: 10 * time.Millisecond,
		maxWait: 40 * time.Millisecond,
	})
	req := httptest.NewRequest(http.MethodPost, "/phobos/svc/charge", strings.NewReader(`{"id":1}`))
	w := httptest.NewRecorder()
	rl.ServeHTTP(w, req)

	ln.Close()
	<-done

	if w.Code != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502", w.Code)
	}
	if n := accepted.Load(); n != 1 {
		t.Fatalf("server accepted %d connections, want 1 (POST must not be retried after connect)", n)
	}
}

func TestDialRetryStopsPromptlyWhenCallerCancels(t *testing.T) {
	addr := reserveClosedAddr(t)
	rl := New(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos})
	tr := rl.client.Transport.(*http.Transport)
	origDial := tr.DialContext
	dialDone := make(chan struct{}, 1)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		defer func() { dialDone <- struct{}{} }()
		return origDial(ctx, network, addr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()

	req := httptest.NewRequest(http.MethodGet, "/phobos/svc/call", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	start := time.Now()
	rl.ServeHTTP(w, req)
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("ServeHTTP took %v after caller cancel, want prompt return", elapsed)
	}
	select {
	case <-dialDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("DialContext kept waiting after caller cancelled")
	}
}

func TestHealthDoesNotWaitWhenKeyringIsDown(t *testing.T) {
	addr := reserveClosedAddr(t)
	rl := New(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos})

	start := time.Now()
	w := do(rl, http.MethodGet, HealthPath, nil)
	elapsed := time.Since(start)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("health status=%d, want 502", w.Code)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("health took %v while keyring was down, want immediate response", elapsed)
	}
}

func TestDialRetryWebSocketUpgradeSucceedsAfterWait(t *testing.T) {
	addr := reserveClosedAddr(t)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isWebSocketUpgrade(r) {
			http.Error(w, "not ws", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		accept := wsAcceptFor(r.Header.Get("Sec-WebSocket-Key"))
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
		op, payload, err := readWS(brw.Reader)
		if err != nil {
			return
		}
		writeWS(conn, true, op, payload, false)
	}))

	rl := newRelay(mustUpstream(t, "http://"+addr), map[string]string{"phobos": tokenPhobos}, dialRetry{
		window:  2 * time.Second,
		initial: 10 * time.Millisecond,
		maxWait: 40 * time.Millisecond,
	})
	relaySrv := httptest.NewServer(rl)
	defer relaySrv.Close()

	started := make(chan error, 1)
	go func() {
		time.Sleep(45 * time.Millisecond)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			started <- err
			return
		}
		upstream.Listener = ln
		upstream.Start()
		started <- nil
	}()

	u, err := url.Parse(relaySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="
	_, err = io.WriteString(conn, "GET /phobos/svc/stream HTTP/1.1\r\nHost: "+u.Host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "+wsKey+"\r\nSec-WebSocket-Version: 13\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	if err := <-started; err != nil {
		t.Fatalf("start delayed ws upstream: %v", err)
	}
	defer upstream.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d, want 101", resp.StatusCode)
	}
	writeWS(conn, true, 1, []byte("after-wait"), true)
	op, got, err := readWS(br)
	if err != nil || op != 1 || string(got) != "after-wait" {
		t.Fatalf("ws frame = (%d, %q, %v), want (1, %q, nil)", op, got, err, "after-wait")
	}
}

func TestDialRetryDoesNotRetryNonRefusedDialErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "no-route", err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}},
		{name: "dns", err: &net.DNSError{Err: "no such host", Name: "keyring.example"}},
		{name: "timeout", err: context.DeadlineExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rl := New(mustUpstream(t, "http://127.0.0.1:1"), map[string]string{"phobos": tokenPhobos})
			var calls atomic.Int32
			tr := rl.client.Transport.(*http.Transport)
			tr.DialContext = wrapDialContext(func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, tc.err
			}, defaultDialRetry)

			start := time.Now()
			w := httptest.NewRecorder()
			rl.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/phobos/svc/call", nil))
			elapsed := time.Since(start)
			if w.Code != http.StatusBadGateway {
				t.Fatalf("status=%d, want 502", w.Code)
			}
			if n := calls.Load(); n != 1 {
				t.Fatalf("dial called %d times for %s, want 1 (no retry)", n, tc.name)
			}
			if elapsed > 500*time.Millisecond {
				t.Fatalf("elapsed %v for %s, want no wait", elapsed, tc.name)
			}
		})
	}
}

func TestReloadReturnsDiffAndHandlesNilMap(t *testing.T) {
	rl := New(mustUpstream(t, "http://127.0.0.1:1"), nil)
	if roles := rl.Roles(); len(roles) != 0 {
		t.Fatalf("Roles on nil map = %v, want empty", roles)
	}
	if w := do(rl, http.MethodGet, "/phobos/svc/ping", nil); w.Code != http.StatusForbidden {
		t.Fatalf("ServeHTTP on nil map = %d, want 403", w.Code)
	}

	added, removed, changed := rl.Reload(map[string]string{"alpha": tokenPhobos, "beta": tokenJoltra})
	if !reflect.DeepEqual(added, []string{"alpha", "beta"}) || len(removed) != 0 || len(changed) != 0 {
		t.Fatalf("first reload = (%v, %v, %v)", added, removed, changed)
	}

	added, removed, changed = rl.Reload(map[string]string{"beta": "beta-rotated-0123456789abcdef", "gamma": tokenPhobos})
	if !reflect.DeepEqual(added, []string{"gamma"}) || !reflect.DeepEqual(removed, []string{"alpha"}) || !reflect.DeepEqual(changed, []string{"beta"}) {
		t.Fatalf("second reload = (added=%v, removed=%v, changed=%v)", added, removed, changed)
	}

	added, removed, changed = rl.Reload(nil)
	if len(added) != 0 || !reflect.DeepEqual(removed, []string{"beta", "gamma"}) || len(changed) != 0 {
		t.Fatalf("nil reload = (%v, %v, %v)", added, removed, changed)
	}
	if w := do(rl, http.MethodGet, "/beta/svc/ping", nil); w.Code != http.StatusForbidden {
		t.Fatalf("ServeHTTP after nil reload = %d, want 403", w.Code)
	}
}

func TestDefaultDialRetryWindowIs25s(t *testing.T) {
	if defaultDialRetry.window != 25*time.Second {
		t.Fatalf("defaultDialRetry.window = %v, want 25s", defaultDialRetry.window)
	}
}
