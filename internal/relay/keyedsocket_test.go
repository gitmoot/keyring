package relay

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
)

const northflankKey = "nf-api-token-0123456789abcdef"

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func wsAcceptFor(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// writeWS writes one frame, masked as a client must.
func writeWS(w io.Writer, fin bool, op byte, payload []byte, masked bool) {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	var m byte
	if masked {
		m = 0x80
	}
	head := []byte{b0}
	if n := len(payload); n < 126 {
		head = append(head, m|byte(n))
	} else {
		head = binary.BigEndian.AppendUint16(append(head, m|126), uint16(n))
	}
	if masked {
		mask := []byte{9, 8, 7, 6}
		out := append(head, mask...)
		for i, c := range payload {
			out = append(out, c^mask[i%4])
		}
		_, _ = w.Write(out)
		return
	}
	_, _ = w.Write(append(head, payload...))
}

// readWS reads one frame and unmasks it if needed.
func readWS(br *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1] & 0x7F)
	if n == 126 {
		var b [2]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(b[:]))
	}
	var mask [4]byte
	if h[1]&0x80 != 0 {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(br, p); err != nil {
		return 0, nil, err
	}
	if h[1]&0x80 != 0 {
		for i := range p {
			p[i] ^= mask[i%4]
		}
	}
	return h[0] & 0x0F, p, nil
}

// fakeExec is Northflank's command-exec WebSocket: it reads the init
// message, answers with stdout, then echoes each later message; script
// replaces the answers when set.
type fakeExec struct {
	mu        sync.Mutex
	auth      []string
	got       [][]byte
	refuse    int
	extension bool
	script    func(w io.Writer)
}

func (f *fakeExec) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	refuse, ext, script := f.refuse, f.extension, f.script
	f.mu.Unlock()
	if refuse != 0 {
		http.Error(w, "nope "+northflankKey, refuse)
		return
	}
	if r.Header.Get("Sec-WebSocket-Extensions") != "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "unexpected handshake", http.StatusBadRequest)
		return
	}
	c, brw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAcceptFor(r.Header.Get("Sec-WebSocket-Key")) + "\r\n"
	if ext {
		resp += "Sec-WebSocket-Extensions: permessage-deflate\r\n"
	}
	brw.WriteString(resp + "\r\n")
	brw.Flush()
	for first := true; ; first = false {
		op, p, err := readWS(brw.Reader)
		if err != nil || op == 0x8 {
			return
		}
		f.mu.Lock()
		f.got = append(f.got, p)
		f.mu.Unlock()
		switch {
		case script != nil:
			script(c)
		case first:
			writeWS(c, true, 0x1, []byte(`{"type":"stdOut","data":"hello"}`), false)
		default:
			writeWS(c, true, op, p, false)
		}
	}
}

func (f *fakeExec) received() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.got...)
}

// keyedStack is caller -> relay -> keyring -> fake Northflank.
func keyedStack(t *testing.T, fake *fakeExec) (relayURL string, audit *syncBuffer) {
	t.Helper()
	api := httptest.NewServer(fake)
	t.Cleanup(api.Close)
	sum := sha256.Sum256([]byte(tokenPhobos))
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{"127.0.0.1"}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{"northflank": {Base: api.URL, Key: "NORTHFLANK_KEY", Auth: policy.AuthBearer, WebSocketKeyPath: "data.auth.apiToken"}},
			Roles: map[string]policy.Role{"phobos": {TokenSHA256: hex.EncodeToString(sum[:]),
				Access: map[string]policy.Access{"northflank": {Paths: []string{"/v1"}}}}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	audit = &syncBuffer{}
	keyring := httptest.NewServer(server.New(cfg, map[string]string{"NORTHFLANK_KEY": northflankKey}, audit))
	t.Cleanup(keyring.Close)
	rl := httptest.NewServer(New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos}))
	t.Cleanup(rl.Close)
	return rl.URL, audit
}

// dialWS opens a WebSocket at path through the relay; a refusal returns its
// status and body.
func dialWS(t *testing.T, base, path string) (net.Conn, *bufio.Reader, int, string) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: relay\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+key+"\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		c.Close()
		return nil, nil, resp.StatusCode, string(b)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAcceptFor(key) {
		t.Fatalf("accept %q", resp.Header.Get("Sec-WebSocket-Accept"))
	}
	t.Cleanup(func() { c.Close() })
	return c, br, resp.StatusCode, ""
}

const execPath = "/phobos/northflank/v1/command-exec/projects/p1/services/s1"

const initMessage = `{"type":"init","data":{"auth":{"type":"apiToken","apiToken":"relay"},"context":{"projectId":"p1","serviceId":"s1","command":["sh","-c","echo hi"],"shell":"none","tty":false}}}`

// #255 (anysandbox): Northflank's exec reads its token from the first
// message. Through the relay, the keyring puts the key there and nowhere
// else, and the stream then flows both ways.
func TestKeyedWebSocketPutsTheKeyInTheFirstMessage(t *testing.T) {
	fake := &fakeExec{}
	base, audit := keyedStack(t, fake)
	c, br, status, body := dialWS(t, base, execPath)
	if status != 101 {
		t.Fatalf("upgrade: %d %s", status, body)
	}
	writeWS(c, true, 0x1, []byte(initMessage), true)
	if op, p, err := readWS(br); err != nil || op != 0x1 || string(p) != `{"type":"stdOut","data":"hello"}` {
		t.Fatalf("first answer %d %q %v", op, p, err)
	}
	writeWS(c, true, 0x2, []byte("stdin bytes"), true)
	if op, p, err := readWS(br); err != nil || op != 0x2 || string(p) != "stdin bytes" {
		t.Fatalf("echo %d %q %v", op, p, err)
	}
	got := fake.received()
	var init struct {
		Type string `json:"type"`
		Data struct {
			Auth struct {
				Type, APIToken string
			} `json:"auth"`
			Context map[string]any `json:"context"`
		} `json:"data"`
	}
	if err := json.Unmarshal(got[0], &init); err != nil {
		t.Fatal(err)
	}
	if init.Type != "init" || init.Data.Auth.APIToken != northflankKey || init.Data.Auth.Type != "apiToken" || init.Data.Context["serviceId"] != "s1" || init.Data.Context["tty"] != false {
		t.Fatalf("service got %s", got[0])
	}
	if strings.Contains(string(got[1]), northflankKey) {
		t.Fatal("key in a later message")
	}
	writeWS(c, true, 0x8, []byte{0x03, 0xE8}, true)
	if op, _, _ := readWS(br); op != 0x8 {
		t.Fatalf("no close answer: %d", op)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(audit.String(), "websocket closed") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if a := audit.String(); !strings.Contains(a, `"status":101`) || !strings.Contains(a, "websocket closed") || strings.Contains(a, northflankKey) {
		t.Fatalf("audit %s", a)
	}
}

func TestKeyedWebSocketRefusals(t *testing.T) {
	t.Run("first message without the key path", func(t *testing.T) {
		fake := &fakeExec{}
		base, _ := keyedStack(t, fake)
		c, br, _, _ := dialWS(t, base, execPath)
		writeWS(c, true, 0x1, []byte(`{"type":"init","data":{"auth":{"type":"apiToken"}}}`), true)
		op, p, err := readWS(br)
		if err != nil || op != 0x8 || binary.BigEndian.Uint16(p) != 1008 {
			t.Fatalf("got %d %q %v, want close 1008", op, p, err)
		}
		if n := len(fake.received()); n != 0 {
			t.Fatalf("service got %d messages", n)
		}
	})
	t.Run("binary first message", func(t *testing.T) {
		fake := &fakeExec{}
		base, _ := keyedStack(t, fake)
		c, br, _, _ := dialWS(t, base, execPath)
		writeWS(c, true, 0x2, []byte(initMessage), true)
		if op, p, _ := readWS(br); op != 0x8 || binary.BigEndian.Uint16(p) != 1008 {
			t.Fatalf("got %d %q, want close 1008", op, p)
		}
		if n := len(fake.received()); n != 0 {
			t.Fatalf("service got %d messages", n)
		}
	})
	t.Run("service sends the key back, split over two fragments", func(t *testing.T) {
		fake := &fakeExec{script: func(w io.Writer) {
			writeWS(w, false, 0x1, []byte(`{"type":"stdErr","data":"token `+northflankKey[:10]), false)
			writeWS(w, true, 0x0, []byte(northflankKey[10:]+` rejected"}`), false)
		}}
		base, audit := keyedStack(t, fake)
		c, br, _, _ := dialWS(t, base, execPath)
		writeWS(c, true, 0x1, []byte(initMessage), true)
		var seen []byte
		for {
			op, p, err := readWS(br)
			if err != nil {
				t.Fatalf("no close frame: %v", err)
			}
			seen = append(seen, p...)
			if op == 0x8 {
				if binary.BigEndian.Uint16(p) != 1008 {
					t.Fatalf("close %q", p)
				}
				break
			}
		}
		// Reviews of PR 256/257: not even the key's first bytes reach the caller.
		if strings.Contains(string(seen), northflankKey[:3]) {
			t.Fatalf("the key's start reached the caller: %q", seen)
		}
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(audit.String(), "sent the key back") && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if !strings.Contains(audit.String(), "sent the key back") {
			t.Fatalf("audit %s", audit)
		}
	})
	t.Run("service refuses the upgrade", func(t *testing.T) {
		base, _ := keyedStack(t, &fakeExec{refuse: http.StatusUnauthorized})
		_, _, status, body := dialWS(t, base, execPath)
		if status != http.StatusBadGateway || !strings.Contains(body, "HTTP 401") || strings.Contains(body, northflankKey) {
			t.Fatalf("got %d %q", status, body)
		}
	})
	t.Run("service picks an extension", func(t *testing.T) {
		base, _ := keyedStack(t, &fakeExec{extension: true})
		if _, _, status, _ := dialWS(t, base, execPath); status != http.StatusBadGateway {
			t.Fatalf("got %d", status)
		}
	})
}

const pumpKey = "pump-stream-key-0123456789abcdef"

// passThroughStack is caller -> relay -> keyring -> upstream with a query-auth
// service whose WebSocket flag is configurable (#276).
func passThroughStack(t *testing.T, ws bool, upstream http.Handler) (relayURL string, audit *syncBuffer) {
	t.Helper()
	api := httptest.NewServer(upstream)
	t.Cleanup(api.Close)
	sum := sha256.Sum256([]byte(tokenPhobos))
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{"127.0.0.1"}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{"pumpdata": {Base: api.URL, Key: "PUMPDATA_KEY", Auth: policy.AuthQuery, Param: "key", WebSocket: ws}},
			Roles: map[string]policy.Role{"phobos": {TokenSHA256: hex.EncodeToString(sum[:]),
				Access: map[string]policy.Access{"pumpdata": {Paths: []string{"/stream"}}}}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	audit = &syncBuffer{}
	keyring := httptest.NewServer(server.New(cfg, map[string]string{"PUMPDATA_KEY": pumpKey}, audit))
	t.Cleanup(keyring.Close)
	rl := httptest.NewServer(New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos}))
	t.Cleanup(rl.Close)
	return rl.URL, audit
}

// #276: websocket: true passes upgrades with the key in the handshake query
// and no first-message rewrite; caller query params pass through alongside the
// injected key (which the caller cannot override), and a receive-only caller
// receives all messages.
func TestWebSocketPassThrough(t *testing.T) {
	var mu sync.Mutex
	var gotQuery url.Values
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		gotQuery = q
		mu.Unlock()
		if q.Get("key") != pumpKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected upgrade", http.StatusBadRequest)
			return
		}
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAcceptFor(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
		brw.Flush()
		for _, msg := range []string{"tick-1", "tick-2", "tick-3"} {
			writeWS(c, true, 0x1, []byte(msg), false)
		}
		writeWS(c, true, 0x8, []byte{0x03, 0xE8}, false)
	})
	base, audit := passThroughStack(t, true, upstream)
	_, br, status, body := dialWS(t, base, "/phobos/pumpdata/stream?types=create,trade,complete,migrate&commitment=confirmed&sigs=1&detail=1&key=caller-fake-key")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %d %s", status, body)
	}
	// Caller sends nothing; receives all 3 messages from the upstream.
	for _, want := range []string{"tick-1", "tick-2", "tick-3"} {
		op, p, err := readWS(br)
		if err != nil || op != 0x1 || string(p) != want {
			t.Fatalf("got op=%d payload=%q err=%v, want %q", op, p, err, want)
		}
	}
	if op, _, err := readWS(br); err != nil || op != 0x8 {
		t.Fatalf("want close frame, got op=%d err=%v", op, err)
	}
	mu.Lock()
	q := gotQuery
	mu.Unlock()
	if keys := q["key"]; len(keys) != 1 || keys[0] != pumpKey {
		t.Fatalf("upstream saw key=%q, want [%q]", keys, pumpKey)
	}
	for k, want := range map[string]string{
		"types":      "create,trade,complete,migrate",
		"commitment": "confirmed",
		"sigs":       "1",
		"detail":     "1",
	} {
		if got := q.Get(k); got != want {
			t.Fatalf("upstream query %s=%q, want %q", k, got, want)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(audit.String(), "websocket closed") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if a := audit.String(); !strings.Contains(a, `"status":101`) || !strings.Contains(a, "websocket closed") || strings.Contains(a, pumpKey) {
		t.Fatalf("audit %s", a)
	}
}

// #276: without websocket: true (and without websocket_key_path), an upgrade
// is not passed on; the request goes out as plain HTTP.
func TestWebSocketPassThroughWithoutFlagNotUpgraded(t *testing.T) {
	var sawUpgrade string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawUpgrade = r.Header.Get("Upgrade")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "plain-http")
	})
	base, _ := passThroughStack(t, false, upstream)
	_, _, status, body := dialWS(t, base, "/phobos/pumpdata/stream")
	if status != http.StatusOK || body != "plain-http" {
		t.Fatalf("got %d %q, want 200 plain-http", status, body)
	}
	if sawUpgrade != "" {
		t.Fatalf("upstream saw Upgrade=%q without websocket flag", sawUpgrade)
	}
}

// #276: in handshake-only websocket mode, a service frame that echoes the key
// closes the WebSocket with 1008 and never reaches the caller.
func TestWebSocketPassThroughKeyEchoBlocked(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAcceptFor(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
		brw.Flush()
		writeWS(c, true, 0x1, []byte("bad key "+pumpKey+" leaked"), false)
	})
	base, audit := passThroughStack(t, true, upstream)
	_, br, status, body := dialWS(t, base, "/phobos/pumpdata/stream")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %d %s", status, body)
	}
	op, p, err := readWS(br)
	if err != nil || op != 0x8 || len(p) < 2 || binary.BigEndian.Uint16(p) != 1008 {
		t.Fatalf("got op=%d payload=%q err=%v, want close 1008", op, p, err)
	}
	if strings.Contains(string(p), pumpKey) {
		t.Fatalf("key leaked in close frame: %q", p)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(audit.String(), "sent the key back") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(audit.String(), "sent the key back") {
		t.Fatalf("audit %s", audit)
	}
}
