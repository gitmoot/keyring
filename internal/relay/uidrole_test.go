package relay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseUIDRoles(t *testing.T) {
	fakeUsers := map[string]uint32{
		"root":       0,
		"seat-alpha": 1001,
		"seat-beta":  1002,
	}
	lookup := func(name string) (uint32, error) {
		if uid, ok := fakeUsers[name]; ok {
			return uid, nil
		}
		return 0, fmt.Errorf("user %q not found", name)
	}

	got, err := parseUIDRoles([]string{"seat-alpha=alpha", "1002=beta", "2000=alpha"}, lookup)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 3 || got[1001] != "alpha" || got[1002] != "beta" || got[2000] != "alpha" {
		t.Fatalf("got %v, want {1001:alpha 1002:beta 2000:alpha}", got)
	}

	// Empty spec list returns nil, nil.
	empty, err := parseUIDRoles(nil, lookup)
	if err != nil || empty != nil {
		t.Fatalf("empty specs: got (%v, %v), want (nil, nil)", empty, err)
	}

	badCases := []struct {
		name  string
		specs []string
		want  string
	}{
		{"missing equals", []string{"seat-alpha"}, "want ACCOUNT=ROLE"},
		{"empty account", []string{"=alpha"}, "want ACCOUNT=ROLE"},
		{"empty role", []string{"seat-alpha="}, "want ACCOUNT=ROLE"},
		{"bad role name", []string{"seat-alpha=../etc"}, "invalid role name"},
		{"bad role leading dash", []string{"seat-alpha=-alpha"}, "invalid role name"},
		{"unknown account", []string{"no-such-user=alpha"}, "unknown account"},
		{"negative uid", []string{"-1=alpha"}, "unknown account"},
		{"uid 0 numeric", []string{"0=alpha"}, "uid 0"},
		{"uid 0 root name", []string{"root=alpha"}, "uid 0"},
		{"uid overflow", []string{"4294967296=alpha"}, "invalid uid"},
		{"uid max uint32", []string{"4294967295=alpha"}, "invalid uid"},
		{"duplicate name", []string{"seat-alpha=alpha", "seat-alpha=beta"}, "already mapped"},
		{"duplicate numeric", []string{"1001=alpha", "1001=beta"}, "already mapped"},
		{"duplicate name and numeric", []string{"seat-alpha=alpha", "1001=beta"}, "already mapped"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseUIDRoles(tc.specs, lookup)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}

	// Real os/user lookup rejects root and nonexistent user.
	if _, err := ParseUIDRoles([]string{"root=alpha"}); err == nil {
		t.Fatal("ParseUIDRoles accepted root")
	}
	if _, err := ParseUIDRoles([]string{"definitely-no-such-user-keyring-301=alpha"}); err == nil {
		t.Fatal("ParseUIDRoles accepted unknown user")
	}
}

func TestCheckSubUIDs(t *testing.T) {
	names := map[uint32]string{
		1001: "seat-alpha",
		1002: "seat-beta",
		1003: "seat-gamma",
	}
	lookupName := func(uid uint32) (string, error) {
		if name, ok := names[uid]; ok {
			return name, nil
		}
		return "", user.UnknownUserIdError(uid)
	}

	// An account whose name is unknown is refused: its range may be listed
	// under that name.
	if err := checkSubUIDs([]byte("net-user:100000:65536\n"), map[uint32]string{4242: "alpha"}, lookupName); err == nil {
		t.Fatal("a uid without a local account passed the subuid check")
	}
	if name, err := lookupLocalUsername(4294967290); err == nil {
		t.Fatalf("lookupLocalUsername(4294967290) = %q, want an error", name)
	}

	// Unrelated users and count == 0 entries are allowed.
	okData := []byte("\nother:100000:65536\nseat-alpha:200000:0\n1002:300000:0\n")
	if err := checkSubUIDs(okData, map[uint32]string{1001: "alpha", 1002: "beta"}, lookupName); err != nil {
		t.Fatalf("unexpected error for non-overlapping/zero-count subuid: %v", err)
	}

	// Empty file is allowed.
	if err := checkSubUIDs(nil, map[uint32]string{1001: "alpha"}, lookupName); err != nil {
		t.Fatalf("unexpected error for empty subuid: %v", err)
	}

	// Match by username (even when locked by numeric UID).
	err := checkSubUIDs([]byte("seat-alpha:100000:65536\n"), map[uint32]string{1001: "alpha"}, lookupName)
	if err == nil {
		t.Fatal("expected refusal for subuid entry matching username, got nil")
	}
	for _, want := range []string{"seat-alpha", "1001", "usermod --del-subuids 100000-165535 seat-alpha"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err.Error(), want)
		}
	}

	// Match by numeric UID in /etc/subuid.
	err = checkSubUIDs([]byte("1003:165536:65536\n"), map[uint32]string{1003: "gamma"}, lookupName)
	if err == nil {
		t.Fatal("expected refusal for subuid entry matching numeric uid, got nil")
	}
	for _, want := range []string{"1003", "usermod --del-subuids 165536-231071 seat-gamma"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err.Error(), want)
		}
	}

	// Malformed lines are refused even if no locked account appears.
	badLines := []struct {
		name string
		data string
	}{
		{"too few fields", "alice:100000\n"},
		{"too many fields", "alice:100000:65536:extra\n"},
		{"empty owner", ":100000:65536\n"},
		{"space in owner", "al ice:100000:65536\n"},
		{"bad start", "alice:abc:65536\n"},
		{"negative start", "alice:-1:65536\n"},
		{"bad count", "alice:100000:abc\n"},
		{"negative count", "alice:100000:-5\n"},
		{"garbage", "not-a-subuid-line\n"},
	}
	for _, tc := range badLines {
		t.Run("malformed/"+tc.name, func(t *testing.T) {
			if err := checkSubUIDs([]byte(tc.data), map[uint32]string{1001: "alpha"}, lookupName); err == nil {
				t.Fatalf("expected error for malformed subuid %q, got nil", tc.data)
			}
		})
	}

	// File handling: missing = ok, unreadable (directory) = refuse, present with range = refuse.
	dir := t.TempDir()
	missing := filepath.Join(dir, "no-such-subuid")
	if err := checkSubUIDFile(missing, map[uint32]string{1001: "alpha"}, lookupName); err != nil {
		t.Fatalf("missing subuid file should be allowed, got: %v", err)
	}
	if err := checkSubUIDFile(dir, map[uint32]string{1001: "alpha"}, lookupName); err == nil {
		t.Fatal("unreadable subuid path (directory) should be refused, got nil")
	}

	// The exported check, with the real account lookup.
	nobody, err := lookupLocalUser("nobody")
	if err != nil {
		t.Fatal(err)
	}
	subPath := filepath.Join(dir, "subuid")
	oldPath := etcSubUIDPath
	etcSubUIDPath = subPath
	t.Cleanup(func() { etcSubUIDPath = oldPath })
	for owner, refused := range map[string]bool{"nobody": true, "someone-else": false} {
		if err := os.WriteFile(subPath, []byte(owner+":100000:65536\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := CheckSubUIDs(map[uint32]string{nobody: "alpha"}); (err != nil) != refused {
			t.Fatalf("range of %s: CheckSubUIDs = %v, want refused %v", owner, err, refused)
		}
	}
}

func startWebSocketCapableUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == keyringHealth {
			_, _ = io.WriteString(w, "ok\n")
			return
		}
		if isWebSocketUpgrade(r) {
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
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Upstream-Token: " + r.Header.Get(TokenHeader) + "\r\n\r\n")
			_ = brw.Flush()
			// Echo one line and close.
			line, err := brw.ReadString('\n')
			if err == nil {
				_, _ = brw.WriteString("echo:" + line)
				_ = brw.Flush()
			}
			return
		}
		_, _ = io.WriteString(w, "ok:"+r.Header.Get(TokenHeader)+":"+r.URL.Path)
	}))
}

func dialUIDRoleWS(t *testing.T, addr, path string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", path, addr)
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write ws req: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read ws resp: %v", err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		_, _ = io.WriteString(conn, "ping\n")
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read ws echo: %v", err)
		}
		return resp.StatusCode, strings.TrimSpace(line)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, strings.TrimSpace(string(body))
}

func TestUIDRoleDecisionTable(t *testing.T) {
	upstream := startWebSocketCapableUpstream(t)
	defer upstream.Close()

	// Note: role "gamma" is mapped to uid 1003 but has NO token file yet (allowed).
	rl := New(mustUpstream(t, upstream.URL), map[string]string{
		"phobos": tokenPhobos,
		"joltra": tokenJoltra,
	})

	var currentUID atomic.Int64
	var lookupErr atomic.Bool
	rl.SetUIDRoles(map[uint32]string{
		1001: "phobos",
		1003: "gamma",
	})
	rl.peerUIDLookup = func(client, server net.Addr) (uint32, error) {
		if lookupErr.Load() {
			return 0, errors.New("simulated lookup failure")
		}
		return uint32(currentUID.Load()), nil
	}

	srv := httptest.NewUnstartedServer(rl)
	srv.Config.ConnContext = rl.ConnContext
	srv.Start()
	defer srv.Close()

	hostAddr := strings.TrimPrefix(srv.URL, "http://")

	get := func(path string) (int, string) {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(b))
	}

	type tc struct {
		name       string
		uid        int64
		failLookup bool
		path       string
		ws         bool
		wantCode   int
		wantSub    string
	}
	cases := []tc{
		// Mapped UID (1001 -> phobos)
		{"mapped/own role", 1001, false, "/phobos/svc/x", false, 200, "ok:" + tokenPhobos + ":/svc/x"},
		{"mapped/other role", 1001, false, "/joltra/svc/x", false, 403, "relay: this account may use only role phobos"},
		{"mapped/unknown role", 1001, false, "/no-such-role/svc/x", false, 403, "relay: this account may use only role phobos"},
		{"mapped/health", 1001, false, HealthPath, false, 200, "ok: keyring reachable"},
		{"mapped/ws own role", 1001, false, "/phobos/svc/ws", true, 101, "echo:ping"},
		{"mapped/ws other role", 1001, false, "/joltra/svc/ws", true, 403, "relay: this account may use only role phobos"},
		{"mapped/ws unknown role", 1001, false, "/no-such-role/svc/ws", true, 403, "relay: this account may use only role phobos"},

		// Mapped UID whose role has no token yet (1003 -> gamma)
		{"mapped-no-token/own role", 1003, false, "/gamma/svc/x", false, 403, "relay: no token for role gamma"},
		{"mapped-no-token/other role", 1003, false, "/phobos/svc/x", false, 403, "relay: this account may use only role gamma"},

		// Unmapped UID (2000)
		{"unmapped/own role", 2000, false, "/phobos/svc/x", false, 200, "ok:" + tokenPhobos + ":/svc/x"},
		{"unmapped/other role", 2000, false, "/joltra/svc/x", false, 200, "ok:" + tokenJoltra + ":/svc/x"},
		{"unmapped/unknown role", 2000, false, "/no-such-role/svc/x", false, 403, "relay: no token for role no-such-role"},
		{"unmapped/health", 2000, false, HealthPath, false, 200, "ok: keyring reachable"},
		{"unmapped/ws", 2000, false, "/joltra/svc/ws", true, 101, "echo:ping"},

		// Unknown UID (lookup failed -> fail closed)
		{"unknown/own role", 0, true, "/phobos/svc/x", false, 403, "relay: cannot tell which local account is calling"},
		{"unknown/other role", 0, true, "/joltra/svc/x", false, 403, "relay: cannot tell which local account is calling"},
		{"unknown/unknown role", 0, true, "/no-such-role/svc/x", false, 403, "relay: cannot tell which local account is calling"},
		{"unknown/health", 0, true, HealthPath, false, 200, "ok: keyring reachable"},
		{"unknown/ws", 0, true, "/phobos/svc/ws", true, 403, "relay: cannot tell which local account is calling"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			currentUID.Store(c.uid)
			lookupErr.Store(c.failLookup)
			var code int
			var body string
			if c.ws {
				code, body = dialUIDRoleWS(t, hostAddr, c.path)
			} else {
				code, body = get(c.path)
			}
			if code != c.wantCode || !strings.Contains(body, c.wantSub) {
				t.Fatalf("got (%d, %q), want (%d, containing %q)", code, body, c.wantCode, c.wantSub)
			}
		})
	}
}

func TestUIDRoleMissingConnContextFailsClosed(t *testing.T) {
	upstream := startWebSocketCapableUpstream(t)
	defer upstream.Close()

	rl := New(mustUpstream(t, upstream.URL), map[string]string{"phobos": tokenPhobos})
	rl.SetUIDRoles(map[uint32]string{1001: "phobos"})
	rl.peerUIDLookup = func(net.Addr, net.Addr) (uint32, error) {
		return 1001, nil
	}

	// Direct ServeHTTP without ConnContext must fail closed for proxied calls.
	w := do(rl, http.MethodGet, "/phobos/svc/x", nil)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "relay: cannot tell which local account is calling") {
		t.Fatalf("direct ServeHTTP without ConnContext: got (%d, %q)", w.Code, w.Body.String())
	}
	// Health still works.
	wh := do(rl, http.MethodGet, HealthPath, nil)
	if wh.Code != http.StatusOK {
		t.Fatalf("health without ConnContext: got (%d, %q)", wh.Code, wh.Body.String())
	}
}

func TestUIDRoleRefusesBeforeDialWait(t *testing.T) {
	// Pick a closed port so any dial would hit ECONNREFUSED and trigger dial retry.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	ln.Close()

	rl := newRelay(mustUpstream(t, "http://"+deadAddr), map[string]string{
		"phobos": tokenPhobos,
		"joltra": tokenJoltra,
	}, dialRetry{window: 10 * time.Second, initial: 100 * time.Millisecond, maxWait: 500 * time.Millisecond})
	rl.SetUIDRoles(map[uint32]string{1001: "phobos"})
	rl.peerUIDLookup = func(net.Addr, net.Addr) (uint32, error) {
		return 1001, nil
	}

	req := httptest.NewRequest(http.MethodGet, "/joltra/svc/x", nil)
	req = req.WithContext(context.WithValue(req.Context(), peerUIDKey{}, peerUIDResult{uid: 1001, ok: true}))
	w := httptest.NewRecorder()

	start := time.Now()
	rl.ServeHTTP(w, req)
	elapsed := time.Since(start)

	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "relay: this account may use only role phobos") {
		t.Fatalf("got (%d, %q), want 403 role refusal", w.Code, w.Body.String())
	}
	if elapsed > time.Second {
		t.Fatalf("refusal took %v, expected immediate refusal before dial wait", elapsed)
	}
}

func TestUIDRoleNewConnectionDoesNotInheritIdentity(t *testing.T) {
	upstream := startWebSocketCapableUpstream(t)
	defer upstream.Close()

	rl := New(mustUpstream(t, upstream.URL), map[string]string{
		"phobos": tokenPhobos,
		"joltra": tokenJoltra,
	})

	var calls atomic.Int32
	rl.SetUIDRoles(map[uint32]string{
		1001: "phobos",
		1002: "joltra",
	})
	rl.peerUIDLookup = func(client, server net.Addr) (uint32, error) {
		if calls.Add(1) == 1 {
			return 1001, nil
		}
		return 1002, nil
	}

	srv := httptest.NewUnstartedServer(rl)
	srv.Config.ConnContext = rl.ConnContext
	srv.Start()
	defer srv.Close()

	// Connection 1 (uid 1001 -> phobos): phobos allowed, joltra refused.
	c1 := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	r1, err := c1.Get(srv.URL + "/phobos/svc/1")
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != 200 {
		t.Fatalf("conn 1 /phobos: got %d, want 200", r1.StatusCode)
	}

	// Connection 2 (uid 1002 -> joltra): phobos must be refused, joltra allowed.
	c2 := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	r2, err := c2.Get(srv.URL + "/phobos/svc/2")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 403 {
		t.Fatalf("conn 2 /phobos: got %d, want 403 (must not inherit conn 1 identity)", r2.StatusCode)
	}
	if calls.Load() != 2 {
		t.Fatalf("lookup called %d times, want 2", calls.Load())
	}
}
