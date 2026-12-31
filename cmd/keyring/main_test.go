package main

import (
	"bytes"
	"context"
	"fmt"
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

	"github.com/gitmoot/keyring/internal/relay"
	"github.com/gitmoot/keyring/internal/store"
)

func TestOpenAuditRefusesAFileOthersCanRead(t *testing.T) {
	dir := t.TempDir()
	fresh := filepath.Join(dir, "new.log")
	f, err := openAudit(fresh)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if info, _ := os.Stat(fresh); info.Mode().Perm() != 0o600 {
		t.Fatalf("new audit log mode %04o", info.Mode().Perm())
	}
	open := filepath.Join(dir, "open.log")
	if err := os.WriteFile(open, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Set the mode explicitly: WriteFile applies the umask.
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := openAudit(open); err == nil {
		f.Close()
		t.Fatal("audit log readable by others was accepted")
	}
}

func TestCheckWarnsOnMissingKeyAndFailsOnInvalidRule(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "keys.json")
	if err := store.SetAll(storePath, map[string]string{"PRESENT_KEY": "secret"}); err != nil {
		t.Fatal(err)
	}
	accessPath := filepath.Join(dir, "access.json")
	if err := os.WriteFile(accessPath, []byte(`{
		"services": {
			"present": {"base": "https://present.example", "key": "PRESENT_KEY", "auth": "bearer"},
			"missing": {"base": "https://missing.example", "key": "MISSING_KEY", "auth": "bearer"}
		},
		"roles": {}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.log")
	validRules := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(validRules, []byte(`{
		"listen": "127.0.0.1:7701",
		"allow_sources": ["127.0.0.1/32"],
		"audit_log": "`+auditPath+`",
		"access_file": "`+accessPath+`"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"check", "--config", validRules, "--store", storePath}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("check with missing key exited %d (stdout=%q stderr=%q), want 0", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "warning: keys not in the store") || !strings.Contains(out.String(), "MISSING_KEY") {
		t.Fatalf("check stdout = %q, want warning naming MISSING_KEY", out.String())
	}

	badAccessPath := filepath.Join(dir, "bad-access.json")
	if err := os.WriteFile(badAccessPath, []byte(`{
		"services": {
			"bad": {"base": "http://not-https.example", "key": "PRESENT_KEY", "auth": "bearer"}
		},
		"roles": {}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidRules := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(invalidRules, []byte(`{
		"listen": "127.0.0.1:7701",
		"allow_sources": ["127.0.0.1/32"],
		"audit_log": "`+auditPath+`",
		"access_file": "`+badAccessPath+`"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{"check", "--config", invalidRules, "--store", storePath}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("check with invalid rule exited 0 (stdout=%q stderr=%q), want non-zero", out.String(), errOut.String())
	}
}

func TestCheckEVMWithoutStore(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	access := filepath.Join(dir, "access.json")
	if err := os.WriteFile(rules, fmt.Appendf(nil, `{
		"listen":"127.0.0.1:7701", "allow_sources":["127.0.0.1"],
		"audit_log":%q, "access_file":%q
	}`, filepath.Join(dir, "audit.log"), access), 0o600); err != nil {
		t.Fatal(err)
	}
	writeService := func(key string) {
		t.Helper()
		if err := os.WriteFile(access, fmt.Appendf(nil, `{
			"services":{"wallet":{"auth":"evm-polymarket","key":%q}}, "roles":{}
		}`, key), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeService("WALLET")
	var out bytes.Buffer
	if err := check(rules, "", &out); err != nil || !strings.Contains(out.String(), "rules ok:") || strings.Contains(out.String(), "in the store") {
		t.Fatalf("rules only: %v, output %q", err, out.String())
	}

	empty := filepath.Join(dir, "keys.json")
	if err := store.SetAll(empty, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if err := check(rules, empty, io.Discard); err == nil || !strings.Contains(err.Error(), "owner-generated EVM key") {
		t.Fatalf("empty store must fail the signer check, got %v", err)
	}

	writeService("WALLET.1")
	if err := check(rules, "", io.Discard); err == nil || !strings.Contains(err.Error(), "unnumbered") {
		t.Fatalf("rules alone must reject a numbered EVM key, got %v", err)
	}
}

func TestReloadTokensKeepsOldTokensOnBadDirAndLogsChanges(t *testing.T) {
	const (
		tokenAlpha = "alpha-token-0123456789abcdef"
		tokenBeta  = "beta-token-fedcba9876543210"
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get(relay.TokenHeader))
	}))
	defer upstream.Close()
	u, err := relay.CheckUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	parent := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	tokensDir := filepath.Join(parent, "tokens")
	if err := os.Mkdir(tokensDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tokensDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokensDir, "alpha.token"), []byte(tokenAlpha+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	initial, err := relay.LoadTokens(tokensDir)
	if err != nil {
		t.Fatal(err)
	}
	rl := relay.New(u, initial)

	call := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		rl.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}

	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	// Bad directory (missing) must be refused and keep the old tokens.
	if err := reloadTokens(filepath.Join(parent, "missing"), rl, logf); err == nil {
		t.Fatal("reloadTokens on missing dir succeeded, want error")
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "reload refused") {
		t.Fatalf("missing-dir log = %q, want one refusal line", logs)
	}
	if w := call("/alpha/svc/ping"); w.Code != http.StatusOK || w.Body.String() != tokenAlpha {
		t.Fatalf("after missing-dir reload alpha = %d %q, want 200 %q", w.Code, w.Body.String(), tokenAlpha)
	}

	// Bad token file in the real dir must be refused without logging any token, keeping old tokens.
	logs = nil
	badFile := filepath.Join(tokensDir, "broken.token")
	if err := os.WriteFile(badFile, []byte("short-bad-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloadTokens(tokensDir, rl, logf); err == nil {
		t.Fatal("reloadTokens with bad token file succeeded, want error")
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "reload refused") {
		t.Fatalf("bad-file log = %q, want one refusal line", logs)
	}
	if strings.Contains(logs[0], "short-bad-token") || strings.Contains(logs[0], tokenAlpha) {
		t.Fatalf("refusal log leaked token material: %q", logs[0])
	}
	if w := call("/alpha/svc/ping"); w.Code != http.StatusOK || w.Body.String() != tokenAlpha {
		t.Fatalf("after bad-file reload alpha = %d %q, want 200 %q", w.Code, w.Body.String(), tokenAlpha)
	}

	// Valid reload: replace alpha with beta.
	logs = nil
	if err := os.Remove(badFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(tokensDir, "alpha.token")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokensDir, "beta.token"), []byte(tokenBeta+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloadTokens(tokensDir, rl, logf); err != nil {
		t.Fatalf("valid reloadTokens err = %v", err)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "1 roles") || !strings.Contains(logs[0], "added: beta") || !strings.Contains(logs[0], "removed: alpha") || !strings.Contains(logs[0], "changed: none") {
		t.Fatalf("valid reload log = %q, want role count + added/removed/changed names", logs)
	}
	if strings.Contains(logs[0], tokenAlpha) || strings.Contains(logs[0], tokenBeta) {
		t.Fatalf("success log leaked token material: %q", logs[0])
	}
	if w := call("/beta/svc/ping"); w.Code != http.StatusOK || w.Body.String() != tokenBeta {
		t.Fatalf("after valid reload beta = %d %q, want 200 %q", w.Code, w.Body.String(), tokenBeta)
	}
	if w := call("/alpha/svc/ping"); w.Code != http.StatusForbidden {
		t.Fatalf("after valid reload removed alpha = %d, want 403", w.Code)
	}

	// Rotate beta's token in place: log must name changed: beta, never the token.
	const tokenBeta2 = "beta-token-rotated-0123456789abcd"
	logs = nil
	if err := os.WriteFile(filepath.Join(tokensDir, "beta.token"), []byte(tokenBeta2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloadTokens(tokensDir, rl, logf); err != nil {
		t.Fatalf("rotate reloadTokens err = %v", err)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "added: none") || !strings.Contains(logs[0], "removed: none") || !strings.Contains(logs[0], "changed: beta") {
		t.Fatalf("rotate reload log = %q, want changed: beta", logs)
	}
	if strings.Contains(logs[0], tokenBeta) || strings.Contains(logs[0], tokenBeta2) {
		t.Fatalf("rotate log leaked token material: %q", logs[0])
	}
	if w := call("/beta/svc/ping"); w.Code != http.StatusOK || w.Body.String() != tokenBeta2 {
		t.Fatalf("after rotate reload beta = %d %q, want 200 %q", w.Code, w.Body.String(), tokenBeta2)
	}
}

type lineWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	lines chan string
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	for {
		b := w.buf.Bytes()
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			break
		}
		line := string(b[:i])
		w.buf.Next(i + 1)
		w.lines <- line
	}
	return n, err
}

func TestServeRelayProcessesQueuedSIGHUPBeforeLoad(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	parent := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	tokensDir := filepath.Join(parent, "tokens")
	if err := os.Mkdir(tokensDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tokensDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokensDir, "alpha.token"), []byte("alpha-token-0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := ln.Addr().String()
	ln.Close()

	// Queue a SIGHUP before serveRelay loads tokens, as signal.Notify would if a
	// reload arrived during startup.
	hup := make(chan os.Signal, 1)
	hup <- syscall.SIGHUP

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stderr := &lineWriter{lines: make(chan string, 16)}
	done := make(chan error, 1)
	go func() {
		done <- serveRelay(ctx, listenAddr, upstream.URL, tokensDir, nil, relayNotify{}, hup, stderr)
	}()

	var sawStart, sawReload bool
	var logBuf []string
	timeout := time.After(5 * time.Second)
	for !(sawStart && sawReload) {
		select {
		case line := <-stderr.lines:
			logBuf = append(logBuf, line)
			if strings.Contains(line, "keyring relay on ") {
				sawStart = true
			}
			if strings.Contains(line, "reloaded: 1 roles") {
				sawReload = true
			}
		case err := <-done:
			t.Fatalf("serveRelay exited early (%v) before start+reload; stderr=%q", err, strings.Join(logBuf, "\n"))
		case <-timeout:
			cancel()
			t.Fatalf("timed out waiting for start+reload; stderr=%q", strings.Join(logBuf, "\n"))
		}
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serveRelay returned error on shutdown: %v; stderr=%q", err, strings.Join(logBuf, "\n"))
	}
}

func TestServeRelayUIDRoleValidation(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	tokensDir := filepath.Join(parent, "tokens")
	if err := os.Mkdir(tokensDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokensDir, "alpha.token"), []byte("alpha-token-0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	hup := make(chan os.Signal, 1)
	var stderr bytes.Buffer
	err := serveRelay(context.Background(), "127.0.0.1:0", "http://127.0.0.1:1", tokensDir, []string{"0=alpha"}, relayNotify{}, hup, &stderr)
	if err == nil {
		t.Fatal("expected error for --uid-role 0=alpha, got nil")
	}
	if !strings.Contains(err.Error(), "uid 0") && !strings.Contains(err.Error(), "only supported on Linux") {
		t.Fatalf("unexpected error: %v", err)
	}
}
