package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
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

func TestRunRelaySIGHUPRightAfterStart(t *testing.T) {
	if os.Getenv("KEYRING_TEST_RELAY_SIGHUP") == "1" {
		// Ensure default SIGHUP disposition even if the parent test runner ignored SIGHUP.
		signal.Reset(syscall.SIGHUP)
		beforeRelayLoad = func() {
			fmt.Fprintln(os.Stdout, "ready")
			br := bufio.NewReader(os.Stdin)
			_, _ = br.ReadString('\n')
		}
		err := runRelay(os.Getenv("KEYRING_TEST_LISTEN"), os.Getenv("KEYRING_TEST_UPSTREAM"), os.Getenv("KEYRING_TEST_TOKENS"), relayNotify{}, os.Stderr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "runRelay error: %v\n", err)
			os.Exit(2)
		}
		os.Exit(0)
	}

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

	cmd := exec.Command(os.Args[0], "-test.run=^TestRunRelaySIGHUPRightAfterStart$")
	cmd.Env = append(os.Environ(),
		"KEYRING_TEST_RELAY_SIGHUP=1",
		"KEYRING_TEST_LISTEN="+listenAddr,
		"KEYRING_TEST_UPSTREAM="+upstream.URL,
		"KEYRING_TEST_TOKENS="+tokensDir,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
	}()

	// Wait until runRelay has reached beforeRelayLoad (right before LoadTokens).
	outReader := bufio.NewReader(stdout)
	readyLine, err := outReader.ReadString('\n')
	if err != nil || strings.TrimSpace(readyLine) != "ready" {
		t.Fatalf("waiting for ready: line=%q err=%v", readyLine, err)
	}

	// Send SIGHUP before LoadTokens runs. If SIGHUP was not registered at the
	// top of runRelay, this kills the child immediately.
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}
	time.Sleep(25 * time.Millisecond)

	// Unblock beforeRelayLoad so runRelay finishes loading and starts serving.
	_, _ = io.WriteString(stdin, "go\n")
	stdin.Close()

	// Collect stderr lines until both startup and the buffered reload are logged.
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	var sawStart, sawReload bool
	var logBuf []string
	timeout := time.After(5 * time.Second)
	for !(sawStart && sawReload) {
		select {
		case line, ok := <-lines:
			if !ok {
				err := cmd.Wait()
				t.Fatalf("relay exited early (%v) before start+reload; stderr=%q", err, strings.Join(logBuf, "\n"))
			}
			logBuf = append(logBuf, line)
			if strings.Contains(line, "keyring relay on ") {
				sawStart = true
			}
			if strings.Contains(line, "reloaded: 1 roles") {
				sawReload = true
			}
		case <-timeout:
			t.Fatalf("timed out waiting for start+reload; stderr=%q", strings.Join(logBuf, "\n"))
		}
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("relay exited with error on SIGTERM: %v; stderr=%q", err, strings.Join(logBuf, "\n"))
	}
}
