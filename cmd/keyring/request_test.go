package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/requests"
)

func TestFileRequestRefusalPrintsNoRequestIDAndAddsCLIHint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"agent phobos exists with a different token fingerprint; a request cannot change its token","code":"agent_exists"}`))
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	err := fileRequest(srv.URL, "phobos", []string{"api"}, nil, nil, "need api", t.TempDir(), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "agent phobos exists with a different token fingerprint") || !strings.Contains(err.Error(), "drop --new to request more services with its current token") {
		t.Fatalf("err = %v, want human text + drop --new CLI hint", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("refused request printed to stdout: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "reload the relay") || !strings.Contains(stderr.String(), "docker kill -s HUP") {
		t.Fatalf("refused request after creating token omitted reload notice on stderr: %q", stderr.String())
	}

	// An unrelated 400 echoing the prose without code="agent_exists" must not trigger the CLI hint.
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Bad Request: note says a request cannot change its token", http.StatusBadRequest)
	}))
	defer plainSrv.Close()
	stdout.Reset()
	stderr.Reset()
	err = fileRequest(plainSrv.URL, "phobos", []string{"api"}, nil, nil, "need api", t.TempDir(), &stdout, &stderr)
	if err == nil || strings.Contains(err.Error(), "drop --new") {
		t.Fatalf("unrelated 400 without agent_exists code showed --new hint: %v", err)
	}
}

func TestFileRequest503Then202RetryShowsReloadNotice(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "Service Unavailable: busy", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"req-42"}`))
	}))
	defer srv.Close()

	tokensDir := t.TempDir()

	// First call: 503 after creating the token file on disk.
	var stdout1, stderr1 bytes.Buffer
	err := fileRequest(srv.URL, "newrole", []string{"api"}, nil, nil, "need api", tokensDir, &stdout1, &stderr1)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("first call err = %v, want 503", err)
	}
	if stdout1.Len() != 0 {
		t.Fatalf("503 printed to stdout: %q", stdout1.String())
	}
	if !strings.Contains(stderr1.String(), "made ") || !strings.Contains(stderr1.String(), "reload the relay") {
		t.Fatalf("503 omitted token creation / reload notice on stderr: %q", stderr1.String())
	}

	// Second call: reuses the token file and gets 202; must still print the reload notice and request id.
	var stdout2, stderr2 bytes.Buffer
	if err := fileRequest(srv.URL, "newrole", []string{"api"}, nil, nil, "need api", tokensDir, &stdout2, &stderr2); err != nil {
		t.Fatalf("retry err = %v", err)
	}
	got := stdout2.String() + stderr2.String()
	if !strings.Contains(got, "reload the relay") {
		t.Fatalf("202 retry omitted reload notice: stdout=%q stderr=%q", stdout2.String(), stderr2.String())
	}
	if !strings.Contains(stdout2.String(), "request req-42 filed") {
		t.Fatalf("202 retry missing request id on stdout: %q", stdout2.String())
	}
}

func TestRequestCLIBitcoinProposal(t *testing.T) {
	var gotBody []byte
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		gotBody = buf.Bytes()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"btc-req-1"}`))
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"request", "--upstream", srv.URL, "--role", "ordstudio-pixel",
		"--new-service", "btc-signet", "--auth", "bitcoin-psbt-sign", "--network", "signet",
		"--note", "signet wallet"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("signet proposal exit=%d stderr=%q", code, stderr.String())
	}
	if calls != 1 {
		t.Fatalf("expected 1 server call, got %d", calls)
	}
	var req requests.Request
	if err := json.Unmarshal(gotBody, &req); err != nil {
		t.Fatalf("decode request JSON %q: %v", gotBody, err)
	}
	if req.Role != "ordstudio-pixel" || req.Note != "signet wallet" || req.NewService == nil {
		t.Fatalf("unexpected request: %+v", req)
	}
	ns := req.NewService
	if ns.Name != "btc-signet" || ns.Auth != "bitcoin-psbt-sign" || ns.Network != "signet" || ns.Base != "" || ns.Header != "" || ns.Param != "" || ns.Scheme != "" {
		t.Fatalf("unexpected new_service: %+v", ns)
	}
	if !strings.Contains(stdout.String(), "request btc-req-1 filed") || !strings.Contains(stdout.String(), "signet bitcoin-psbt-sign") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}

	// Mainnet must be refused locally before contacting the server.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"request", "--upstream", srv.URL, "--role", "ordstudio-pixel",
		"--new-service", "btc-main", "--auth", "bitcoin-psbt-sign", "--network", "mainnet"},
		strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("mainnet proposal unexpectedly succeeded: stdout=%q", stdout.String())
	}
	if calls != 1 {
		t.Fatalf("mainnet proposal contacted server (%d calls)", calls)
	}
	if !strings.Contains(stderr.String(), "mainnet") {
		t.Fatalf("mainnet refusal missing clear message: %q", stderr.String())
	}

	// Base with bitcoin proposal must be refused locally.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"request", "--upstream", srv.URL, "--role", "ordstudio-pixel",
		"--new-service", "btc-signet", "--auth", "bitcoin-psbt-sign", "--network", "signet",
		"--base", "https://api.example.com"},
		strings.NewReader(""), &stdout, &stderr)
	if code == 0 || calls != 1 {
		t.Fatalf("bitcoin proposal with --base: exit=%d calls=%d stderr=%q", code, calls, stderr.String())
	}
}

func TestRequestCLIR2Proposal(t *testing.T) {
	var gotBody []byte
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		gotBody = buf.Bytes()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"r2-req-1"}`))
	}))
	defer srv.Close()

	acct := "0123456789abcdef0123456789abcdef"
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"request", "--upstream", srv.URL, "--role", "phobos",
		"--new-service", "r2-workspace", "--auth", "r2-temp-credentials",
		"--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "workspace/",
		"--r2-permission", "object-read-write", "--r2-ttl", "300", "--r2-jurisdiction", "eu",
		"--note", "workspace sync",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("r2 proposal exit=%d stderr=%q", code, stderr.String())
	}
	if calls != 1 {
		t.Fatalf("expected 1 server call, got %d", calls)
	}
	var req requests.Request
	if err := json.Unmarshal(gotBody, &req); err != nil {
		t.Fatalf("decode request JSON %q: %v", gotBody, err)
	}
	if req.Role != "phobos" || req.Note != "workspace sync" || req.NewService == nil || req.NewService.R2 == nil {
		t.Fatalf("unexpected request: %+v", req)
	}
	r2c := req.NewService.R2
	if req.NewService.Name != "r2-workspace" || req.NewService.Auth != "r2-temp-credentials" ||
		r2c.AccountID != acct || r2c.Bucket != "my-bucket" || r2c.Prefix != "workspace/" ||
		r2c.Permission != "object-read-write" || r2c.TTLSeconds != 300 || r2c.Jurisdiction != "eu" {
		t.Fatalf("unexpected r2 proposal: %+v %+v", req.NewService, r2c)
	}
	if !strings.Contains(stdout.String(), "request r2-req-1 filed") || !strings.Contains(stdout.String(), "r2-temp-credentials my-bucket/workspace/") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}

	// Refused locally without contacting the server.
	refusedCases := map[string][]string{
		"base with r2":       {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "r2-x", "--auth", "r2-temp-credentials", "--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "a/", "--r2-permission", "object-read-only", "--base", "https://api.example.com"},
		"header with r2":     {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "r2-x", "--auth", "r2-temp-credentials", "--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "a/", "--r2-permission", "object-read-only", "--header", "X-Key"},
		"param with r2":      {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "r2-x", "--auth", "r2-temp-credentials", "--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "a/", "--r2-permission", "object-read-only", "--param", "k"},
		"scheme with r2":     {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "r2-x", "--auth", "r2-temp-credentials", "--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "a/", "--r2-permission", "object-read-only", "--scheme", "Token"},
		"network with r2":    {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "r2-x", "--auth", "r2-temp-credentials", "--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "a/", "--r2-permission", "object-read-only", "--network", "signet"},
		"r2-bucket w bearer": {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "echo", "--auth", "bearer", "--base", "https://api.example.com", "--r2-bucket", "my-bucket"},
		"r2-ttl w bearer":    {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "echo", "--auth", "bearer", "--base", "https://api.example.com", "--r2-ttl", "300"},
		"r2 without new-svc": {"request", "--upstream", srv.URL, "--role", "phobos", "--r2-bucket", "my-bucket"},
		"bad prefix":         {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "r2-x", "--auth", "r2-temp-credentials", "--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "/", "--r2-permission", "object-read-only"},
		"admin permission":   {"request", "--upstream", srv.URL, "--role", "phobos", "--new-service", "r2-x", "--auth", "r2-temp-credentials", "--r2-account", acct, "--r2-bucket", "my-bucket", "--r2-prefix", "a/", "--r2-permission", "admin-read-write"},
	}
	for name, args := range refusedCases {
		stdout.Reset()
		stderr.Reset()
		code = run(args, strings.NewReader(""), &stdout, &stderr)
		if code == 0 {
			t.Errorf("%s: unexpectedly succeeded: stdout=%q", name, stdout.String())
		}
		if calls != 1 {
			t.Fatalf("%s: contacted server (%d calls)", name, calls)
		}
	}
}
