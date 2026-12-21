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
	if !strings.Contains(stderr.String(), "reload the relay so it uses it (systemctl reload keyring-relay; open streams stay up)") {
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
	if !strings.Contains(stderr1.String(), "made ") || !strings.Contains(stderr1.String(), "reload the relay so it uses it (systemctl reload keyring-relay; open streams stay up)") {
		t.Fatalf("503 omitted token creation / reload notice on stderr: %q", stderr1.String())
	}

	// Second call: reuses the token file and gets 202; must still print the reload notice and request id.
	var stdout2, stderr2 bytes.Buffer
	if err := fileRequest(srv.URL, "newrole", []string{"api"}, nil, nil, "need api", tokensDir, &stdout2, &stderr2); err != nil {
		t.Fatalf("retry err = %v", err)
	}
	got := stdout2.String() + stderr2.String()
	if !strings.Contains(got, "reload the relay so it uses it (systemctl reload keyring-relay; open streams stay up)") {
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
