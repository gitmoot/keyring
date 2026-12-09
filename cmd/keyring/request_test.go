package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	if !strings.Contains(stderr.String(), "restart the relay") {
		t.Fatalf("refused request after creating token omitted restart notice on stderr: %q", stderr.String())
	}

	// A plain-text 400 (an older keyring, which has no codes) gets only the
	// generic hint, never "drop --new".
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Bad Request: note says a request cannot change its token", http.StatusBadRequest)
	}))
	defer plainSrv.Close()
	stdout.Reset()
	stderr.Reset()
	err = fileRequest(plainSrv.URL, "phobos", []string{"api"}, nil, nil, "need api", t.TempDir(), &stdout, &stderr)
	if err == nil || strings.Contains(err.Error(), "drop --new") || !strings.Contains(err.Error(), "use --new only for a role the keyring does not know yet") {
		t.Fatalf("plain 400: %v", err)
	}
	// A 400 with another code is the keyring's own words, no hint.
	codedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unknown service api","code":"unknown_service"}`))
	}))
	defer codedSrv.Close()
	err = fileRequest(codedSrv.URL, "phobos", []string{"api"}, nil, nil, "need api", t.TempDir(), &stdout, &stderr)
	if err == nil || strings.Contains(err.Error(), "--new") {
		t.Fatalf("coded 400: %v", err)
	}
}

func TestFileRequest503Then202RetryShowsRestartNotice(t *testing.T) {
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
	if !strings.Contains(stderr1.String(), "made ") || !strings.Contains(stderr1.String(), "restart the relay") {
		t.Fatalf("503 omitted token creation / restart notice on stderr: %q", stderr1.String())
	}

	// Second call: reuses the token file and gets 202; must still print the restart notice and request id.
	var stdout2, stderr2 bytes.Buffer
	if err := fileRequest(srv.URL, "newrole", []string{"api"}, nil, nil, "need api", tokensDir, &stdout2, &stderr2); err != nil {
		t.Fatalf("retry err = %v", err)
	}
	got := stdout2.String() + stderr2.String()
	if !strings.Contains(got, "restart the relay") {
		t.Fatalf("202 retry omitted restart notice: stdout=%q stderr=%q", stdout2.String(), stderr2.String())
	}
	if !strings.Contains(stdout2.String(), "request req-42 filed") {
		t.Fatalf("202 retry missing request id on stdout: %q", stdout2.String())
	}
}
