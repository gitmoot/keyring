package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/server"
)

func TestCLIRequestClientCredentials(t *testing.T) {
	var got requests.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != server.RequestsPath {
			t.Errorf("path = %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"req-cc-1"}`))
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"request",
		"--upstream", srv.URL,
		"--role", "agent",
		"--new-service", "cloud-api",
		"--base", "https://api.example.com",
		"--auth", policy.AuthOAuth2ClientCredentials,
		"--token-url", "https://api.example.com/v1/oauth2/token",
		"--client-id", "example-client",
		"--token-scope", "compute:read",
		"--token-body", "json",
		"--note", "read availability",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d, stderr=%s", code, stderr.String())
	}
	if got.NewService == nil || got.NewService.ClientCredentials == nil {
		t.Fatalf("missing new_service.client_credentials: %+v", got.NewService)
	}
	cc := got.NewService.ClientCredentials
	if cc.TokenURL != "https://api.example.com/v1/oauth2/token" || cc.ClientID != "example-client" ||
		cc.Scope != "compute:read" || cc.Body != "json" {
		t.Fatalf("unexpected client_credentials: %+v", cc)
	}

	// Refused combinations.
	for name, args := range map[string][]string{
		"token-url with bearer": {"request", "--upstream", srv.URL, "--role", "agent", "--new-service", "s", "--base", "https://api.example.com", "--auth", "bearer", "--token-url", "https://api.example.com/token"},
		"header with cc":        {"request", "--upstream", srv.URL, "--role", "agent", "--new-service", "s", "--base", "https://api.example.com", "--auth", "oauth2-client-credentials", "--token-url", "https://api.example.com/token", "--client-id", "c", "--header", "X-Key"},
		"missing new-service":   {"request", "--upstream", srv.URL, "--role", "agent", "--service", "s", "--token-url", "https://api.example.com/token"},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if code := run(args, strings.NewReader(""), &out, &errBuf); code == 0 {
				t.Fatalf("expected non-zero exit for %s", name)
			}
		})
	}
}
