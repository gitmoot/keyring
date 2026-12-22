package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/r2"
)

const (
	r2TestPath   = "/_keyring/r2/r2-workspace/credentials"
	r2AccountID  = "0123456789abcdef0123456789abcdef"
	r2ParentID   = "aabbccddeeff00112233445566778899"
	r2ParentSec  = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	r2StoredKey  = r2ParentID + ":" + r2ParentSec
	r2OtherToken = "other-agent-token"
)

func r2TestConfig(t *testing.T, daily int) *policy.Config {
	t.Helper()
	var access policy.AccessList
	raw := `{
		"services": {
			"r2-workspace": {
				"key": "R2_WORKSPACE",
				"auth": "r2-temp-credentials",
				"r2": {
					"account_id": "` + r2AccountID + `",
					"bucket": "my-bucket",
					"prefix": "workspace/",
					"permission": "object-read-write",
					"ttl_seconds": 900,
					"jurisdiction": "eu"
				}
			}
		},
		"roles": {}
	}`
	if err := json.Unmarshal([]byte(raw), &access); err != nil {
		t.Fatal(err)
	}
	access.Roles["phobos"] = policy.Role{
		TokenSHA256: tokenHash(testToken),
		Access: map[string]policy.Access{
			"r2-workspace": {Methods: []string{"POST"}, Paths: []string{"/"}, DailyRequests: daily},
		},
	}
	access.Roles["ungranted"] = policy.Role{
		TokenSHA256: tokenHash(r2OtherToken),
		Access:      map[string]policy.Access{},
	}
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{caller, "127.0.0.1"},
			AuditLog:     "audit.log",
		},
		AccessList: access,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestR2CredentialsSuccessAndAudit(t *testing.T) {
	fixedNow := time.Date(2026, 12, 22, 17, 0, 0, 500_000_000, time.UTC)
	for _, body := range []string{"", "{}", "  { }  "} {
		t.Run("body="+body, func(t *testing.T) {
			var audit bytes.Buffer
			h := New(r2TestConfig(t, 10), map[string]string{"R2_WORKSPACE": r2StoredKey}, &audit)
			h.now = func() time.Time { return fixedNow }

			w := signCall(h, http.MethodPost, r2TestPath, body, testToken)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", w.Code, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
			}

			var cred r2.Credential
			if err := json.Unmarshal(w.Body.Bytes(), &cred); err != nil {
				t.Fatal(err)
			}
			if cred.Version != 1 || cred.AccessKeyId != r2ParentID || cred.Region != "auto" ||
				cred.Bucket != "my-bucket" || cred.Prefix != "workspace/" || cred.Permission != "object-read-write" ||
				cred.Expiration != "2026-12-22T17:15:00Z" ||
				cred.Endpoint != "https://"+r2AccountID+".eu.r2.cloudflarestorage.com" {
				t.Fatalf("unexpected credential response: %+v", cred)
			}

			// Decode session token and verify JWT contains paths claim.
			rawSess, err := base64.StdEncoding.DecodeString(cred.SessionToken)
			if err != nil {
				t.Fatal(err)
			}
			jwtStr, ok := strings.CutPrefix(string(rawSess), "jwt/")
			if !ok {
				t.Fatalf("session token missing jwt/ prefix")
			}
			parts := strings.Split(jwtStr, ".")
			if len(parts) != 3 {
				t.Fatalf("invalid JWT parts: %d", len(parts))
			}
			claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			var claims struct {
				Paths *struct {
					PrefixPaths []string `json:"prefixPaths"`
					ObjectPaths []string `json:"objectPaths"`
				} `json:"paths"`
			}
			if err := json.Unmarshal(claimsJSON, &claims); err != nil {
				t.Fatal(err)
			}
			if claims.Paths == nil || len(claims.Paths.PrefixPaths) != 1 || claims.Paths.PrefixPaths[0] != "workspace/" {
				t.Fatalf("missing or wrong paths claim: %+v", claims.Paths)
			}

			// Audit check: required fields present, NO secret material anywhere.
			auditText := audit.String()
			for _, secret := range []string{r2ParentSec, jwtStr, cred.SessionToken, cred.SecretAccessKey} {
				if strings.Contains(auditText, secret) {
					t.Fatalf("audit leaked secret material")
				}
			}
			var rec auditRecord
			if err := json.Unmarshal(bytes.TrimSpace(audit.Bytes()), &rec); err != nil {
				t.Fatal(err)
			}
			if rec.Role != "phobos" || rec.Service != "r2-workspace" || rec.Status != http.StatusOK || rec.R2 == nil {
				t.Fatalf("audit record = %+v", rec)
			}
			if rec.R2.Action != "credentials" || rec.R2.Bucket != "my-bucket" || rec.R2.Prefix != "workspace/" ||
				rec.R2.Permission != "object-read-write" || rec.R2.ExpiresAt != "2026-12-22T17:15:00Z" {
				t.Fatalf("audit r2 = %+v", rec.R2)
			}
		})
	}
}

func TestR2CredentialsRefusals(t *testing.T) {
	t.Run("non-empty body refused 400", func(t *testing.T) {
		h := New(r2TestConfig(t, 10), map[string]string{"R2_WORKSPACE": r2StoredKey}, &bytes.Buffer{})
		for _, badBody := range []string{
			`{"prefix":"other/"}`,
			`{"ttl_seconds":60}`,
			`null`,
			`[]`,
			`{}{}`,
			`not-json`,
		} {
			w := signCall(h, http.MethodPost, r2TestPath, badBody, testToken)
			if w.Code != http.StatusBadRequest {
				t.Errorf("body %q: status = %d, want 400 (%s)", badBody, w.Code, w.Body.String())
			}
		}
	})

	t.Run("missing grant refused 403", func(t *testing.T) {
		h := New(r2TestConfig(t, 10), map[string]string{"R2_WORKSPACE": r2StoredKey}, &bytes.Buffer{})
		w := signCall(h, http.MethodPost, r2TestPath, "", r2OtherToken)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})

	t.Run("GET refused 405", func(t *testing.T) {
		h := New(r2TestConfig(t, 10), map[string]string{"R2_WORKSPACE": r2StoredKey}, &bytes.Buffer{})
		w := signCall(h, http.MethodGet, r2TestPath, "", testToken)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", w.Code)
		}
	})

	t.Run("daily limit enforced 429", func(t *testing.T) {
		h := New(r2TestConfig(t, 2), map[string]string{"R2_WORKSPACE": r2StoredKey}, &bytes.Buffer{})
		for i := 0; i < 2; i++ {
			if w := signCall(h, http.MethodPost, r2TestPath, "{}", testToken); w.Code != http.StatusOK {
				t.Fatalf("call %d: status = %d", i+1, w.Code)
			}
		}
		if w := signCall(h, http.MethodPost, r2TestPath, "{}", testToken); w.Code != http.StatusTooManyRequests {
			t.Fatalf("3rd call: status = %d, want 429", w.Code)
		}
	})

	t.Run("malformed stored key gives 503 naming key and format without leaking value", func(t *testing.T) {
		badSecret := "super-secret-wrong-format-value-99999"
		var audit bytes.Buffer
		h := New(r2TestConfig(t, 1), map[string]string{"R2_WORKSPACE": badSecret}, &audit)
		w := signCall(h, http.MethodPost, r2TestPath, "", testToken)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", w.Code)
		}
		msg := w.Body.String()
		if !strings.Contains(msg, "R2_WORKSPACE") || !strings.Contains(msg, "ACCESS_KEY_ID:SECRET_ACCESS_KEY") {
			t.Fatalf("503 message missing key name or format: %q", msg)
		}
		if strings.Contains(msg, badSecret) || strings.Contains(audit.String(), badSecret) {
			t.Fatalf("malformed key value leaked in error or audit")
		}
	})

	t.Run("proxy path refused 403", func(t *testing.T) {
		h := New(r2TestConfig(t, 10), map[string]string{"R2_WORKSPACE": r2StoredKey}, &bytes.Buffer{})
		w := signCall(h, http.MethodPost, "/r2-workspace/my-bucket/file.txt", "", testToken)
		if w.Code != http.StatusForbidden {
			t.Fatalf("proxy path status = %d, want 403", w.Code)
		}
	})

	t.Run("store-key route refused 403", func(t *testing.T) {
		cfg := r2TestConfig(t, 10)
		h := New(cfg, map[string]string{}, &bytes.Buffer{})
		h.SetAgentKeySaver(func(token, service, value string, now time.Time) (AgentKeyCheck, error) {
			chk, _, err := ValidateAgentKeyStore(cfg, map[string]string{}, token, service, value, now)
			return chk, err
		})
		r := httptest.NewRequest(http.MethodPost, KeysPrefix+"r2-workspace", strings.NewReader(`{"value":"`+r2StoredKey+`"}`))
		r.RemoteAddr = caller + ":50000"
		r.Header.Set(TokenHeader, testToken)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("store-key status = %d, want 403 (%s)", w.Code, w.Body.String())
		}
	})
}

func TestR2CatalogEntry(t *testing.T) {
	h := New(r2TestConfig(t, 10), map[string]string{"R2_WORKSPACE": r2StoredKey}, &bytes.Buffer{})
	r := httptest.NewRequest(http.MethodGet, ServicesPath, nil)
	r.RemoteAddr = caller + ":50000"
	r.Header.Set(TokenHeader, testToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("catalog status = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), r2ParentSec) || strings.Contains(w.Body.String(), r2ParentID) {
		t.Fatal("catalog leaked stored parent key")
	}
	var resp struct {
		Services []ServiceEntry `json:"services"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Services) != 1 {
		t.Fatalf("services count = %d, want 1", len(resp.Services))
	}
	e := resp.Services[0]
	if e.Name != "r2-workspace" || e.Kind != "sign" || e.Auth != policy.AuthR2TempCredentials ||
		e.Call != "POST /_keyring/r2/r2-workspace/credentials" || !e.Granted {
		t.Fatalf("unexpected catalog entry: %+v", e)
	}
	if e.Settings == nil || e.Settings.R2 == nil {
		t.Fatalf("missing settings.r2: %+v", e.Settings)
	}
	if e.Settings.R2.AccountID != r2AccountID || e.Settings.R2.Bucket != "my-bucket" ||
		e.Settings.R2.Prefix != "workspace/" || e.Settings.R2.Permission != "object-read-write" ||
		e.Settings.R2.TTLSeconds != 900 || e.Settings.R2.Jurisdiction != "eu" ||
		e.Settings.R2.Endpoint != "https://"+r2AccountID+".eu.r2.cloudflarestorage.com" {
		t.Fatalf("unexpected settings.r2: %+v", e.Settings.R2)
	}
}
