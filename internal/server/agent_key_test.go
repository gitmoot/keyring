package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/seal"
)

// inMemAgentKeySaver mimics cmd/keyring's storeKeys.StoreAgentKey under a
// single change lock, re-checking against h.Config() and live keys.
func wireTestAgentKeySaver(h *Handler, mu *sync.Mutex, liveKeys map[string]string, beforeLock func()) {
	h.SetAgentKeySaver(func(token, service, value string, now time.Time) (AgentKeyCheck, error) {
		if beforeLock != nil {
			beforeLock()
		}
		mu.Lock()
		defer mu.Unlock()
		cfg := h.Config()
		res, normalized, err := ValidateAgentKeyStore(cfg, liveKeys, token, service, value, now)
		if err != nil {
			return res, err
		}
		next := make(map[string]string, len(liveKeys)+1)
		for k, v := range liveKeys {
			next[k] = v
		}
		next[res.Key] = normalized
		if err := h.CheckStoredKeyChange(cfg.AccessList, next); err != nil {
			return res, &AgentKeyRefusal{Status: http.StatusBadRequest, Note: err.Error()}
		}
		liveKeys[res.Key] = normalized
		h.Swap(cfg, next)
		return res, nil
	})
}

func makeAgentKeyConfig(t *testing.T, baseURL string, mutate func(*policy.Config)) (*policy.Config, string) {
	t.Helper()
	tok, sha, err := policy.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{"127.0.0.1"},
			AuditLog:     "/tmp/audit.jsonl",
			AccessFile:   "/tmp/access.json",
		},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"bearer-svc": {Base: baseURL, Key: "BEARER_KEY", Auth: policy.AuthBearer},
				"header-svc": {Base: baseURL, Key: "HEADER_KEY", Auth: policy.AuthHeader, Header: "X-Api-Key"},
				"query-svc":  {Base: baseURL, Key: "QUERY_KEY", Auth: policy.AuthQuery, Param: "api_key"},
			},
			Roles: map[string]policy.Role{
				"agent1": {
					TokenSHA256: sha,
					Access: map[string]policy.Access{
						"bearer-svc": {Methods: []string{"GET", "POST"}, Paths: []string{"/"}},
						"header-svc": {Methods: []string{"GET", "POST"}, Paths: []string{"/"}},
						"query-svc":  {Methods: []string{"GET", "POST"}, Paths: []string{"/"}},
					},
				},
			},
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config validate: %v", err)
	}
	return cfg, tok
}

func postAgentKey(h *Handler, token, service, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, KeysPrefix+service, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestAgentKeyStoreAndProxyCall(t *testing.T) {
	var lastAuth, lastHeader, lastQuery string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		lastHeader = r.Header.Get("X-Api-Key")
		lastQuery = r.URL.Query().Get("api_key")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
	var audit bytes.Buffer
	liveKeys := map[string]string{}
	h := New(cfg, map[string]string{}, &audit)
	var mu sync.Mutex
	wireTestAgentKeySaver(h, &mu, liveKeys, nil)

	cases := []struct {
		service string
		keyName string
		rawVal  string
		wantVal string
		check   func() error
	}{
		{
			service: "bearer-svc",
			keyName: "BEARER_KEY",
			rawVal:  "sk-bearer-secret-987654\n",
			wantVal: "sk-bearer-secret-987654",
			check: func() error {
				if lastAuth != "Bearer sk-bearer-secret-987654" {
					return fmt.Errorf("Authorization = %q", lastAuth)
				}
				return nil
			},
		},
		{
			service: "header-svc",
			keyName: "HEADER_KEY",
			rawVal:  "hdr-secret-abcdef\r\n",
			wantVal: "hdr-secret-abcdef",
			check: func() error {
				if lastHeader != "hdr-secret-abcdef" {
					return fmt.Errorf("X-Api-Key = %q", lastHeader)
				}
				return nil
			},
		},
		{
			service: "query-svc",
			keyName: "QUERY_KEY",
			rawVal:  "qry-secret-xyz123",
			wantVal: "qry-secret-xyz123",
			check: func() error {
				if lastQuery != "qry-secret-xyz123" {
					return fmt.Errorf("api_key = %q", lastQuery)
				}
				return nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.service, func(t *testing.T) {
			audit.Reset()
			body, _ := json.Marshal(map[string]string{"value": tc.rawVal})
			w := postAgentKey(h, tok, tc.service, string(body))
			if w.Code != http.StatusCreated {
				t.Fatalf("POST status = %d, body = %s", w.Code, w.Body.String())
			}
			var resp map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode reply: %v", err)
			}
			if resp["service"] != tc.service || resp["key"] != tc.keyName || len(resp) != 2 {
				t.Fatalf("unexpected reply: %v", resp)
			}
			// Secret must not appear in response or audit log.
			if strings.Contains(w.Body.String(), tc.wantVal) {
				t.Fatalf("response leaked value")
			}
			auditText := audit.String()
			if strings.Contains(auditText, tc.wantVal) {
				t.Fatalf("audit log leaked value")
			}
			var rec auditRecord
			if err := json.Unmarshal(bytes.TrimSpace(audit.Bytes()), &rec); err != nil {
				t.Fatalf("decode audit: %v", err)
			}
			if rec.Role != "agent1" || rec.Service != tc.service || rec.Key != tc.keyName || rec.Status != http.StatusCreated || rec.Note != "stored" {
				t.Fatalf("unexpected audit record: %+v", rec)
			}

			// Next proxied call sends the stored key upstream.
			callReq := httptest.NewRequest(http.MethodGet, "/"+tc.service+"/ping", nil)
			callReq.RemoteAddr = "127.0.0.1:12345"
			callReq.Header.Set(TokenHeader, tok)
			cw := httptest.NewRecorder()
			h.ServeHTTP(cw, callReq)
			if cw.Code != http.StatusOK {
				t.Fatalf("proxied call status = %d, body = %s", cw.Code, cw.Body.String())
			}
			if err := tc.check(); err != nil {
				t.Fatalf("upstream check failed: %v", err)
			}
		})
	}
}

func TestAgentKeyRefusals(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	_, otherSha, err := policy.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	sealVal, err := seal.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// Valid WIF (regtest/testnet) Bitcoin private key.
	const testWIF = "cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy"

	past := time.Now().Add(-time.Hour)

	type tc struct {
		name       string
		service    string
		method     string
		body       string
		unsetSaver bool
		useBadTok  bool
		initKeys   map[string]string
		mutate     func(*policy.Config)
		wantStatus int
		wantNote   string
	}

	cases := []tc{
		{
			name:       "existing value",
			service:    "bearer-svc",
			initKeys:   map[string]string{"BEARER_KEY": "already-set"},
			wantStatus: http.StatusConflict,
		},
		{
			name:       "existing pool part",
			service:    "bearer-svc",
			initKeys:   map[string]string{"BEARER_KEY.1": "pool-val"},
			wantStatus: http.StatusConflict,
		},
		{
			name:    "no grant",
			service: "ungranted-svc",
			mutate: func(c *policy.Config) {
				c.Services["ungranted-svc"] = policy.Service{Base: upstream.URL, Key: "UNGRANTED_KEY", Auth: policy.AuthBearer}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:    "expired grant",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				r := c.Roles["agent1"]
				acc := r.Access["bearer-svc"]
				acc.Expires = &past
				r.Access["bearer-svc"] = acc
				c.Roles["agent1"] = r
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:    "expired role",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				r := c.Roles["agent1"]
				r.Expires = &past
				c.Roles["agent1"] = r
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:    "paused project",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				svc := c.Services["bearer-svc"]
				svc.Project = "proj1"
				c.Services["bearer-svc"] = svc
				c.Projects = map[string]policy.Project{"proj1": {Paused: true}}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "unknown token",
			service:    "bearer-svc",
			useBadTok:  true,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:    "second role direct access",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				c.Roles["agent2"] = policy.Role{
					TokenSHA256: otherSha,
					Access:      map[string]policy.Access{"bearer-svc": {Methods: []string{"GET"}, Paths: []string{"/"}}},
				}
			},
			wantStatus: http.StatusForbidden,
			wantNote:   "owner must add the key",
		},
		{
			name:    "second role via project grant",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				svc := c.Services["bearer-svc"]
				svc.Project = "shared-proj"
				c.Services["bearer-svc"] = svc
				c.Roles["agent2"] = policy.Role{
					TokenSHA256: otherSha,
					Projects:    map[string]policy.Access{"shared-proj": {Methods: []string{"GET"}, Paths: []string{"/"}}},
				}
			},
			wantStatus: http.StatusForbidden,
			wantNote:   "owner must add the key",
		},
		{
			name:    "key shared as another service primary key",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				c.Services["other-svc"] = policy.Service{Base: upstream.URL, Key: "BEARER_KEY", Auth: policy.AuthBearer}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:    "key shared as another service extra_headers",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				c.Services["other-svc"] = policy.Service{
					Base:         upstream.URL,
					Key:          "OTHER_KEY",
					Auth:         policy.AuthBearer,
					ExtraHeaders: map[string]string{"X-Extra": "BEARER_KEY"},
				}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:    "key shared as oauth2 client secret",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				c.Services["oauth-svc"] = policy.Service{
					Base: upstream.URL,
					Key:  "OAUTH_REFRESH",
					Auth: policy.AuthOAuth2,
					OAuth2: &policy.OAuth2{
						TokenURL:        "https://oauth2.googleapis.com/token",
						ClientID:        "cid",
						ClientSecretKey: "BEARER_KEY",
					},
				}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:    "notify token key",
			service: "bearer-svc",
			mutate: func(c *policy.Config) {
				c.Notify = &policy.Notify{
					Channel:  policy.NotifyGram,
					URL:      "http://127.0.0.1:7799/notify",
					TokenKey: "BEARER_KEY",
				}
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:    "service with extra_headers",
			service: "extra-svc",
			mutate: func(c *policy.Config) {
				c.Services["extra-svc"] = policy.Service{
					Base:         upstream.URL,
					Key:          "EXTRA_PRIMARY",
					Auth:         policy.AuthBearer,
					ExtraHeaders: map[string]string{"X-Sec": "EXTRA_SEC"},
				}
				r := c.Roles["agent1"]
				r.Access["extra-svc"] = policy.Access{Methods: []string{"GET"}, Paths: []string{"/"}}
				c.Roles["agent1"] = r
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "control character newline inside",
			service:    "bearer-svc",
			body:       `{"value":"sk-line1\nline2"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "only whitespace value",
			service:    "bearer-svc",
			body:       `{"value":" \t\r\n"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "control character CR inside",
			service:    "bearer-svc",
			body:       `{"value":"sk-line1\rline2"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "control character NUL",
			service:    "bearer-svc",
			body:       `{"value":"sk-nul\u0000byte"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "control character DEL",
			service:    "bearer-svc",
			body:       `{"value":"sk-del\u007fbyte"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "empty value",
			service:    "bearer-svc",
			body:       `{"value":""}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "only newline value",
			service:    "bearer-svc",
			body:       `{"value":"\n"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing value field",
			service:    "bearer-svc",
			body:       `{}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "oversized value",
			service:    "bearer-svc",
			body:       `{"value":"` + strings.Repeat("a", AgentKeyMaxBytes+1) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:       "oversized body",
			service:    "bearer-svc",
			body:       `{"value":"` + strings.Repeat("b", AgentKeyBodyLimit+100) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:       "bitcoin key refused",
			service:    "bearer-svc",
			body:       `{"value":"` + testWIF + `"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "seal key refused",
			service:    "bearer-svc",
			body:       `{"value":"` + sealVal + `"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown JSON field",
			service:    "bearer-svc",
			body:       `{"value":"sk-secret-unknown","extra":true}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "trailing JSON garbage",
			service:    "bearer-svc",
			body:       `{"value":"sk-secret-trail"}{"x":1}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "malformed JSON must not echo secret",
			service:    "bearer-svc",
			body:       `not-json-sk-secret-malformed`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "GET method refused",
			service:    "bearer-svc",
			method:     http.MethodGet,
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "PUT method refused",
			service:    "bearer-svc",
			method:     http.MethodPut,
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "DELETE method refused",
			service:    "bearer-svc",
			method:     http.MethodDelete,
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "instance mode (unset saver) answers 404",
			service:    "bearer-svc",
			unsetSaver: true,
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
			if tc.mutate != nil {
				tc.mutate(cfg)
				// Skip Validate for intentionally invalid sharing combos like
				// notify token key or oauth2 client secret sharing, because
				// policy.Validate already forbids them in normal configs and we
				// want to prove the route itself also refuses them.
				_ = cfg.Validate()
			}
			liveKeys := map[string]string{}
			for k, v := range tc.initKeys {
				liveKeys[k] = v
			}
			initSnapshot := map[string]string{}
			for k, v := range liveKeys {
				initSnapshot[k] = v
			}
			var audit bytes.Buffer
			h := New(cfg, initSnapshot, &audit)
			var mu sync.Mutex
			if !tc.unsetSaver {
				wireTestAgentKeySaver(h, &mu, liveKeys, nil)
			}

			method := tc.method
			if method == "" {
				method = http.MethodPost
			}
			body := tc.body
			if body == "" {
				body = `{"value":"sk-never-leak-this-secret"}`
			}
			sendTok := tok
			if tc.useBadTok {
				sendTok = "wrong-token-value-1234567890"
			}
			req := httptest.NewRequest(method, KeysPrefix+tc.service, strings.NewReader(body))
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(TokenHeader, sendTok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if tc.wantNote != "" && !strings.Contains(w.Body.String(), tc.wantNote) {
				t.Fatalf("body = %q, want substring %q", w.Body.String(), tc.wantNote)
			}
			// Store must be unchanged.
			if len(liveKeys) != len(initSnapshot) {
				t.Fatalf("store modified: got %v, want %v", liveKeys, initSnapshot)
			}
			for k, v := range initSnapshot {
				if liveKeys[k] != v {
					t.Fatalf("store key %s modified", k)
				}
			}
			// Never echo secret in body or audit.
			for _, secret := range []string{"sk-never-leak-this-secret", "sk-secret-unknown", "sk-secret-trail", "sk-secret-malformed", testWIF, sealVal} {
				if strings.Contains(w.Body.String(), secret) {
					t.Fatalf("response echoed secret %q", secret)
				}
				if strings.Contains(audit.String(), secret) {
					t.Fatalf("audit echoed secret %q", secret)
				}
			}
			// Audit line must be present.
			if strings.TrimSpace(audit.String()) == "" {
				t.Fatalf("expected audit line for refusal")
			}
		})
	}
}

func TestAgentKeyRefusesAllUnsupportedAuthKinds(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	unsupported := []struct {
		name string
		svc  policy.Service
	}{
		{"oauth2", policy.Service{Base: upstream.URL, Key: "K_OAUTH", Auth: policy.AuthOAuth2, OAuth2: &policy.OAuth2{TokenURL: "https://oauth2.googleapis.com/token", ClientID: "c"}}},
		{"apple-ads", policy.Service{Key: "K_APPLE_ADS", Auth: policy.AuthAppleAdsSign}},
		{"appstoreconnect", policy.Service{Key: "K_ASC", Auth: policy.AuthAppStoreConnectSign}},
		{"siwa", policy.Service{Key: "K_SIWA", Auth: policy.AuthSignInWithAppleSign}},
		{"ed25519", policy.Service{Key: "K_ED", Auth: policy.AuthEd25519Sign}},
		{"minisign", policy.Service{Key: "K_MINI", Auth: policy.AuthMinisignSign}},
		{"bitcoin", policy.Service{Key: "K_BTC", Auth: policy.AuthBitcoinPSBTSign}},
		{"seal", policy.Service{Key: "K_SEAL", Auth: policy.AuthAESGCMSeal}},
		{"egress", policy.Service{Key: "K_EGRESS", Auth: policy.AuthEgressProxy}},
		{"apns", policy.Service{Base: upstream.URL, Key: "K_APNS", Auth: policy.AuthAPNs}},
		{"bitfinex", policy.Service{Base: policy.BitfinexBase, Key: "K_BFX", Auth: policy.AuthBitfinex}},
		{"gcloud", policy.Service{Base: upstream.URL, Auth: policy.AuthGcloud, GoogleAccount: "me"}},
		{"gcloud-login", policy.Service{Auth: policy.AuthGcloudLogin, GoogleAccount: "me"}},
	}

	for _, tc := range unsupported {
		t.Run(tc.name, func(t *testing.T) {
			cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
			cfg.Services[tc.name] = tc.svc
			r := cfg.Roles["agent1"]
			r.Access[tc.name] = policy.Access{Methods: []string{"GET", "POST"}, Paths: []string{"/"}}
			cfg.Roles["agent1"] = r

			liveKeys := map[string]string{}
			var audit bytes.Buffer
			h := New(cfg, map[string]string{}, &audit)
			var mu sync.Mutex
			wireTestAgentKeySaver(h, &mu, liveKeys, nil)

			w := postAgentKey(h, tok, tc.name, `{"value":"sk-unsupported-kind"}`)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s: status = %d, want 403; body = %s", tc.name, w.Code, w.Body.String())
			}
			if len(liveKeys) != 0 {
				t.Fatalf("%s: store should remain empty, got %v", tc.name, liveKeys)
			}
		})
	}
}

func TestAgentKeyConcurrentStoresOneWins(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
	liveKeys := map[string]string{}
	var audit bytes.Buffer
	h := New(cfg, map[string]string{}, &audit)
	var mu sync.Mutex
	wireTestAgentKeySaver(h, &mu, liveKeys, nil)

	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make([]int, 2)
	vals := []string{"sk-first-concurrent-val", "sk-second-concurrent-val"}
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			w := postAgentKey(h, tok, "bearer-svc", `{"value":"`+vals[idx]+`"}`)
			codes[idx] = w.Code
		}(i)
	}
	close(start)
	wg.Wait()

	created, conflict := 0, 0
	var winner string
	for i, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
			winner = vals[i]
		case http.StatusConflict:
			conflict++
		default:
			t.Fatalf("unexpected status %d", c)
		}
	}
	if created != 1 || conflict != 1 {
		t.Fatalf("got codes %v, want one 201 and one 409", codes)
	}
	if liveKeys["BEARER_KEY"] != winner {
		t.Fatalf("stored key = %q, want winner %q", liveKeys["BEARER_KEY"], winner)
	}
}

func TestAgentKeyGrantRemovedBetweenSnapshotAndLock(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
	liveKeys := map[string]string{}
	var audit bytes.Buffer
	h := New(cfg, map[string]string{}, &audit)
	var mu sync.Mutex

	// Simulate the owner revoking the grant right after the request passed
	// the initial snapshot check and before acquiring the change lock.
	wireTestAgentKeySaver(h, &mu, liveKeys, func() {
		nextCfg := *cfg
		nextRoles := map[string]policy.Role{}
		for k, v := range cfg.Roles {
			r := v
			r.Access = map[string]policy.Access{}
			nextRoles[k] = r
		}
		nextCfg.Roles = nextRoles
		h.Swap(&nextCfg, map[string]string{})
	})

	w := postAgentKey(h, tok, "bearer-svc", `{"value":"sk-raced-grant"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	if len(liveKeys) != 0 {
		t.Fatalf("expected store unchanged after grant removal, got %v", liveKeys)
	}
}

func TestAgentKeySeededFuzzValueAndBody(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	rng := rand.New(rand.NewPCG(20261222, 42))
	const iterations = 300

	for i := range iterations {
		cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
		liveKeys := map[string]string{}
		var audit bytes.Buffer
		h := New(cfg, map[string]string{}, &audit)
		var mu sync.Mutex
		wireTestAgentKeySaver(h, &mu, liveKeys, nil)

		var rawBody string
		var secretMarker string
		mode := rng.IntN(8)
		switch mode {
		case 0: // clean ASCII key + optional single LF or CRLF
			b := make([]byte, 12+rng.IntN(64))
			for j := range b {
				b[j] = byte(0x21 + rng.IntN(0x7e-0x21))
			}
			secretMarker = string(b)
			val := secretMarker
			switch rng.IntN(3) {
			case 1:
				val += "\n"
			case 2:
				val += "\r\n"
			}
			enc, _ := json.Marshal(map[string]string{"value": val})
			rawBody = string(enc)
		case 1: // control byte injected
			b := make([]byte, 12+rng.IntN(24))
			for j := range b {
				b[j] = byte('a' + rng.IntN(26))
			}
			pos := rng.IntN(len(b))
			ctrl := byte(rng.IntN(0x20))
			if ctrl == '\t' {
				ctrl = '\r'
			}
			b[pos] = ctrl
			secretMarker = "marker-" + fmt.Sprintf("%06d", i)
			val := secretMarker + string(b)
			enc, _ := json.Marshal(map[string]string{"value": val})
			rawBody = string(enc)
		case 2: // DEL byte or double newline
			secretMarker = "delmark-" + fmt.Sprintf("%06d", i)
			val := secretMarker + "\x7f"
			if rng.IntN(2) == 0 {
				val = secretMarker + "\n\n"
			}
			enc, _ := json.Marshal(map[string]string{"value": val})
			rawBody = string(enc)
		case 3: // oversized value
			secretMarker = "bigmark-" + fmt.Sprintf("%06d", i)
			val := secretMarker + strings.Repeat("x", AgentKeyMaxBytes+1+rng.IntN(512))
			enc, _ := json.Marshal(map[string]string{"value": val})
			rawBody = string(enc)
		case 4: // unknown JSON field
			secretMarker = "unkmark-" + fmt.Sprintf("%06d", i)
			rawBody = fmt.Sprintf(`{"value":%q,"extra":%d}`, secretMarker, i)
		case 5: // malformed JSON containing secret marker
			secretMarker = "badjson-" + fmt.Sprintf("%06d", i)
			rawBody = fmt.Sprintf(`{"value": %s`, secretMarker)
		case 6: // wrong JSON type or empty
			secretMarker = "typemark-" + fmt.Sprintf("%06d", i)
			if rng.IntN(2) == 0 {
				rawBody = `{"value":12345}`
			} else {
				rawBody = `{"value":""}`
			}
		case 7: // spaces and tabs (legal header values)
			secretMarker = fmt.Sprintf("hdr-tab-%06d", i)
			val := secretMarker + " \t token"
			enc, _ := json.Marshal(map[string]string{"value": val})
			rawBody = string(enc)
		}

		w := postAgentKey(h, tok, "bearer-svc", rawBody)
		if w.Code == http.StatusCreated {
			stored := liveKeys["BEARER_KEY"]
			if stored == "" || len(stored) > AgentKeyMaxBytes || !HeaderSafe(stored) {
				t.Fatalf("iter %d (mode %d): stored illegal value %q", i, mode, stored)
			}
			if err := policy.RefuseStoredKeys(stored); err != nil {
				t.Fatalf("iter %d (mode %d): stored refused key: %v", i, mode, err)
			}
		} else {
			if len(liveKeys) != 0 {
				t.Fatalf("iter %d (mode %d): non-201 (%d) still modified store", i, mode, w.Code)
			}
		}
		if secretMarker != "" {
			if strings.Contains(w.Body.String(), secretMarker) {
				t.Fatalf("iter %d (mode %d): response leaked %q: %s", i, mode, secretMarker, w.Body.String())
			}
			if strings.Contains(audit.String(), secretMarker) {
				t.Fatalf("iter %d (mode %d): audit leaked %q: %s", i, mode, secretMarker, audit.String())
			}
		}
	}
}

func TestServicesReportsMissingKeyForEligibleAgent(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
	liveKeys := map[string]string{"HEADER_KEY": "already-stored"}
	var audit bytes.Buffer
	h := New(cfg, map[string]string{"HEADER_KEY": "already-stored"}, &audit)
	var mu sync.Mutex
	wireTestAgentKeySaver(h, &mu, liveKeys, nil)

	req := httptest.NewRequest(http.MethodGet, ServicesPath, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set(TokenHeader, tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("services status = %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Services []ServiceEntry `json:"services"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	byName := map[string]ServiceEntry{}
	for _, s := range out.Services {
		byName[s.Name] = s
	}
	if !byName["bearer-svc"].KeyMissing || byName["bearer-svc"].StoreKey != "keyring store-key --role agent1 --service bearer-svc" {
		t.Fatalf("bearer-svc = %+v, want key_missing + store_key", byName["bearer-svc"])
	}
	if byName["header-svc"].KeyMissing || byName["header-svc"].StoreKey != "" {
		t.Fatalf("header-svc = %+v, want no key_missing", byName["header-svc"])
	}
}

type failOnReadBody struct {
	read bool
}

func (f *failOnReadBody) Read([]byte) (int, error) {
	f.read = true
	return 0, io.EOF
}

func (f *failOnReadBody) Close() error { return nil }

func TestAgentKeyF1ContentTypeAndBrowserHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	refusals := []struct {
		name       string
		ct         string
		origin     string
		secFetch   string
		wantStatus int
	}{
		{name: "text/plain", ct: "text/plain", wantStatus: http.StatusUnsupportedMediaType},
		{name: "missing content-type", ct: "", wantStatus: http.StatusUnsupportedMediaType},
		{name: "form content-type", ct: "application/x-www-form-urlencoded", wantStatus: http.StatusUnsupportedMediaType},
		{name: "Origin header", ct: "application/json", origin: "https://evil.example", wantStatus: http.StatusForbidden},
		{name: "Sec-Fetch-Site cross-site", ct: "application/json", secFetch: "cross-site", wantStatus: http.StatusForbidden},
		{name: "Sec-Fetch-Site same-site", ct: "application/json", secFetch: "same-site", wantStatus: http.StatusForbidden},
	}

	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
			liveKeys := map[string]string{}
			var audit bytes.Buffer
			h := New(cfg, map[string]string{}, &audit)
			var mu sync.Mutex
			wireTestAgentKeySaver(h, &mu, liveKeys, nil)

			body := &failOnReadBody{}
			req := httptest.NewRequest(http.MethodPost, KeysPrefix+"bearer-svc", body)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set(TokenHeader, tok)
			if tc.ct != "" {
				req.Header.Set("Content-Type", tc.ct)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.secFetch != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetch)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if body.read {
				t.Fatalf("body was read despite header refusal")
			}
			if len(liveKeys) != 0 {
				t.Fatalf("store modified: %v", liveKeys)
			}
			var rec auditRecord
			if err := json.Unmarshal(bytes.TrimSpace(audit.Bytes()), &rec); err != nil {
				t.Fatalf("audit parse: %v (%q)", err, audit.String())
			}
			if rec.Status != tc.wantStatus || rec.Note == "" {
				t.Fatalf("audit = %+v, want status %d with note", rec, tc.wantStatus)
			}
		})
	}

	// Allowed: application/json; charset=utf-8 and Sec-Fetch-Site: none.
	t.Run("json with charset and Sec-Fetch-Site none", func(t *testing.T) {
		cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
		liveKeys := map[string]string{}
		var audit bytes.Buffer
		h := New(cfg, map[string]string{}, &audit)
		var mu sync.Mutex
		wireTestAgentKeySaver(h, &mu, liveKeys, nil)

		req := httptest.NewRequest(http.MethodPost, KeysPrefix+"bearer-svc", strings.NewReader(`{"value":"sk-charset-ok"}`))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set(TokenHeader, tok)
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("Sec-Fetch-Site", "none")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201; body = %s", w.Code, w.Body.String())
		}
		if liveKeys["BEARER_KEY"] != "sk-charset-ok" {
			t.Fatalf("stored = %q, want sk-charset-ok", liveKeys["BEARER_KEY"])
		}
	})
}

func TestValidateAgentKeyValueRefusesAlteredAndSealValues(t *testing.T) {
	for name, body := range map[string]string{
		"lone surrogate escape": `{"value":"sk-lone-\ud800-x"}`,
		"malformed seal key":    `{"value":"keyring-seal-v1:not-a-key"}`,
		"embedded seal prefix":  `{"value":"x keyring-seal-v1:not-a-key"}`,
	} {
		t.Run(name, func(t *testing.T) {
			v, err := decodeAgentKeyRequest(httptest.NewRecorder(), io.NopCloser(strings.NewReader(body)))
			var refusal *AgentKeyRefusal
			if !errors.As(err, &refusal) || refusal.Status != http.StatusBadRequest {
				t.Fatalf("got value %q, err %v; want a 400 refusal", v, err)
			}
		})
	}
	v, err := decodeAgentKeyRequest(httptest.NewRecorder(), io.NopCloser(strings.NewReader(`{"value":"sk-\u0061\ud83d\ude00"}`)))
	if err != nil || v != "sk-a😀" {
		t.Fatalf("valid escapes: got %q, %v", v, err)
	}
}

func TestAgentKeyF2NormalizationAndInvalidUTF8(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	t.Run("trims surrounding spaces tabs and newlines", func(t *testing.T) {
		cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
		liveKeys := map[string]string{}
		var audit bytes.Buffer
		h := New(cfg, map[string]string{}, &audit)
		var mu sync.Mutex
		wireTestAgentKeySaver(h, &mu, liveKeys, nil)

		w := postAgentKey(h, tok, "bearer-svc", `{"value":" \t sk-trimmed-value \t\r\n"}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201; body = %s", w.Code, w.Body.String())
		}
		if liveKeys["BEARER_KEY"] != "sk-trimmed-value" {
			t.Fatalf("stored = %q, want %q", liveKeys["BEARER_KEY"], "sk-trimmed-value")
		}
	})

	t.Run("refuses raw invalid UTF-8 in JSON body", func(t *testing.T) {
		cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
		liveKeys := map[string]string{}
		var audit bytes.Buffer
		h := New(cfg, map[string]string{}, &audit)
		var mu sync.Mutex
		wireTestAgentKeySaver(h, &mu, liveKeys, nil)

		rawBody := "{\"value\":\"sk-bad-\xff\xfe-utf8\"}"
		w := postAgentKey(h, tok, "bearer-svc", rawBody)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400; body = %s", w.Code, w.Body.String())
		}
		if len(liveKeys) != 0 {
			t.Fatalf("store modified on invalid UTF-8: %v", liveKeys)
		}
		if strings.Contains(w.Body.String()+audit.String(), "sk-bad-") {
			t.Fatalf("leaked secret fragment in response or audit")
		}
	})
}

func TestAgentKeyF3AuditStoreAndNoteErrors(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	t.Run("store error returns generic 500 to agent and records cause in audit", func(t *testing.T) {
		cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
		var audit bytes.Buffer
		h := New(cfg, map[string]string{}, &audit)
		h.SetAgentKeySaver(func(token, service, value string, now time.Time) (AgentKeyCheck, error) {
			return AgentKeyCheck{Role: "agent1", Key: "BEARER_KEY"}, errors.New("open /var/lib/keyring/keys.json: permission denied")
		})

		const secret = "sk-f3-store-err-secret"
		w := postAgentKey(h, tok, "bearer-svc", `{"value":"`+secret+`"}`)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body = %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "permission denied") {
			t.Fatalf("agent response leaked store error detail: %s", w.Body.String())
		}
		if strings.Contains(w.Body.String()+audit.String(), secret) {
			t.Fatalf("response or audit leaked secret")
		}
		var rec auditRecord
		if err := json.Unmarshal(bytes.TrimSpace(audit.Bytes()), &rec); err != nil {
			t.Fatalf("audit parse: %v", err)
		}
		if rec.Status != http.StatusInternalServerError || !strings.Contains(rec.Note, "permission denied") {
			t.Fatalf("audit = %+v, want 500 with store error in note", rec)
		}
	})

	t.Run("note error keeps 201 and records stored-by warning in audit", func(t *testing.T) {
		cfg, tok := makeAgentKeyConfig(t, upstream.URL, nil)
		var audit bytes.Buffer
		h := New(cfg, map[string]string{}, &audit)
		h.SetAgentKeySaver(func(token, service, value string, now time.Time) (AgentKeyCheck, error) {
			return AgentKeyCheck{
				Role:    "agent1",
				Key:     "BEARER_KEY",
				NoteErr: "open /var/lib/keyring/keymeta.json: read-only file system",
			}, nil
		})

		const secret = "sk-f3-note-err-secret"
		w := postAgentKey(h, tok, "bearer-svc", `{"value":"`+secret+`"}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201; body = %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String()+audit.String(), secret) {
			t.Fatalf("response or audit leaked secret")
		}
		var rec auditRecord
		if err := json.Unmarshal(bytes.TrimSpace(audit.Bytes()), &rec); err != nil {
			t.Fatalf("audit parse: %v", err)
		}
		if rec.Status != http.StatusCreated || !strings.Contains(rec.Note, `"stored by" note could not be saved`) || !strings.Contains(rec.Note, "read-only file system") {
			t.Fatalf("audit = %+v, want 201 with stored-by note failure", rec)
		}
	})
}

func TestAgentKeyF7ValidateStoreReturnsNormalized(t *testing.T) {
	cfg, tok := makeAgentKeyConfig(t, "https://api.example.com", nil)
	res, normalized, err := ValidateAgentKeyStore(cfg, map[string]string{}, tok, "bearer-svc", " \t sk-norm-f7 \t\r\n", time.Now())
	if err != nil {
		t.Fatalf("ValidateAgentKeyStore: %v", err)
	}
	if res.Key != "BEARER_KEY" || normalized != "sk-norm-f7" {
		t.Fatalf("got key=%q normalized=%q, want BEARER_KEY / sk-norm-f7", res.Key, normalized)
	}
}
