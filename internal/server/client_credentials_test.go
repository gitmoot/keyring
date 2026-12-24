package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

func ccTestConfig(base, tokenURL, bodyMode, scope string, daily int) *policy.Config {
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{"127.0.0.1/32"},
			AuditLog:     "-",
			AccessFile:   "/etc/keyring/access.json",
		},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"cloud": {
					Base: base,
					Key:  "CLOUD_SECRET",
					Auth: policy.AuthOAuth2ClientCredentials,
					ClientCredentials: &policy.ClientCredentials{
						TokenURL: tokenURL,
						ClientID: "client-123",
						Scope:    scope,
						Body:     bodyMode,
					},
					TestPath: "/v1/locations",
				},
			},
			Roles: map[string]policy.Role{
				"agent": {
					TokenSHA256: sha256Hex("agent-token"),
					Access: map[string]policy.Access{
						"cloud": {
							Methods:       []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"},
							Paths:         []string{"/"},
							DailyRequests: daily,
						},
					},
				},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	return cfg
}

func doAgentCall(t *testing.T, h *Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set(TokenHeader, "agent-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestClientCredentialsFormAndJSONBody(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		scope string
	}{
		{"form with scope", "form", "compute:read locations:read"},
		{"form default no scope", "", ""},
		{"json with scope", "json", "compute:read"},
		{"json no scope", "json", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotCT string
			var gotForm url.Values
			var gotJSON map[string]any
			var gotAuth string

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/oauth2/token" {
					if r.Method != http.MethodPost {
						t.Errorf("token method = %s, want POST", r.Method)
					}
					gotCT = r.Header.Get("Content-Type")
					raw, _ := io.ReadAll(r.Body)
					if tc.body == "json" {
						if err := json.Unmarshal(raw, &gotJSON); err != nil {
							t.Errorf("unmarshal token json: %v", err)
						}
					} else {
						var err error
						gotForm, err = url.ParseQuery(string(raw))
						if err != nil {
							t.Errorf("parse form: %v", err)
						}
					}
					w.Header().Set("Content-Type", "application/json")
					if tc.body == "json" {
						w.WriteHeader(http.StatusCreated) // some providers answer 201
					}
					_, _ = w.Write([]byte(`{"access_token":"minted-tok-1","token_type":"Bearer","expires_in":3600,"refresh_token":"ignored-refresh"}`))
					return
				}
				gotAuth = r.Header.Get("Authorization")
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer srv.Close()

			var audit bytes.Buffer
			h := New(ccTestConfig(srv.URL, srv.URL+"/v1/oauth2/token", tc.body, tc.scope, 0), map[string]string{"CLOUD_SECRET": "sec-xyz"}, &audit)

			w := doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
			}
			if gotAuth != "Bearer minted-tok-1" {
				t.Fatalf("upstream Authorization = %q, want Bearer minted-tok-1", gotAuth)
			}
			if tc.body == "json" {
				if gotCT != "application/json" {
					t.Fatalf("Content-Type = %q, want application/json", gotCT)
				}
				wantLen := 3
				if tc.scope != "" {
					wantLen = 4
				}
				if len(gotJSON) != wantLen || gotJSON["grant_type"] != "client_credentials" ||
					gotJSON["client_id"] != "client-123" || gotJSON["client_secret"] != "sec-xyz" {
					t.Fatalf("JSON body = %v", gotJSON)
				}
				if tc.scope != "" && gotJSON["scope"] != tc.scope {
					t.Fatalf("JSON scope = %v, want %q", gotJSON["scope"], tc.scope)
				}
				if tc.scope == "" {
					if _, exists := gotJSON["scope"]; exists {
						t.Fatalf("JSON scope should be omitted when empty: %v", gotJSON)
					}
				}
			} else {
				if gotCT != "application/x-www-form-urlencoded" {
					t.Fatalf("Content-Type = %q, want application/x-www-form-urlencoded", gotCT)
				}
				wantLen := 3
				if tc.scope != "" {
					wantLen = 4
				}
				if len(gotForm) != wantLen || gotForm.Get("grant_type") != "client_credentials" ||
					gotForm.Get("client_id") != "client-123" || gotForm.Get("client_secret") != "sec-xyz" ||
					gotForm.Get("scope") != tc.scope {
					t.Fatalf("form body = %v", gotForm)
				}
			}
		})
	}
}

func TestClientCredentialsCacheRenewalFakeClock(t *testing.T) {
	var fetches atomic.Int32
	var expiresIn atomic.Int64
	expiresIn.Store(600) // 10m -> renew at 9m

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			n := fetches.Add(1)
			exp := expiresIn.Load()
			if exp < 0 {
				// missing expires_in -> defaults to 10m (renew at 9m)
				_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d"}`, n)
			} else {
				_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"bearer","expires_in":%d}`, n, exp)
			}
			return
		}
		_, _ = w.Write([]byte(r.Header.Get("Authorization")))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var audit bytes.Buffer
	h := New(ccTestConfig(srv.URL, srv.URL+"/token", "form", "", 0), map[string]string{"CLOUD_SECRET": "sec"}, &audit)
	h.now = func() time.Time { return now }

	// First call mints tok-1.
	if w := doAgentCall(t, h, http.MethodGet, "/cloud/v1/x"); w.Code != http.StatusOK {
		t.Fatalf("call 1: %d %s", w.Code, w.Body.String())
	}
	if fetches.Load() != 1 {
		t.Fatalf("fetches = %d, want 1", fetches.Load())
	}

	// At +8m59s still cached.
	now = now.Add(8*time.Minute + 59*time.Second)
	if w := doAgentCall(t, h, http.MethodGet, "/cloud/v1/x"); w.Code != http.StatusOK {
		t.Fatalf("call 2: %d", w.Code)
	}
	if fetches.Load() != 1 {
		t.Fatalf("fetches at +8m59s = %d, want 1", fetches.Load())
	}

	// At +9m00s (1 minute early) renews -> tok-2 with 60s lifetime (< 2m -> half-life = 30s).
	expiresIn.Store(60)
	now = now.Add(time.Second)
	if w := doAgentCall(t, h, http.MethodGet, "/cloud/v1/x"); w.Code != http.StatusOK {
		t.Fatalf("call 3: %d", w.Code)
	}
	if fetches.Load() != 2 {
		t.Fatalf("fetches at +9m00s = %d, want 2", fetches.Load())
	}

	// At +29s still cached.
	now = now.Add(29 * time.Second)
	_ = doAgentCall(t, h, http.MethodGet, "/cloud/v1/x")
	if fetches.Load() != 2 {
		t.Fatalf("fetches at +29s = %d, want 2", fetches.Load())
	}

	// At +30s (half-life) renews -> tok-3 with missing expires_in (default 10m -> renew at 9m).
	expiresIn.Store(-1)
	now = now.Add(time.Second)
	_ = doAgentCall(t, h, http.MethodGet, "/cloud/v1/x")
	if fetches.Load() != 3 {
		t.Fatalf("fetches at +30s = %d, want 3", fetches.Load())
	}

	now = now.Add(8*time.Minute + 59*time.Second)
	_ = doAgentCall(t, h, http.MethodGet, "/cloud/v1/x")
	if fetches.Load() != 3 {
		t.Fatalf("fetches before 9m default = %d, want 3", fetches.Load())
	}
	now = now.Add(time.Second)
	_ = doAgentCall(t, h, http.MethodGet, "/cloud/v1/x")
	if fetches.Load() != 4 {
		t.Fatalf("fetches at 9m default = %d, want 4", fetches.Load())
	}
}

func TestClientCredentialsConcurrentSingleFlight(t *testing.T) {
	var fetches atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			fetches.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-gate
			_, _ = w.Write([]byte(`{"access_token":"shared-tok","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer shared-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	var audit bytes.Buffer
	h := New(ccTestConfig(srv.URL, srv.URL+"/token", "form", "", 0), map[string]string{"CLOUD_SECRET": "sec"}, &audit)

	const callers = 20
	var wg sync.WaitGroup
	wg.Add(callers)
	statuses := make([]int, callers)
	for i := range callers {
		go func(idx int) {
			defer wg.Done()
			w := doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
			statuses[idx] = w.Code
		}(i)
	}
	<-started
	// Let the remaining goroutines queue behind the single-flight slot.
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()

	if fetches.Load() != 1 {
		t.Fatalf("20 concurrent callers triggered %d token fetches, want 1", fetches.Load())
	}
	for i, code := range statuses {
		if code != http.StatusOK {
			t.Fatalf("caller %d got status %d, want 200", i, code)
		}
	}
}

func TestClientCredentials401DropsTokenNoReplay(t *testing.T) {
	var fetches atomic.Int32
	var apiCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			n := fetches.Add(1)
			_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"Bearer","expires_in":3600}`, n)
			return
		}
		call := apiCalls.Add(1)
		if call == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-2" {
			t.Errorf("second call Authorization = %q, want Bearer tok-2", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	var audit bytes.Buffer
	h := New(ccTestConfig(srv.URL, srv.URL+"/token", "form", "", 0), map[string]string{"CLOUD_SECRET": "sec"}, &audit)

	w1 := doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
	if w1.Code != http.StatusUnauthorized {
		t.Fatalf("first call status = %d, want 401 (no automatic replay)", w1.Code)
	}
	if apiCalls.Load() != 1 || fetches.Load() != 1 {
		t.Fatalf("after 401: apiCalls=%d fetches=%d, want 1 and 1", apiCalls.Load(), fetches.Load())
	}

	w2 := doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
	if w2.Code != http.StatusOK {
		t.Fatalf("second call status = %d, want 200", w2.Code)
	}
	if fetches.Load() != 2 {
		t.Fatalf("after second call: fetches=%d, want 2", fetches.Load())
	}
}

func TestClientCredentialsErrorsSafeAndRefundAndBackoff(t *testing.T) {
	const (
		secret       = "super-secret-value-999"
		leakedToken  = "leaked-tok-value-888"
		providerText = "PROVIDER_INTERNAL_SECRET_MESSAGE_777"
	)
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			var fetches atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetches.Add(1)
				w.WriteHeader(status)
				_, _ = fmt.Fprintf(w, `{"error":"invalid_client","error_description":"%s %s %s"}`, providerText, secret, leakedToken)
			}))
			defer srv.Close()

			now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
			var audit bytes.Buffer
			h := New(ccTestConfig(srv.URL, srv.URL+"/token", "form", "", 1), map[string]string{"CLOUD_SECRET": secret}, &audit)
			h.now = func() time.Time { return now }

			w := doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
			wantStatus := http.StatusBadGateway
			if status == 400 || status == 401 || status == 403 {
				wantStatus = http.StatusServiceUnavailable
			}
			if w.Code != wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, wantStatus, w.Body.String())
			}
			if wantStatus == http.StatusServiceUnavailable && !strings.Contains(w.Body.String(), "client ID or secret refused by the provider") {
				t.Fatalf("503 body = %q, want refusal text", w.Body.String())
			}
			combined := w.Body.String() + audit.String()
			for _, forbidden := range []string{secret, leakedToken, providerText} {
				if strings.Contains(combined, forbidden) {
					t.Fatalf("leaked %q in response/audit: %s", forbidden, combined)
				}
			}

			// The owner's Keys page and the instance status say why.
			why, _ := h.OAuthFailure("CLOUD_SECRET")
			if !strings.Contains(w.Body.String(), why) || why == "" {
				t.Fatalf("owner status = %q, caller got %s", why, w.Body.String())
			}

			// Daily count must have been refunded: another call within 10s hits backoff (not 429) and doesn't re-fetch.
			now = now.Add(5 * time.Second)
			w2 := doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
			if w2.Code != wantStatus {
				t.Fatalf("second call during backoff: status = %d, want %d (daily count should be refunded)", w2.Code, wantStatus)
			}
			if fetches.Load() != 1 {
				t.Fatalf("backoff should prevent retry before 10s: fetches=%d", fetches.Load())
			}

			// After 10s, retry is attempted.
			now = now.Add(6 * time.Second)
			_ = doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
			if fetches.Load() != 2 {
				t.Fatalf("after 10s backoff, expected retry: fetches=%d", fetches.Load())
			}
		})
	}
}

func TestClientCredentialsRedirectNotFollowed(t *testing.T) {
	var redirectTargetHit atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		_, _ = w.Write([]byte(`{"access_token":"evil","token_type":"Bearer"}`))
	}))
	defer other.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	var audit bytes.Buffer
	h := New(ccTestConfig(srv.URL, srv.URL+"/token", "form", "", 0), map[string]string{"CLOUD_SECRET": "sec"}, &audit)

	w := doAgentCall(t, h, http.MethodGet, "/cloud/v1/locations")
	if w.Code != http.StatusBadGateway {
		t.Fatalf("redirect status = %d, want 502", w.Code)
	}
	if redirectTargetHit.Load() {
		t.Fatal("token endpoint redirect was followed!")
	}
}

func TestClientCredentialsTokenEndpointClosed200VariantsAndNearMisses(t *testing.T) {
	// Direct unit test of isTokenEndpoint with 250+ deterministic seeded variants
	// covering host case, trailing dot, default ports, IPv4/IPv6, percent-encoding,
	// double-encoding, dot segments, duplicate slashes, trailing slashes,
	// backslashes, matrix params, case-insensitive path, and query strings.
	rng := rand.New(rand.NewPCG(306, 20261224))
	tokenURL := "https://api.example.com/v1/oauth2/token"

	hosts := []string{
		"api.example.com",
		"API.EXAMPLE.COM",
		"Api.Example.Com.",
		"api.example.com:443",
		"API.EXAMPLE.COM.:443",
	}
	v1Forms := []string{"v1", "V1", "%761", "%56%31", "%25761", "v1;a=b", "v1."}
	oauthForms := []string{"oauth2", "OAUTH2", "OAuth2", "%6fauth2", "%256fauth2", "oauth2;x=1"}
	tokenForms := []string{"token", "TOKEN", "Token", "%74oken", "%54%4f%4b%45%4e", "%2574oken", "token;jsessionid=1", "token."}
	slashes := []string{"/", "//", "///", "/./", "/x/../", `\`}
	tails := []string{"", "/", "//", "/.", "/a/..", "?grant_type=client_credentials", "?foo=bar"}

	for i := range 250 {
		h := hosts[rng.IntN(len(hosts))]
		s1 := slashes[rng.IntN(len(slashes))]
		p1 := v1Forms[rng.IntN(len(v1Forms))]
		s2 := slashes[rng.IntN(len(slashes))]
		p2 := oauthForms[rng.IntN(len(oauthForms))]
		s3 := slashes[rng.IntN(len(slashes))]
		p3 := tokenForms[rng.IntN(len(tokenForms))]
		tail := tails[rng.IntN(len(tails))]

		raw := "https://" + h + s1 + p1 + s2 + p2 + s3 + p3 + tail
		u, err := url.Parse(raw)
		if err != nil {
			// Even if unparseable, build a URL with RawPath so we test fail-closed.
			u = &url.URL{Scheme: "https", Host: h, RawPath: s1 + p1 + s2 + p2 + s3 + p3}
		}
		if !isTokenEndpoint(u, tokenURL) {
			t.Fatalf("variant %d (%q) was NOT refused as token endpoint", i, raw)
		}
	}

	// IPv6 / IPv4 loopback normalization and fail-closed on malformed URLs.
	if !isTokenEndpoint(&url.URL{Scheme: "http", Host: "[::ffff:127.0.0.1]:80", Path: "/token"}, "http://127.0.0.1/token") {
		t.Fatal("IPv4-mapped IPv6 with default port :80 must match 127.0.0.1")
	}
	if !isTokenEndpoint(&url.URL{Scheme: "https", Host: "api.example.com", RawPath: "/v1/oauth2/%zz"}, tokenURL) {
		t.Fatal("malformed percent-escape must fail closed")
	}
	if !isTokenEndpoint(nil, tokenURL) {
		t.Fatal("nil outbound URL must fail closed")
	}

	// Near-miss paths MUST still be allowed.
	nearMisses := []string{
		"https://api.example.com/v1/oauth2/tokens",
		"https://api.example.com/v1/oauth2/token2",
		"https://api.example.com/v1/oauth2/token-info",
		"https://api.example.com/v1/oauth2/token/revoke",
		"https://api.example.com/v1/oauth2/token/introspect",
		"https://api.example.com/v1/oauth2/toke",
		"https://api.example.com/v2/oauth2/token",
		"https://api.example.com/v1/locations",
		"https://api.example.com/v1/search/100%25",
		"https://api.example.com:8443/v1/oauth2/token",
		"https://other.example.com/v1/oauth2/token",
	}
	for _, raw := range nearMisses {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if isTokenEndpoint(u, tokenURL) {
			t.Fatalf("near-miss %q was wrongly refused as token endpoint", raw)
		}
	}

	// End-to-end proxy test: refused with 403 before minting and before any upstream call,
	// for every HTTP method; near-miss path succeeds.
	var tokenHits, apiHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(strings.TrimSuffix(r.URL.Path, "/"), "/v1/oauth2/token") {
			tokenHits.Add(1)
			_, _ = w.Write([]byte(`{"access_token":"tok-1","token_type":"Bearer","expires_in":3600}`))
			return
		}
		apiHits.Add(1)
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	var audit bytes.Buffer
	h := New(ccTestConfig(srv.URL+"/v1", srv.URL+"/v1/oauth2/token", "form", "", 0), map[string]string{"CLOUD_SECRET": "sec"}, &audit)

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
		for _, p := range []string{"/cloud/oauth2/token", "/cloud/OAUTH2/TOKEN", "/cloud/oauth2/token/", "/cloud//oauth2///token"} {
			w := doAgentCall(t, h, method, p)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s %s: status = %d, want 403 (body: %s)", method, p, w.Code, w.Body.String())
			}
		}
	}
	if tokenHits.Load() != 0 || apiHits.Load() != 0 {
		t.Fatalf("blocked token-endpoint requests hit upstream: tokenHits=%d apiHits=%d", tokenHits.Load(), apiHits.Load())
	}

	// Near-miss path through proxy works.
	w := doAgentCall(t, h, http.MethodGet, "/cloud/oauth2/tokens")
	if w.Code != http.StatusOK {
		t.Fatalf("near-miss /cloud/oauth2/tokens: status = %d body = %s", w.Code, w.Body.String())
	}
	if tokenHits.Load() != 1 || apiHits.Load() != 1 {
		t.Fatalf("near-miss: tokenHits=%d apiHits=%d, want 1 and 1", tokenHits.Load(), apiHits.Load())
	}

	// Dashboard TestKey works on normal test_path and refuses test_path pointing to token endpoint.
	status, err := h.TestKey(t.Context(), h.TestView(map[string]string{"CLOUD_SECRET": "sec"}), "cloud")
	if err != nil || status != http.StatusOK {
		t.Fatalf("TestKey on /v1/locations: status=%d err=%v", status, err)
	}
	badCfg := ccTestConfig(srv.URL, srv.URL+"/v1/oauth2/token", "form", "", 0)
	s := badCfg.Services["cloud"]
	s.TestPath = "/v1/oauth2/token"
	badCfg.Services["cloud"] = s
	if err := badCfg.Validate(); err != nil {
		t.Fatalf("validate badCfg: %v", err)
	}
	hBad := New(badCfg, map[string]string{"CLOUD_SECRET": "sec"}, &audit)
	if _, err := hBad.TestKey(t.Context(), hBad.TestView(map[string]string{"CLOUD_SECRET": "sec"}), "cloud"); err == nil {
		t.Fatal("TestKey must refuse test_path targeting the token endpoint")
	}
}

func TestClientCredentialsCatalogAndStoreKeyAndRefusedValue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"access_token":"tok-1","token_type":"Bearer","expires_in":3600}`))
			return
		}
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	cfg := ccTestConfig(srv.URL, srv.URL+"/token", "json", "read", 0)
	var audit bytes.Buffer
	h := New(cfg, map[string]string{}, &audit)
	h.SetAgentKeySaver(func(token, service, value string, now time.Time) (AgentKeyCheck, error) {
		chk, _, err := ValidateAgentKeyStore(cfg, map[string]string{}, token, service, value, now)
		return chk, err
	})

	// Catalog lists kind and settings without secret, and marks key_missing.
	w := doAgentCall(t, h, http.MethodGet, ServicesPath)
	if w.Code != http.StatusOK {
		t.Fatalf("services list: %d %s", w.Code, w.Body.String())
	}
	var list struct {
		Services []ServiceEntry `json:"services"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode services: %v", err)
	}
	if len(list.Services) != 1 {
		t.Fatalf("services = %+v", list.Services)
	}
	e := list.Services[0]
	if e.Auth != policy.AuthOAuth2ClientCredentials || e.Kind != "proxy" || !e.KeyMissing || e.Settings == nil || e.Settings.ClientCredentials == nil {
		t.Fatalf("unexpected service entry: %+v", e)
	}
	cc := e.Settings.ClientCredentials
	if cc.TokenURL != srv.URL+"/token" || cc.ClientID != "client-123" || cc.Scope != "read" || cc.Body != "json" {
		t.Fatalf("unexpected catalog client_credentials: %+v", cc)
	}

	// Agent store-key allowed on same terms as bearer.
	req := httptest.NewRequest(http.MethodPost, KeysPrefix+"cloud", strings.NewReader(`{"value":"my-client-secret"}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set(TokenHeader, "agent-token")
	req.Header.Set("Content-Type", "application/json")
	wStore := httptest.NewRecorder()
	h.ServeHTTP(wStore, req)
	if wStore.Code != http.StatusCreated {
		t.Fatalf("store-key status = %d body = %s", wStore.Code, wStore.Body.String())
	}

	// Runtime sendsRefusedKey: bearer service holding the same secret value under another key name is refused.
	cfg2 := ccTestConfig(srv.URL, srv.URL+"/token", "form", "", 0)
	cfg2.Services["leak"] = policy.Service{Base: srv.URL, Key: "LEAK_KEY", Auth: policy.AuthBearer}
	cfg2.Roles["agent"].Access["leak"] = policy.Access{Methods: []string{"GET"}, Paths: []string{"/"}}
	if err := cfg2.Validate(); err != nil {
		t.Fatalf("validate cfg2: %v", err)
	}
	h2 := New(cfg2, map[string]string{"CLOUD_SECRET": "shared-secret-val", "LEAK_KEY": "shared-secret-val"}, &audit)
	wLeak := doAgentCall(t, h2, http.MethodGet, "/leak/v1/x")
	if wLeak.Code != http.StatusServiceUnavailable {
		t.Fatalf("bearer service with client-credentials secret value: status = %d, want 503", wLeak.Code)
	}
}
