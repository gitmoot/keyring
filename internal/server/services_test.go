package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

func catalogHandler(t *testing.T) *Handler {
	t.Helper()
	const other = "other-token-0123456789abcdef"
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"cloudflare-vcf": {Base: "https://api.cloudflare.com/client/v4", Key: "CF", Auth: policy.AuthBearer},
				"openrouter":     {Base: "https://openrouter.ai/api/v1", Key: "OR", Auth: policy.AuthBearer},
				"gmail-send":     {Base: "https://gmail.googleapis.com", Key: "GM", Auth: policy.AuthBearer},
				"acme-stripe":    {Base: "https://api.stripe.com", Key: "ST", Auth: policy.AuthBearer, Project: "acme"},
			},
			Projects: map[string]policy.Project{"acme": {ClientOwned: true}},
			Roles: map[string]policy.Role{
				"phobos": {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{"openrouter": {Paths: []string{"/models"}, Methods: []string{"GET"}}}},
				"acme":   {TokenSHA256: tokenHash(other), Access: map[string]policy.Access{}, Projects: map[string]policy.Access{"acme": {Paths: []string{"/"}}}},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, map[string]string{"CF": "k1", "OR": "k2", "GM": "k3", "ST": "k4"}, &bytes.Buffer{})
}

type listing struct {
	Services []ServiceEntry `json:"services"`
}

func list(t *testing.T, h http.Handler, query, token string) listing {
	t.Helper()
	w := call(h, "GET", ServicesPath+query, token, nil)
	var l listing
	if err := json.Unmarshal(w.Body.Bytes(), &l); w.Code != http.StatusOK || err != nil {
		t.Fatalf("GET %s: %d %s", query, w.Code, w.Body)
	}
	return l
}

func names(l listing) []string {
	var out []string
	for _, s := range l.Services {
		out = append(out, s.Name)
	}
	return out
}

// Owner, 2026-11-22: an agent looked for "cloudflare-workers-ai", found
// nothing, and concluded the keyring had no Cloudflare service although
// cloudflare-vcf existed. Agents can now list and search the services.
func TestAgentsFindServicesBySearch(t *testing.T) {
	h := catalogHandler(t)
	got := list(t, h, "?search=cloudflare-workers-ai", testToken)
	if n := names(got); len(n) != 1 || n[0] != "cloudflare-vcf" {
		t.Fatalf("search cloudflare-workers-ai found %v, want [cloudflare-vcf]", n)
	}
	if n := names(list(t, h, "?search=googleapis", testToken)); len(n) != 1 || n[0] != "gmail-send" {
		t.Fatalf("search by provider found %v", n)
	}
	all := list(t, h, "", testToken)
	if n := strings.Join(names(all), ","); n != "cloudflare-vcf,gmail-send,openrouter" {
		t.Fatalf("phobos sees %s; a client-owned project's service must stay hidden from it", n)
	}
	for _, s := range all.Services {
		if s.Name == "openrouter" && (!s.Granted || s.Call != "/openrouter/<path>" || strings.Join(s.Methods, ",") != "GET" || s.Provider != "openrouter.ai") {
			t.Errorf("openrouter entry %+v", s)
		}
		if s.Name == "cloudflare-vcf" && s.Granted {
			t.Error("cloudflare-vcf shown as granted")
		}
	}
	// The project's own agent sees its project's service; a caller without a
	// token (a new agent) sees only the open ones.
	if n := strings.Join(names(list(t, h, "?search=stripe", "other-token-0123456789abcdef")), ","); n != "acme-stripe" {
		t.Fatalf("acme agent search stripe: %s", n)
	}
	if n := strings.Join(names(list(t, h, "", "")), ","); n != "cloudflare-vcf,gmail-send,openrouter" {
		t.Fatalf("no token: %s", n)
	}
	if w := call(h, "GET", ServicesPath, "not-a-token", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown token: %d", w.Code)
	}
	if w := call(h, "POST", ServicesPath, testToken, nil); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
}

// A wrong service name gets "did you mean"; a client-owned project's service
// the role may not see gets exactly the answer of a name that does not exist.
func TestWrongServiceNameSuggestsWithoutLeaking(t *testing.T) {
	h := catalogHandler(t)
	w := call(h, "GET", "/cloudflare-workers-ai/accounts", testToken, nil)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "no service named cloudflare-workers-ai (did you mean cloudflare-vcf?); list them with: keyring services --role phobos") {
		t.Fatalf("wrong name: %d %s", w.Code, w.Body)
	}
	hidden := call(h, "GET", "/acme-stripe/v1/charges", testToken, nil).Body.String()
	absent := call(h, "GET", "/acme-stripx/v1/charges", testToken, nil).Body.String()
	if strings.Replace(hidden, "acme-stripe", "X", 1) != strings.Replace(absent, "acme-stripx", "X", 1) {
		t.Fatalf("hidden and absent answers differ:\n%s\n%s", hidden, absent)
	}
	// A visible service the role may not use says how to ask for it.
	if body := call(h, "GET", "/gmail-send/x", testToken, nil).Body.String(); !strings.Contains(body, "keyring request --upstream <keyring URL> --role phobos --service gmail-send") {
		t.Fatalf("not-granted answer: %s", body)
	}
}

// #161 review: an expired grant for a client-owned project shows nothing of
// it; a grant without methods lists the methods it really allows; a tunnel
// has no relay call path.
func TestCatalogExpiredGrantsDefaultsAndTunnels(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"acme-stripe": {Base: "https://api.stripe.com", Key: "ST", Auth: policy.AuthBearer, Project: "acme"},
				"openrouter":  {Base: "https://openrouter.ai/api/v1", Key: "OR", Auth: policy.AuthBearer},
			},
			Projects: map[string]policy.Project{"acme": {ClientOwned: true}},
			Roles: map[string]policy.Role{"phobos": {TokenSHA256: tokenHash(testToken),
				Access:   map[string]policy.Access{"openrouter": {Paths: []string{"/"}}},
				Projects: map[string]policy.Access{"acme": {Paths: []string{"/"}, Expires: &past}}}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h := New(cfg, map[string]string{"ST": "k", "OR": "k"}, &bytes.Buffer{})
	got := list(t, h, "", testToken)
	if n := strings.Join(names(got), ","); n != "openrouter" {
		t.Fatalf("expired project grant still lists: %s", n)
	}
	if m := strings.Join(got.Services[0].Methods, ","); m != "GET,HEAD,POST" {
		t.Fatalf("methods of a grant without methods = %q", m)
	}
	hidden := call(h, "GET", "/acme-stripe/v1", testToken, nil).Body.String()
	absent := call(h, "GET", "/acme-stripx/v1", testToken, nil).Body.String()
	if strings.Contains(absent, "acme-stripe") || strings.Replace(hidden, "acme-stripe", "X", 1) != strings.Replace(absent, "acme-stripx", "X", 1) {
		t.Fatalf("expired grant leaks the private service:\n%s\n%s", hidden, absent)
	}
	if c := serviceCall("t", policy.Service{Auth: policy.AuthEgressProxy}); c != "" {
		t.Fatalf("tunnel call hint %q: a WebSocket upgrade does not pass the relay", c)
	}
}

// #248: settings are visible for every listed service (granted, non-granted,
// anonymous), and real secrets in every secret-bearing place never appear in
// the JSON answer.
func TestServicesListingIncludesSettingsAndNeverLeaksSecrets(t *testing.T) {
	const (
		otherToken       = "observer-token-0123456789abcdef"
		secretMain       = "SECRET_PRIMARY_KEY_VALUE_9991"
		secretExtra      = "SECRET_EXTRA_HEADER_VALUE_9992"
		secretFixed      = "SECRET_FIXED_HEADER_VALUE_9993"
		secretPool1      = "SECRET_POOL_VALUE_ONE_9994"
		secretPool2      = "SECRET_POOL_VALUE_TWO_9995"
		secretOAuth      = "SECRET_OAUTH_REFRESH_9996"
		secretClient     = "SECRET_OAUTH_CLIENT_9997"
		secretNotice     = "SECRET_NOTICE_TOKEN_9998"
		secretScheme     = "SECRET_SCHEME_KEY_9999"
		secretBasePath   = "SECRET_BASE_PATH_9901"
		secretTestPath   = "SECRET_TEST_PATH_9902"
		secretTestQuery  = "SECRET_TEST_QUERY_9903"
		secretTokenPath  = "SECRET_TOKEN_PATH_9904"
		secretBaseUser   = "SECRET_BASE_USERINFO_9905"
		secretBaseQuery  = "SECRET_BASE_QUERY_9906"
		secretTokenQuery = "SECRET_TOKEN_QUERY_9907"
	)
	pin := strings.Repeat("a", 64)
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{caller},
			AuditLog:     "audit.log",
			Notify: &policy.Notify{
				Channel:  policy.NotifyGram,
				URL:      "http://127.0.0.1:7799/notify",
				TokenKey: "NOTICE_TOKEN",
			},
		},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"custom-api": {
					Base:         "https://api.example.com:8443/v1/" + secretBasePath,
					Key:          "MAIN_KEY.1",
					Auth:         policy.AuthHeader,
					Header:       "X-Api-Key",
					ExtraHeaders: map[string]string{"X-Second-Secret": "EXTRA_SECRET_KEY"},
					FixedHeaders: map[string]string{"X-Fixed-Const": secretFixed},
					TestMethod:   "HEAD",
					TestPath:     "/ping/" + secretTestPath + "?token=" + secretTestQuery,
					ForwardRole:  true,
					TLSPinSHA256: pin,
				},
				"gemini": {
					Base:     "https://generativelanguage.googleapis.com",
					Key:      "GEMINI_KEY",
					Auth:     policy.AuthQuery,
					Param:    "key",
					KeyPool:  true,
					TestPath: "/v1beta/models?key=" + secretTestQuery,
				},
				"higgs": {
					Base:   "https://api.higgs.example",
					Key:    "HIGGS_KEY",
					Auth:   policy.AuthBearer,
					Scheme: "Key",
				},
				"oauth-svc": {
					Base: "https://api.oauth.example",
					Key:  "OAUTH_REFRESH",
					Auth: policy.AuthOAuth2,
					OAuth2: &policy.OAuth2{
						TokenURL:        "https://auth.oauth.example/token/" + secretTokenPath,
						ClientID:        "public-client-id",
						ClientSecretKey: "OAUTH_CLIENT_SECRET",
					},
				},
				"private-svc": {
					Base:    "https://private.example.com",
					Key:     "PRIV_KEY",
					Auth:    policy.AuthBearer,
					Project: "client-x",
				},
			},
			Projects: map[string]policy.Project{"client-x": {ClientOwned: true}},
			Roles: map[string]policy.Role{
				"phobos": {
					TokenSHA256: tokenHash(testToken),
					Access: map[string]policy.Access{
						"custom-api": allowAll,
						"gemini":     allowAll,
						"oauth-svc":  allowAll,
					},
				},
				"observer": {
					TokenSHA256: tokenHash(otherToken),
					Access:      map[string]policy.Access{},
				},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{
		"MAIN_KEY.1":          secretMain,
		"EXTRA_SECRET_KEY":    secretExtra,
		"GEMINI_KEY.1":        secretPool1,
		"GEMINI_KEY.2":        secretPool2,
		"HIGGS_KEY":           secretScheme,
		"OAUTH_REFRESH":       secretOAuth,
		"OAUTH_CLIENT_SECRET": secretClient,
		"NOTICE_TOKEN":        secretNotice,
		"PRIV_KEY":            "SECRET_PRIVATE_KEY_0000",
	}
	h := New(cfg, keys, &bytes.Buffer{})

	secrets := []string{
		secretMain, secretExtra, secretFixed, secretPool1, secretPool2,
		secretOAuth, secretClient, secretNotice, secretScheme, "SECRET_PRIVATE_KEY_0000",
		"EXTRA_SECRET_KEY", "OAUTH_CLIENT_SECRET", "NOTICE_TOKEN",
		secretBasePath, secretTestPath, secretTestQuery, secretTokenPath,
	}

	for _, tc := range []struct {
		label string
		token string
	}{
		{"granted role", testToken},
		{"non-granted role", otherToken},
		{"anonymous", ""},
	} {
		w := call(h, "GET", ServicesPath, tc.token, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: GET %s: %d %s", tc.label, ServicesPath, w.Code, w.Body)
		}
		raw := w.Body.String()
		for _, sec := range secrets {
			if strings.Contains(raw, sec) {
				t.Fatalf("%s: secret %q leaked in %s", tc.label, sec, raw)
			}
		}
		var l listing
		if err := json.Unmarshal(w.Body.Bytes(), &l); err != nil {
			t.Fatalf("%s: unmarshal: %v", tc.label, err)
		}
		byName := map[string]ServiceEntry{}
		for _, s := range l.Services {
			byName[s.Name] = s
		}
		if _, ok := byName["private-svc"]; ok {
			t.Fatalf("%s: client-owned service must remain hidden", tc.label)
		}
		if tc.token == "" {
			// A caller without a role token is not an agent: names only.
			for _, s := range l.Services {
				if s.Settings != nil {
					t.Fatalf("anonymous: %s has settings %+v", s.Name, s.Settings)
				}
			}
			continue
		}
		c := byName["custom-api"]
		if c.Settings == nil {
			t.Fatalf("%s: custom-api missing settings", tc.label)
		}
		if c.Settings.Origin != "https://api.example.com:8443" ||
			c.Settings.Auth != policy.AuthHeader ||
			c.Settings.Header != "X-Api-Key" ||
			c.Settings.Key != "MAIN_KEY.1" ||
			c.Settings.KeyValues != 1 ||
			!c.Settings.HasTest ||
			!slices.Equal(c.Settings.FixedHeaders, []string{"X-Fixed-Const"}) ||
			!slices.Equal(c.Settings.ExtraHeaders, []string{"X-Second-Secret"}) ||
			!c.Settings.ForwardRole ||
			!c.Settings.TLSPin {
			t.Fatalf("%s: custom-api settings = %+v", tc.label, c.Settings)
		}
		g := byName["gemini"]
		if g.Settings == nil || g.Settings.Origin != "https://generativelanguage.googleapis.com" || g.Settings.Param != "key" || !g.Settings.KeyPool || g.Settings.KeyValues != 2 || !g.Settings.HasTest {
			t.Fatalf("%s: gemini settings = %+v", tc.label, g.Settings)
		}
		hg := byName["higgs"]
		if hg.Settings == nil || hg.Settings.Scheme != "Key" || hg.Settings.KeyValues != 1 || hg.Settings.HasTest {
			t.Fatalf("%s: higgs settings = %+v", tc.label, hg.Settings)
		}
		oa := byName["oauth-svc"]
		if oa.Settings == nil || oa.Settings.OAuth2 == nil ||
			oa.Settings.OAuth2.TokenOrigin != "https://auth.oauth.example" ||
			oa.Settings.OAuth2.ClientID != "public-client-id" {
			t.Fatalf("%s: oauth-svc settings = %+v", tc.label, oa.Settings)
		}
	}

	// Direct defense-in-depth check: even if an unvalidated service carries
	// userinfo or query parameters on base or token_url, serviceSettings strips
	// everything outside scheme://host(:port).
	rawSvc := policy.Service{
		Base:     "https://user:" + secretBaseUser + "@api.example.com:8443/" + secretBasePath + "?k=" + secretBaseQuery,
		TestPath: "/" + secretTestPath + "?k=" + secretTestQuery,
		OAuth2: &policy.OAuth2{
			TokenURL: "https://u:" + secretBaseUser + "@auth.oauth.example:9443/" + secretTokenPath + "?k=" + secretTokenQuery,
			ClientID: "public-client-id",
		},
	}
	st := serviceSettings(rawSvc, 1)
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{secretBaseUser, secretBasePath, secretBaseQuery, secretTestPath, secretTestQuery, secretTokenPath, secretTokenQuery} {
		if strings.Contains(string(b), sec) {
			t.Fatalf("serviceSettings leaked URL sentinel %q in %s", sec, b)
		}
	}
	if st.Origin != "https://api.example.com:8443" || !st.HasTest || st.OAuth2 == nil || st.OAuth2.TokenOrigin != "https://auth.oauth.example:9443" {
		t.Fatalf("serviceSettings = %+v", st)
	}
}

// #248: pool health is returned for granted pooled services (reusing
// Handler.PoolKeyStatus) and omitted for non-granted and anonymous callers.
func TestServicesListingPoolHealthGrantedOnly(t *testing.T) {
	const observerToken = "observer-token-0123456789abcdef"
	fake := &fakeAnthropic{answer: map[string]func(http.ResponseWriter){
		"sk-1": status(401, nil, `{"error":{"message":"invalid"}}`),
		"sk-3": status(429, map[string]string{"Retry-After": "90"}, `{"error":{"message":"rate limited"}}`),
	}}
	up := httptest.NewServer(fake)
	defer up.Close()

	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"claude-api": {Base: anthropicBase, Key: "CLAUDE_KEYS", Auth: policy.AuthHeader, Header: "x-api-key", KeyPool: true},
			},
			Roles: map[string]policy.Role{
				"phobos":   {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{"claude-api": allowAll}},
				"observer": {TokenSHA256: tokenHash(observerToken), Access: map[string]policy.Access{}},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h := New(cfg, map[string]string{
		"CLAUDE_KEYS.1": "sk-1",
		"CLAUDE_KEYS.2": "sk-2",
		"CLAUDE_KEYS.3": "sk-3",
		"CLAUDE_KEYS.4": "sk-4",
	}, &bytes.Buffer{})
	h.SetValueMeta(
		map[string][]string{"CLAUDE_KEYS": {"1", "2", "3", "4"}},
		map[string]string{
			"CLAUDE_KEYS.1": "dead-key",
			"CLAUDE_KEYS.2": "primary",
			"CLAUDE_KEYS.3": "busy-key",
			"CLAUDE_KEYS.4": "spare",
		},
	)
	target, _ := url.Parse(up.URL)
	h.client.Transport = upstreamAt{target}
	clock := &testClock{t: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}
	h.now = clock.now

	// First call: .1 returns 401 (failing), .2 returns 200 (working).
	if w := call(h, "POST", "/claude-api/v1/messages", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("first call: %d %s", w.Code, w.Body)
	}
	// Mark .3 as cooling (429 Retry-After: 90) directly via poolFailed to test busy state.
	snap := h.snap.Load()
	h.poolFailed("claude-api", "CLAUDE_KEYS.3", snap.gens["CLAUDE_KEYS.3"], 429, verdict{true, false, 90 * time.Second, "429 rate limit"}, clock.now())

	// Granted role gets full pool health in pool order.
	granted := list(t, h, "", testToken)
	if len(granted.Services) != 1 || len(granted.Services[0].Pool) != 4 {
		t.Fatalf("granted pool = %+v", granted.Services)
	}
	p := granted.Services[0].Pool
	if p[0].Name != "CLAUDE_KEYS.1" || p[0].Label != "dead-key" || p[0].State != "failing" || p[0].Reason != "401 key rejected" || p[0].RefusalsToday != 1 || p[0].Until == "" {
		t.Fatalf("member 0 = %+v", p[0])
	}
	if p[1].Name != "CLAUDE_KEYS.2" || p[1].Label != "primary" || p[1].State != "working" || p[1].CallsToday != 1 || p[1].RefusalsToday != 0 || p[1].LastUsed != "2026-12-08T10:00:00Z" || p[1].Reason != "" || p[1].Until != "" {
		t.Fatalf("member 1 = %+v", p[1])
	}
	if p[2].Name != "CLAUDE_KEYS.3" || p[2].Label != "busy-key" || p[2].State != "busy" || p[2].Until != "2026-12-08T10:01:30Z" || p[2].RefusalsToday != 1 || p[2].Reason != "" {
		t.Fatalf("member 2 = %+v", p[2])
	}
	if p[3].Name != "CLAUDE_KEYS.4" || p[3].Label != "spare" || p[3].State != "ready" || p[3].CallsToday != 0 || p[3].RefusalsToday != 0 || p[3].Until != "" || p[3].Reason != "" || p[3].LastUsed != "" {
		t.Fatalf("member 3 = %+v", p[3])
	}

	// Non-granted role and anonymous caller must NOT see pool health.
	for _, tc := range []struct {
		label string
		token string
	}{
		{"non-granted", observerToken},
		{"anonymous", ""},
	} {
		w := call(h, "GET", ServicesPath, tc.token, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.label, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), `"pool"`) {
			t.Fatalf("%s: pool health leaked: %s", tc.label, w.Body)
		}
		var l listing
		if err := json.Unmarshal(w.Body.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		if len(l.Services) != 1 || l.Services[0].Pool != nil {
			t.Fatalf("%s: entry = %+v", tc.label, l.Services)
		}
		if s := l.Services[0].Settings; (tc.token != "") != (s != nil && s.KeyValues == 4) {
			t.Fatalf("%s: settings = %+v", tc.label, s)
		}
	}
}

// #248 review: when two services share a key pool (one header, one query), a
// value with a newline/control character is reported failing for the header
// service ("cannot be sent by this service") while remaining ready for the
// query service.
func TestServicesListingSharedPoolSendability(t *testing.T) {
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"hdr-svc": {Base: "https://api.example.com", Key: "SHARED_KEYS", Auth: policy.AuthHeader, Header: "X-Api-Key", KeyPool: true},
				"qry-svc": {Base: "https://api.example.com", Key: "SHARED_KEYS", Auth: policy.AuthQuery, Param: "key", KeyPool: true},
			},
			Roles: map[string]policy.Role{
				"phobos": {
					TokenSHA256: tokenHash(testToken),
					Access: map[string]policy.Access{
						"hdr-svc": allowAll,
						"qry-svc": allowAll,
					},
				},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h := New(cfg, map[string]string{
		"SHARED_KEYS.1": "bad\nkey",
		"SHARED_KEYS.2": "good-key",
	}, &bytes.Buffer{})
	h.SetValueMeta(map[string][]string{"SHARED_KEYS": {"1", "2"}}, map[string]string{"SHARED_KEYS.1": "corrupt", "SHARED_KEYS.2": "clean"})

	got := list(t, h, "", testToken)
	byName := map[string]ServiceEntry{}
	for _, s := range got.Services {
		byName[s.Name] = s
	}
	hdr := byName["hdr-svc"].Pool
	if len(hdr) != 2 || hdr[0].Name != "SHARED_KEYS.1" || hdr[0].State != "failing" || hdr[0].Reason != "cannot be sent by this service" || hdr[1].State != "ready" {
		t.Fatalf("hdr-svc pool = %+v", hdr)
	}
	qry := byName["qry-svc"].Pool
	if len(qry) != 2 || qry[0].Name != "SHARED_KEYS.1" || qry[0].State != "ready" || qry[0].Reason != "" || qry[1].State != "ready" {
		t.Fatalf("qry-svc pool = %+v", qry)
	}
}

// #248 review: when a visible service and a client-owned (hidden) service share
// a key pool, calling only the hidden service keeps scheduler state shared but
// must not disclose calls_today, refusals_today, or last_used on the observer's
// visible service entry.
func TestServicesListingSharedPoolHidesOtherServiceActivity(t *testing.T) {
	const observerToken = "observer-token-0123456789abcdef"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Api-Key") {
		case "sk-1":
			w.WriteHeader(http.StatusUnauthorized)
		case "sk-2":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer up.Close()

	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Projects: map[string]policy.Project{
				"acme": {ClientOwned: true},
			},
			Services: map[string]policy.Service{
				"public-api": {Base: "https://api.example.com", Key: "SHARED_KEYS", Auth: policy.AuthHeader, Header: "X-Api-Key", KeyPool: true},
				"hidden-api": {Base: "https://api.example.com", Key: "SHARED_KEYS", Auth: policy.AuthHeader, Header: "X-Api-Key", KeyPool: true, Project: "acme"},
			},
			Roles: map[string]policy.Role{
				"phobos":   {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{"hidden-api": allowAll}},
				"observer": {TokenSHA256: tokenHash(observerToken), Access: map[string]policy.Access{"public-api": allowAll}},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h := New(cfg, map[string]string{
		"SHARED_KEYS.1": "sk-1",
		"SHARED_KEYS.2": "sk-2",
	}, &bytes.Buffer{})
	h.SetValueMeta(map[string][]string{"SHARED_KEYS": {"1", "2"}}, nil)
	target, _ := url.Parse(up.URL)
	h.client.Transport = upstreamAt{target}
	clock := &testClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	h.now = clock.now

	// Call only the hidden service: .1 is refused (401), .2 succeeds (200).
	if w := call(h, "POST", "/hidden-api/v1/run", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("hidden-api call = %d %s", w.Code, w.Body)
	}

	// Observer sees public-api with shared scheduler states, but zero activity.
	obs := list(t, h, "", observerToken)
	if len(obs.Services) != 1 || obs.Services[0].Name != "public-api" {
		t.Fatalf("observer services = %+v", obs.Services)
	}
	pubPool := obs.Services[0].Pool
	if len(pubPool) != 2 {
		t.Fatalf("public-api pool = %+v", pubPool)
	}
	if pubPool[0].Name != "SHARED_KEYS.1" || pubPool[0].State != "failing" || pubPool[0].CallsToday != 0 || pubPool[0].RefusalsToday != 0 || pubPool[0].LastUsed != "" {
		t.Fatalf("observer member 0 = %+v, want failing with 0 calls, 0 refusals, empty last_used", pubPool[0])
	}
	if pubPool[1].Name != "SHARED_KEYS.2" || pubPool[1].State != "working" || pubPool[1].CallsToday != 0 || pubPool[1].RefusalsToday != 0 || pubPool[1].LastUsed != "" {
		t.Fatalf("observer member 1 = %+v, want working with 0 calls, 0 refusals, empty last_used", pubPool[1])
	}

	// Caller granted hidden-api still sees hidden-api's own activity.
	ph := list(t, h, "", testToken)
	var hidPool []PoolMember
	for _, s := range ph.Services {
		if s.Name == "hidden-api" {
			hidPool = s.Pool
		}
	}
	if len(hidPool) != 2 || hidPool[0].RefusalsToday != 1 || hidPool[1].CallsToday != 1 || hidPool[1].LastUsed != "2026-12-08T12:00:00Z" {
		t.Fatalf("hidden-api pool = %+v", hidPool)
	}
}

// #248 review: scoped IPv6 origins must keep the escaped %25 zone delimiter so
// url.Parse accepts the published origin.
func TestServicesListingScopedIPv6Origin(t *testing.T) {
	const raw = "https://[fe80::1%25eth0]:443/api"
	const want = "https://[fe80::1%25eth0]:443"

	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"ipv6-svc": {Base: raw, Key: "K", Auth: policy.AuthBearer},
			},
			Roles: map[string]policy.Role{
				"phobos": {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{"ipv6-svc": allowAll}},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h := New(cfg, map[string]string{"K": "secret"}, &bytes.Buffer{})
	got := list(t, h, "", testToken)
	if len(got.Services) != 1 || got.Services[0].Settings == nil {
		t.Fatalf("services = %+v", got.Services)
	}
	origin := got.Services[0].Settings.Origin
	if origin != want {
		t.Fatalf("origin = %q, want %q", origin, want)
	}
	if _, err := url.Parse(origin); err != nil {
		t.Fatalf("url.Parse(%q) failed: %v", origin, err)
	}
}

func TestServiceSettingsHideUnusedKeyPlace(t *testing.T) {
	const typed = "TYPEDSECRET0123456789ABCDEFGHIJK"
	for auth, want := range map[string][2]string{
		policy.AuthBearer: {"", ""}, policy.AuthHeader: {typed, ""}, policy.AuthQuery: {"", typed},
	} {
		st := serviceSettings(policy.Service{Base: "https://api.example.com", Key: "K", Auth: auth, Header: typed, Param: typed}, 1)
		if got := [2]string{st.Header, st.Param}; got != want {
			t.Errorf("auth %s lists header and param %q, want %q", auth, got, want)
		}
	}
}
