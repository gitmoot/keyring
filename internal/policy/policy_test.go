package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func TestFixedHeaderPolicy(t *testing.T) {
	for _, auth := range []string{AuthBearer, AuthHeader, AuthQuery} {
		var svc Service
		raw := `{"base":"https://service.example","auth":"` + auth + `","header":"X-Primary","param":"key","key":"PRIMARY","extra_headers":{"X-Secret":"SECONDARY"},"fixed_headers":{"CF-R2-Jurisdiction":"default"}}`
		if err := json.Unmarshal([]byte(raw), &svc); err != nil {
			t.Fatal(err)
		}
		if err := svc.validate(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(svc.KeyNames(), []string{"PRIMARY", "SECONDARY"}) {
			t.Fatal("nonsecret value became a secret-store dependency")
		}
	}
	for _, fixed := range []string{
		`{"Authorization":"default"}`, `{"Cookie":"default"}`, `{"Set-Cookie":"default"}`,
		`{"Host":"default"}`, `{"Connection":"default"}`, `{"Content-Length":"1"}`,
		`{"X-Keyring-Token":"default"}`, `{"X-Keyring-Caller":"default"}`,
		`{"x-primary":"default"}`, `{"x-secret":"default"}`,
		`{"X-A":"one","x-a":"two"}`, `{"X-A":"1","X-B":"2","X-C":"3"}`,
		`{"CF-R2-Jurisdiction":""}`, `{"CF-R2-Jurisdiction":"default\r\nX-Evil: 1"}`,
		`{"CF-R2-Jurisdiction":"défault"}`, `{"CF-R2-Jurisdiction":"` + strings.Repeat("x", 513) + `"}`,
	} {
		t.Run(fixed, func(t *testing.T) {
			var svc Service
			if err := json.Unmarshal([]byte(`{"base":"https://service.example","auth":"header","header":"X-Primary","key":"PRIMARY","extra_headers":{"X-Secret":"SECONDARY"},"fixed_headers":`+fixed+`}`), &svc); err != nil {
				t.Fatal(err)
			}
			if svc.validate() == nil {
				t.Fatal("unsafe fixed header configuration accepted")
			}
		})
	}
}

func TestExtraHeaderPolicy(t *testing.T) {
	for _, auth := range []string{AuthBearer, AuthHeader, AuthQuery} {
		t.Run(auth, func(t *testing.T) {
			var svc Service
			raw := `{"base":"https://service.example","auth":"` + auth + `","key":"PRIMARY","header":"CF-Access-Client-Id","param":"api_key","extra_headers":{"CF-Access-Client-Secret":"SECONDARY","X-Service-Token":"TERTIARY"}}`
			if err := json.Unmarshal([]byte(raw), &svc); err != nil {
				t.Fatal(err)
			}
			if err := svc.validate(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(svc.KeyNames(), []string{"PRIMARY", "SECONDARY", "TERTIARY"}) {
				t.Fatal("required credential dependencies were lost")
			}
		})
	}
	for _, extras := range []string{
		`{"Authorization":"OTHER"}`, `{"Host":"OTHER"}`, `{"Connection":"OTHER"}`,
		`{"Transfer-Encoding":"OTHER"}`, `{"Content-Length":"OTHER"}`, `{"Cookie\r\nX-Evil":"OTHER"}`,
		`{"X-Keyring-Caller":"OTHER"}`, `{"X-Keyring-Token":"OTHER"}`,
		`{"cf-access-client-id":"OTHER"}`, `{"X-Token":"OTHER","x-token":"ANOTHER"}`,
		`{"X-Token":"PRIMARY"}`, `{"X-Token":"bad-name"}`,
		`{"X-One":"ONE","X-Two":"TWO","X-Three":"THREE"}`,
		`{"X-One":"ONE","X-Two":"ONE"}`,
	} {
		t.Run(extras, func(t *testing.T) {
			var svc Service
			if err := json.Unmarshal([]byte(`{"base":"https://service.example","auth":"header","key":"PRIMARY","header":"CF-Access-Client-Id","extra_headers":`+extras+`}`), &svc); err != nil {
				t.Fatal(err)
			}
			if svc.validate() == nil {
				t.Fatal("unsafe credential header mapping accepted")
			}
		})
	}
	for _, protected := range []string{"REFRESH", "CLIENT_SECRET"} {
		t.Run("protected-"+protected, func(t *testing.T) {
			cfg := validConfig()
			cfg.Services["oauth"] = Service{Base: "https://service.example", Auth: AuthOAuth2, Key: "REFRESH", OAuth2: &OAuth2{TokenURL: "https://oauth.example/token", ClientID: "client", ClientSecretKey: "CLIENT_SECRET"}}
			var svc Service
			if err := json.Unmarshal([]byte(`{"base":"https://service.example","auth":"bearer","key":"PRIMARY","extra_headers":{"X-Steal":"`+protected+`"}}`), &svc); err != nil {
				t.Fatal(err)
			}
			cfg.Services["leak"] = svc
			if cfg.Validate() == nil {
				t.Fatal("protected OAuth material could be sent as an extra header")
			}
		})
	}
}

func validConfig() *Config {
	return &Config{
		Rules: Rules{
			Listen:       "100.64.0.10:7701",
			AllowSources: []string{"100.64.0.20"},
			AuditLog:     "/tmp/audit.log",
		},
		AccessList: AccessList{
			Services: map[string]Service{
				"openrouter": {Base: "https://openrouter.ai", Key: "OPENROUTER_API_KEY", Auth: AuthBearer},
			},
			Roles: map[string]Role{
				"phobos": {TokenSHA256: hash("t1"), Access: map[string]Access{"openrouter": {Paths: []string{"/api/v1"}}}},
			},
		},
	}
}

func TestValidateRejectsUnsafeRules(t *testing.T) {
	cases := map[string]func(*Config){
		"wildcard listen":    func(c *Config) { c.Listen = "0.0.0.0:7701" },
		"allow every source": func(c *Config) { c.AllowSources = []string{"0.0.0.0/0"} },
		"no sources":         func(c *Config) { c.AllowSources = nil },
		"plain http to internet": func(c *Config) {
			c.Services["openrouter"] = Service{Base: "http://openrouter.ai", Key: "K", Auth: AuthBearer}
		},
		"credentials in base": func(c *Config) {
			c.Services["openrouter"] = Service{Base: "https://u:p@openrouter.ai", Key: "K", Auth: AuthBearer}
		},
		"unknown auth": func(c *Config) {
			c.Services["openrouter"] = Service{Base: "https://openrouter.ai", Key: "K", Auth: "basic"}
		},
		"header auth without name": func(c *Config) {
			c.Services["openrouter"] = Service{Base: "https://openrouter.ai", Key: "K", Auth: AuthHeader}
		},
		"bad token hash":          func(c *Config) { r := c.Roles["phobos"]; r.TokenSHA256 = "abc"; c.Roles["phobos"] = r },
		"unknown service in role": func(c *Config) { c.Roles["phobos"].Access["nope"] = Access{Paths: []string{"/"}} },
		"path with dots":          func(c *Config) { c.Roles["phobos"].Access["openrouter"] = Access{Paths: []string{"/a/../b"}} },
		"no paths":                func(c *Config) { c.Roles["phobos"].Access["openrouter"] = Access{} },
		"shared token": func(c *Config) {
			c.Roles["other"] = Role{TokenSHA256: hash("t1"), Access: map[string]Access{}}
		},
	}
	for name, mutate := range cases {
		c := validConfig()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	loopback := validConfig()
	loopback.Services["openrouter"] = Service{Base: "http://127.0.0.1:9", Key: "K", Auth: AuthBearer}
	if err := loopback.Validate(); err != nil {
		t.Fatalf("loopback http test server refused: %v", err)
	}
}

func TestRoleForTokenAndSources(t *testing.T) {
	c := validConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if name, _, ok := c.RoleForToken("t1"); !ok || name != "phobos" {
		t.Fatalf("RoleForToken(t1) = %q, %v", name, ok)
	}
	for _, token := range []string{"", "t2", hash("t1")} {
		if _, _, ok := c.RoleForToken(token); ok {
			t.Fatalf("RoleForToken(%q) matched", token)
		}
	}
	if !c.SourceAllowed(netip.MustParseAddr("100.64.0.20")) || !c.SourceAllowed(netip.MustParseAddr("::ffff:100.64.0.20")) {
		t.Fatal("allowed source refused")
	}
	if c.SourceAllowed(netip.MustParseAddr("100.64.0.21")) {
		t.Fatal("other source allowed")
	}
}

func TestAccessMatchesWholeSegmentsAndDefaultMethods(t *testing.T) {
	a := Access{Paths: []string{"/api/v1/"}}
	for p, want := range map[string]bool{"/api/v1": true, "/api/v1/chat": true, "/api/v10": false, "/api": false, "/": false} {
		if got := a.AllowsPath(p); got != want {
			t.Errorf("AllowsPath(%q) = %v, want %v", p, got, want)
		}
	}
	if !(Access{Paths: []string{"/"}}).AllowsPath("/anything/at/all") {
		t.Error(`"/" does not allow everything`)
	}
	if !a.AllowsMethod("POST") || a.AllowsMethod("DELETE") {
		t.Error("default methods wrong")
	}
	if (Access{Methods: []string{"GET"}}).AllowsMethod("POST") {
		t.Error("explicit method list ignored")
	}
}

func TestValidateTLSPin(t *testing.T) {
	pin := hash("cert")
	service := func(base, pin string) Service {
		var svc Service
		doc := `{"base":"` + base + `","key":"K","auth":"bearer","tls_pin_sha256":"` + pin + `"}`
		if err := json.Unmarshal([]byte(doc), &svc); err != nil {
			t.Fatal(err)
		}
		return svc
	}
	ok := validConfig()
	ok.Services["openrouter"] = service("https://100.111.92.43:9443", pin)
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid pin refused: %v", err)
	}
	for name, svc := range map[string]Service{
		"http base": service("http://127.0.0.1:9", pin),
		"short":     service("https://h.example", pin[:63]),
		"uppercase": service("https://h.example", strings.ToUpper(pin)),
		"colon hex": service("https://h.example", pin[:62]+":a"),
	} {
		c := validConfig()
		c.Services["openrouter"] = svc
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "tls_pin_sha256") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidateOAuth2(t *testing.T) {
	google := func() *OAuth2 {
		return &OAuth2{TokenURL: "https://oauth2.googleapis.com/token", ClientID: "id.apps.googleusercontent.com", ClientSecretKey: "GOOGLE_CLIENT_SECRET"}
	}
	gmail := Service{Base: "https://gmail.googleapis.com", Key: "GMAIL_REFRESH", Auth: AuthOAuth2, OAuth2: google()}
	cases := map[string]func(*Config){
		"oauth2 without settings": func(c *Config) {
			s := gmail
			s.OAuth2 = nil
			c.Services["gmail"] = s
		},
		"token url over plain http": func(c *Config) {
			s := gmail
			s.OAuth2 = google()
			s.OAuth2.TokenURL = "http://oauth2.googleapis.com/token"
			c.Services["gmail"] = s
		},
		"no client id": func(c *Config) {
			s := gmail
			s.OAuth2 = google()
			s.OAuth2.ClientID = ""
			c.Services["gmail"] = s
		},
		"client secret is the refresh token": func(c *Config) {
			s := gmail
			s.OAuth2 = google()
			s.OAuth2.ClientSecretKey = "GMAIL_REFRESH"
			c.Services["gmail"] = s
		},
		"oauth2 settings on a bearer service": func(c *Config) {
			c.Services["openrouter"] = Service{Base: "https://openrouter.ai", Key: "OPENROUTER_API_KEY", Auth: AuthBearer, OAuth2: google()}
		},
		"refresh token sent as a bearer key": func(c *Config) {
			c.Services["gmail"] = gmail
			c.Services["leak"] = Service{Base: "https://example.com", Key: "GMAIL_REFRESH", Auth: AuthBearer}
		},
		"client secret sent as a bearer key": func(c *Config) {
			c.Services["gmail"] = gmail
			c.Services["leak"] = Service{Base: "https://example.com", Key: "GOOGLE_CLIENT_SECRET", Auth: AuthBearer}
		},
		"refresh token shared across clients": func(c *Config) {
			c.Services["gmail"] = gmail
			other := gmail
			other.OAuth2 = google()
			other.OAuth2.ClientID = "other.apps.googleusercontent.com"
			c.Services["drive"] = other
		},
		"oauth2 on a sign-only service": func(c *Config) {
			c.Services["sign"] = Service{Key: "SIGN", Auth: AuthEd25519Sign, OAuth2: google()}
		},
		"minisign-sign without a trusted comment prefix": func(c *Config) {
			c.Services["herdr"] = Service{Key: "HERDR", Auth: AuthMinisignSign}
		},
		"minisign-sign with an empty prefix": func(c *Config) {
			c.Services["herdr"] = Service{Key: "HERDR", Auth: AuthMinisignSign, Minisign: &Minisign{}}
		},
		"minisign prefix with a newline": func(c *Config) {
			c.Services["herdr"] = Service{Key: "HERDR", Auth: AuthMinisignSign, Minisign: &Minisign{TrustedCommentPrefix: "herdr\ntrusted comment: "}}
		},
		"minisign settings on raw ed25519 signing": func(c *Config) {
			c.Services["sign"] = Service{Key: "SIGN", Auth: AuthEd25519Sign, Minisign: &Minisign{TrustedCommentPrefix: "herdr-preview "}}
		},
		"minisign key also usable for raw ed25519 signing": func(c *Config) {
			c.Services["herdr"] = Service{Key: "HERDR", Auth: AuthMinisignSign, Minisign: &Minisign{TrustedCommentPrefix: "herdr-preview "}}
			c.Services["raw"] = Service{Key: "HERDR", Auth: AuthEd25519Sign}
		},
		"refresh token used as another client's secret": func(c *Config) {
			c.Services["gmail"] = gmail
			other := gmail
			other.Key = "OTHER_REFRESH"
			other.OAuth2 = google()
			other.OAuth2.TokenURL = "https://evil.example.com/token"
			other.OAuth2.ClientSecretKey = "GMAIL_REFRESH"
			c.Services["other"] = other
		},
		"client secret sent to two token endpoints": func(c *Config) {
			c.Services["gmail"] = gmail
			other := gmail
			other.Key = "OTHER_REFRESH"
			other.OAuth2 = google()
			other.OAuth2.TokenURL = "https://other.example.com/token"
			c.Services["other"] = other
		},
	}
	for name, mutate := range cases {
		c := validConfig()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// One Google login used by two APIs with one client: allowed.
	c := validConfig()
	c.Services["gmail"] = gmail
	drive := gmail
	drive.Base = "https://www.googleapis.com"
	drive.OAuth2 = google()
	c.Services["drive"] = drive
	if err := c.Validate(); err != nil {
		t.Fatalf("shared refresh token with the same client refused: %v", err)
	}
	if names := c.Services["gmail"].KeyNames(); !slices.Equal(names, []string{"GMAIL_REFRESH", "GOOGLE_CLIENT_SECRET"}) {
		t.Fatalf("KeyNames = %v", names)
	}
}

func TestValidateConsent(t *testing.T) {
	consent := func() *Consent {
		return &Consent{Listen: "127.0.0.1:7710", PublicURL: "https://connect.example.com/p/alice/", APIListen: "127.0.0.1:7711",
			APIAllowSources: []string{"10.0.0.5"}, APITokenSHA256: hash("consent-token")}
	}
	c := validConfig()
	c.Consent = consent()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid consent refused: %v", err)
	}
	if got := c.Consent.PublicBase().String(); got != "https://connect.example.com/p/alice" {
		t.Fatalf("PublicBase = %q", got)
	}
	if !c.Consent.APITokenMatches("consent-token") || c.Consent.APITokenMatches("") || c.Consent.APITokenMatches("t1") {
		t.Fatal("APITokenMatches")
	}
	if !c.Consent.APISourceAllowed(netip.MustParseAddr("10.0.0.5")) || c.Consent.APISourceAllowed(netip.MustParseAddr("10.0.0.6")) {
		t.Fatal("APISourceAllowed")
	}
	c.Consent.ReturnOrigins = []string{"https://app.example.com"}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid return origin refused: %v", err)
	}
	for link, ok := range map[string]bool{
		"https://app.example.com/": true, "https://app.example.com/g/7?x=1": true,
		"http://app.example.com/": false, "https://app.example.com.evil.net/": false,
		"https://evil.net@app.example.com/": false, "https://app.example.com:8443/": false,
	} {
		u, err := url.Parse(link)
		if err != nil || c.Consent.ReturnAllowed(u) != ok {
			t.Errorf("ReturnAllowed(%s) != %v", link, ok)
		}
	}
	cases := map[string]func(*Config){
		"pages on the proxy port":    func(c *Config) { c.Consent.Listen = c.Listen },
		"api on the proxy port":      func(c *Config) { c.Consent.APIListen = c.Listen },
		"pages and api on one port":  func(c *Config) { c.Consent.APIListen = c.Consent.Listen },
		"wildcard pages":             func(c *Config) { c.Consent.Listen = "0.0.0.0:7710" },
		"public url over plain http": func(c *Config) { c.Consent.PublicURL = "http://connect.example.com" },
		"public url with a query":    func(c *Config) { c.Consent.PublicURL = "https://connect.example.com/?a=b" },
		"api open to everyone":       func(c *Config) { c.Consent.APIAllowSources = []string{"0.0.0.0/0"} },
		"no api sources":             func(c *Config) { c.Consent.APIAllowSources = nil },
		"bad token hash":             func(c *Config) { c.Consent.APITokenSHA256 = "x" },
		"api token is a role token":  func(c *Config) { c.Consent.APITokenSHA256 = hash("t1") },
		"return origin over http":    func(c *Config) { c.Consent.ReturnOrigins = []string{"http://app.example.com"} },
		"return origin with a path":  func(c *Config) { c.Consent.ReturnOrigins = []string{"https://app.example.com/"} },
		"return origin with a user":  func(c *Config) { c.Consent.ReturnOrigins = []string{"https://a@app.example.com"} },
		"pages on the dashboard port": func(c *Config) {
			c.AdminListen, c.AdminPasswordFile = "127.0.0.1:7702", "/x/admin.pw"
			c.Consent.Listen = c.AdminListen
		},
	}
	for name, mutate := range cases {
		c := validConfig()
		c.Consent = consent()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateConsentOnAdminHTTPS(t *testing.T) {
	base := func(pub string) *Config {
		c := validConfig()
		c.AdminListen = "127.0.0.1:7702"
		c.AdminPasswordFile = "/x/admin.pw"
		c.AdminHTTPS = &AdminHTTPS{Host: "keyring.example.com", Devices: []string{"100.64.0.5"}}
		c.Consent = &Consent{
			Listen:          "127.0.0.1:7710",
			PublicURL:       pub,
			APIListen:       "127.0.0.1:7711",
			APIAllowSources: []string{"10.0.0.5"},
			APITokenSHA256:  hash("consent-token"),
		}
		return c
	}

	// Same host with a single clean non-colliding segment is accepted.
	for _, pub := range []string{
		"https://keyring.example.com/connect",
		"https://keyring.example.com:443/connect",
		"https://keyring.example.com/sign-in-2",
	} {
		c := base(pub)
		if err := c.Validate(); err != nil {
			t.Errorf("valid same-host %q refused: %v", pub, err)
		}
	}

	// Different host is unaffected (empty path, trailing slash, multi-segment all allowed).
	for _, pub := range []string{
		"https://connect.example.com",
		"https://connect.example.com/",
		"https://connect.example.com/p/alice/",
		"https://connect.example.com/services",
		"https://keyring.example.com:8443/",
	} {
		c := base(pub)
		if err := c.Validate(); err != nil {
			t.Errorf("different-host %q refused: %v", pub, err)
		}
	}

	// Same host with bad path or colliding dashboard route is refused.
	bad := []string{
		"https://keyring.example.com",
		"https://keyring.example.com/",
		"https://keyring.example.com/connect/",
		"https://keyring.example.com/a/b",
		"https://keyring.example.com/Connect",
		"https://keyring.example.com/-connect",
		"https://keyring.example.com:443/",
	}
	for prefix := range dashboardRoutePrefixes {
		bad = append(bad, "https://keyring.example.com/"+prefix)
	}
	for _, pub := range bad {
		c := base(pub)
		if err := c.Validate(); err == nil {
			t.Errorf("bad same-host %q accepted", pub)
		}
	}
}

func TestValidateOAuth2SignIn(t *testing.T) {
	svc := func() Service {
		return Service{Base: "https://gmail.googleapis.com", Key: "GMAIL_REFRESH", Auth: AuthOAuth2, OAuth2: &OAuth2{
			TokenURL: "https://oauth2.googleapis.com/token", ClientID: "id", AuthURL: "https://accounts.google.com/o/oauth2/v2/auth",
			Scopes: []string{"https://mail.google.com/"}, AuthParams: map[string]string{"access_type": "offline"}, RevokeURL: "https://oauth2.googleapis.com/revoke",
		}}
	}
	c := validConfig()
	c.Services["gmail"] = svc()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid sign-in refused: %v", err)
	}
	cases := map[string]func(*OAuth2){
		"auth url over http":       func(o *OAuth2) { o.AuthURL = "http://accounts.google.com/auth" },
		"scopes without auth url":  func(o *OAuth2) { o.AuthURL = "" },
		"scope with a space":       func(o *OAuth2) { o.Scopes = []string{"a b"} },
		"param overrides state":    func(o *OAuth2) { o.AuthParams = map[string]string{"state": "x"} },
		"param overrides redirect": func(o *OAuth2) { o.AuthParams = map[string]string{"redirect_uri": "https://evil.example.com"} },
		"param overrides pkce":     func(o *OAuth2) { o.AuthParams = map[string]string{"code_challenge_method": "plain"} },
		"revoke url over http":     func(o *OAuth2) { o.RevokeURL = "http://oauth2.googleapis.com/revoke" },
	}
	for name, mutate := range cases {
		c := validConfig()
		s := svc()
		mutate(s.OAuth2)
		c.Services["gmail"] = s
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Two services sharing a refresh token must ask for the same scopes.
	c = validConfig()
	c.Services["gmail"] = svc()
	drive := svc()
	drive.Base = "https://www.googleapis.com"
	drive.OAuth2.Scopes = []string{"https://www.googleapis.com/auth/drive"}
	c.Services["drive"] = drive
	if err := c.Validate(); err == nil {
		t.Fatal("shared refresh token with different scopes accepted")
	}
}

func TestContainerMode(t *testing.T) {
	// A file cannot turn it on.
	var fromFile Config
	if err := json.Unmarshal([]byte(`{"ContainerMode":true,"container_mode":true}`), &fromFile); err != nil || fromFile.ContainerMode {
		t.Fatalf("ContainerMode set from JSON: %v", err)
	}

	c := validConfig()
	c.Listen, c.AllowSources = "0.0.0.0:8080", nil
	if err := c.Validate(); err == nil {
		t.Fatal("wildcard listen without container mode accepted")
	}
	c.ContainerMode = true
	if err := c.Validate(); err != nil {
		t.Fatalf("container mode: %v", err)
	}
	if !c.SourceAllowed(netip.MustParseAddr("203.0.113.7")) {
		t.Fatal("container mode checked a source address")
	}
	c.AllowSources = []string{"10.0.0.1"}
	if err := c.Validate(); err == nil {
		t.Fatal("container mode with allow_sources accepted (they would prove nothing)")
	}

	consent := func() *Consent {
		return &Consent{Listen: "0.0.0.0:8081", PublicURL: "https://connect.example.com/p/x", APIListen: "0.0.0.0:8082", APITokenSHA256: hash("api")}
	}
	cases := map[string]func(*Config){
		"pages on the proxy port":      func(c *Config) { c.Consent.Listen = "127.0.0.1:8080" },
		"api on the proxy port":        func(c *Config) { c.Consent.APIListen = "10.1.2.3:8080" },
		"pages and api on one port":    func(c *Config) { c.Consent.APIListen = "127.0.0.1:8081" },
		"consent api sources in a box": func(c *Config) { c.Consent.APIAllowSources = []string{"10.0.0.1"} },
	}
	ok := validConfig()
	ok.ContainerMode, ok.Listen, ok.AllowSources, ok.Consent = true, "0.0.0.0:8080", nil, consent()
	if err := ok.Validate(); err != nil {
		t.Fatalf("container consent: %v", err)
	}
	if !ok.Consent.APISourceAllowed(netip.MustParseAddr("203.0.113.7")) {
		t.Fatal("container mode checked the consent API source")
	}
	for name, mutate := range cases {
		c := validConfig()
		c.ContainerMode, c.Listen, c.AllowSources, c.Consent = true, "0.0.0.0:8080", nil, consent()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Outside container mode the consent listeners keep refusing wildcards.
	f := validConfig()
	f.Consent = consent()
	f.Consent.APIAllowSources = []string{"10.0.0.5"}
	if err := f.Validate(); err == nil {
		t.Fatal("wildcard consent listen accepted outside container mode")
	}
}

// Project names use the service-name characters, both on a service and as a
// key of the projects settings; a project needs no settings to exist, and a
// settings entry without services is allowed so removing a project's last
// service never blocks (#111).
func TestValidateProjects(t *testing.T) {
	ok := map[string]func(*Config){
		"service in a project without settings": func(c *Config) {
			s := c.Services["openrouter"]
			s.Project = "noted"
			c.Services["openrouter"] = s
		},
		"settings for a project with no services": func(c *Config) {
			c.Projects = map[string]Project{"old-client": {Paused: true}}
		},
		"no projects at all": func(c *Config) {},
	}
	for name, mutate := range ok {
		c := validConfig()
		mutate(c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]func(*Config){
		"upper-case project on a service": func(c *Config) {
			s := c.Services["openrouter"]
			s.Project = "NOTED"
			c.Services["openrouter"] = s
		},
		"space in a project on a service": func(c *Config) {
			s := c.Services["openrouter"]
			s.Project = "noted ae"
			c.Services["openrouter"] = s
		},
		"project setting name with a dot": func(c *Config) { c.Projects = map[string]Project{"noted.ae": {}} },
		"project setting name empty":      func(c *Config) { c.Projects = map[string]Project{"": {}} },
	}
	for name, mutate := range bad {
		c := validConfig()
		mutate(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "project") {
			t.Errorf("%s: err = %v, want a project error", name, err)
		}
	}
}

func TestProjectStopped(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	before, after := now.Add(-time.Second), now.Add(time.Second)
	a := AccessList{Projects: map[string]Project{
		"paused": {Paused: true}, "ended": {Expires: &before}, "endsnow": {Expires: &now}, "later": {Expires: &after},
	}}
	for project, want := range map[string]string{
		"": "", "paused": "paused", "ended": "expired", "endsnow": "expired", "later": "", "nosettings": "",
	} {
		if got := a.ProjectStopped(Service{Project: project}, now); got != want {
			t.Errorf("project %q: %q, want %q", project, got, want)
		}
	}
}

// A role's grant for a single service wins over its grant for the service's
// project; a project grant covers every service in that project, now and
// later, and nothing else (#111).
func TestAccessForProjectGrants(t *testing.T) {
	a := AccessList{Services: map[string]Service{
		"noted-do": {Project: "noted"}, "noted-stripe": {Project: "noted"}, "own": {}, "other": {Project: "other"},
	}}
	whole := Access{Methods: []string{"GET"}, Paths: []string{"/"}}
	narrow := Access{Methods: []string{"GET"}, Paths: []string{"/v1/balance"}}
	role := Role{Access: map[string]Access{"noted-stripe": narrow}, Projects: map[string]Access{"noted": whole}}
	for name, want := range map[string]*Access{"noted-do": &whole, "noted-stripe": &narrow, "own": nil, "other": nil, "missing": nil} {
		got, ok := a.AccessFor(role, name)
		if want == nil {
			if ok {
				t.Errorf("%s: granted %+v, want no access", name, got)
			}
			continue
		}
		if !ok || got.Paths[0] != want.Paths[0] {
			t.Errorf("%s: %+v %v, want %+v", name, got, ok, *want)
		}
	}
	grants := a.Grants(role)
	if len(grants) != 2 || grants["noted-do"].Paths[0] != "/" || grants["noted-stripe"].Paths[0] != "/v1/balance" {
		t.Errorf("grants = %+v", grants)
	}
	// A service added to the project later is covered without a new grant.
	a.Services["noted-sendgrid"] = Service{Project: "noted"}
	if _, ok := a.AccessFor(role, "noted-sendgrid"); !ok {
		t.Error("a service added to the project later is not covered")
	}
}

func TestValidateRoleProjectGrants(t *testing.T) {
	c := validConfig()
	for name, role := range c.Roles {
		role.Projects = map[string]Access{"noted": {Paths: []string{"/"}}}
		c.Roles[name] = role
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("a project grant without services yet must be allowed: %v", err)
	}
	for label, acc := range map[string]map[string]Access{
		"bad project name": {"Noted": {Paths: []string{"/"}}},
		"no paths":         {"noted": {}},
		"daily_bytes":      {"noted": {Paths: []string{"/"}, DailyBytes: 10}},
	} {
		c := validConfig()
		for name, role := range c.Roles {
			role.Projects = acc
			c.Roles[name] = role
		}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}

// An apns service sends its provider token only to Apple's push API and takes
// no other credential settings; its identity must be Apple's 10-character IDs.
func TestValidateAPNs(t *testing.T) {
	good := func() Service {
		return Service{Base: "https://api.push.apple.com", Key: "APNS_KEY", Auth: AuthAPNs, APNs: &APNs{KeyID: "ABC123DEFG", TeamID: "TEAM456789"}}
	}
	for name, mutate := range map[string]func(*Service){
		"production": func(*Service) {},
		"sandbox":    func(s *Service) { s.Base = "https://api.sandbox.push.apple.com" },
		"trailing /": func(s *Service) { s.Base = "https://api.push.apple.com/" },
	} {
		s := good()
		mutate(&s)
		c := validConfig()
		c.Services["apns"] = s
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, mutate := range map[string]func(*Service){
		"no apns settings":    func(s *Service) { s.APNs = nil },
		"lower-case key id":   func(s *Service) { s.APNs.KeyID = "abc123defg" },
		"short team id":       func(s *Service) { s.APNs.TeamID = "TEAM" },
		"another host":        func(s *Service) { s.Base = "https://api.push.apple.com.evil.example" },
		"plain http":          func(s *Service) { s.Base = "http://api.push.apple.com" },
		"a port":              func(s *Service) { s.Base = "https://api.push.apple.com:2197" },
		"a base path":         func(s *Service) { s.Base = "https://api.push.apple.com/3" },
		"a test request":      func(s *Service) { s.TestPath = "/3/device/x" },
		"a header":            func(s *Service) { s.Header = "X-Key" },
		"extra secret header": func(s *Service) { s.ExtraHeaders = map[string]string{"X-Other": "OTHER"} },
		"apns on bearer":      func(s *Service) { s.Auth = AuthBearer },
	} {
		s := good()
		mutate(&s)
		c := validConfig()
		c.Services["apns"] = s
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A bitfinex-hmac service signs only for Bitfinex's API at its exact base and
// takes no other credential or kind settings (#234).
func TestValidateBitfinex(t *testing.T) {
	good := func() Service {
		return Service{Base: "https://api.bitfinex.com", Key: "BITFINEX_KEY", Auth: AuthBitfinex}
	}
	for name, mutate := range map[string]func(*Service){
		"plain":            func(*Service) {},
		"test request":     func(s *Service) { s.TestPath = "/v2/auth/r/info/user" },
		"test method POST": func(s *Service) { s.TestPath, s.TestMethod = "/v2/auth/r/info/user", "POST" },
	} {
		s := good()
		mutate(&s)
		c := validConfig()
		c.Services["bitfinex"] = s
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, mutate := range map[string]func(*Service){
		"another host":      func(s *Service) { s.Base = "https://api.bitfinex.com.evil.example" },
		"public api host":   func(s *Service) { s.Base = "https://api-pub.bitfinex.com" },
		"plain http":        func(s *Service) { s.Base = "http://api.bitfinex.com" },
		"a port":            func(s *Service) { s.Base = "https://api.bitfinex.com:8443" },
		"a base path":       func(s *Service) { s.Base = "https://api.bitfinex.com/v2" },
		"trailing /":        func(s *Service) { s.Base = "https://api.bitfinex.com/" },
		"upper-case host":   func(s *Service) { s.Base = "https://API.bitfinex.com" },
		"a header":          func(s *Service) { s.Header = "X-Key" },
		"a param":           func(s *Service) { s.Param = "key" },
		"a scheme":          func(s *Service) { s.Scheme = "Token" },
		"a TLS pin":         func(s *Service) { s.TLSPinSHA256 = strings.Repeat("ab", 32) },
		"fixed header":      func(s *Service) { s.FixedHeaders = map[string]string{"X-Region": "eu"} },
		"extra header":      func(s *Service) { s.ExtraHeaders = map[string]string{"X-Other": "OTHER"} },
		"key pool":          func(s *Service) { s.KeyPool = true },
		"oauth2 settings":   func(s *Service) { s.OAuth2 = &OAuth2{} },
		"apns settings":     func(s *Service) { s.APNs = &APNs{KeyID: "ABC123DEFG", TeamID: "TEAM456789"} },
		"test method GET":   func(s *Service) { s.TestPath, s.TestMethod = "/v2/auth/r/info/user", "GET" },
		"misspelt kind":     func(s *Service) { s.Auth = "bitfinex" },
		"bitfinex on query": func(s *Service) { s.Auth = AuthQuery },
	} {
		s := good()
		mutate(&s)
		c := validConfig()
		c.Services["bitfinex"] = s
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The key of a bitfinex-hmac service is only signed with: Validate refuses
// any other kind of service naming it, in every form a service names a key
// (#235). Two Bitfinex services may share it.
func TestBitfinexKeyNotShared(t *testing.T) {
	bitfinex := Service{Base: BitfinexBase, Key: "BITFINEX_KEY", Auth: AuthBitfinex}
	other := "https://other.example"
	for name, c := range map[string]struct {
		bitfinexKey string
		svc         Service
	}{
		"key":                 {"BITFINEX_KEY", Service{Base: other, Key: "BITFINEX_KEY", Auth: AuthBearer}},
		"header key":          {"BITFINEX_KEY", Service{Base: other, Key: "BITFINEX_KEY", Auth: AuthHeader, Header: "X-Key"}},
		"extra header":        {"BITFINEX_KEY", Service{Base: other, Key: "OWN", Auth: AuthBearer, ExtraHeaders: map[string]string{"X-Second": "BITFINEX_KEY"}}},
		"oauth refresh token": {"BITFINEX_KEY", Service{Base: other, Key: "BITFINEX_KEY", Auth: AuthOAuth2, OAuth2: &OAuth2{TokenURL: other + "/token", ClientID: "c"}}},
		"oauth client secret": {"BITFINEX_KEY", Service{Base: other, Key: "REFRESH", Auth: AuthOAuth2, OAuth2: &OAuth2{TokenURL: other + "/token", ClientID: "c", ClientSecretKey: "BITFINEX_KEY"}}},
		"key pool":            {"BFX.main", Service{Base: other, Key: "BFX", Auth: AuthBearer, KeyPool: true}},
	} {
		cfg := validConfig()
		b := bitfinex
		b.Key = c.bitfinexKey
		cfg.Services["bitfinex"], cfg.Services["other"] = b, c.svc
		err := cfg.Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name != "key pool" && !strings.Contains(err.Error(), "only bitfinex-hmac services may use it") {
			t.Errorf("%s: %v", name, err)
		}
		if err := cfg.CheckKeySharing("other", c.svc, ""); err == nil {
			t.Errorf("%s: CheckKeySharing accepted", name)
		}
	}
	cfg := validConfig()
	cfg.Services["bitfinex"], cfg.Services["bitfinex2"] = bitfinex, bitfinex
	if err := cfg.Validate(); err != nil {
		t.Fatalf("two Bitfinex services on one key: %v", err)
	}
}

// The same APIKEY:SECRET stored under another name is found by its value:
// CheckStoredKeys refuses it for every kind of service but bitfinex-hmac,
// naming the key, never its value.
func TestBitfinexKeyGuard(t *testing.T) {
	const value = "bfx-api-key:bfx-secret"
	cfg := validConfig()
	cfg.Services["bitfinex"] = Service{Base: BitfinexBase, Key: "BITFINEX_KEY", Auth: AuthBitfinex}
	if err := cfg.CheckStoredKeys(map[string]string{"BITFINEX_KEY": value, "OPENROUTER_API_KEY": "sk-or"}, ""); err != nil {
		t.Fatalf("the Bitfinex service's own key: %v", err)
	}
	err := cfg.CheckStoredKeys(map[string]string{"BITFINEX_KEY": value, "OPENROUTER_API_KEY": value}, "")
	var refused *StoredKeyError
	if !errors.As(err, &refused) || refused.Kind != KeyUseBitfinex || refused.Service != "openrouter" || refused.Key != "OPENROUTER_API_KEY" ||
		err.Error() != "service openrouter: OPENROUTER_API_KEY holds the APIKEY:SECRET of a bitfinex-hmac service; it can only be used by bitfinex-hmac services" {
		t.Fatalf("Bitfinex value on a bearer service: %v", err)
	}
	if strings.Contains(err.Error(), "bfx-secret") || strings.Contains(err.Error(), "bfx-api-key") {
		t.Fatal("the guard's message holds the value")
	}
	// An extra header holding it under a third name.
	cfg.Services["openrouter"] = Service{Base: "https://openrouter.ai", Key: "OPENROUTER_API_KEY", Auth: AuthBearer, ExtraHeaders: map[string]string{"X-Second": "COPY"}}
	err = cfg.CheckStoredKeys(map[string]string{"BITFINEX_KEY": value, "OPENROUTER_API_KEY": "sk-or", "COPY": value}, "")
	if !errors.As(err, &refused) || refused.Kind != KeyUseBitfinex || refused.Key != "COPY" {
		t.Fatalf("Bitfinex value in an extra header: %v", err)
	}
	// Another Bitfinex service may hold it under its own name.
	cfg.Services["openrouter"] = Service{Base: "https://openrouter.ai", Key: "OPENROUTER_API_KEY", Auth: AuthBearer}
	cfg.Services["bitfinex2"] = Service{Base: BitfinexBase, Key: "BITFINEX_COPY", Auth: AuthBitfinex}
	if err := cfg.CheckStoredKeys(map[string]string{"BITFINEX_KEY": value, "BITFINEX_COPY": value, "OPENROUTER_API_KEY": "sk-or"}, ""); err != nil {
		t.Fatalf("two Bitfinex services: %v", err)
	}
	if got := cfg.BitfinexValues(map[string]string{"BITFINEX_KEY": value, "OPENROUTER_API_KEY": value}); len(got) != 1 || !got[value] {
		t.Fatalf("BitfinexValues = %v", got)
	}
	// An empty value is no Bitfinex value.
	if err := cfg.CheckStoredKeys(map[string]string{"BITFINEX_KEY": "", "OPENROUTER_API_KEY": ""}, ""); err != nil {
		t.Fatalf("empty values: %v", err)
	}
}

// The signature notice token is judged by its value too: holding a
// Bitfinex APIKEY:SECRET under its own name, a notice would send it as its
// bearer token, so a check refuses it, a change may not add it and a notice
// is refused (#235).
func TestBitfinexKeyNotNoticeToken(t *testing.T) {
	const value, token = "bfx-api-key:bfx-secret", "KEYRING_NOTIFY_TOKEN"
	cfg := validConfig()
	cfg.Services["bitfinex"] = Service{Base: BitfinexBase, Key: "BITFINEX_KEY", Auth: AuthBitfinex}
	fine := map[string]string{"BITFINEX_KEY": value, "OPENROUTER_API_KEY": "sk-or", token: "notice-token"}
	bad := map[string]string{"BITFINEX_KEY": value, "OPENROUTER_API_KEY": "sk-or", token: value}
	if err := cfg.CheckStoredKeys(fine, token); err != nil {
		t.Fatalf("a notice token of its own: %v", err)
	}
	if err := cfg.CheckStoredKeys(bad, ""); err != nil {
		t.Fatalf("without a notice channel the name is unused: %v", err)
	}
	err := cfg.CheckStoredKeys(bad, token)
	var refused *StoredKeyError
	if !errors.As(err, &refused) || !refused.Notice || refused.Kind != KeyUseBitfinex || refused.Service != "" || refused.Key != token ||
		err.Error() != "notify: the notice token KEYRING_NOTIFY_TOKEN holds the APIKEY:SECRET of a bitfinex-hmac service; a notice would send it, and only bitfinex-hmac services may use it" {
		t.Fatalf("Bitfinex value as the notice token: %v", err)
	}
	if strings.Contains(err.Error(), "bfx-") {
		t.Fatal("the guard's message holds the value")
	}
	if err := cfg.CheckAddedStoredKeys(bad, cfg.AccessList, fine, token); !errors.As(err, &refused) || !refused.Notice {
		t.Fatalf("replacing the notice token with the Bitfinex value: %v", err)
	}
	// The Bitfinex key replaced with the notice token's value is refused too.
	same := map[string]string{"BITFINEX_KEY": "notice-token", "OPENROUTER_API_KEY": "sk-or", token: "notice-token"}
	if err := cfg.CheckAddedStoredKeys(same, cfg.AccessList, fine, token); !errors.As(err, &refused) || !refused.Notice {
		t.Fatalf("the Bitfinex key replaced with the notice token's value: %v", err)
	}
	if err := cfg.RefuseNoticeToken(bad, token, nil); !errors.As(err, &refused) || !refused.Notice {
		t.Fatalf("RefuseNoticeToken = %v", err)
	}
	if err := cfg.RefuseNoticeToken(fine, token, nil); err != nil {
		t.Fatalf("RefuseNoticeToken of its own token: %v", err)
	}
	// A value only bitfinex-hmac services may use besides cfg's own in keys
	// (the one the proxy signs with, after a rotation on disk) is refused.
	if err := cfg.RefuseNoticeToken(fine, token, map[string]bool{fine[token]: true}); !errors.As(err, &refused) || !refused.Notice {
		t.Fatalf("RefuseNoticeToken of a value in also = %v", err)
	}
}

func TestTestRequestMethod(t *testing.T) {
	for _, tc := range []struct {
		svc  Service
		want string
	}{
		{Service{Auth: AuthBearer}, "GET"},
		{Service{Auth: AuthBearer, TestMethod: "HEAD"}, "HEAD"},
		{Service{Auth: AuthBitfinex}, "POST"},
		{Service{Auth: AuthBitfinex, TestMethod: "POST"}, "POST"},
	} {
		if got := tc.svc.TestRequestMethod(); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.svc, got, tc.want)
		}
	}
}

func TestGoogleClientValidation(t *testing.T) {
	cfg := validConfig()
	cfg.GoogleClient = &OAuthClient{
		ClientID:        "123456-abc.apps.googleusercontent.com",
		ClientSecretKey: "GOOGLE_CONNECT_CLIENT_SECRET",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("good google_client refused: %v", err)
	}
	// An oauth2 service using the same secret key at Google's token URL passes.
	cfg.Services["gmail-send"] = Service{
		Base: "https://gmail.googleapis.com",
		Key:  "GMAIL_SEND_REFRESH_TOKEN",
		Auth: AuthOAuth2,
		OAuth2: &OAuth2{
			TokenURL:        "https://oauth2.googleapis.com/token",
			ClientID:        "123456-abc.apps.googleusercontent.com",
			ClientSecretKey: "GOOGLE_CONNECT_CLIENT_SECRET",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("google_client with matching oauth2 service refused: %v", err)
	}

	for name, gc := range map[string]*OAuthClient{
		"bad suffix":       {ClientID: "123456-abc.example.com", ClientSecretKey: "GOOGLE_CONNECT_CLIENT_SECRET"},
		"suffix only":      {ClientID: ".apps.googleusercontent.com", ClientSecretKey: "GOOGLE_CONNECT_CLIENT_SECRET"},
		"placeholder":      {ClientID: "<your>.apps.googleusercontent.com", ClientSecretKey: "GOOGLE_CONNECT_CLIENT_SECRET"},
		"part secret key":  {ClientID: "123456-abc.apps.googleusercontent.com", ClientSecretKey: "GOOGLE_CONNECT_CLIENT_SECRET.1"},
		"empty secret key": {ClientID: "123456-abc.apps.googleusercontent.com", ClientSecretKey: ""},
	} {
		bad := validConfig()
		bad.GoogleClient = gc
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded, want error", name)
		}
	}

	// No service may send google_client's secret key upstream.
	upstream := validConfig()
	upstream.GoogleClient = &OAuthClient{
		ClientID:        "123456-abc.apps.googleusercontent.com",
		ClientSecretKey: "GOOGLE_CONNECT_CLIENT_SECRET",
	}
	upstream.Services["leak"] = Service{
		Base: "https://api.example.com",
		Key:  "GOOGLE_CONNECT_CLIENT_SECRET",
		Auth: AuthBearer,
	}
	if err := upstream.Validate(); err == nil {
		t.Fatal("service sending google_client client_secret_key as Key was allowed")
	}
}

func TestMicrosoftClientValidation(t *testing.T) {
	cfg := validConfig()
	cfg.MicrosoftClient = &OAuthClient{
		ClientID:        "12345678-90ab-cdef-1234-567890ABCDEF",
		ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("good microsoft_client refused: %v", err)
	}
	// Multi-tenant OAuth2 services using the same secret key at different Microsoft tenant token URLs pass.
	cfg.Services["msgraph-arcana"] = Service{
		Base: "https://graph.microsoft.com",
		Key:  "MSGRAPH_ARCANA_REFRESH_TOKEN",
		Auth: AuthOAuth2,
		OAuth2: &OAuth2{
			TokenURL:        "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/token",
			ClientID:        "12345678-90ab-cdef-1234-567890ABCDEF",
			ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET",
		},
	}
	cfg.Services["msgraph-upandrunning"] = Service{
		Base: "https://graph.microsoft.com",
		Key:  "MSGRAPH_UPANDRUNNING_REFRESH_TOKEN",
		Auth: AuthOAuth2,
		OAuth2: &OAuth2{
			TokenURL:        "https://login.microsoftonline.com/upandrunningdubai.com/oauth2/v2.0/token",
			ClientID:        "12345678-90ab-cdef-1234-567890ABCDEF",
			ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("microsoft_client with matching multi-tenant oauth2 services refused: %v", err)
	}

	for name, mc := range map[string]*OAuthClient{
		"non-GUID":        {ClientID: "not-a-guid", ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET"},
		"short GUID":      {ClientID: "12345678-90ab-cdef-1234-567890abcde", ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET"},
		"non-hex GUID":    {ClientID: "12345678-90ab-cdef-1234-567890abcdeg", ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET"},
		"placeholder":     {ClientID: "<client_id>", ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET"},
		"part secret key": {ClientID: "12345678-90ab-cdef-1234-567890abcdef", ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET.1"},
	} {
		bad := validConfig()
		bad.MicrosoftClient = mc
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded, want error", name)
		}
	}

	// No service may send microsoft_client's secret key upstream as a key, extra header, or to a non-Microsoft token URL.
	for name, mutate := range map[string]func(*Config){
		"bearer key": func(c *Config) {
			c.Services["leak"] = Service{Base: "https://api.example.com", Key: "MICROSOFT_CONNECT_CLIENT_SECRET", Auth: AuthBearer}
		},
		"extra header": func(c *Config) {
			c.Services["leak"] = Service{Base: "https://api.example.com", Key: "OTHER_KEY", Auth: AuthBearer, ExtraHeaders: map[string]string{"X-Secret": "MICROSOFT_CONNECT_CLIENT_SECRET"}}
		},
		"non-microsoft token_url": func(c *Config) {
			c.Services["leak"] = Service{
				Base: "https://api.example.com",
				Key:  "LEAK_REFRESH_TOKEN",
				Auth: AuthOAuth2,
				OAuth2: &OAuth2{
					TokenURL:        "https://evil.example.com/oauth2/v2.0/token",
					ClientID:        "12345678-90ab-cdef-1234-567890abcdef",
					ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET",
				},
			}
		},
		"shared with google_client": func(c *Config) {
			c.GoogleClient = &OAuthClient{
				ClientID:        "123456-abc.apps.googleusercontent.com",
				ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET",
			}
		},
	} {
		bad := validConfig()
		bad.MicrosoftClient = &OAuthClient{
			ClientID:        "12345678-90ab-cdef-1234-567890abcdef",
			ClientSecretKey: "MICROSOFT_CONNECT_CLIENT_SECRET",
		}
		mutate(bad)
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded, want error", name)
		}
	}
}

func TestOAuth2CanSignInPublicClients(t *testing.T) {
	const auth = "https://accounts.example.com/authorize"
	const device = "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/devicecode"
	for _, c := range []struct {
		name string
		o    *OAuth2
		want bool
	}{
		{"confidential", &OAuth2{AuthURL: auth, ClientSecretKey: "S"}, true},
		{"confidential with device sign-in", &OAuth2{AuthURL: auth, ClientSecretKey: "S", DeviceAuthURL: device}, true},
		{"secretless, no device sign-in", &OAuth2{AuthURL: auth}, true},
		{"provider public client", &OAuth2{AuthURL: auth, DeviceAuthURL: device}, false},
		{"no auth_url", &OAuth2{ClientSecretKey: "S"}, false},
		{"nil", nil, false},
	} {
		if got := c.o.CanSignIn(); got != c.want {
			t.Errorf("%s: CanSignIn() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestOAuth2DeviceAuthURLAndPublicClient(t *testing.T) {
	// Microsoft public client with no secret validates (and does not trip key-sharing guards).
	pub := validConfig()
	pub.MicrosoftClient = &OAuthClient{
		ClientID: "14d82eec-204b-4c2f-b7e8-296a70dab67e",
	}
	pub.Services["msgraph-arcana"] = Service{
		Base: "https://graph.microsoft.com",
		Key:  "MSGRAPH_ARCANA_REFRESH_TOKEN",
		Auth: AuthOAuth2,
		OAuth2: &OAuth2{
			TokenURL:      "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/token",
			AuthURL:       "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/authorize",
			DeviceAuthURL: "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/devicecode",
			ClientID:      "14d82eec-204b-4c2f-b7e8-296a70dab67e",
			Scopes:        []string{"https://graph.microsoft.com/Files.ReadWrite.All", "offline_access"},
		},
	}
	if err := pub.Validate(); err != nil {
		t.Fatalf("Microsoft public client + device_auth_url refused: %v", err)
	}
	if !pub.Services["msgraph-arcana"].OAuth2.CanDeviceSignIn() {
		t.Fatal("CanDeviceSignIn() = false, want true")
	}

	// Equal compares DeviceAuthURL.
	a := *pub.Services["msgraph-arcana"].OAuth2
	b := a
	b.DeviceAuthURL = "https://login.microsoftonline.com/other.example/oauth2/v2.0/devicecode"
	if a.Equal(&b) {
		t.Fatal("OAuth2.Equal returned true for differing DeviceAuthURL")
	}

	// HTTP device_auth_url to a non-loopback host is refused.
	badURL := validConfig()
	badURL.Services["msgraph-http"] = Service{
		Base: "https://graph.microsoft.com",
		Key:  "MSGRAPH_HTTP_REFRESH_TOKEN",
		Auth: AuthOAuth2,
		OAuth2: &OAuth2{
			TokenURL:      "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/token",
			DeviceAuthURL: "http://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/devicecode",
			ClientID:      "14d82eec-204b-4c2f-b7e8-296a70dab67e",
		},
	}
	if err := badURL.Validate(); err == nil {
		t.Fatal("http non-loopback device_auth_url succeeded, want error")
	}

	// Google client without a secret is still refused.
	badGoogle := validConfig()
	badGoogle.GoogleClient = &OAuthClient{
		ClientID:        "123456-abc.apps.googleusercontent.com",
		ClientSecretKey: "",
	}
	if err := badGoogle.Validate(); err == nil {
		t.Fatal("Google client without client_secret_key succeeded, want error")
	}
}
