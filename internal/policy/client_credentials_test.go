package policy

import (
	"strings"
	"testing"
)

func clientCredsConfig() *Config {
	cfg := validConfig()
	cfg.Services["cloud"] = Service{
		Base: "https://api.example.com",
		Key:  "CLOUD_CLIENT_SECRET",
		Auth: AuthOAuth2ClientCredentials,
		ClientCredentials: &ClientCredentials{
			TokenURL: "https://api.example.com/v1/oauth2/token",
			ClientID: "example-client-id",
			Scope:    "compute:read instances:read",
			Body:     "form",
		},
		TestPath: "/v1/locations",
	}
	cfg.Roles["phobos"].Access["cloud"] = Access{
		Methods:       []string{"GET"},
		Paths:         []string{"/v1/locations"},
		DailyRequests: 100,
	}
	return cfg
}

func TestValidateClientCredentialsService(t *testing.T) {
	cfg := clientCredsConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid client-credentials service refused: %v", err)
	}
	if cfg.Services["cloud"].SignOnly() {
		t.Fatal("oauth2-client-credentials must not be SignOnly")
	}

	// Default body ("" -> form), json body, and empty scope are all valid.
	for _, tc := range []struct {
		name  string
		body  string
		scope string
	}{
		{"default body no scope", "", ""},
		{"json body", "json", "read"},
	} {
		c := clientCredsConfig()
		s := c.Services["cloud"]
		cc := *s.ClientCredentials
		cc.Body, cc.Scope = tc.body, tc.scope
		s.ClientCredentials = &cc
		c.Services["cloud"] = s
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
	}

	cases := map[string]struct {
		change func(*Config)
		want   string
	}{
		"missing client_credentials": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.ClientCredentials = nil
				c.Services["cloud"] = s
			},
			"needs client_credentials",
		},
		"client_credentials on bearer": {
			func(c *Config) {
				s := c.Services["openrouter"]
				s.ClientCredentials = c.Services["cloud"].ClientCredentials
				c.Services["openrouter"] = s
			},
			"client_credentials settings require auth oauth2-client-credentials",
		},
		"missing base": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.Base = ""
				c.Services["cloud"] = s
			},
			"base",
		},
		"http token_url non-loopback": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.TokenURL = "http://api.example.com/v1/oauth2/token"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"use https",
		},
		"token_url with userinfo": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.TokenURL = "https://user:pass@api.example.com/v1/oauth2/token"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"credentials, a query or a fragment",
		},
		"token_url with query": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.TokenURL = "https://api.example.com/v1/oauth2/token?foo=bar"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"credentials, a query or a fragment",
		},
		"token_url with empty query": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.TokenURL = "https://api.example.com/v1/oauth2/token?"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"query or a fragment",
		},
		"token_url with fragment": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.TokenURL = "https://api.example.com/v1/oauth2/token#frag"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"credentials, a query or a fragment",
		},
		"token_url empty fragment": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.TokenURL = "https://api.example.com/v1/oauth2/token#"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"query or a fragment",
		},
		"token_url no host": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.TokenURL = "https:///v1/oauth2/token"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"not a URL",
		},
		"empty client_id": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.ClientID = ""
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"client_id",
		},
		"client_id too long": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.ClientID = strings.Repeat("a", 513)
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"client_id",
		},
		"client_id with space": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.ClientID = "bad id"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"client_id",
		},
		"scope too long": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.Scope = strings.Repeat("a", 1025)
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"scope",
		},
		"scope with control char": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.Scope = "read\nwrite"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"scope",
		},
		"bad body": {
			func(c *Config) {
				s := c.Services["cloud"]
				cc := *s.ClientCredentials
				cc.Body = "xml"
				s.ClientCredentials = &cc
				c.Services["cloud"] = s
			},
			"want form or json",
		},
		"header forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.Header = "X-Api-Key"
				c.Services["cloud"] = s
			},
			"takes no header or param",
		},
		"param forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.Param = "api_key"
				c.Services["cloud"] = s
			},
			"takes no header or param",
		},
		"scheme forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.Scheme = "Token"
				c.Services["cloud"] = s
			},
			"scheme needs auth bearer",
		},
		"key_pool forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.KeyPool = true
				c.Services["cloud"] = s
			},
			"key_pool needs",
		},
		"oauth2 forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.OAuth2 = &OAuth2{TokenURL: "https://oauth.example.com/token", ClientID: "c"}
				c.Services["cloud"] = s
			},
			"oauth2 settings require auth oauth2",
		},
		"google_account forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.GoogleAccount = "me"
				c.Services["cloud"] = s
			},
			"google_account requires auth gcloud",
		},
		"websocket_key_path forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.WebSocketKeyPath = "auth.token"
				c.Services["cloud"] = s
			},
			"websocket_key_path needs",
		},
		"websocket forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.WebSocket = true
				c.Services["cloud"] = s
			},
			"websocket needs",
		},
		"extra_headers forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.ExtraHeaders = map[string]string{"X-Extra": "EXTRA_KEY"}
				c.Services["cloud"] = s
			},
			"extra_headers requires",
		},
		"fixed_headers forbidden": {
			func(c *Config) {
				s := c.Services["cloud"]
				s.FixedHeaders = map[string]string{"X-Fixed": "v"}
				c.Services["cloud"] = s
			},
			"fixed_headers requires",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := clientCredsConfig()
			tc.change(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestClientCredentialsKeySharing(t *testing.T) {
	// Allowed: two oauth2-client-credentials services with equal settings (including "" vs "form").
	cfg := clientCredsConfig()
	cfg.Services["cloud-two"] = Service{
		Base: "https://api2.example.com",
		Key:  "CLOUD_CLIENT_SECRET",
		Auth: AuthOAuth2ClientCredentials,
		ClientCredentials: &ClientCredentials{
			TokenURL: "https://api.example.com/v1/oauth2/token",
			ClientID: "example-client-id",
			Scope:    "compute:read instances:read",
			Body:     "", // equivalent to "form"
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("equal client_credentials sharing refused: %v", err)
	}

	refused := map[string]Service{
		"different token_url": {
			Base: "https://api2.example.com",
			Key:  "CLOUD_CLIENT_SECRET",
			Auth: AuthOAuth2ClientCredentials,
			ClientCredentials: &ClientCredentials{
				TokenURL: "https://other.example.com/oauth2/token",
				ClientID: "example-client-id",
				Scope:    "compute:read instances:read",
			},
		},
		"different client_id": {
			Base: "https://api2.example.com",
			Key:  "CLOUD_CLIENT_SECRET",
			Auth: AuthOAuth2ClientCredentials,
			ClientCredentials: &ClientCredentials{
				TokenURL: "https://api.example.com/v1/oauth2/token",
				ClientID: "other-client",
				Scope:    "compute:read instances:read",
			},
		},
		"different scope": {
			Base: "https://api2.example.com",
			Key:  "CLOUD_CLIENT_SECRET",
			Auth: AuthOAuth2ClientCredentials,
			ClientCredentials: &ClientCredentials{
				TokenURL: "https://api.example.com/v1/oauth2/token",
				ClientID: "example-client-id",
				Scope:    "compute:write",
			},
		},
		"different body": {
			Base: "https://api2.example.com",
			Key:  "CLOUD_CLIENT_SECRET",
			Auth: AuthOAuth2ClientCredentials,
			ClientCredentials: &ClientCredentials{
				TokenURL: "https://api.example.com/v1/oauth2/token",
				ClientID: "example-client-id",
				Scope:    "compute:read instances:read",
				Body:     "json",
			},
		},
		"bearer": {
			Base: "https://other.example.com",
			Key:  "CLOUD_CLIENT_SECRET",
			Auth: AuthBearer,
		},
		"extra header": {
			Base:         "https://other.example.com",
			Key:          "OTHER_KEY",
			Auth:         AuthBearer,
			ExtraHeaders: map[string]string{"X-Secret": "CLOUD_CLIENT_SECRET"},
		},
		"oauth2 refresh": {
			Base: "https://other.example.com",
			Key:  "CLOUD_CLIENT_SECRET",
			Auth: AuthOAuth2,
			OAuth2: &OAuth2{
				TokenURL: "https://api.example.com/v1/oauth2/token",
				ClientID: "example-client-id",
			},
		},
		"oauth2 client secret": {
			Base: "https://other.example.com",
			Key:  "OTHER_REFRESH",
			Auth: AuthOAuth2,
			OAuth2: &OAuth2{
				TokenURL:        "https://api.example.com/v1/oauth2/token",
				ClientID:        "example-client-id",
				ClientSecretKey: "CLOUD_CLIENT_SECRET",
			},
		},
	}
	for name, svc := range refused {
		t.Run(name, func(t *testing.T) {
			c := clientCredsConfig()
			c.Services["other"] = svc
			if err := c.Validate(); err == nil {
				t.Fatalf("expected key sharing refusal for %s", name)
			}
		})
	}
}

func TestClientCredentialsStoredKeyUses(t *testing.T) {
	secret := "super-secret-client-value"

	// Same value under another key name used by a bearer service -> refused.
	cfg := clientCredsConfig()
	keys := map[string]string{
		"CLOUD_CLIENT_SECRET": secret,
		"OPENROUTER_API_KEY":  secret,
	}
	uses := cfg.StoredKeyUses(keys, "")
	if len(uses) != 1 || uses[0].Service != "openrouter" || uses[0].Key != "OPENROUTER_API_KEY" || uses[0].Kind != KeyUseClientCredentials {
		t.Fatalf("StoredKeyUses = %+v, want openrouter/OPENROUTER_API_KEY/client-credentials", uses)
	}

	// Same value under another key name used by an oauth2-client-credentials service with EQUAL settings -> allowed.
	cfg2 := clientCredsConfig()
	cfg2.Services["cloud-two"] = Service{
		Base: "https://api2.example.com",
		Key:  "CLOUD_CLIENT_SECRET_COPY",
		Auth: AuthOAuth2ClientCredentials,
		ClientCredentials: &ClientCredentials{
			TokenURL: "https://api.example.com/v1/oauth2/token",
			ClientID: "example-client-id",
			Scope:    "compute:read instances:read",
		},
	}
	keys2 := map[string]string{
		"CLOUD_CLIENT_SECRET":      secret,
		"CLOUD_CLIENT_SECRET_COPY": secret,
		"OPENROUTER_API_KEY":       "different-key",
	}
	if uses := cfg2.StoredKeyUses(keys2, ""); len(uses) != 0 {
		t.Fatalf("equal client-credentials services with same value should be allowed, got %+v", uses)
	}

	// Same value under another key name used by an oauth2-client-credentials service with DIFFERENT settings -> refused.
	cfg3 := clientCredsConfig()
	cfg3.Services["cloud-diff"] = Service{
		Base: "https://api2.example.com",
		Key:  "CLOUD_CLIENT_SECRET_COPY",
		Auth: AuthOAuth2ClientCredentials,
		ClientCredentials: &ClientCredentials{
			TokenURL: "https://other.example.com/oauth2/token",
			ClientID: "other-client",
		},
	}
	if uses := cfg3.StoredKeyUses(keys2, ""); len(uses) == 0 {
		t.Fatal("different client-credentials services with same secret value must be refused")
	}

	// Notify token holding the same value -> refused.
	keysNotify := map[string]string{
		"CLOUD_CLIENT_SECRET": secret,
		"OPENROUTER_API_KEY":  "other",
		"NOTIFY_TOKEN":        secret,
	}
	if err := cfg.RefuseNoticeToken(keysNotify, "NOTIFY_TOKEN", nil); err == nil {
		t.Fatal("RefuseNoticeToken must refuse a client-credentials secret")
	}
}

func TestCheckProposedClientCredentialsService(t *testing.T) {
	valid := Service{
		Base: "https://api.example.com",
		Auth: AuthOAuth2ClientCredentials,
		ClientCredentials: &ClientCredentials{
			TokenURL: "https://api.example.com/v1/oauth2/token",
			ClientID: "example-client",
			Scope:    "read",
			Body:     "json",
		},
	}
	if err := CheckProposedService("cloud-api", valid); err != nil {
		t.Fatalf("valid proposal refused: %v", err)
	}
	bad := valid
	bad.Header = "X-Key"
	if err := CheckProposedService("cloud-api", bad); err == nil {
		t.Fatal("expected refusal when header is set")
	}
	bad2 := valid
	bad2.ClientCredentials = nil
	if err := CheckProposedService("cloud-api", bad2); err == nil {
		t.Fatal("expected refusal when client_credentials is nil")
	}
}
