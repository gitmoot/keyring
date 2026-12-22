package policy

import (
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/r2"
)

func r2Config() *Config {
	cfg := validConfig()
	cfg.Services["r2-workspace"] = Service{
		Key:  "R2_WORKSPACE",
		Auth: AuthR2TempCredentials,
		R2: &r2.Config{
			AccountID:    "0123456789abcdef0123456789abcdef",
			Bucket:       "my-bucket",
			Prefix:       "workspace/",
			Permission:   "object-read-write",
			TTLSeconds:   900,
			Jurisdiction: "eu",
		},
	}
	cfg.Roles["phobos"].Access["r2-workspace"] = Access{
		Methods:       []string{"POST"},
		Paths:         []string{"/"},
		DailyRequests: 100,
	}
	return cfg
}

func TestValidateR2Service(t *testing.T) {
	cfg := r2Config()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid R2 service refused: %v", err)
	}
	if !cfg.Services["r2-workspace"].SignOnly() {
		t.Fatal("r2-temp-credentials must be SignOnly")
	}

	cases := map[string]struct {
		change func(*Config)
		want   string
	}{
		"missing r2 settings": {
			func(c *Config) {
				c.Services["r2-workspace"] = Service{Key: "R2_WORKSPACE", Auth: AuthR2TempCredentials}
			},
			"r2-temp-credentials requires only r2 settings",
		},
		"r2 settings on bearer": {
			func(c *Config) {
				s := c.Services["openrouter"]
				s.R2 = c.Services["r2-workspace"].R2
				c.Services["openrouter"] = s
			},
			"r2 settings require auth r2-temp-credentials",
		},
		"base url refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				s.Base = "https://api.cloudflare.com"
				c.Services["r2-workspace"] = s
			},
			"cannot have proxy",
		},
		"header refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				s.Header = "X-Key"
				c.Services["r2-workspace"] = s
			},
			"cannot have proxy",
		},
		"key pool refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				s.KeyPool = true
				c.Services["r2-workspace"] = s
			},
			"key_pool needs",
		},
		"websocket refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				s.WebSocket = true
				c.Services["r2-workspace"] = s
			},
			"websocket needs",
		},
		"fixed_headers refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				s.FixedHeaders = map[string]string{"X-Test": "1"}
				c.Services["r2-workspace"] = s
			},
			"fixed_headers requires",
		},
		"extra_headers refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				s.ExtraHeaders = map[string]string{"X-Extra": "OTHER"}
				c.Services["r2-workspace"] = s
			},
			"extra_headers requires",
		},
		"forward_role refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				s.ForwardRole = true
				c.Services["r2-workspace"] = s
			},
			"forward_role needs",
		},
		"ttl above 900 refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				r := *s.R2
				r.TTLSeconds = 901
				s.R2 = &r
				c.Services["r2-workspace"] = s
			},
			"ttl_seconds",
		},
		"ttl below 60 refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				r := *s.R2
				r.TTLSeconds = 59
				s.R2 = &r
				c.Services["r2-workspace"] = s
			},
			"ttl_seconds",
		},
		"admin permission refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				r := *s.R2
				r.Permission = "admin-read-write"
				s.R2 = &r
				c.Services["r2-workspace"] = s
			},
			"permission",
		},
		"whole bucket prefix refused": {
			func(c *Config) {
				s := c.Services["r2-workspace"]
				r := *s.R2
				r.Prefix = "/"
				s.R2 = &r
				c.Services["r2-workspace"] = s
			},
			"prefix",
		},
		"shared key with proxy refused": {
			func(c *Config) {
				c.Services["leak"] = Service{Base: "https://api.example.com", Key: "R2_WORKSPACE", Auth: AuthBearer}
			},
			"cannot be shared",
		},
		"shared key with second r2 service refused": {
			func(c *Config) {
				c.Services["r2-other"] = c.Services["r2-workspace"]
			},
			"cannot be shared",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := r2Config()
			tc.change(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestCheckProposedServiceR2(t *testing.T) {
	valid := Service{
		Auth: AuthR2TempCredentials,
		R2: &r2.Config{
			AccountID:    "0123456789abcdef0123456789abcdef",
			Bucket:       "my-bucket",
			Prefix:       "workspace/",
			Permission:   "object-read-write",
			TTLSeconds:   900,
			Jurisdiction: "eu",
		},
	}
	if err := CheckProposedService("r2-workspace", valid); err != nil {
		t.Fatalf("valid R2 proposal refused: %v", err)
	}
	bad := map[string]Service{
		"nil r2":           {Auth: AuthR2TempCredentials},
		"base set":         {Auth: AuthR2TempCredentials, Base: "https://example.com", R2: valid.R2},
		"header set":       {Auth: AuthR2TempCredentials, Header: "X-Key", R2: valid.R2},
		"param set":        {Auth: AuthR2TempCredentials, Param: "k", R2: valid.R2},
		"scheme set":       {Auth: AuthR2TempCredentials, Scheme: "Token", R2: valid.R2},
		"bad account":      {Auth: AuthR2TempCredentials, R2: &r2.Config{AccountID: "bad", Bucket: "my-bucket", Prefix: "a/", Permission: "object-read-only"}},
		"bad bucket":       {Auth: AuthR2TempCredentials, R2: &r2.Config{AccountID: "0123456789abcdef0123456789abcdef", Bucket: "BAD", Prefix: "a/", Permission: "object-read-only"}},
		"empty prefix":     {Auth: AuthR2TempCredentials, R2: &r2.Config{AccountID: "0123456789abcdef0123456789abcdef", Bucket: "my-bucket", Prefix: "", Permission: "object-read-only"}},
		"admin permission": {Auth: AuthR2TempCredentials, R2: &r2.Config{AccountID: "0123456789abcdef0123456789abcdef", Bucket: "my-bucket", Prefix: "a/", Permission: "admin-read-write"}},
		"ttl too high":     {Auth: AuthR2TempCredentials, R2: &r2.Config{AccountID: "0123456789abcdef0123456789abcdef", Bucket: "my-bucket", Prefix: "a/", Permission: "object-read-only", TTLSeconds: 901}},
		"bad jurisdiction": {Auth: AuthR2TempCredentials, R2: &r2.Config{AccountID: "0123456789abcdef0123456789abcdef", Bucket: "my-bucket", Prefix: "a/", Permission: "object-read-only", Jurisdiction: "us"}},
	}
	for name, svc := range bad {
		if err := CheckProposedService("r2-workspace", svc); err == nil {
			t.Errorf("%s: expected refusal, got nil", name)
		}
	}
}
