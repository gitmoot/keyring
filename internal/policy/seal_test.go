package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/store"
)

func sealConfig() *Config {
	cfg := validConfig()
	cfg.Services["names"] = Service{Key: "NAMES", Auth: AuthAESGCMSeal, Project: "crm"}
	cfg.Roles["phobos"].Access["names"] = Access{Methods: []string{"POST"}, Paths: []string{"/"},
		SealOps: []string{SealEncrypt, SealMatch}, SealMaxMatchesPerDay: 50}
	return cfg
}

func TestValidateSealService(t *testing.T) {
	if err := sealConfig().Validate(); err != nil {
		t.Fatalf("a seal service with a grant: %v", err)
	}
	if !sealConfig().Services["names"].SignOnly() {
		t.Fatal("a seal service forwards nothing: it is sign-only")
	}
	for name, c := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"value as key": {func(c *Config) { c.Services["names"] = Service{Key: "NAMES.1", Auth: AuthAESGCMSeal} }, "names a key, not one of its values"},
		"base url": {func(c *Config) {
			c.Services["names"] = Service{Key: "NAMES", Auth: AuthAESGCMSeal, Base: "https://x.example"}
		}, "cannot have proxy"},
		"key pool": {func(c *Config) { c.Services["names"] = Service{Key: "NAMES", Auth: AuthAESGCMSeal, KeyPool: true} }, "key_pool needs"},
		"extra header": {func(c *Config) {
			c.Services["names"] = Service{Key: "NAMES", Auth: AuthAESGCMSeal, ExtraHeaders: map[string]string{"X": "K"}}
		}, "extra_headers requires"},
		"no ops": {func(c *Config) { c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}} }, "needs seal_ops"},
		"unknown op": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"decrypt"}}
		}, "not one of"},
		"op twice": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"encrypt", "encrypt"}}
		}, "twice"},
		"match no cap": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"match"}}
		}, "seal_max_matches_per_day above 0"},
		"reveal no cap": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"reveal"}}
		}, "from 1 to 5"},
		"reveal cap 6": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"reveal"}, SealMaxRevealsPerDay: 6}
		}, "from 1 to 5"},
		"cap without op": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"encrypt"}, SealMaxRevealsPerDay: 1}
		}, "only when seal_ops lists reveal"},
		"negative match cap": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"encrypt"}, SealMaxMatchesPerDay: -1}
		}, "seal_max_matches_per_day must not be negative"},
		"negative reveal cap": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"reveal"}, SealMaxRevealsPerDay: -1}
		}, "seal_max_reveals_per_day must not be negative"},
		"negative encrypt cap": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"encrypt"}, SealMaxEncryptsPerDay: -1}
		}, "seal_max_encrypts_per_day must not be negative"},
		"encrypt cap without encrypt": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"rewrap"}, SealMaxEncryptsPerDay: 10}
		}, "only when seal_ops lists encrypt"},
		"require ticket with rewrap only": {func(c *Config) {
			c.Roles["phobos"].Access["names"] = Access{Paths: []string{"/"}, SealOps: []string{"rewrap"}, SealRequireTicket: true}
		}, "only when seal_ops lists encrypt, match or reveal"},
		"require ticket on another service": {func(c *Config) {
			c.Roles["phobos"].Access["openrouter"] = Access{Paths: []string{"/"}, SealRequireTicket: true}
		}, "seal fields apply only to a single aes-gcm-seal service"},
		"encrypt cap on another service": {func(c *Config) {
			c.Roles["phobos"].Access["openrouter"] = Access{Paths: []string{"/"}, SealMaxEncryptsPerDay: 5}
		}, "seal fields apply only to a single aes-gcm-seal service"},
		"require ticket on a project grant": {func(c *Config) {
			r := c.Roles["phobos"]
			r.Projects = map[string]Access{"crm": {Paths: []string{"/"}, SealRequireTicket: true}}
			c.Roles["phobos"] = r
		}, "seal fields apply only to a single aes-gcm-seal service"},
		"seal fields on another service": {func(c *Config) {
			c.Roles["phobos"].Access["openrouter"] = Access{Paths: []string{"/"}, SealOps: []string{"encrypt"}}
		}, "seal fields apply only to a single aes-gcm-seal service"},
		"seal fields on a project grant": {func(c *Config) {
			r := c.Roles["phobos"]
			r.Projects = map[string]Access{"crm": {Paths: []string{"/"}, SealOps: []string{"encrypt"}}}
			c.Roles["phobos"] = r
		}, "seal fields apply only to a single aes-gcm-seal service"},
		"shared key": {func(c *Config) {
			c.Services["other"] = Service{Base: "https://other.example", Key: "NAMES.1", Auth: AuthBearer}
		}, "a seal key cannot be shared"},
	} {
		cfg := sealConfig()
		c.change(cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// Valid seal_max_encrypts_per_day and seal_require_ticket combinations.
	for name, acc := range map[string]Access{
		"encrypt with cap and ticket": {Methods: []string{"POST"}, Paths: []string{"/"}, SealOps: []string{SealEncrypt}, SealMaxEncryptsPerDay: 25, SealRequireTicket: true},
		"match with ticket":           {Methods: []string{"POST"}, Paths: []string{"/"}, SealOps: []string{SealMatch}, SealMaxMatchesPerDay: 10, SealRequireTicket: true},
		"reveal with ticket":          {Methods: []string{"POST"}, Paths: []string{"/"}, SealOps: []string{SealReveal}, SealMaxRevealsPerDay: 2, SealRequireTicket: true},
		"encrypt+rewrap with ticket":  {Methods: []string{"POST"}, Paths: []string{"/"}, SealOps: []string{SealEncrypt, SealRewrap}, SealRequireTicket: true},
	} {
		cfg := sealConfig()
		cfg.Roles["phobos"].Access["names"] = acc
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := (Access{SealMaxEncryptsPerDay: 7}).SealCap(SealEncrypt); got != 7 {
		t.Fatalf("SealCap(encrypt) = %d, want 7", got)
	}
}

func TestProjectGrantNeverReachesSeal(t *testing.T) {
	cfg := sealConfig()
	r := cfg.Roles["phobos"]
	delete(r.Access, "names")
	r.Projects = map[string]Access{"crm": {Paths: []string{"/"}}}
	cfg.Roles["phobos"] = r
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.AccessFor(cfg.Roles["phobos"], "names"); ok {
		t.Fatal("a project grant reached a seal service")
	}
}

func TestSealValuesAndOwner(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "NAMES.2": k2, "NAMES.3": "", "OTHER": "x"}
	svc := sealConfig().Services["names"]
	if got := SealValues(svc, keys, []string{"2", "1"}); strings.Join(got, ",") != "NAMES.2,NAMES.1" {
		t.Fatalf("SealValues = %v", got)
	}
	if SealValues(sealConfig().Services["openrouter"], keys, nil) != nil {
		t.Fatal("values of a service that is not a seal service")
	}
	access := sealConfig().AccessList
	for name, want := range map[string]string{"NAMES": "names", "NAMES.7": "names", "OPENROUTER_API_KEY": "", "NAMESX": ""} {
		if got := access.SealKeyOf(name); got != want {
			t.Errorf("SealKeyOf(%s) = %q, want %q", name, got, want)
		}
	}
}

func TestSealKeyGuard(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "OPENROUTER_API_KEY": "sk-or-0123456789"}
	if err := sealConfig().CheckStoredKeys(keys, ""); err != nil {
		t.Fatalf("the seal service's own key: %v", err)
	}
	// A seal key sent by another service.
	cfg := sealConfig()
	err := cfg.CheckStoredKeys(map[string]string{"NAMES.1": k1, "OPENROUTER_API_KEY": k1}, "")
	var refused *StoredKeyError
	if !errors.As(err, &refused) || refused.Kind != KeyUseSeal || refused.Service != "openrouter" ||
		err.Error() != "service openrouter: OPENROUTER_API_KEY is a seal key; it can only be used by its seal service" {
		t.Fatalf("seal key on a bearer service: %v", err)
	}
	// A value under a seal service's key that the keyring did not generate.
	err = cfg.CheckStoredKeys(map[string]string{"NAMES.1": k1, "NAMES.2": "pasted-secret", "OPENROUTER_API_KEY": "sk"}, "")
	if !errors.As(err, &refused) || refused.Kind != KeyUseNotSeal || refused.Service != "names" || refused.Key != "NAMES.2" ||
		!strings.Contains(err.Error(), "is not a seal key the keyring generated") {
		t.Fatalf("pasted value on a seal service: %v", err)
	}
	if strings.Contains(err.Error(), "pasted-secret") {
		t.Fatal("the guard's message holds the value")
	}
	if err := RefuseStoredKeys("sk", k1); !errors.Is(err, ErrSealKeyRefused) {
		t.Fatalf("RefuseStoredKeys: %v", err)
	}
}

// TestSealKeyNumberedValuesOnly: a seal service's key holds only generated
// keys under numbers. A plain value under the key's own name, or a named
// value, is never a seal key and is refused like a pasted one (#222).
func TestSealKeyNumberedValuesOnly(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	svc := sealConfig().Services["names"]
	for name, keys := range map[string]map[string]string{
		"bare seal value": {"NAMES": k2, "NAMES.1": k1},
		"bare alone":      {"NAMES": k2},
		"named value":     {"NAMES.1": k1, "NAMES.old": k2},
	} {
		if got := SealValues(svc, keys, nil); len(got) > 1 || len(got) == 1 && got[0] != "NAMES.1" {
			t.Errorf("%s: SealValues = %v", name, got)
		}
		err := sealConfig().CheckStoredKeys(keys, "")
		var refused *StoredKeyError
		if !errors.As(err, &refused) || refused.Kind != KeyUseNotSeal || refused.Key == "NAMES.1" {
			t.Errorf("%s: CheckStoredKeys = %v", name, err)
		}
		if got := SealBroken(svc, keys); len(got) != 1 || got[0] == "NAMES.1" {
			t.Errorf("%s: SealBroken = %v", name, got)
		}
	}
}

// TestSealKeyNameMax: every key_id a seal service can be issued fits the
// key_id a call may send.
func TestSealKeyNameMax(t *testing.T) {
	cfg := sealConfig()
	name := "N" + strings.Repeat("A", SealKeyNameMax-1)
	cfg.Services["names"] = Service{Key: name, Auth: AuthAESGCMSeal}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a %d-byte key name: %v", len(name), err)
	}
	k, _ := seal.Generate()
	if id := seal.KeyID(name+"."+strings.Repeat("9", store.MaxPartLen), k); len(id) != SealKeyIDMax {
		t.Fatalf("the longest key_id is %d bytes", len(id))
	}
	cfg.Services["names"] = Service{Key: name + "A", Auth: AuthAESGCMSeal}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("a key name one byte too long: %v", err)
	}
}
