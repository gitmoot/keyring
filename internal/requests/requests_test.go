package requests

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/r2"
)

var (
	fpA = strings.Repeat("a", 64)
	fpB = strings.Repeat("b", 64)
	now = time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
)

func access() policy.AccessList {
	return policy.AccessList{
		Services: map[string]policy.Service{"api": {}, "other": {}},
		Roles:    map[string]policy.Role{"phobos": {TokenSHA256: fpB}},
	}
}

func TestCheckAcceptsOnlyWellFormedRequests(t *testing.T) {
	ok := []Request{
		{Role: "adstudio", Fingerprint: fpA, Services: []string{"api"}},
		{Role: "phobos", Services: []string{"api", "other"}},
	}
	for _, r := range ok {
		if err := Check(r, access()); err != nil {
			t.Errorf("%+v refused: %v", r, err)
		}
	}
	bad := map[string]Request{
		"new agent without fingerprint": {Role: "adstudio", Services: []string{"api"}},
		"short fingerprint":             {Role: "adstudio", Fingerprint: fpA[:63], Services: []string{"api"}},
		"upper-case fingerprint":        {Role: "adstudio", Fingerprint: strings.ToUpper(fpA), Services: []string{"api"}},
		"existing agent, new token":     {Role: "phobos", Fingerprint: fpA, Services: []string{"api"}},
		"token of another agent":        {Role: "adstudio", Fingerprint: fpB, Services: []string{"api"}},
		"unknown service":               {Role: "phobos", Services: []string{"nope"}},
		"no services":                   {Role: "phobos"},
		"service twice":                 {Role: "phobos", Services: []string{"api", "api"}},
		"bad role name":                 {Role: "-x", Fingerprint: fpA, Services: []string{"api"}},
		"note too long":                 {Role: "phobos", Services: []string{"api"}, Note: strings.Repeat("x", maxNote+1)},
	}
	for name, r := range bad {
		if err := Check(r, access()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Check(Request{Role: "phobos", Fingerprint: fpA, Services: []string{"api"}}, access()); err == nil || ErrorCode(err) != ErrorCodeAgentExists || !strings.Contains(err.Error(), "agent phobos exists with a different token fingerprint; a request cannot change its token") {
		t.Errorf("existing agent with different fingerprint = %v (code %q)", err, ErrorCode(err))
	}
	if err := Check(Request{Role: "phobos", Fingerprint: fpB, Services: []string{"api"}}, access()); err == nil || ErrorCode(err) != ErrorCodeAgentExists || !strings.Contains(err.Error(), "agent phobos already exists; a request cannot change its token") {
		t.Errorf("existing agent with same fingerprint = %v (code %q)", err, ErrorCode(err))
	}
}

func TestFileDedupesBoundsAndTakes(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "requests.json"))
	a, err := s.File(Request{Role: "phobos", Services: []string{"other", "api"}}, access(), "100.64.0.20", now)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.From != "100.64.0.20" || strings.Join(a.Services, ",") != "api,other" {
		t.Fatalf("filed: %+v", a)
	}
	again, err := s.File(Request{Role: "phobos", Services: []string{"api", "other"}}, access(), "100.64.0.20", now)
	if err != nil || again.ID != a.ID {
		t.Fatalf("the same request was filed twice: %v %v", again.ID, err)
	}
	if _, err := s.File(Request{Role: "phobos", Services: []string{"nope"}}, access(), "x", now); err == nil {
		t.Fatal("an invalid request was filed")
	}
	// A new agent's name is held by the first pending request: a request for
	// the same name with another token is refused until that one is answered.
	first, err := s.File(Request{Role: "adstudio", Fingerprint: fpA, Services: []string{"api"}}, access(), "x", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.File(Request{Role: "adstudio", Fingerprint: strings.Repeat("d", 64), Services: []string{"api"}}, access(), "x", now); err == nil {
		t.Fatal("a second token for the same new agent was filed")
	}
	if _, ok, _ := s.Take(first.ID); !ok {
		t.Fatal("take the name-holding request")
	}
	for i := 1; i < MaxPending; i++ {
		if _, err := s.File(Request{Role: "agent" + string(rune('a'+i)), Fingerprint: strings.Repeat(string("0123456789abcdef"[i%16]), 63) + string("0123456789abcdef"[i/16]), Services: []string{"api"}}, access(), "x", now); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, err := s.File(Request{Role: "late", Fingerprint: fpA, Services: []string{"api"}}, access(), "x", now); err == nil {
		t.Fatalf("more than %d requests pending", MaxPending)
	}
	got, ok, err := s.Take(a.ID)
	if err != nil || !ok || got.ID != a.ID {
		t.Fatalf("take: %v %v", ok, err)
	}
	if _, ok, _ := s.Take(a.ID); ok {
		t.Fatal("taken twice")
	}
}

// Owner, 2026-11-22: asking for a wrong service name suggests the real one,
// but never a client-owned project's service (the asker has no role yet).
func TestUnknownServiceSuggestsVisibleOnes(t *testing.T) {
	access := policy.AccessList{
		Services: map[string]policy.Service{
			"cloudflare-vcf":  {Key: "CF", Auth: policy.AuthBearer},
			"cloudflare-acme": {Key: "CA", Auth: policy.AuthBearer, Project: "acme"},
		},
		Projects: map[string]policy.Project{"acme": {ClientOwned: true}},
		Roles:    map[string]policy.Role{},
	}
	err := Check(Request{Role: "newbot", Services: []string{"cloudflare-workers-ai"}, Fingerprint: strings.Repeat("a", 64)}, access)
	if err == nil || !strings.Contains(err.Error(), `unknown service "cloudflare-workers-ai" (did you mean cloudflare-vcf?)`) || strings.Contains(err.Error(), "cloudflare-acme") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckProposedServices(t *testing.T) {
	propose := func(n NewService) Request { return Request{Role: "phobos", NewService: &n} }
	ok := map[string]Request{
		"bearer":              propose(NewService{Name: "echo", Base: "https://api.example.com/v1", Auth: "bearer"}),
		"header":              propose(NewService{Name: "echo", Base: "https://api.example.com", Auth: "header", Header: "X-Api-Key"}),
		"query":               propose(NewService{Name: "echo", Base: "https://api.example.com", Auth: "query", Param: "key"}),
		"scheme":              propose(NewService{Name: "echo", Base: "https://api.example.com", Auth: "bearer", Scheme: "Token"}),
		"new agent, too":      {Role: "adstudio", Fingerprint: fpA, NewService: &NewService{Name: "echo", Base: "https://api.example.com", Auth: "bearer"}},
		"with other services": {Role: "phobos", Services: []string{"api"}, NewService: &NewService{Name: "echo", Base: "https://api.example.com", Auth: "bearer"}},
	}
	for name, r := range ok {
		if err := Check(r, access()); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	bad := map[string]Request{
		"name taken":         propose(NewService{Name: "api", Base: "https://api.example.com", Auth: "bearer"}),
		"bad name":           propose(NewService{Name: "Echo", Base: "https://api.example.com", Auth: "bearer"}),
		"no base":            propose(NewService{Name: "echo", Auth: "bearer"}),
		"base not a URL":     propose(NewService{Name: "echo", Base: "api.example.com", Auth: "bearer"}),
		"sign-only auth":     propose(NewService{Name: "echo", Base: "https://api.example.com", Auth: "ed25519-sign"}),
		"gcloud auth":        propose(NewService{Name: "echo", Base: "https://www.googleapis.com", Auth: "gcloud"}),
		"header auth, none":  propose(NewService{Name: "echo", Base: "https://api.example.com", Auth: "header"}),
		"query auth, none":   propose(NewService{Name: "echo", Base: "https://api.example.com", Auth: "query"}),
		"scheme with header": propose(NewService{Name: "echo", Base: "https://api.example.com", Auth: "header", Header: "X-Key", Scheme: "Token"}),
	}
	for name, r := range bad {
		if err := Check(r, access()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFileTellsProposalsApart(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "requests.json"))
	file := func(base string) Request {
		t.Helper()
		r, err := s.File(Request{Role: "phobos", NewService: &NewService{Name: "echo", Base: base, Auth: "bearer"}}, access(), "x", now)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, again, other := file("https://a.example.com"), file("https://a.example.com"), file("https://b.example.com")
	if a.ID != again.ID {
		t.Fatal("the same proposal was filed twice")
	}
	if other.ID == a.ID {
		t.Fatal("a proposal for another server was merged into the first")
	}
	list, _ := s.Pending()
	if len(list) != 2 || list[1].NewService == nil || list[1].NewService.Base != "https://b.example.com" {
		t.Fatalf("stored: %+v", list)
	}
}

func TestCheckProposedBitcoinServices(t *testing.T) {
	propose := func(n NewService) Request { return Request{Role: "phobos", NewService: &n} }
	for _, net := range []string{"signet", "testnet", "regtest"} {
		r := propose(NewService{Name: "btc-" + net, Auth: "bitcoin-psbt-sign", Network: net})
		if err := Check(r, access()); err != nil {
			t.Errorf("bitcoin %s refused: %v", net, err)
		}
	}
	if err := Check(propose(NewService{Name: "btc-main", Auth: "bitcoin-psbt-sign", Network: "mainnet"}), access()); err == nil || !strings.Contains(err.Error(), "mainnet") {
		t.Fatalf("mainnet bitcoin proposal: err = %v, want mainnet refusal", err)
	}
	bad := map[string]NewService{
		"no network":          {Name: "btc-x", Auth: "bitcoin-psbt-sign"},
		"unknown network":     {Name: "btc-x", Auth: "bitcoin-psbt-sign", Network: "devnet"},
		"base with bitcoin":   {Name: "btc-x", Auth: "bitcoin-psbt-sign", Network: "signet", Base: "https://api.example.com"},
		"header with bitcoin": {Name: "btc-x", Auth: "bitcoin-psbt-sign", Network: "signet", Header: "X-Key"},
		"param with bitcoin":  {Name: "btc-x", Auth: "bitcoin-psbt-sign", Network: "signet", Param: "key"},
		"scheme with bitcoin": {Name: "btc-x", Auth: "bitcoin-psbt-sign", Network: "signet", Scheme: "Token"},
		"network with bearer": {Name: "echo", Auth: "bearer", Base: "https://api.example.com", Network: "signet"},
		"network with header": {Name: "echo", Auth: "header", Base: "https://api.example.com", Header: "X-Key", Network: "regtest"},
		"network with query":  {Name: "echo", Auth: "query", Base: "https://api.example.com", Param: "key", Network: "testnet"},
	}
	for name, n := range bad {
		if err := Check(propose(n), access()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFileTellsBitcoinProposalNetworksApart(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "requests.json"))
	file := func(net string) Request {
		t.Helper()
		r, err := s.File(Request{Role: "phobos", NewService: &NewService{Name: "btc-test", Auth: "bitcoin-psbt-sign", Network: net}}, access(), "x", now)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, again, b, c := file("signet"), file("signet"), file("testnet"), file("regtest")
	if a.ID != again.ID {
		t.Fatal("the same bitcoin proposal was filed twice")
	}
	if b.ID == a.ID || c.ID == a.ID || c.ID == b.ID {
		t.Fatalf("proposals for different networks were merged: signet=%s testnet=%s regtest=%s", a.ID, b.ID, c.ID)
	}
	list, _ := s.Pending()
	if len(list) != 3 {
		t.Fatalf("stored %d requests, want 3", len(list))
	}
}

func TestCheckProposedR2Services(t *testing.T) {
	acct := "0123456789abcdef0123456789abcdef"
	validR2 := &r2.Config{
		AccountID:    acct,
		Bucket:       "my-bucket",
		Prefix:       "workspace/",
		Permission:   "object-read-write",
		TTLSeconds:   900,
		Jurisdiction: "eu",
	}
	propose := func(n NewService) Request { return Request{Role: "phobos", NewService: &n} }

	for name, r2cfg := range map[string]*r2.Config{
		"read-write eu":     validR2,
		"read-only default": {AccountID: acct, Bucket: "my-bucket", Prefix: "ro/", Permission: "object-read-only"},
		"fedramp 300s":      {AccountID: acct, Bucket: "my-bucket", Prefix: "sub/dir/", Permission: "object-read-only", TTLSeconds: 300, Jurisdiction: "fedramp"},
	} {
		if err := Check(propose(NewService{Name: "r2-work", Auth: "r2-temp-credentials", R2: r2cfg}), access()); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}

	bad := map[string]NewService{
		"nil r2":            {Name: "r2-x", Auth: "r2-temp-credentials"},
		"bad account":       {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: "nothex", Bucket: "my-bucket", Prefix: "a/", Permission: "object-read-only"}},
		"bad bucket":        {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "UPPER", Prefix: "a/", Permission: "object-read-only"}},
		"empty prefix":      {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "", Permission: "object-read-only"}},
		"root prefix":       {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "/", Permission: "object-read-only"}},
		"traversal prefix":  {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "a/../b/", Permission: "object-read-only"}},
		"no trailing slash": {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "workspace", Permission: "object-read-only"}},
		"admin permission":  {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "a/", Permission: "admin-read-write"}},
		"ttl too low":       {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "a/", Permission: "object-read-only", TTLSeconds: 30}},
		"ttl too high":      {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "a/", Permission: "object-read-only", TTLSeconds: 901}},
		"bad jurisdiction":  {Name: "r2-x", Auth: "r2-temp-credentials", R2: &r2.Config{AccountID: acct, Bucket: "my-bucket", Prefix: "a/", Permission: "object-read-only", Jurisdiction: "mars"}},
		"base with r2":      {Name: "r2-x", Auth: "r2-temp-credentials", Base: "https://api.example.com", R2: validR2},
		"header with r2":    {Name: "r2-x", Auth: "r2-temp-credentials", Header: "X-Key", R2: validR2},
		"param with r2":     {Name: "r2-x", Auth: "r2-temp-credentials", Param: "k", R2: validR2},
		"scheme with r2":    {Name: "r2-x", Auth: "r2-temp-credentials", Scheme: "Token", R2: validR2},
		"network with r2":   {Name: "r2-x", Auth: "r2-temp-credentials", Network: "signet", R2: validR2},
		"r2 with bearer":    {Name: "echo", Auth: "bearer", Base: "https://api.example.com", R2: validR2},
		"r2 with header":    {Name: "echo", Auth: "header", Base: "https://api.example.com", Header: "X-Key", R2: validR2},
		"r2 with query":     {Name: "echo", Auth: "query", Base: "https://api.example.com", Param: "k", R2: validR2},
		"r2 with bitcoin":   {Name: "btc-x", Auth: "bitcoin-psbt-sign", Network: "signet", R2: validR2},
		"existing service":  {Name: "api", Auth: "r2-temp-credentials", R2: validR2},
	}
	for name, n := range bad {
		if err := Check(propose(n), access()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFileTellsR2ProposalsApart(t *testing.T) {
	acct := "0123456789abcdef0123456789abcdef"
	s := Open(filepath.Join(t.TempDir(), "requests.json"))
	file := func(prefix string) Request {
		t.Helper()
		r, err := s.File(Request{
			Role: "phobos",
			NewService: &NewService{
				Name: "r2-work",
				Auth: "r2-temp-credentials",
				R2: &r2.Config{
					AccountID:  acct,
					Bucket:     "my-bucket",
					Prefix:     prefix,
					Permission: "object-read-write",
				},
			},
		}, access(), "x", now)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, again, other := file("a/"), file("a/"), file("b/")
	if a.ID != again.ID {
		t.Fatal("identical R2 proposal was filed twice")
	}
	if other.ID == a.ID {
		t.Fatal("R2 proposals with different prefixes were merged")
	}
	list, err := s.Pending()
	if err != nil || len(list) != 2 || list[1].NewService.R2.Prefix != "b/" {
		t.Fatalf("pending = %+v, err = %v", list, err)
	}
}

func TestFileTellsClientCredentialsProposalsApart(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "requests.json"))
	file := func(change func(*policy.ClientCredentials)) string {
		t.Helper()
		cc := &policy.ClientCredentials{TokenURL: "https://api.example.com/token", ClientID: "id-1"}
		change(cc)
		r, err := s.File(Request{
			Role: "phobos",
			NewService: &NewService{
				Name: "cloud", Base: "https://api.example.com",
				Auth: policy.AuthOAuth2ClientCredentials, ClientCredentials: cc,
			},
		}, access(), "x", now)
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	first := file(func(*policy.ClientCredentials) {})
	if again := file(func(c *policy.ClientCredentials) { c.Body = "form" }); again != first {
		t.Fatal("the same proposal was filed twice")
	}
	seen := map[string]string{first: "the first"}
	for name, change := range map[string]func(*policy.ClientCredentials){
		"token_url": func(c *policy.ClientCredentials) { c.TokenURL = "https://login.example.com/token" },
		"client_id": func(c *policy.ClientCredentials) { c.ClientID = "id-2" },
		"scope":     func(c *policy.ClientCredentials) { c.Scope = "read" },
		"body":      func(c *policy.ClientCredentials) { c.Body = "json" },
	} {
		id := file(change)
		if other := seen[id]; other != "" {
			t.Errorf("a proposal with another %s was merged with %s", name, other)
		}
		seen[id] = name
	}
}

func TestLoadOldRequestFileWithoutR2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")
	oldJSON := `[{"id":"old1","role":"phobos","services":[],"new_service":{"name":"echo","base":"https://api.example.com","auth":"bearer"},"from":"127.0.0.1","filed":"2026-10-01T00:00:00Z"}]`
	if err := os.WriteFile(path, []byte(oldJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := Open(path).Pending()
	if err != nil {
		t.Fatalf("load old request file: %v", err)
	}
	if len(list) != 1 || list[0].NewService == nil || list[0].NewService.Name != "echo" || list[0].NewService.R2 != nil {
		t.Fatalf("unexpected loaded request: %+v", list)
	}
}

// Every proposal Check accepts must save: approving it validates the whole
// configuration, and a proposal that passed filing but fails there would sit
// in the queue unapprovable. Seeded, so a failure reproduces.
func TestAcceptedProposalsAlwaysValidate(t *testing.T) {
	rng := rand.New(rand.NewPCG(216, 1))
	pick := func(xs ...string) string { return xs[rng.IntN(len(xs))] }
	accepted := 0
	for i := 0; i < 600; i++ {
		var r2cfg *r2.Config
		if rng.IntN(3) == 0 {
			r2cfg = &r2.Config{
				AccountID:    pick("0123456789abcdef0123456789abcdef", "bad", ""),
				Bucket:       pick("my-bucket", "a", "BAD", ""),
				Prefix:       pick("work/", "a/b/", "/", "../x/", "no-slash", ""),
				Permission:   pick("object-read-only", "object-read-write", "admin-read-write", ""),
				TTLSeconds:   []int{0, 60, 300, 900, 59, 901}[rng.IntN(6)],
				Jurisdiction: pick("", "default", "eu", "fedramp", "us"),
			}
		}
		n := NewService{
			Name:    pick("echo", "a", "my-api-2", "-x", "Echo", "api", strings.Repeat("a", 64), strings.Repeat("a", 65), ""),
			Base:    pick("https://api.example.com", "https://api.example.com/v1/", "http://100.64.0.5:8080", "ftp://x", "https://", "api.example.com", "https://u:p@x.com", ""),
			Auth:    pick("bearer", "header", "query", "bitcoin-psbt-sign", "r2-temp-credentials", "gcloud", "ed25519-sign", "oauth2", ""),
			Header:  pick("", "X-Api-Key", "Authorization", "Host", "bad header", "Cookie"),
			Param:   pick("", "key", "api_key", "bad param", "a&b"),
			Scheme:  pick("", "Token", "Key", "two words"),
			Network: pick("", "signet", "testnet", "regtest", "mainnet", "devnet"),
			R2:      r2cfg,
		}
		if Check(Request{Role: "phobos", NewService: &n}, access()) != nil {
			continue
		}
		accepted++
		cfg := policy.Config{
			Rules:      policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{"127.0.0.1"}, AuditLog: "/tmp/audit.log"},
			AccessList: policy.AccessList{Services: map[string]policy.Service{n.Name: n.Service("SOME_KEY")}},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("accepted %+v but it does not validate: %v", n, err)
		}
		if n.SentAs() == "" {
			t.Fatalf("accepted %+v with no description of how the key is sent", n)
		}
	}
	if accepted == 0 {
		t.Fatal("the generator produced no acceptable proposal")
	}
}

func TestPlainWarnsOnlyWithoutHTTPS(t *testing.T) {
	for base, plain := range map[string]bool{
		"https://api.example.test": false,
		"HTTPS://api.example.test": false,
		"http://100.64.0.5:8080":   true,
		"HTTP://api.example.test":  true,
		"https-ish://api.example":  true,
	} {
		if got := (NewService{Base: base}).Plain(); got != plain {
			t.Errorf("%s: Plain() = %v, want %v", base, got, plain)
		}
	}
}
