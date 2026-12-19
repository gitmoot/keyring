package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/admin"
	"github.com/gitmoot/keyring/internal/consent"
	"github.com/gitmoot/keyring/internal/policy"
)

func TestAdminPasswordCommand(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	pw := filepath.Join(dir, "admin.pw")
	raw := `{"listen":"127.0.0.1:7701","allow_sources":["127.0.0.1"],"audit_log":"` + filepath.Join(dir, "a.log") +
		`","access_file":"` + filepath.Join(dir, "access.json") + `","admin_listen":"127.0.0.1:7702","admin_password_file":"` + pw + `"}`
	if err := os.WriteFile(rules, []byte(raw), 0o640); err != nil {
		t.Fatal(err)
	}
	const good = "a long enough password"
	var out, errOut bytes.Buffer
	if code := run([]string{"admin-password", "--config", rules}, strings.NewReader(good+"\n"+good+"x\n"), &out, &errOut); code == 0 {
		t.Fatal("different passwords accepted")
	}
	if _, err := os.Stat(pw); !os.IsNotExist(err) {
		t.Fatal("password file written after a mismatch")
	}
	if code := run([]string{"admin-password", "--config", rules}, strings.NewReader("short\nshort\n"), &out, &errOut); code == 0 {
		t.Fatal("short password accepted")
	}
	if code := run([]string{"admin-password", "--config", rules}, strings.NewReader(good+"\n"+good+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	// An upgrade asks only when no password is set: the owner's stays.
	if code := run([]string{"admin-password", "--config", rules, "--if-missing"}, strings.NewReader("another password!!\nanother password!!\n"), &out, &errOut); code != 0 {
		t.Fatalf("--if-missing with a password set: exit %d", code)
	}
	h, err := admin.LoadPasswordFile(pw)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Matches(good) {
		t.Fatal("stored hash does not match the password")
	}
	file, _ := os.ReadFile(pw)
	if strings.Contains(string(file), good) || strings.Contains(out.String()+errOut.String(), good) {
		t.Fatal("password written in clear")
	}
	if info, _ := os.Stat(pw); info.Mode().Perm() != 0o640 {
		t.Fatalf("password file mode %04o", info.Mode().Perm())
	}
}

func TestAdminPasswordRefusesADirectoryOthersCanChange(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the check applies when root writes the password file")
	}
	for name, setup := range map[string]func(dir string) error{
		"group-writable":    func(dir string) error { return os.Chmod(dir, 0o770) },
		"owned by the user": func(dir string) error { return os.Chown(dir, 65534, 65534) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			pwDir := filepath.Join(dir, "pw")
			if err := os.Mkdir(pwDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := setup(pwDir); err != nil {
				t.Fatal(err)
			}
			rules := filepath.Join(dir, "rules.json")
			pw := filepath.Join(pwDir, "admin.pw")
			raw := `{"listen":"127.0.0.1:7701","allow_sources":["127.0.0.1"],"audit_log":"` + filepath.Join(dir, "a.log") +
				`","access_file":"` + filepath.Join(dir, "access.json") + `","admin_listen":"127.0.0.1:7702","admin_password_file":"` + pw + `"}`
			if err := os.WriteFile(rules, []byte(raw), 0o640); err != nil {
				t.Fatal(err)
			}
			const good = "a long enough password"
			var out, errOut bytes.Buffer
			if code := run([]string{"admin-password", "--config", rules}, strings.NewReader(good+"\n"+good+"\n"), &out, &errOut); code == 0 {
				t.Fatal("password written into a directory others can change")
			}
			if _, err := os.Lstat(pw); !os.IsNotExist(err) {
				t.Fatal("password file written")
			}
		})
	}
}

func TestEnableDashboardOnceThenKeepsTheOwnersSettings(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	access := filepath.Join(dir, "access.json")
	raw := `{"listen":"127.0.0.1:7701","allow_sources":["127.0.0.1"],"audit_log":"` + filepath.Join(dir, "a.log") + `","access_file":"` + access + `"}`
	if err := os.WriteFile(rules, []byte(raw), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rules, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(access, []byte(`{"services":{},"roles":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"enable-dashboard", "--config", rules, "--admin-listen", "0.0.0.0:7702"}, nil, &out, &errOut); code == 0 {
		t.Fatal("a non-loopback dashboard address was accepted")
	}
	if now, _ := os.ReadFile(rules); string(now) != raw {
		t.Fatal("rules changed by a refused enable")
	}
	if code := run([]string{"enable-dashboard", "--config", rules}, nil, &out, &errOut); code != 0 {
		t.Fatalf("enable: %d %s", code, errOut.String())
	}
	cfg, err := policy.Load(rules)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminListen != "127.0.0.1:7702" || cfg.AdminPasswordFile != filepath.Join(dir, "admin.pw") || cfg.Listen != "127.0.0.1:7701" || cfg.AccessFile != access {
		t.Fatalf("rules after enable: %+v", cfg.Rules)
	}
	if info, _ := os.Stat(rules); info.Mode().Perm() != 0o640 {
		t.Fatalf("rules mode %04o, want 0640 kept", info.Mode().Perm())
	}
	// The owner moved the dashboard; an upgrade must not move it back.
	moved := strings.Replace(mustRead(t, rules), "127.0.0.1:7702", "127.0.0.1:7800", 1)
	if err := os.WriteFile(rules, []byte(moved), 0o640); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"enable-dashboard", "--config", rules}, nil, &out, &errOut); code != 0 || mustRead(t, rules) != moved {
		t.Fatalf("second enable changed the owner's settings (exit %d)", code)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestEnableDashboardKeepsAPasswordFileTheOwnerNamed(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	access := filepath.Join(dir, "access.json")
	own := filepath.Join(dir, "owner-chosen.pw")
	raw := `{"listen":"127.0.0.1:7701","allow_sources":["127.0.0.1"],"audit_log":"` + filepath.Join(dir, "a.log") +
		`","access_file":"` + access + `","admin_password_file":"` + own + `"}`
	if err := os.WriteFile(rules, []byte(raw), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(access, []byte(`{"services":{},"roles":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"enable-dashboard", "--config", rules}, nil, &out, &errOut); code != 0 {
		t.Fatalf("enable: %d %s", code, errOut.String())
	}
	cfg, err := policy.Load(rules)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminPasswordFile != own || cfg.AdminListen != "127.0.0.1:7702" {
		t.Fatalf("after enable: password file %q, listen %q", cfg.AdminPasswordFile, cfg.AdminListen)
	}
}

func TestAdminPasswordIfMissingRefusesADamagedFile(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	pw := filepath.Join(dir, "admin.pw")
	raw := `{"listen":"127.0.0.1:7701","allow_sources":["127.0.0.1"],"audit_log":"` + filepath.Join(dir, "a.log") +
		`","access_file":"` + filepath.Join(dir, "access.json") + `","admin_listen":"127.0.0.1:7702","admin_password_file":"` + pw + `"}`
	if err := os.WriteFile(rules, []byte(raw), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pw, []byte("not a hash\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"admin-password", "--config", rules, "--if-missing"}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatalf("a damaged password file was kept: %s", out.String())
	}
}

func TestEnableDashboardCompletesAHalfSetDashboard(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	access := filepath.Join(dir, "access.json")
	raw := `{"listen":"127.0.0.1:7701","allow_sources":["127.0.0.1"],"audit_log":"` + filepath.Join(dir, "a.log") +
		`","access_file":"` + access + `","admin_listen":"127.0.0.1:7800"}`
	if err := os.WriteFile(rules, []byte(raw), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(access, []byte(`{"services":{},"roles":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"enable-dashboard", "--config", rules}, nil, &out, &errOut); code != 0 {
		t.Fatalf("enable: %d %s", code, errOut.String())
	}
	cfg, err := policy.Load(rules)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminListen != "127.0.0.1:7800" || cfg.AdminPasswordFile != filepath.Join(dir, "admin.pw") {
		t.Fatalf("after enable: listen %q, password file %q", cfg.AdminListen, cfg.AdminPasswordFile)
	}
}

func TestEnableDashboardSetsTheHTTPSNameAndDevices(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	access := filepath.Join(dir, "access.json")
	raw := `{"listen":"127.0.0.1:7701","allow_sources":["127.0.0.1"],"audit_log":"` + filepath.Join(dir, "a.log") +
		`","access_file":"` + access + `","admin_listen":"127.0.0.1:7702","admin_password_file":"` + filepath.Join(dir, "admin.pw") + `"}`
	if err := os.WriteFile(rules, []byte(raw), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(access, []byte(`{"services":{},"roles":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"enable-dashboard", "--config", rules, "--https-host", "keyring.example.com", "--device", "not-an-ip"}, nil, &out, &errOut); code == 0 {
		t.Fatal("an invalid device was accepted")
	}
	if mustRead(t, rules) != raw {
		t.Fatal("rules changed by a refused run")
	}
	args := []string{"enable-dashboard", "--config", rules, "--https-host", "keyring.example.com", "--device", "100.64.0.5", "--device", "100.64.0.6"}
	if code := run(args, nil, &out, &errOut); code != 0 {
		t.Fatalf("enable https: %d %s", code, errOut.String())
	}
	cfg, err := policy.Load(rules)
	if err != nil {
		t.Fatal(err)
	}
	if h := cfg.AdminHTTPS; h == nil || h.Host != "keyring.example.com" || strings.Join(h.Devices, ",") != "100.64.0.5,100.64.0.6" || cfg.AdminListen != "127.0.0.1:7702" {
		t.Fatalf("after enable: %+v %+v", cfg.Rules, cfg.AdminHTTPS)
	}
	// Running it again with other devices replaces the list.
	if code := run([]string{"enable-dashboard", "--config", rules, "--https-host", "keyring.example.com", "--device", "100.64.0.7"}, nil, &out, &errOut); code != 0 {
		t.Fatalf("second run: %d %s", code, errOut.String())
	}
	if cfg, _ := policy.Load(rules); strings.Join(cfg.AdminHTTPS.Devices, ",") != "100.64.0.7" {
		t.Fatalf("devices after second run: %v", cfg.AdminHTTPS.Devices)
	}
}

func TestMountConsentOnDashboard(t *testing.T) {
	sum := sha256.Sum256([]byte("consent-api-token"))
	makeCfg := func(pub string, https *policy.AdminHTTPS) *policy.Config {
		c := &policy.Config{
			Rules: policy.Rules{
				Listen:            "127.0.0.1:7701",
				AllowSources:      []string{"127.0.0.1"},
				AuditLog:          "/tmp/audit.log",
				AccessFile:        "/tmp/access.json",
				AdminListen:       "127.0.0.1:7702",
				AdminPasswordFile: "/tmp/admin.pw",
				AdminHTTPS:        https,
				Consent: &policy.Consent{
					Listen:          "127.0.0.1:7710",
					PublicURL:       pub,
					APIListen:       "127.0.0.1:7711",
					APIAllowSources: []string{"127.0.0.1"},
					APITokenSHA256:  hex.EncodeToString(sum[:]),
				},
			},
			AccessList: policy.AccessList{
				Services: map[string]policy.Service{
					"api": {Base: "https://api.example.com", Key: "API_KEY", Auth: policy.AuthBearer},
				},
				Roles: map[string]policy.Role{},
			},
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", pub, err)
		}
		return c
	}

	pw, err := admin.NewPasswordHash("a long enough password", 1000)
	if err != nil {
		t.Fatal(err)
	}
	parsedPW, err := admin.ParsePasswordHash(pw)
	if err != nil {
		t.Fatal(err)
	}

	// Same host: mounts consent pages on dashboard HTTPS name and logs to stderr.
	https := &policy.AdminHTTPS{Host: "keyring.example.com", Devices: []string{"100.64.0.5"}}
	cfg := makeCfg("https://keyring.example.com/connect", https)
	var audit, stderr bytes.Buffer
	dash := admin.New(cfg.AdminListen, parsedPW, &audit)
	dash.AllowHTTPS(https.Host, []netip.Addr{netip.MustParseAddr("100.64.0.5")})
	consentSrv := consent.New(func() *policy.Config { return cfg }, nil, &audit)
	if !mountConsentOnDashboard(cfg, dash, consentSrv, &stderr) {
		t.Fatal("mountConsentOnDashboard returned false for matching host")
	}
	if want := "consent pages also on https://keyring.example.com/connect\n"; stderr.String() != want {
		t.Fatalf("stderr = %q, want %q", stderr.String(), want)
	}
	linkURL, _, err := consentSrv.NewLink("api", "Alice", time.Hour)
	if err != nil {
		t.Fatalf("NewLink: %v", err)
	}
	linkPath := strings.TrimPrefix(linkURL, "https://keyring.example.com")

	// Unlisted device on the HTTPS name reaches the consent page.
	r := httptest.NewRequest(http.MethodGet, linkPath, nil)
	r.Host = "keyring.example.com"
	r.Header.Set(admin.ClientHeader, "100.64.0.9")
	w := httptest.NewRecorder()
	dash.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Alice") {
		t.Fatalf("consent link on dashboard HTTPS: %d %q", w.Code, w.Body.String())
	}

	// Same unlisted device still gets 403 on dashboard routes.
	r2 := httptest.NewRequest(http.MethodGet, "/login", nil)
	r2.Host = "keyring.example.com"
	r2.Header.Set(admin.ClientHeader, "100.64.0.9")
	w2 := httptest.NewRecorder()
	dash.ServeHTTP(w2, r2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("dashboard /login from unlisted device: %d, want 403", w2.Code)
	}

	// Loopback host does not serve the mounted consent pages.
	r3 := httptest.NewRequest(http.MethodGet, linkPath, nil)
	r3.Host = cfg.AdminListen
	w3 := httptest.NewRecorder()
	dash.ServeHTTP(w3, r3)
	if w3.Code == http.StatusOK {
		t.Fatalf("consent link served on loopback dashboard: %d", w3.Code)
	}

	// Different host: does not mount.
	otherCfg := makeCfg("https://connect.example.com/connect", https)
	var otherStderr bytes.Buffer
	otherDash := admin.New(otherCfg.AdminListen, parsedPW, &audit)
	otherDash.AllowHTTPS(https.Host, []netip.Addr{netip.MustParseAddr("100.64.0.5")})
	otherConsent := consent.New(func() *policy.Config { return otherCfg }, nil, &audit)
	if mountConsentOnDashboard(otherCfg, otherDash, otherConsent, &otherStderr) {
		t.Fatal("mountConsentOnDashboard returned true for different host")
	}
	if otherStderr.Len() != 0 {
		t.Fatalf("unexpected stderr for different host: %q", otherStderr.String())
	}

	// No AdminHTTPS or no consentSrv: does not mount.
	noHTTPS := makeCfg("https://keyring.example.com/connect", nil)
	if mountConsentOnDashboard(noHTTPS, otherDash, otherConsent, &otherStderr) {
		t.Fatal("mountConsentOnDashboard returned true without admin_https")
	}
	if mountConsentOnDashboard(cfg, otherDash, nil, &otherStderr) {
		t.Fatal("mountConsentOnDashboard returned true without consentSrv")
	}
}
