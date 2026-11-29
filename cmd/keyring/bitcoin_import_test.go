package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gitmoot/keyring/internal/bitcoin/bitcointest"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// bitcoinRules writes the rules of oldRules, a bearer service api on API_KEY,
// with an access file, and returns the rules file and a store path next to it.
func bitcoinRules(t *testing.T) (rules, storePath string) {
	t.Helper()
	dir := t.TempDir()
	rules = filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rules, []byte(oldRules(dir, "127.0.0.1:7701")), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := migrate(rules, filepath.Join(dir, "access.json"), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	return rules, filepath.Join(dir, "keys.json")
}

const bitcoinKeyRefusal = "service api: API_KEY is a Bitcoin key; it can only be used by a Bitcoin signing service"

func TestBitcoinImportFromStdin(t *testing.T) {
	rules, storePath := bitcoinRules(t)
	var out, errOut bytes.Buffer
	code := run([]string{"bitcoin-import", "--config", rules, "--store", storePath, "--network", "regtest", "BTC_ORD"}, strings.NewReader(bitcointest.Master+"\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	keys, err := store.Load(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys["BTC_ORD"] != bitcointest.Master {
		t.Fatal("stored value is not the imported key")
	}
	for _, want := range []string{"stored BTC_ORD", "fingerprint: 73c5da0a", "network:     regtest", "m/86'/1'/0'/0/0", "p2tr", "bcrt1p", "m/84'/1'/0'/0/0", "bcrt1q"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String()+errOut.String(), bitcointest.Master[:20]) {
		t.Fatal("key printed")
	}

	// An existing name is never replaced.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"bitcoin-import", "--config", rules, "--store", storePath, "--network", "regtest", "BTC_ORD"}, strings.NewReader(bitcointest.WIF+"\n"), &out, &errOut); code == 0 {
		t.Fatal("an existing key was replaced")
	}
	if after, _ := store.Load(storePath); after["BTC_ORD"] != bitcointest.Master {
		t.Fatal("existing key changed")
	}
}

// A mainnet xprv imports with --network mainnet and shows the BIP86 and
// BIP84 vectors' first mainnet addresses.
func TestBitcoinImportMainnet(t *testing.T) {
	rules, storePath := bitcoinRules(t)
	var out, errOut bytes.Buffer
	if code := run([]string{"bitcoin-import", "--config", rules, "--store", storePath, "--network", "mainnet", "BTC_MAIN"}, strings.NewReader(bitcointest.MasterMainnet+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{"network:     mainnet", "m/86'/0'/0'/0/0", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "m/84'/0'/0'/0/0", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String()+errOut.String(), bitcointest.MasterMainnet[:20]) {
		t.Fatal("key printed")
	}
}

func TestBitcoinImportRefusals(t *testing.T) {
	cases := []struct {
		name  string
		args  []string
		stdin string
		want  string
	}{
		{"key as an argument", []string{"--network", "regtest", "BTC_ORD", bitcointest.Master}, "", ""},
		{"no network", []string{"BTC_ORD"}, bitcointest.Master, ""},
		{"tprv on mainnet", []string{"--network", "mainnet", "BTC_ORD"}, bitcointest.Master, "the key is for another network"},
		{"mainnet key on regtest", []string{"--network", "regtest", "BTC_ORD"}, bitcointest.MasterMainnet, "the key is for another network"},
		{"not a key", []string{"--network", "regtest", "BTC_ORD"}, "hunter2", ""},
		{"empty stdin", []string{"--network", "regtest", "BTC_ORD"}, "", ""},
		// The bearer service api waits for API_KEY: it would send the key.
		{"a name a proxy service uses", []string{"--network", "regtest", "API_KEY"}, bitcointest.Master, bitcoinKeyRefusal},
		{"no settings to check", []string{"--network", "regtest", "BTC_ORD"}, bitcointest.Master, "--config is required"},
	}
	for _, c := range cases {
		rules, storePath := bitcoinRules(t)
		var out, errOut bytes.Buffer
		args := append([]string{"bitcoin-import", "--store", storePath}, c.args...)
		if c.want != "--config is required" {
			args = append([]string{args[0], "--config", rules}, args[1:]...)
		}
		if code := run(args, strings.NewReader(c.stdin+"\n"), &out, &errOut); code == 0 || !strings.Contains(errOut.String(), c.want) {
			t.Fatalf("%s: exit %d: %s", c.name, code, errOut.String())
		}
		if names, _ := store.Names(storePath); len(names) != 0 {
			t.Fatalf("%s: stored %v", c.name, names)
		}
		for _, secret := range []string{bitcointest.Master[:20], bitcointest.MasterMainnet[:20], "hunter2"} {
			if strings.Contains(out.String()+errOut.String(), secret) {
				t.Fatalf("%s: key in output: %s", c.name, out.String()+errOut.String())
			}
		}
	}
}

// keyring set stores a Bitcoin key only where no service but a Bitcoin
// signing service would use it, and so only with the settings to check.
func TestSetRefusesABitcoinKeyForAProxyService(t *testing.T) {
	rules, storePath := bitcoinRules(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--config", rules, "API_KEY"}, bitcoinKeyRefusal},
		{[]string{"BTC_ORD"}, "BTC_ORD is a Bitcoin key: pass --config"},
	} {
		var out, errOut bytes.Buffer
		args := append([]string{"set", "--store", storePath}, c.args...)
		if code := run(args, strings.NewReader(bitcointest.WIF+"\n"), &out, &errOut); code == 0 || !strings.Contains(errOut.String(), c.want) {
			t.Fatalf("%v: exit %d: %s", c.args, code, errOut.String())
		}
		if names, _ := store.Names(storePath); len(names) != 0 {
			t.Fatalf("%v: stored %v", c.args, names)
		}
		assertNoCLIBitcoinKey(t, out.String()+errOut.String())
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"set", "--store", storePath, "--config", rules, "BTC_ORD"}, strings.NewReader(bitcointest.WIF+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("a Bitcoin key no service uses: exit %d: %s", code, errOut.String())
	}
}

// Consent links store keys as the dashboard does: a Bitcoin key for a proxy
// service is refused before anything is written, alone or in a bundle.
func TestConsentRefusesABitcoinKeyForAProxyService(t *testing.T) {
	rules, storePath := bitcoinRules(t)
	cfg, err := policy.Load(rules)
	if err != nil {
		t.Fatal(err)
	}
	k := storeKeys{path: storePath, metaPath: filepath.Join(filepath.Dir(storePath), "keymeta.json"), mu: &sync.Mutex{}, proxy: server.New(cfg, nil, &bytes.Buffer{})}
	for name, write := range map[string]func() error{
		"Set": func() error { return k.Set("API_KEY", bitcointest.WIF) },
		"SetAll": func() error {
			return k.SetAll(map[string]string{"API_KEY": bitcointest.WIF, "OTHER": "other-0123456789"})
		},
	} {
		if err := write(); err == nil || err.Error() != bitcoinKeyRefusal {
			t.Fatalf("%s: %v", name, err)
		}
		if names, _ := store.Names(storePath); len(names) != 0 {
			t.Fatalf("%s: stored %v", name, names)
		}
	}
	if err := k.SetAll(map[string]string{"API_KEY": "sk-api-0123456789", "BTC_ORD": bitcointest.WIF}); err != nil {
		t.Fatal(err)
	}
	if keys, _ := store.Load(storePath); keys["API_KEY"] != "sk-api-0123456789" || keys["BTC_ORD"] != bitcointest.WIF {
		t.Fatal("a bundle no proxy service gets a Bitcoin key from was not stored")
	}
}

// A store that already gives a proxy service a Bitcoin key fails keyring
// check, but serve and a reload load it and warn: one bad credential never
// stops the keyring, and the proxy refuses those calls (round 5 of #204).
func TestBitcoinKeyOfAProxyServiceIsWarnedAtLoad(t *testing.T) {
	rules, storePath := bitcoinRules(t)
	if err := store.Set(storePath, "API_KEY", "sk-api-0123456789"); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.Load(rules)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := store.Load(storePath)
	var audit bytes.Buffer
	h := server.New(cfg, keys, &audit)
	rl := reloader{configPath: rules, storePath: storePath, fixed: cfg.Rules, handler: h}

	if err := store.Set(storePath, "API_KEY", bitcointest.WIF); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := check(rules, storePath, &out); err == nil || err.Error() != bitcoinKeyRefusal {
		t.Fatalf("check: %v", err)
	}
	const warning = "warning: " + bitcoinKeyRefusal + "; its calls are refused until the key or the service is changed"
	// serve loads as loadConfig does, then logs bitcoinKeyWarnings.
	served, servedKeys, err := loadConfig(rules, storePath, true, &out)
	if err != nil {
		t.Fatalf("serve's load: %v", err)
	}
	if w := bitcoinKeyWarnings(served, servedKeys); len(w) != 1 || w[0] != warning {
		t.Fatalf("serve's warnings: %q", w)
	}
	next, nextKeys, err := rl.reload()
	if err != nil || h.Config() != next {
		t.Fatalf("reload: %v", err)
	}
	if w := bitcoinKeyWarnings(next, nextKeys); len(w) != 1 || w[0] != warning {
		t.Fatalf("reload's warnings: %q", w)
	}
	req := httptest.NewRequest("GET", "/api/v1/x", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Keyring-Token", "tok-phobos")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 503 || !strings.Contains(audit.String(), `"note":"bitcoin key refused"`) {
		t.Fatalf("call on the loaded Bitcoin key: %d %s", rec.Code, audit.String())
	}
	assertNoCLIBitcoinKey(t, out.String()+rec.Body.String()+audit.String())
}

func TestBitcoinImportSeedPhrase(t *testing.T) {
	rules, storePath := bitcoinRules(t)
	phrase := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	// 1. Mainnet, no passphrase (single line on stdin).
	var out, errOut bytes.Buffer
	code := run([]string{"bitcoin-import", "--config", rules, "--store", storePath, "--network", "mainnet", "BTC_MAIN"}, strings.NewReader(phrase+"\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("mainnet seed import failed (%d): %s", code, errOut.String())
	}
	keys, err := store.Load(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys["BTC_MAIN"] != bitcointest.MasterMainnet {
		t.Fatalf("stored key = %q, want %q", keys["BTC_MAIN"], bitcointest.MasterMainnet)
	}
	for _, want := range []string{bitcointest.MasterFingerprint, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stdout missing %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String()+errOut.String(), "abandon") || strings.Contains(out.String()+errOut.String(), bitcointest.MasterMainnet[:20]) {
		t.Fatalf("phrase or xprv leaked in CLI output")
	}

	// 2. Mainnet with BIP39 passphrase on second stdin line (official BIP39 vector 0).
	out.Reset()
	errOut.Reset()
	code = run([]string{"bitcoin-import", "--config", rules, "--store", storePath, "--network", "mainnet", "BTC_PASS"}, strings.NewReader(phrase+"\nTREZOR\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("seed+passphrase import failed (%d): %s", code, errOut.String())
	}
	keys, _ = store.Load(storePath)
	wantXprv := "xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF"
	if keys["BTC_PASS"] != wantXprv {
		t.Fatalf("stored key = %q, want %q", keys["BTC_PASS"], wantXprv)
	}
	if strings.Contains(out.String()+errOut.String(), "TREZOR") || strings.Contains(out.String()+errOut.String(), "abandon") {
		t.Fatalf("phrase or passphrase leaked in CLI output")
	}

	// 3. Unknown word and bad checksum give clear errors without echoing words.
	for _, tc := range []struct {
		name, in, want string
	}{
		{"unknown word", "abandon notaword abandon abandon abandon abandon abandon abandon abandon abandon abandon about\n", "not a valid seed phrase (word 2 unknown)"},
		{"bad checksum", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon\n", "checksum doesn't match: check the words and their order"},
	} {
		out.Reset()
		errOut.Reset()
		code = run([]string{"bitcoin-import", "--config", rules, "--store", storePath, "--network", "mainnet", "BTC_BAD"}, strings.NewReader(tc.in), &out, &errOut)
		if code == 0 || !strings.Contains(errOut.String(), tc.want) {
			t.Fatalf("%s: code=%d stderr=%q, want %q", tc.name, code, errOut.String(), tc.want)
		}
		if strings.Contains(errOut.String(), "notaword") || strings.Contains(errOut.String(), "abandon") {
			t.Fatalf("%s: stderr leaked phrase: %q", tc.name, errOut.String())
		}
	}

	// 4. Proxy service key name is refused even when imported from a seed phrase.
	out.Reset()
	errOut.Reset()
	code = run([]string{"bitcoin-import", "--config", rules, "--store", storePath, "--network", "mainnet", "API_KEY"}, strings.NewReader(phrase+"\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected refusal for proxy service key API_KEY")
	}

	// 5. keyring set never stores a raw BIP39 seed phrase.
	out.Reset()
	errOut.Reset()
	code = run([]string{"set", "--config", rules, "--store", storePath, "RAW_SEED"}, strings.NewReader(phrase+"\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected keyring set to refuse raw BIP39 seed phrase")
	}
	keys, _ = store.Load(storePath)
	if _, ok := keys["RAW_SEED"]; ok {
		t.Fatalf("keyring set stored a raw seed phrase")
	}
}

func assertNoCLIBitcoinKey(t *testing.T, output string) {
	t.Helper()
	for _, secret := range []string{bitcointest.Master[:20], bitcointest.WIF[:20]} {
		if strings.Contains(output, secret) {
			t.Fatalf("key in output: %s", output)
		}
	}
}
