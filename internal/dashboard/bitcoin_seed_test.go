package dashboard

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/bitcoin/bitcointest"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const testSeedPhrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
const testSeedTrezorXprv = "xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF"

func TestAddKeySeedPhraseMainnet(t *testing.T) {
	e := newEnv(t)

	// Add a 12-word seed phrase for mainnet.
	w := e.request("POST", "/keys", url.Values{
		"name":            {"BTC_SEED"},
		"value":           {testSeedPhrase},
		"bitcoin_network": {"mainnet"},
		"password":        {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys/BTC_SEED?done=added" {
		t.Fatalf("POST /keys: %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}

	// Only the master xprv is stored, never the phrase.
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys["BTC_SEED"] != bitcointest.MasterMainnet {
		t.Fatalf("stored = %q, want %q", keys["BTC_SEED"], bitcointest.MasterMainnet)
	}

	// Key page shows the master key fingerprint and never echoes the phrase or xprv.
	page := e.request("GET", "/keys/BTC_SEED?done=added", nil).Body.String()
	if !strings.Contains(page, bitcointest.MasterFingerprint) {
		t.Fatalf("key page missing fingerprint %s", bitcointest.MasterFingerprint)
	}
	if strings.Contains(page, "abandon") || strings.Contains(page, bitcointest.MasterMainnet[:20]) {
		t.Fatalf("key page leaked phrase or xprv")
	}
	if strings.Contains(page, "/keys/BTC_SEED/reveal") {
		t.Fatalf("bitcoin key page offers Show")
	}

	// Audit log never contains the phrase or xprv.
	auditBytes, _ := os.ReadFile(e.proxy.Config().Rules.AuditLog)
	if strings.Contains(string(auditBytes), "abandon") || strings.Contains(string(auditBytes), bitcointest.MasterMainnet[:20]) {
		t.Fatalf("audit log leaked phrase or xprv")
	}
}

func TestAddKeySeedPhraseWithPassphrase(t *testing.T) {
	e := newEnv(t)

	w := e.request("POST", "/keys", url.Values{
		"name":               {"BTC_PASS"},
		"value":              {testSeedPhrase},
		"bitcoin_network":    {"mainnet"},
		"bitcoin_passphrase": {"TREZOR"},
		"password":           {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys/BTC_PASS?done=added" {
		t.Fatalf("POST /keys with passphrase: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	keys, _ := store.Load(e.backend.StorePath)
	if keys["BTC_PASS"] != testSeedTrezorXprv {
		t.Fatalf("stored = %q, want %q", keys["BTC_PASS"], testSeedTrezorXprv)
	}
	page := e.request("GET", "/keys/BTC_PASS?done=added", nil).Body.String()
	if strings.Contains(page, "TREZOR") || strings.Contains(page, "abandon") {
		t.Fatalf("page leaked phrase or passphrase")
	}
}

func TestAddKeySeedPhraseGuardsAndErrors(t *testing.T) {
	e := newEnv(t)

	// 1. Valid BIP39 phrase without bitcoin_network is refused and never stored.
	w := e.request("POST", "/keys", url.Values{
		"name":     {"BTC_NONET"},
		"value":    {testSeedPhrase},
		"password": {password},
	})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "choose its Bitcoin network") {
		t.Fatalf("without network: %d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "abandon") {
		t.Fatalf("error page echoed phrase")
	}
	keys, _ := store.Load(e.backend.StorePath)
	if _, ok := keys["BTC_NONET"]; ok {
		t.Fatalf("raw seed phrase was stored")
	}

	// 2. Unknown word with bitcoin_network=mainnet.
	badWord := "abandon abandon abandon zzzunknown abandon abandon abandon abandon abandon abandon abandon about"
	w = e.request("POST", "/keys", url.Values{
		"name":            {"BTC_BADWORD"},
		"value":           {badWord},
		"bitcoin_network": {"mainnet"},
		"password":        {password},
	})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not a valid seed phrase (word 4 unknown)") {
		t.Fatalf("bad word: %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "zzzunknown") {
		t.Fatalf("error echoed unknown word")
	}

	// 3. Bad checksum with bitcoin_network=mainnet.
	badCS := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	w = e.request("POST", "/keys", url.Values{
		"name":            {"BTC_BADCS"},
		"value":           {badCS},
		"bitcoin_network": {"mainnet"},
		"password":        {password},
	})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "checksum doesn&#39;t match: check the words and their order") {
		t.Fatalf("bad checksum: %d body=%s", w.Code, w.Body.String())
	}

	// 4. Ordinary multi-word non-BIP39 API credential still works when bitcoin_network is empty.
	w = e.request("POST", "/keys", url.Values{
		"name":     {"BASIC_AUTH"},
		"value":    {"Basic dXNlcjpwYXNz"},
		"password": {password},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("non-mnemonic value with space rejected: %d", w.Code)
	}
}

func TestReplaceBitcoinKeyWithSeedPhrase(t *testing.T) {
	e := newEnv(t)

	// Start with a mainnet Bitcoin key.
	w := e.request("POST", "/keys", url.Values{
		"name":            {"BTC_REPL"},
		"value":           {testSeedPhrase},
		"bitcoin_network": {"mainnet"},
		"password":        {password},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("initial add: %d", w.Code)
	}

	// Replace with the same phrase + passphrase TREZOR.
	w = e.request("POST", "/keys/BTC_REPL/replace", url.Values{
		"value":              {testSeedPhrase},
		"bitcoin_network":    {"mainnet"},
		"bitcoin_passphrase": {"TREZOR"},
		"password":           {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys/BTC_REPL?done=replaced" {
		t.Fatalf("replace: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	// Forged ?fp= query param cannot spoof the stored fingerprint.
	spoofPage := e.request("GET", "/keys/BTC_REPL?done=replaced&fp=1234abcd", nil).Body.String()
	if strings.Contains(spoofPage, "1234abcd") || !strings.Contains(spoofPage, "b4e3f5ed") {
		t.Fatalf("confirmation trusted URL fp instead of stored fingerprint")
	}
	keys, _ := store.Load(e.backend.StorePath)
	if keys["BTC_REPL"] != testSeedTrezorXprv {
		t.Fatalf("replaced value = %q, want %q", keys["BTC_REPL"], testSeedTrezorXprv)
	}

	// Unknown word on replace gives exact error without echoing word.
	badWord := "abandon abandon zzzunknown abandon abandon abandon abandon abandon abandon abandon abandon about"
	w = e.request("POST", "/keys/BTC_REPL/replace", url.Values{
		"value":           {badWord},
		"bitcoin_network": {"mainnet"},
		"password":        {password},
	})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=seed-word") {
		t.Fatalf("replace bad word: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	page := e.request("GET", w.Header().Get("Location"), nil).Body.String()
	if !strings.Contains(page, "not a valid seed phrase (word 3 unknown)") || strings.Contains(page, "zzzunknown") {
		t.Fatalf("replace bad word page wrong")
	}

	// Pasting a valid BIP39 phrase into Replace on a non-Bitcoin key is refused.
	e.request("POST", "/keys", url.Values{"name": {"API_PLAIN"}, "value": {"sk-plain-123"}, "password": {password}})
	w = e.request("POST", "/keys/API_PLAIN/replace", url.Values{"value": {testSeedPhrase}, "password": {password}})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=seed-phrase") {
		t.Fatalf("replace non-bitcoin with seed: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	keys, _ = store.Load(e.backend.StorePath)
	if keys["API_PLAIN"] != "sk-plain-123" {
		t.Fatalf("non-bitcoin key was overwritten with seed phrase")
	}
}

func TestReplaceBitcoinKeyCompatibilityAndNotice(t *testing.T) {
	e := newEnv(t)

	// 1. Attached regtest service refuses replacement with a mainnet seed key.
	if err := store.Set(e.backend.StorePath, "BTC_BOUND", bitcointest.Master); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(e.backend.StorePath, "BTC_WIF", bitcointest.WIF); err != nil {
		t.Fatal(err)
	}
	cfg := e.proxy.Config()
	access := cfg.AccessList
	access.Services["btc-reg"] = policy.Service{Key: "BTC_BOUND", Auth: policy.AuthBitcoinPSBTSign,
		Bitcoin: &policy.Bitcoin{Network: bitcoin.Regtest, Paths: bitcoin.TestPresets.Taproot}}
	access.Services["btc-wif"] = policy.Service{Key: "BTC_WIF", Auth: policy.AuthBitcoinPSBTSign,
		Bitcoin: &policy.Bitcoin{Network: bitcoin.Regtest, Script: bitcoin.ScriptP2TR}}
	next, err := policy.SaveAccess(cfg.Rules, access)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := store.Load(e.backend.StorePath)
	e.proxy.Swap(next, keys)

	w := e.request("POST", "/keys/BTC_BOUND/replace", url.Values{
		"value":           {testSeedPhrase},
		"bitcoin_network": {"mainnet"},
		"password":        {password},
	})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=bitcoin-incompatible") {
		t.Fatalf("mainnet seed into regtest service: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	keys, _ = store.Load(e.backend.StorePath)
	if keys["BTC_BOUND"] != bitcointest.Master {
		t.Fatalf("regtest service key was overwritten by incompatible mainnet key")
	}

	// 2. Attached WIF-only service refuses replacement with a seed-derived extended key.
	w = e.request("POST", "/keys/BTC_WIF/replace", url.Values{
		"value":           {testSeedPhrase},
		"bitcoin_network": {"regtest"},
		"password":        {password},
	})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=bitcoin-incompatible") {
		t.Fatalf("seed extended key into WIF service: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	keys, _ = store.Load(e.backend.StorePath)
	if keys["BTC_WIF"] != bitcointest.WIF {
		t.Fatalf("WIF service key was overwritten by extended key")
	}

	// 3. Multi-value Bitcoin key: replacing TWO.second shows TWO.second's fingerprint,
	// not TWO.first's.
	w = e.request("POST", "/keys", url.Values{
		"name":     {"TWO"},
		"value":    {bitcointest.Foreign, bitcointest.Foreign},
		"part":     {"first", "second"},
		"password": {password},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("add TWO: %d", w.Code)
	}
	w = e.request("POST", "/keys/TWO/replace", url.Values{
		"part":            {"second"},
		"value":           {testSeedPhrase},
		"bitcoin_network": {"regtest"},
		"password":        {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys/TWO?done=replaced&part=second" {
		t.Fatalf("replace TWO.second: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	page := e.request("GET", w.Header().Get("Location"), nil).Body.String()
	wantNotice := "Key replaced · master key fingerprint <code>" + bitcointest.MasterFingerprint + "</code>"
	if !strings.Contains(page, wantNotice) {
		t.Fatalf("replacement notice missing %q", wantNotice)
	}

	// 4. Mixed key (Bitcoin part + ordinary API part): replacing the ordinary part
	// with a space-containing Basic credential succeeds when bitcoin_network is empty.
	w = e.request("POST", "/keys", url.Values{
		"name":     {"MIXED"},
		"value":    {bitcointest.Foreign, "old-token"},
		"part":     {"btc", "other"},
		"password": {password},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("add MIXED: %d", w.Code)
	}
	w = e.request("POST", "/keys/MIXED/replace", url.Values{
		"part":            {"other"},
		"value":           {"Basic dXNlcjpwYXNz"},
		"bitcoin_network": {""},
		"password":        {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys/MIXED?done=replaced&part=other" {
		t.Fatalf("replace MIXED.other: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	keys, _ = store.Load(e.backend.StorePath)
	if keys["MIXED.other"] != "Basic dXNlcjpwYXNz" {
		t.Fatalf("MIXED.other = %q, want Basic credential", keys["MIXED.other"])
	}

	// 5. Selecting a seed network on Replace rejects non-Bitcoin, header-unsafe,
	// and whitespace-only values with a form error (never 500, never overwrites).
	for _, bad := range []string{"bad\r\nheader", "   ", "not-a-bitcoin-key"} {
		w = e.request("POST", "/keys/MIXED/replace", url.Values{
			"part":            {"other"},
			"value":           {bad},
			"bitcoin_network": {"regtest"},
			"password":        {password},
		})
		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=seed-") {
			t.Fatalf("replace with network and bad value %q: %d loc=%q", bad, w.Code, w.Header().Get("Location"))
		}
		keys, _ = store.Load(e.backend.StorePath)
		if keys["MIXED.other"] != "Basic dXNlcjpwYXNz" {
			t.Fatalf("MIXED.other was overwritten by bad value %q", bad)
		}
	}
}
