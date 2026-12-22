package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// propose files phobos's proposal of service "echo" at the test API.
func (e *env) propose() requests.Request {
	e.t.Helper()
	e.backend.Requests = requests.Open(filepath.Join(e.t.TempDir(), "requests.json"))
	cfg := e.proxy.Config()
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", Note: "transcripts",
		NewService: &requests.NewService{Name: "echo", Base: cfg.Services["api"].Base, Auth: policy.AuthBearer}},
		cfg.AccessList, "100.64.0.20", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return req
}

func (e *env) approve(req requests.Request, form url.Values) *httptest.ResponseRecorder {
	form.Set("answer", "approve")
	form.Set("password", password)
	return e.request("POST", "/requests/"+req.ID, form)
}

func TestApprovingAProposedServiceWithAnExistingKey(t *testing.T) {
	e := newEnv(t)
	req := e.propose()
	page := e.request("GET", "/access", nil).Body.String()
	for _, want := range []string{"A new service <b>echo</b>", e.proxy.Config().Services["api"].Base, "Authorization: Bearer",
		"not HTTPS", `<option value="API_KEY">API_KEY</option>`, `name="new_key" value="ECHO_API_KEY"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("request card lacks %q:\n%s", want, page)
		}
	}
	before, _ := os.ReadFile(e.proxy.Config().AccessFile)
	// No key picked, or a key not in the list: refused, nothing changes.
	for _, key := range []string{"", "OTHER_KEY"} {
		if w := e.approve(req, url.Values{"key": {key}}); w.Code != http.StatusConflict {
			t.Fatalf("approve with key %q: %d %s", key, w.Code, w.Header().Get("Location"))
		}
	}
	if after, _ := os.ReadFile(e.proxy.Config().AccessFile); !bytes.Equal(before, after) {
		t.Fatal("a refused approval changed the access file")
	}
	if list, _ := e.backend.Requests.Pending(); len(list) != 1 {
		t.Fatalf("a refused approval took the request: %+v", list)
	}
	if code := e.call("DELETE", "/echo/x", token); code != http.StatusForbidden {
		t.Fatalf("before approval: %d, want 403", code)
	}
	if w := e.approve(req, url.Values{"key": {"API_KEY"}}); w.Header().Get("Location") != "/access?done=approved" {
		t.Fatalf("approve: %d %s", w.Code, w.Header().Get("Location"))
	}
	// Full access to the new service, which sends the picked key.
	e.seenAuth.Store("")
	if code := e.call("DELETE", "/echo/any/path", token); code != 200 || e.seenAuth.Load() != "Bearer "+oldValue {
		t.Fatalf("after approval: %d, upstream saw %q", code, e.seenAuth.Load())
	}
	svc := e.proxy.Config().Services["echo"]
	if svc.Key != "API_KEY" || svc.Auth != policy.AuthBearer || svc.TestPath != "" {
		t.Fatalf("service saved as %+v", svc)
	}
	if a := e.audit.String(); !strings.Contains(a, `"new_service":"echo"`) || !strings.Contains(a, `"new_service_key":"API_KEY"`) {
		t.Fatalf("approval audit lacks the service or key: %s", a)
	}
}

func TestApprovingAProposedServiceThatWaitsForItsKey(t *testing.T) {
	e := newEnv(t)
	req := e.propose()
	newKey := func(name string) *http.Response {
		return e.approve(req, url.Values{"key": {"+new"}, "new_key": {name}}).Result()
	}
	// A name that is a stored key would send that key: it must be picked
	// from the list, knowingly.
	for _, name := range []string{"API_KEY", "bad name", "ECHO.part", "ECHO."} {
		if r := newKey(name); r.StatusCode != http.StatusConflict {
			t.Fatalf("new key %q: %d %s", name, r.StatusCode, r.Header.Get("Location"))
		}
	}
	if r := newKey("ECHO_API_KEY"); r.Header.Get("Location") != "/access?done=approved&key=waiting" {
		t.Fatalf("approve: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if page := e.request("GET", "/access?done=approved&key=waiting", nil).Body.String(); !strings.Contains(page, "works once you add its key") {
		t.Fatal("no notice about the missing key")
	}
	e.seenAuth.Store("")
	if code := e.call("GET", "/echo/x", token); code == 200 || e.seenAuth.Load() != "" {
		t.Fatalf("without its key: %d, upstream saw %q", code, e.seenAuth.Load())
	}
	if w := e.request("POST", "/keys", url.Values{"name": {"ECHO_API_KEY"}, "value": {"echo-secret"}, "password": {password}}); w.Code != http.StatusSeeOther {
		t.Fatalf("add key: %d %s", w.Code, w.Body.String())
	}
	if code := e.call("GET", "/echo/x", token); code != 200 || e.seenAuth.Load() != "Bearer echo-secret" {
		t.Fatalf("with its key: %d, upstream saw %q", code, e.seenAuth.Load())
	}
}

// The chooser offers only keys with a stored value: a name another service
// merely waits for would leave the new service failing (and sharing that
// key once it is added), and the relay's notice token is not an API key.
// A stored key named "new" is a key like any other.
func TestTheKeyChooserOffersOnlyStoredKeys(t *testing.T) {
	e := newEnv(t)
	next, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	next.Services["other"] = policy.Service{Base: "https://other.example.com", Key: "MISSING_KEY", Auth: policy.AuthBearer}
	next.Services["mail"] = policy.Service{Base: "https://mail.example.com", Key: "MAIL_REFRESH", Auth: policy.AuthOAuth2,
		OAuth2: &policy.OAuth2{TokenURL: "https://auth.example.com/token", ClientID: "client-id", ClientSecretKey: "MAIL_SECRET"}}
	if err := e.backend.saveAndApply(next); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"new": "value-of-new", noticeTokenKey: "notice-token", noticeTokenKey + ".spare": "notice-token-2",
		"LINEBREAK_KEY": "secret\n", "MAIL_REFRESH": "refresh-token", "MAIL_SECRET": "client-secret"} {
		if err := store.Set(e.backend.StorePath, name, value); err != nil {
			t.Fatal(err)
		}
	}
	// An empty value: store.Set refuses one, but a hand-edited store loads.
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	keys["EMPTY_KEY"] = ""
	raw, _ := json.Marshal(keys)
	if err := os.WriteFile(e.backend.StorePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	req := e.propose()
	page := e.request("GET", "/access", nil).Body.String()
	if !strings.Contains(page, `<option value="new">new</option>`) {
		t.Fatalf("chooser lacks the stored key new:\n%s", page)
	}
	for _, hidden := range []string{"MISSING_KEY", noticeTokenKey, "EMPTY_KEY", "LINEBREAK_KEY", "MAIL_REFRESH", "MAIL_SECRET"} {
		if strings.Contains(page, hidden) {
			t.Fatalf("chooser offers %s:\n%s", hidden, page)
		}
	}
	for _, form := range []url.Values{
		{"key": {"MISSING_KEY"}},
		{"key": {noticeTokenKey}},
		{"key": {noticeTokenKey + ".spare"}},
		{"key": {"MAIL_REFRESH"}},
		{"key": {"MAIL_SECRET"}},
		{"key": {"EMPTY_KEY"}},
		{"key": {"LINEBREAK_KEY"}},
		{"key": {"+new"}, "new_key": {"MISSING_KEY"}},
	} {
		if w := e.approve(req, form); w.Code != http.StatusConflict {
			t.Fatalf("approve with %v: %d %s", form, w.Code, w.Header().Get("Location"))
		}
	}
	if w := e.approve(req, url.Values{"key": {"new"}, "new_key": {"ECHO_API_KEY"}}); w.Header().Get("Location") != "/access?done=approved" {
		t.Fatalf("approve with the stored key new: %d %s", w.Code, w.Header().Get("Location"))
	}
	e.seenAuth.Store("")
	if code := e.call("GET", "/echo/x", token); code != 200 || e.seenAuth.Load() != "Bearer value-of-new" {
		t.Fatalf("after approval: %d, upstream saw %q", code, e.seenAuth.Load())
	}
}

func TestAProposalForANameTakenSinceIsRefused(t *testing.T) {
	e := newEnv(t)
	req := e.propose()
	// The owner adds a service with that name before answering.
	next, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	next.Services["echo"] = policy.Service{Base: "https://other.example.com", Key: "API_KEY", Auth: policy.AuthBearer}
	if err := e.backend.saveAndApply(next); err != nil {
		t.Fatal(err)
	}
	w := e.approve(req, url.Values{"key": {"API_KEY"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "exists already") {
		t.Fatalf("approve over a taken name: %d %s", w.Code, w.Body.String())
	}
	if got := e.proxy.Config().Services["echo"].Base; got != "https://other.example.com" {
		t.Fatalf("the existing service was replaced: base %s", got)
	}
	page := e.request("GET", "/access", nil).Body.String()
	if !strings.Contains(page, "A service named echo exists now") || strings.Contains(page, `<option value="API_KEY">`) {
		t.Fatalf("card for a taken name still offers keys:\n%s", page)
	}
}

// A new key named like a stored key with one value that fits and one that
// does not always points to the list, where the fitting value is.
func TestAddLaterCollisionWithAMixedKeyPointsToTheList(t *testing.T) {
	e := newEnv(t)
	for name, value := range map[string]string{"MIX.good": "fine", "MIX.bad": "line\nbreak"} {
		if err := store.Set(e.backend.StorePath, name, value); err != nil {
			t.Fatal(err)
		}
	}
	req := e.propose()
	if page := e.request("GET", "/access", nil).Body.String(); !strings.Contains(page, `<option value="MIX.good">`) || strings.Contains(page, "MIX.bad") {
		t.Fatalf("chooser:\n%s", page)
	}
	for i := 0; i < 20; i++ {
		w := e.approve(req, url.Values{"key": {"+new"}, "new_key": {"MIX"}})
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "from the list") {
			t.Fatalf("try %d: %d %s", i, w.Code, w.Body.String())
		}
	}
}

// Broken key metadata does not hide the Agents page or its requests.
func TestAPendingProposalKeepsTheAgentsPageUpWithBrokenKeyMetadata(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.backend.MetaPath, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.propose()
	if w := e.request("GET", "/access", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "A new service <b>echo</b>") {
		t.Fatalf("/access with a proposal and broken key metadata: %d", w.Code)
	}
}

func TestSuggestedKeyNamesAreValid(t *testing.T) {
	for _, svc := range []string{"echo", "my-api", "1password", "9"} {
		if name := suggestedKey(svc); !store.ValidName(name) {
			t.Errorf("%s: suggested %q is not a valid key name", svc, name)
		}
		if name := suggestedBitcoinKey(svc); !store.ValidName(name) {
			t.Errorf("%s: suggested bitcoin key %q is not a valid key name", svc, name)
		}
	}
	if got := suggestedBitcoinKey("btc-signet"); got != "BTC_SIGNET" {
		t.Errorf("suggestedBitcoinKey(btc-signet) = %q, want BTC_SIGNET", got)
	}
}

func (e *env) proposeBitcoin(name, network string) requests.Request {
	e.t.Helper()
	if e.backend.Requests == nil {
		e.backend.Requests = requests.Open(filepath.Join(e.t.TempDir(), "requests.json"))
	}
	cfg := e.proxy.Config()
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", Note: "signet wallet",
		NewService: &requests.NewService{Name: name, Auth: policy.AuthBitcoinPSBTSign, Network: network}},
		cfg.AccessList, "100.64.0.20", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return req
}

func TestApprovingAProposedBitcoinService(t *testing.T) {
	e := newEnv(t)
	req := e.proposeBitcoin("btc-signet", bitcoin.Signet)

	// Card explains that approving makes a fresh random key, with no key picker.
	page := e.request("GET", "/access", nil).Body.String()
	wantCard := "A new Signet signing service <b>btc-signet</b>. Approving makes a fresh random key inside the keyring; nobody sees it, it cannot be shown or exported. Fund it by sending to its addresses."
	if !strings.Contains(page, wantCard) {
		t.Fatalf("request card lacks expected bitcoin text:\n%s", page)
	}
	for _, unwanted := range []string{`<select name="key">`, `name="new_key"`, "not HTTPS"} {
		if strings.Contains(page, unwanted) {
			t.Fatalf("bitcoin request card unexpectedly contains %q:\n%s", unwanted, page)
		}
	}

	// Approve without any key form fields.
	w := e.approve(req, url.Values{})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/access?done=approved" {
		t.Fatalf("approve bitcoin proposal: %d %s body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if list, _ := e.backend.Requests.Pending(); len(list) != 0 {
		t.Fatalf("approved request still pending: %+v", list)
	}

	// Store has BTC_SIGNET holding a valid depth-0 tprv master key for signet.
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	val, ok := keys["BTC_SIGNET"]
	if !ok || !strings.HasPrefix(val, "tprv") {
		t.Fatalf("BTC_SIGNET missing or not tprv: ok=%v", ok)
	}
	info, ok := bitcoin.Inspect(val)
	if !ok || info.Kind != "BIP32 master key" || info.Networks != "test networks" || info.Fingerprint == "" {
		t.Fatalf("generated key inspect = %+v, ok=%v", info, ok)
	}
	if err := bitcoin.ValidateKey(val, bitcoin.Signet); err != nil {
		t.Fatalf("generated key invalid for signet: %v", err)
	}

	// Service exists with signet network, default taproot paths and default sighash.
	svc, ok := e.proxy.Config().Services["btc-signet"]
	if !ok || svc.Auth != policy.AuthBitcoinPSBTSign || svc.Key != "BTC_SIGNET" || svc.Bitcoin == nil {
		t.Fatalf("saved service = %+v, ok=%v", svc, ok)
	}
	if svc.Bitcoin.Network != bitcoin.Signet || !slices.Equal(svc.Bitcoin.Paths, bitcoin.TestPresets.Taproot) || !slices.Equal(svc.Bitcoin.Sighash, bitcoin.DefaultSighash) {
		t.Fatalf("saved bitcoin settings = %+v", svc.Bitcoin)
	}
	// Role phobos was granted full access.
	if _, granted := e.proxy.Config().Roles["phobos"].Access["btc-signet"]; !granted {
		t.Fatalf("phobos was not granted access to btc-signet")
	}

	// Generated key must never appear in HTTP response, audit log, or key/service pages.
	if strings.Contains(w.Body.String(), val) || strings.Contains(w.Header().Get("Location"), val) {
		t.Fatal("generated key appeared in approve HTTP response")
	}
	auditText := e.audit.String()
	if strings.Contains(auditText, val) {
		t.Fatal("generated key appeared in audit log")
	}
	for _, want := range []string{`"admin":"key_generated"`, `"key":"BTC_SIGNET"`, `"network":"signet"`, `"fingerprint":"` + info.Fingerprint + `"`, `"admin":"request_approved"`} {
		if !strings.Contains(auditText, want) {
			t.Fatalf("audit log lacks %q:\n%s", want, auditText)
		}
	}

	// Key page and service page show fingerprint and never Show; reveal is refused.
	keyPage := e.request("GET", "/keys/BTC_SIGNET", nil).Body.String()
	if strings.Contains(keyPage, val) {
		t.Fatal("generated key appeared on key page")
	}
	if !strings.Contains(keyPage, info.Fingerprint) || strings.Contains(keyPage, "/keys/BTC_SIGNET/reveal") {
		t.Fatalf("key page should show fingerprint %s and never offer reveal:\n%s", info.Fingerprint, keyPage)
	}
	svcPage := e.request("GET", "/services/btc-signet", nil).Body.String()
	if strings.Contains(svcPage, val) || !strings.Contains(svcPage, info.Fingerprint) {
		t.Fatalf("service page leaked key or lacked fingerprint %s", info.Fingerprint)
	}
	reveal := e.request("POST", "/keys/BTC_SIGNET/reveal", url.Values{"password": {password}})
	if reveal.Code != http.StatusSeeOther || !strings.Contains(reveal.Header().Get("Location"), "error=never-shown") || strings.Contains(reveal.Body.String(), val) {
		t.Fatalf("reveal of generated bitcoin key was not refused: %d %s", reveal.Code, reveal.Header().Get("Location"))
	}

	// Signing smoke test: /addresses answers tb1p... for signet.
	addrReq := httptest.NewRequest("GET", "/_keyring/bitcoin/btc-signet/addresses?path=m/86'/1'/0'/0&from=0&count=2", nil)
	addrReq.RemoteAddr = "127.0.0.1:50000"
	addrReq.Header.Set(server.TokenHeader, token)
	addrResp := httptest.NewRecorder()
	e.proxy.ServeHTTP(addrResp, addrReq)
	if addrResp.Code != http.StatusOK {
		t.Fatalf("/addresses returned %d: %s", addrResp.Code, addrResp.Body.String())
	}
	var addrs struct {
		Network   string `json:"network"`
		Addresses []struct {
			Address string `json:"address"`
		} `json:"addresses"`
	}
	if err := json.Unmarshal(addrResp.Body.Bytes(), &addrs); err != nil {
		t.Fatalf("decode /addresses: %v (%s)", err, addrResp.Body.String())
	}
	if addrs.Network != "signet" || len(addrs.Addresses) != 2 || !strings.HasPrefix(addrs.Addresses[0].Address, "tb1p") {
		t.Fatalf("unexpected /addresses response: %+v", addrs)
	}
}

func TestApprovingAProposedBitcoinServiceKeyNameTaken(t *testing.T) {
	e := newEnv(t)
	if err := store.Set(e.backend.StorePath, "BTC_SIGNET", "existing-secret-value"); err != nil {
		t.Fatal(err)
	}
	req := e.proposeBitcoin("btc-signet", bitcoin.Signet)
	beforeAccess, _ := os.ReadFile(e.proxy.Config().AccessFile)

	w := e.approve(req, url.Values{})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "BTC_SIGNET") {
		t.Fatalf("approve with taken key name: %d %s", w.Code, w.Body.String())
	}
	if list, _ := e.backend.Requests.Pending(); len(list) != 1 {
		t.Fatalf("refused approval took the request: %+v", list)
	}
	keys, _ := store.Load(e.backend.StorePath)
	if keys["BTC_SIGNET"] != "existing-secret-value" {
		t.Fatalf("existing key was overwritten: %q", keys["BTC_SIGNET"])
	}
	if afterAccess, _ := os.ReadFile(e.proxy.Config().AccessFile); !bytes.Equal(beforeAccess, afterAccess) {
		t.Fatal("refused approval changed access.json")
	}
	if _, exists := e.proxy.Config().Services["btc-signet"]; exists {
		t.Fatal("service was created despite taken key name")
	}
}

func TestApprovingTwoProposedBitcoinServicesGeneratesDifferentKeys(t *testing.T) {
	e := newEnv(t)
	r1 := e.proposeBitcoin("btc-signet-a", bitcoin.Signet)
	r2 := e.proposeBitcoin("btc-signet-b", bitcoin.Signet)
	if w := e.approve(r1, url.Values{}); w.Code != http.StatusSeeOther {
		t.Fatalf("approve first: %d %s", w.Code, w.Body.String())
	}
	if w := e.approve(r2, url.Values{}); w.Code != http.StatusSeeOther {
		t.Fatalf("approve second: %d %s", w.Code, w.Body.String())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := keys["BTC_SIGNET_A"], keys["BTC_SIGNET_B"]
	if !strings.HasPrefix(k1, "tprv") || !strings.HasPrefix(k2, "tprv") || k1 == k2 {
		t.Fatalf("expected two distinct tprv keys; equal=%v", k1 == k2)
	}
}

func TestApprovingMainnetBitcoinProposalIsRefused(t *testing.T) {
	e := newEnv(t)
	reqPath := filepath.Join(e.t.TempDir(), "requests.json")
	raw := `[{"id":"mainreq1","role":"phobos","services":[],"new_service":{"name":"btc-main","auth":"bitcoin-psbt-sign","network":"mainnet"},"from":"100.64.0.20","filed":"2026-12-22T00:00:00Z"}]`
	if err := os.WriteFile(reqPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	e.backend.Requests = requests.Open(reqPath)

	w := e.approve(requests.Request{ID: "mainreq1"}, url.Values{})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "mainnet") {
		t.Fatalf("approve mainnet proposal: %d %s", w.Code, w.Body.String())
	}
	if list, _ := e.backend.Requests.Pending(); len(list) != 1 {
		t.Fatalf("refused mainnet approval took the request: %+v", list)
	}
	keys, _ := store.Load(e.backend.StorePath)
	if _, exists := keys["BTC_MAIN"]; exists {
		t.Fatal("mainnet key was generated!")
	}
}

func TestBitcoinProposalCardShowsTakenKeyName(t *testing.T) {
	t.Run("key already in store", func(t *testing.T) {
		e := newEnv(t)
		if err := store.Set(e.backend.StorePath, "BTC_SIGNET", "existing-secret-value"); err != nil {
			t.Fatal(err)
		}
		e.proposeBitcoin("btc-signet", bitcoin.Signet)
		page := e.request("GET", "/access", nil).Body.String()
		for _, want := range []string{"BTC_SIGNET", "already taken", "/keys/BTC_SIGNET", "decline"} {
			if !strings.Contains(page, want) {
				t.Fatalf("access page missing %q:\n%s", want, page)
			}
		}
	})

	t.Run("key used by another service", func(t *testing.T) {
		e := newEnv(t)
		if _, w := e.addAndConnect("BTC_SIGNET", "sk-other-svc-value", url.Values{
			"service": {"other-api"},
			"base":    {"https://api.example.com"},
			"auth":    {"bearer"},
		}); w.Code != http.StatusSeeOther {
			t.Fatalf("connect: %d %s", w.Code, w.Body.String())
		}
		e.proposeBitcoin("btc-signet", bitcoin.Signet)
		page := e.request("GET", "/access", nil).Body.String()
		for _, want := range []string{"BTC_SIGNET", "already taken", "other-api", "decline"} {
			if !strings.Contains(page, want) {
				t.Fatalf("access page missing %q:\n%s", want, page)
			}
		}
	})

	t.Run("free key name shows no conflict", func(t *testing.T) {
		e := newEnv(t)
		e.proposeBitcoin("btc-signet-free", bitcoin.Signet)
		page := e.request("GET", "/access", nil).Body.String()
		if strings.Contains(page, "already taken") {
			t.Fatalf("unexpected taken warning on free key name:\n%s", page)
		}
	})
}
