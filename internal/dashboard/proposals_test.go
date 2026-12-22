package dashboard

import (
	"bytes"
	"encoding/base64"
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
	"github.com/gitmoot/keyring/internal/r2"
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

	// Service exists with signet network, default taproot paths and default (nil) sighash.
	svc, ok := e.proxy.Config().Services["btc-signet"]
	if !ok || svc.Auth != policy.AuthBitcoinPSBTSign || svc.Key != "BTC_SIGNET" || svc.Bitcoin == nil {
		t.Fatalf("saved service = %+v, ok=%v", svc, ok)
	}
	if svc.Bitcoin.Network != bitcoin.Signet || !slices.Equal(svc.Bitcoin.Paths, bitcoin.TestPresets.Taproot) || len(svc.Bitcoin.Sighash) != 0 {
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

func (e *env) fileRequestHTTP(body string) *httptest.ResponseRecorder {
	e.t.Helper()
	if e.backend.Requests == nil {
		e.backend.Requests = requests.Open(filepath.Join(e.t.TempDir(), "requests.json"))
		e.proxy.SetRequests(e.backend.Requests)
	}
	req := httptest.NewRequest(http.MethodPost, server.RequestsPath, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	e.proxy.ServeHTTP(w, req)
	return w
}

func (e *env) callR2Mint(service, roleToken string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/_keyring/r2/"+service+"/credentials", strings.NewReader("{}"))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Keyring-Token", roleToken)
	w := httptest.NewRecorder()
	e.proxy.ServeHTTP(w, req)
	return w
}

func decodeR2JWTClaims(t *testing.T, sessionToken string) map[string]any {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sessionToken)
	if err != nil {
		t.Fatalf("decode session token: %v", err)
	}
	jwtStr, ok := strings.CutPrefix(string(raw), "jwt/")
	if !ok {
		t.Fatalf("session token missing jwt/ prefix: %q", string(raw))
	}
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt has %d parts, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode jwt payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal jwt claims: %v", err)
	}
	return claims
}

func TestR2ProposalEndToEnd(t *testing.T) {
	e := newEnv(t)
	// Also store an unused valid R2 key so we verify it IS offered, while API_KEY (used by service "api") is NOT offered.
	unusedKeyVal := "11111111111111111111111111111111:2222222222222222222222222222222222222222222222222222222222222222"
	if err := store.Set(e.backend.StorePath, "UNUSED_R2_KEY", unusedKeyVal); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(e.backend.StorePath, "UNUSED_NON_R2", "plain-api-token"); err != nil {
		t.Fatal(err)
	}

	// 1. Agent files proposal via HTTP intake.
	payload := `{"role":"phobos","services":[],"new_service":{"name":"r2-workspace","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"workspace/sub/","permission":"object-read-write","ttl_seconds":900,"jurisdiction":"eu"}},"note":"sync artifacts"}`
	w := e.fileRequestHTTP(payload)
	if w.Code != http.StatusAccepted {
		t.Fatalf("file R2 request: %d %s", w.Code, w.Body.String())
	}
	pending, err := e.backend.Requests.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %+v, err = %v", pending, err)
	}
	req := pending[0]

	// 2. Card shows every setting in plain English, offers only unused valid R2 keys, never offers shared API_KEY.
	page := e.request("GET", "/access", nil).Body.String()
	for _, want := range []string{
		"Gives out S3 credentials for up to 15 minutes at a time.",
		"Bucket: <code>my-bucket</code>.",
		"Only keys starting with: <code>workspace/sub/</code>.",
		"Can: read, list, write, overwrite and delete.",
		"Cloudflare account ID: <code>" + r2TestAccount + "</code>",
		"Jurisdiction: <code>eu</code>",
		"The keyring cannot take back credentials already issued; they end by themselves.",
		"ACCESS_KEY_ID:SECRET_ACCESS_KEY",
		"Manage R2 API Tokens",
		"Object Read &amp; Write",
		"ONLY",
		`<option value="UNUSED_R2_KEY">UNUSED_R2_KEY</option>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("R2 proposal card missing %q:\n%s", want, page)
		}
	}
	if strings.Contains(page, `<option value="API_KEY">`) {
		t.Fatal("R2 proposal card offered shared key API_KEY")
	}
	if strings.Contains(page, `<option value="UNUSED_NON_R2">`) {
		t.Fatal("R2 proposal card offered non-R2 formatted key UNUSED_NON_R2")
	}

	// 3. Approve with malformed key value: refused with format message, value never echoed, nothing saved.
	beforeAccess, _ := os.ReadFile(e.proxy.Config().AccessFile)
	badVal := "super-secret-malformed-r2-value-999"
	w = e.approve(req, url.Values{
		"key":           {newKeyChoice},
		"new_key":       {"R2_WORKSPACE_API_KEY"},
		"new_key_value": {badVal},
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("malformed key approval: got %d, want 409", w.Code)
	}
	if !strings.Contains(w.Body.String(), "ACCESS_KEY_ID:SECRET_ACCESS_KEY") {
		t.Fatalf("malformed key refusal missing format hint: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), badVal) || strings.Contains(e.audit.String(), badVal) {
		t.Fatal("malformed key value was echoed in response or audit")
	}
	if afterAccess, _ := os.ReadFile(e.proxy.Config().AccessFile); !bytes.Equal(beforeAccess, afterAccess) {
		t.Fatal("refused malformed key changed access file")
	}

	// 4. Approve with shared key (race simulation): refused with clear message, nothing saved.
	w = e.approve(req, url.Values{"key": {"API_KEY"}})
	if w.Code != http.StatusConflict {
		t.Fatalf("shared key approval: got %d, want 409", w.Code)
	}
	if !strings.Contains(w.Body.String(), "cannot be shared") {
		t.Fatalf("shared key refusal unclear: %s", w.Body.String())
	}
	if afterAccess, _ := os.ReadFile(e.proxy.Config().AccessFile); !bytes.Equal(beforeAccess, afterAccess) {
		t.Fatal("refused shared key changed access file")
	}

	// 5. Approve with valid key (with surrounding whitespace trimmed) -> mint works and JWT claims match.
	w = e.approve(req, url.Values{
		"key":           {newKeyChoice},
		"new_key":       {"R2_WORKSPACE_API_KEY"},
		"new_key_value": {"  " + r2TestKeyVal + "\n"},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/access?done=approved" {
		t.Fatalf("approve with key: %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if strings.Contains(e.audit.String(), r2TestSecret) {
		t.Fatal("audit leaked R2 secret on approval")
	}

	// Verify grant is strictly POST /credentials.
	grant := e.proxy.Config().Roles["phobos"].Access["r2-workspace"]
	if !slices.Equal(grant.Methods, []string{"POST"}) || !slices.Equal(grant.Paths, []string{"/credentials"}) {
		t.Fatalf("grant = %+v, want POST [/credentials]", grant)
	}

	// Mint works and JWT claims match the proposal.
	mintResp := e.callR2Mint("r2-workspace", token)
	if mintResp.Code != http.StatusOK {
		t.Fatalf("mint after approval: %d %s", mintResp.Code, mintResp.Body.String())
	}
	var cred r2.Credential
	if err := json.Unmarshal(mintResp.Body.Bytes(), &cred); err != nil {
		t.Fatal(err)
	}
	if cred.Bucket != "my-bucket" || cred.Prefix != "workspace/sub/" || cred.Permission != "object-read-write" ||
		cred.AccessKeyId != r2TestID || cred.Endpoint != "https://"+r2TestAccount+".eu.r2.cloudflarestorage.com" {
		t.Fatalf("unexpected credential: %+v", cred)
	}
	claims := decodeR2JWTClaims(t, cred.SessionToken)
	if claims["sub"] != r2TestAccount || claims["iss"] != r2TestID ||
		claims["aud"] != r2TestAccount+".eu.r2.cloudflarestorage.com" ||
		claims["bucket"] != "my-bucket" || claims["scope"] != "object-read-write" {
		t.Fatalf("unexpected JWT claims: %+v", claims)
	}
	pathsClaim, _ := claims["paths"].(map[string]any)
	prefixes, _ := pathsClaim["prefixPaths"].([]any)
	if len(prefixes) != 1 || prefixes[0] != "workspace/sub/" {
		t.Fatalf("unexpected JWT prefixPaths: %+v", pathsClaim)
	}
	if int64(claims["exp"].(float64))-int64(claims["iat"].(float64)) != 900 {
		t.Fatalf("JWT ttl = %v, want 900", claims["exp"].(float64)-claims["iat"].(float64))
	}
}

func TestR2ProposalWaitingKeyStoreKeyRefusedAndKeyPageValidation(t *testing.T) {
	e := newEnv(t)
	payload := `{"role":"phobos","services":[],"new_service":{"name":"r2-ro","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"ro-bucket","prefix":"logs/","permission":"object-read-only","ttl_seconds":300}}}`
	if w := e.fileRequestHTTP(payload); w.Code != http.StatusAccepted {
		t.Fatalf("file R2 request: %d %s", w.Code, w.Body.String())
	}
	pending, _ := e.backend.Requests.Pending()
	req := pending[0]

	// Read-only wording on card.
	page := e.request("GET", "/access", nil).Body.String()
	for _, want := range []string{
		"Gives out S3 credentials for up to 5 minutes at a time.",
		"Can: read and list only.",
		"Object Read Only",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("read-only R2 card missing %q:\n%s", want, page)
		}
	}

	// Approve leaving key value empty for later.
	w := e.approve(req, url.Values{
		"key":     {newKeyChoice},
		"new_key": {"R2_RO_KEY"},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/access?done=approved&key=waiting-owner" {
		t.Fatalf("approve waiting: %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	noticePage := e.request("GET", "/access?done=approved&key=waiting-owner", nil).Body.String()
	if !strings.Contains(noticePage, "add its key on the Keys page") || strings.Contains(noticePage, "store-key") {
		t.Fatalf("waiting notice wrong: %s", noticePage)
	}

	// Mint before key is stored gives clear 503.
	if mint := e.callR2Mint("r2-ro", token); mint.Code != http.StatusServiceUnavailable {
		t.Fatalf("mint before key stored: got %d, want 503 (%s)", mint.Code, mint.Body.String())
	}

	// store-key stays refused (403) for R2 services.
	skReq := httptest.NewRequest(http.MethodPost, "/_keyring/services/r2-ro/key", strings.NewReader(r2TestKeyVal))
	skReq.RemoteAddr = "127.0.0.1:12345"
	skReq.Header.Set("X-Keyring-Token", token)
	skW := httptest.NewRecorder()
	e.proxy.ServeHTTP(skW, skReq)
	if skW.Code != http.StatusForbidden {
		t.Fatalf("store-key on R2 service: got %d, want 403 (%s)", skW.Code, skW.Body.String())
	}

	// Adding malformed key via POST /keys is refused with format message and never echoed.
	badVal := "bad-add-key-secret-xyz"
	addW := e.request("POST", "/keys", url.Values{
		"name":     {"R2_RO_KEY"},
		"value":    {badVal},
		"password": {password},
	})
	if addW.Code != http.StatusBadRequest || !strings.Contains(addW.Body.String(), "ACCESS_KEY_ID:SECRET_ACCESS_KEY") {
		t.Fatalf("addKey malformed R2 value: %d %s", addW.Code, addW.Body.String())
	}
	if strings.Contains(addW.Body.String(), badVal) {
		t.Fatal("addKey echoed malformed R2 key value")
	}

	// Adding malformed value via POST /keys/{name}/add-value is also refused.
	addValW := e.request("POST", "/keys/R2_RO_KEY/add-value", url.Values{
		"value":    {badVal},
		"password": {password},
	})
	if addValW.Code != http.StatusSeeOther || !strings.Contains(addValW.Header().Get("Location"), "error=r2-format") {
		t.Fatalf("addValue malformed R2 value: %d loc=%q", addValW.Code, addValW.Header().Get("Location"))
	}

	// Owner adds valid key on Keys page -> mint succeeds!
	if okW := e.request("POST", "/keys", url.Values{
		"name":     {"R2_RO_KEY"},
		"value":    {r2TestKeyVal},
		"password": {password},
	}); okW.Code != http.StatusSeeOther {
		t.Fatalf("addKey valid R2 value: %d %s", okW.Code, okW.Body.String())
	}
	if mint := e.callR2Mint("r2-ro", token); mint.Code != http.StatusOK {
		t.Fatalf("mint after adding key: %d %s", mint.Code, mint.Body.String())
	}
}

func TestR2ProposalEscapesHostileValuesAndEnforcesAgentBoundaries(t *testing.T) {
	e := newEnv(t)

	// Agent cannot choose key (unknown JSON field) or overwrite existing service "api".
	for name, body := range map[string]string{
		"agent supplies key": `{"role":"phobos","services":[],"new_service":{"name":"r2-x","key":"API_KEY","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"a/","permission":"object-read-only"}}}`,
		"existing service":   `{"role":"phobos","services":[],"new_service":{"name":"api","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"a/","permission":"object-read-only"}}}`,
		"bad prefix":         `{"role":"phobos","services":[],"new_service":{"name":"r2-x","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"../escape/","permission":"object-read-only"}}}`,
	} {
		if w := e.fileRequestHTTP(body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400 (%s)", name, w.Code, w.Body.String())
		}
	}

	// Hostile note and long prefix are escaped and shown in full.
	longPrefix := "team-alpha/env=prod/sub_dir/" + strings.Repeat("a", 80) + "/"
	hostileNote := `<script>alert("xss")</script> & "quotes"`
	e.backend.Requests = requests.Open(filepath.Join(e.t.TempDir(), "requests.json"))
	// Also test escaping if a tampered request file somehow contained HTML in bucket/prefix.
	rawHostile := `[{"id":"hostile1","role":"phobos","services":[],"new_service":{"name":"r2-xss","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"<b>b</b>","prefix":"<img src=x>/","permission":"object-read-only"}},"note":"` + strings.ReplaceAll(hostileNote, `"`, `\"`) + `","from":"100.64.0.20","filed":"2026-12-22T12:00:00Z"}]`
	rawPath := filepath.Join(e.t.TempDir(), "hostile.json")
	if err := os.WriteFile(rawPath, []byte(rawHostile), 0o600); err != nil {
		t.Fatal(err)
	}
	e.backend.Requests = requests.Open(rawPath)
	page := e.request("GET", "/access", nil).Body.String()
	for _, forbidden := range []string{`<script>alert`, `<b>b</b>`, `<img src=x>`} {
		if strings.Contains(page, forbidden) {
			t.Fatalf("unescaped HTML %q found in card:\n%s", forbidden, page)
		}
	}
	for _, escaped := range []string{`&lt;script&gt;alert`, `&lt;b&gt;b&lt;/b&gt;`, `&lt;img src=x&gt;/`} {
		if !strings.Contains(page, escaped) {
			t.Fatalf("escaped text %q missing from card", escaped)
		}
	}

	// Valid long prefix is shown in full (never truncated).
	e.backend.Requests = requests.Open(filepath.Join(e.t.TempDir(), "requests2.json"))
	e.proxy.SetRequests(e.backend.Requests)
	if _, err := e.backend.Requests.File(requests.Request{
		Role: "phobos",
		Note: hostileNote,
		NewService: &requests.NewService{
			Name: "r2-long",
			Auth: policy.AuthR2TempCredentials,
			R2: &r2.Config{
				AccountID:  r2TestAccount,
				Bucket:     "my-bucket",
				Prefix:     longPrefix,
				Permission: r2.PermissionObjectReadOnly,
			},
		},
	}, e.proxy.Config().AccessList, "100.64.0.20", time.Now()); err != nil {
		t.Fatal(err)
	}
	page = e.request("GET", "/access", nil).Body.String()
	if !strings.Contains(page, longPrefix) {
		t.Fatalf("long prefix was truncated or omitted from card")
	}
	if strings.Contains(page, `<script>alert`) {
		t.Fatal("hostile note was not escaped")
	}

	// Unauthenticated caller (agent) cannot approve the request.
	req := httptest.NewRequest(http.MethodPost, "/requests/anything", strings.NewReader("answer=approve&password="+password))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unauthW := httptest.NewRecorder()
	e.backend.Admin.ServeHTTP(unauthW, req)
	if unauthW.Code == http.StatusSeeOther && strings.Contains(unauthW.Header().Get("Location"), "done=approved") {
		t.Fatal("unauthenticated caller approved request")
	}
}

func TestR2ApproveExistingMalformedKeyRefused(t *testing.T) {
	e := newEnv(t)
	badVal := "malformed-existing-r2-secret-777"
	if err := store.Set(e.backend.StorePath, "MALFORMED_R2", badVal); err != nil {
		t.Fatal(err)
	}
	payload := `{"role":"phobos","services":[],"new_service":{"name":"r2-existing-bad","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"workspace/","permission":"object-read-only"}}}`
	if w := e.fileRequestHTTP(payload); w.Code != http.StatusAccepted {
		t.Fatalf("file R2 request: %d %s", w.Code, w.Body.String())
	}
	pending, err := e.backend.Requests.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %+v, err = %v", pending, err)
	}
	beforeAccess, _ := os.ReadFile(e.proxy.Config().AccessFile)

	w := e.approve(pending[0], url.Values{"key": {"MALFORMED_R2"}})
	if w.Code != http.StatusConflict {
		t.Fatalf("approve with existing malformed key: got %d, want 409 (%s)", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "The value is not ACCESS_KEY_ID:SECRET_ACCESS_KEY") || !strings.Contains(body, "so it was not saved.") {
		t.Fatalf("refusal missing shared R2 format message: %s", body)
	}
	if strings.Contains(body, badVal) || strings.Contains(e.audit.String(), badVal) {
		t.Fatal("malformed existing key value was echoed in response or audit")
	}
	if afterAccess, _ := os.ReadFile(e.proxy.Config().AccessFile); !bytes.Equal(beforeAccess, afterAccess) {
		t.Fatal("refused approval changed access file")
	}
	if _, exists := e.proxy.Config().Services["r2-existing-bad"]; exists {
		t.Fatal("refused approval added service")
	}
}
