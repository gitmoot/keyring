package dashboard

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

// A Bitfinex APIKEY:SECRET value is connected from its key page with pasted
// settings, test_method POST or left out; the service page shows the POST
// test, no agent gets access by that, and the value never shows (#234).
func TestConnectBitfinexKey(t *testing.T) {
	e := newEnv(t)
	if err := store.Set(e.backend.StorePath, "BFX_KEY", "bfx-dash-key:bfx-dash-secret"); err != nil {
		t.Fatal(err)
	}
	keys, _ := store.Load(e.backend.StorePath)
	e.proxy.Swap(e.proxy.Config(), keys)
	pasted := `{"service":"bitfinex","base":"https://api.bitfinex.com","auth":"bitfinex-hmac","test_method":"POST","test_path":"/v2/auth/r/info/user"}`

	// Another base, or a GET test, is refused and nothing is written.
	before := e.accessBytes()
	for _, bad := range []string{
		strings.Replace(pasted, "https://api.bitfinex.com", "https://api.bitfinex.com/v2", 1),
		strings.Replace(pasted, "api.bitfinex.com", "bitfinex.example.com", 1),
		strings.Replace(pasted, `"POST"`, `"GET"`, 1),
	} {
		if w := e.request("POST", "/keys/BFX_KEY/connect", url.Values{"pasted": {bad}, "password": {password}}); w.Code != http.StatusBadRequest || !bytesEqual(e.accessBytes(), before) {
			t.Fatalf("%s: %d", bad, w.Code)
		}
	}

	w := e.request("POST", "/keys/BFX_KEY/connect", url.Values{"pasted": {pasted}, "password": {password}})
	if w.Header().Get("Location") != "/keys/BFX_KEY?done=connected" {
		t.Fatalf("connect: %d %s", w.Code, w.Body.String())
	}
	svc := e.proxy.Config().Services["bitfinex"]
	if svc.Auth != policy.AuthBitfinex || svc.Key != "BFX_KEY" || svc.Base != policy.BitfinexBase || svc.TestPath != "/v2/auth/r/info/user" {
		t.Fatalf("service = %+v", svc)
	}
	for role, rl := range e.proxy.Config().Roles {
		if _, ok := rl.Access["bitfinex"]; ok {
			t.Fatalf("connecting gave %s access", role)
		}
	}
	if page := e.request("GET", "/services/bitfinex", nil).Body.String(); !strings.Contains(page, "POST /v2/auth/r/info/user") {
		t.Fatalf("service page does not show the POST test:\n%s", page)
	}
	if strings.Contains(e.everyPage("/keys", "/keys/BFX_KEY", "/services/bitfinex")+e.audit.String(), "bfx-dash-") {
		t.Fatal("key value on a page or in the audit log")
	}
}

// A Bitfinex APIKEY:SECRET stored again for a proxy service is refused:
// the key page says why, nothing is saved and the value never shows (#235).
func TestBitfinexKeyOnlyForBitfinexServices(t *testing.T) {
	e := newEnv(t)
	const value = "bfx-dash-key:bfx-dash-secret"
	if err := store.Set(e.backend.StorePath, "BFX_KEY", value); err != nil {
		t.Fatal(err)
	}
	e.withService("bitfinex", policy.Service{Base: policy.BitfinexBase, Key: "BFX_KEY", Auth: policy.AuthBitfinex})
	e.reload(t)
	before, _ := store.Load(e.backend.StorePath)
	w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {value}, "password": {password}})
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusSeeOther || loc.Query().Get("error") != "bitfinex-key" {
		t.Fatalf("replace: %d %s", w.Code, w.Header().Get("Location"))
	}
	page := e.request("GET", loc.String(), nil).Body.String()
	if !strings.Contains(page, "Service api would use API_KEY, which holds the APIKEY:SECRET of a Bitfinex service") {
		t.Fatalf("the page does not say why:\n%s", page)
	}
	if now, _ := store.Load(e.backend.StorePath); now["API_KEY"] != before["API_KEY"] {
		t.Fatal("saved")
	}
	if strings.Contains(page+e.audit.String(), "bfx-dash-") {
		t.Fatal("key value on the page or in the audit log")
	}
}

// A key test is judged on the store it read, not the one the keyring
// loaded: the Bitfinex key replaced on disk and the new value stored for
// another service before a reload is refused, and nothing is sent (#235).
func TestBitfinexKeyTestJudgedOnTheStoreRead(t *testing.T) {
	e := newEnv(t)
	if err := store.Set(e.backend.StorePath, "BFX_KEY", "bfx-dash-key:bfx-dash-secret"); err != nil {
		t.Fatal(err)
	}
	e.withService("bitfinex", policy.Service{Base: policy.BitfinexBase, Key: "BFX_KEY", Auth: policy.AuthBitfinex})
	e.reload(t)
	for _, name := range []string{"BFX_KEY", "API_KEY"} {
		if err := store.Set(e.backend.StorePath, name, "bfx-dash-new:bfx-dash-rotated"); err != nil {
			t.Fatal(err)
		}
	}
	e.seenAuth.Store("")
	if w := e.request("POST", "/keys/API_KEY/test", url.Values{}); w.Code != http.StatusSeeOther {
		t.Fatalf("test: %d %s", w.Code, w.Body)
	}
	if e.seenAuth.Load() != "" {
		t.Fatal("the rotated Bitfinex value was sent")
	}
	meta, err := e.backend.loadMeta()
	if err != nil {
		t.Fatal(err)
	}
	if m := meta["API_KEY"]; m.Status != "failing" || !strings.Contains(m.Reason, policy.ErrBitfinexKeyRefused.Error()) {
		t.Fatalf("Test recorded %q (%s)", m.Status, m.Reason)
	}
}

// The signature notice token may not hold a Bitfinex APIKEY:SECRET: storing
// it there is refused with a reason, and one stored behind the dashboard's
// back makes the test notice fail before the relay is called (#235).
func TestBitfinexKeyNotNoticeToken(t *testing.T) {
	e := newEnv(t)
	addMainnet(e)
	const value = "bfx-dash-key:bfx-dash-secret"
	for name, v := range map[string]string{"BFX_KEY": value, noticeTokenKey: "notice-token-0123456789abcdef"} {
		if err := store.Set(e.backend.StorePath, name, v); err != nil {
			t.Fatal(err)
		}
	}
	e.withService("bitfinex", policy.Service{Base: policy.BitfinexBase, Key: "BFX_KEY", Auth: policy.AuthBitfinex})
	e.reload(t)
	w := e.request("POST", "/keys/"+noticeTokenKey+"/replace", url.Values{"value": {value}, "password": {password}})
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusSeeOther || loc.Query().Get("error") != "bitfinex-notice" {
		t.Fatalf("replace: %d %s", w.Code, w.Header().Get("Location"))
	}
	page := e.request("GET", loc.String(), nil).Body.String()
	if !strings.Contains(page, "The signature notice token "+noticeTokenKey+" would hold the APIKEY:SECRET of a Bitfinex service") {
		t.Fatalf("the page does not say why:\n%s", page)
	}
	if now, _ := store.Load(e.backend.StorePath); now[noticeTokenKey] == value {
		t.Fatal("saved")
	}
	if err := store.Set(e.backend.StorePath, noticeTokenKey, value); err != nil {
		t.Fatal(err)
	}
	e.seenAuth.Store("")
	w = e.request("POST", "/services/btc-main/test-notice", url.Values{"password": {password}})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "The test notice was not sent: notify: the notice token "+noticeTokenKey+" holds the APIKEY:SECRET") {
		t.Fatalf("test notice: %d %s", w.Code, w.Body)
	}
	if e.seenAuth.Load() != "" {
		t.Fatal("the relay got the Bitfinex value")
	}
	if strings.Contains(page+w.Body.String()+e.audit.String(), "bfx-dash-") {
		t.Fatal("key value on a page or in the audit log")
	}
}
