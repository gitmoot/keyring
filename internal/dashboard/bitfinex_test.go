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
