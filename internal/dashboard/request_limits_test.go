package dashboard

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/store"
)

func (e *env) proposeService(n requests.NewService) requests.Request {
	e.t.Helper()
	if e.backend.Requests == nil {
		e.backend.Requests = requests.Open(filepath.Join(e.t.TempDir(), "requests.json"))
	}
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", NewService: &n}, e.proxy.Config().AccessList, "100.64.0.20", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return req
}

// TestApprovingGrantsOnlyTheLimitsAskedFor: the card shows the limits and
// approving grants them, not full access (#308).
func TestApprovingGrantsOnlyTheLimitsAskedFor(t *testing.T) {
	e := newEnv(t)
	req := e.proposeService(requests.NewService{Name: "echo", Base: e.proxy.Config().Services["api"].Base, Auth: policy.AuthBearer,
		Limits: &requests.Limits{Methods: []string{"GET"}, Paths: []string{"/v1/a", "/v1/b"}, DailyRequests: 2}})
	page := e.request("GET", "/access", nil).Body.String()
	want := `A new service <b>echo</b>, limited to <b>GET</b> on <code>/v1/a</code>, <code>/v1/b</code> and below, at most 2 calls a day (UTC)</p>`
	if !strings.Contains(page, want) || strings.Contains(page, "with full access to it") {
		t.Fatalf("the card does not show the limits:\n%s", page)
	}
	if w := e.approve(req, url.Values{"key": {"API_KEY"}}); w.Header().Get("Location") != "/access?done=approved" {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/echo/v1/a", http.StatusForbidden},
		{"GET", "/echo/v1/c", http.StatusForbidden},
		{"GET", "/echo/v1/ab", http.StatusForbidden},
		{"GET", "/echo/v1/a", http.StatusOK},
		{"GET", "/echo/v1/b/x", http.StatusOK},
		{"GET", "/echo/v1/a", http.StatusTooManyRequests},
	} {
		if code := e.call(c.method, c.path, token); code != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, code, c.want)
		}
	}
}

// TestApprovingTakesClientIDAndSecretTogether: a proposal without a client
// ID gets both values from the owner in one save, or nothing is saved (#308).
func TestApprovingTakesClientIDAndSecretTogether(t *testing.T) {
	e := newEnv(t)
	const id, secret = "client-from-provider", "one-time-secret-0123456789"
	n := requests.NewService{Name: "cloud", Base: "https://api.example.com", Auth: policy.AuthOAuth2ClientCredentials,
		ClientCredentials: &policy.ClientCredentials{TokenURL: "https://api.example.com/token", Scope: "read"},
		Limits:            &requests.Limits{Methods: []string{"GET"}, Paths: []string{"/v1/locations"}}}
	req := e.proposeService(n)
	page := e.request("GET", "/access", nil).Body.String()
	for _, want := range []string{`name="client_id"`, "the client you enter below", "limited to <b>GET</b> on <code>/v1/locations</code> and below"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the card lacks %q:\n%s", want, page)
		}
	}
	accessFile := e.proxy.Config().AccessFile
	before, _ := os.ReadFile(accessFile)
	keysBefore, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	const stored = "already-stored-secret-012345"
	if err := store.Set(e.backend.StorePath, "UNUSED_SECRET", stored); err != nil {
		t.Fatal(err)
	}
	e.reload(t)
	keysBefore["UNUSED_SECRET"] = stored
	form := func(clientID, value string) url.Values {
		return url.Values{"key": {newKeyChoice}, "new_key": {"CLOUD_SECRET"}, "client_id": {clientID}, "new_key_value": {value}}
	}
	for name, f := range map[string]url.Values{
		"no client ID":         form(" ", secret),
		"spaces in the ID":     form("two words", secret),
		"line break in the ID": form("a\nb", secret),
		"too long an ID":       form(strings.Repeat("a", 513), secret),
		"the secret twice":     form(secret, " "+secret+"\n"),
		"a stored key as ID":   form(stored, secret),
		"the picked key as ID": {"key": {"UNUSED_SECRET"}, "client_id": {stored}},
	} {
		w := e.approve(req, f)
		if w.Code != http.StatusConflict {
			t.Fatalf("%s: %d, want 409", name, w.Code)
		}
		if strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String()+e.audit.String(), stored) {
			t.Fatalf("%s: the answer shows the secret", name)
		}
	}
	after, _ := os.ReadFile(accessFile)
	keysAfter, _ := store.Load(e.backend.StorePath)
	if !bytes.Equal(before, after) || len(keysAfter) != len(keysBefore) {
		t.Fatal("a refused approval saved something")
	}
	if list, _ := e.backend.Requests.Pending(); len(list) != 1 || !list[0].NewService.NeedsClientID() {
		t.Fatalf("a refused approval changed the pending request: %+v", list)
	}

	if w := e.approve(req, form(" "+id+" ", secret)); w.Header().Get("Location") != "/access?done=approved" {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	cfg := e.proxy.Config()
	svc, acc := cfg.Services["cloud"], cfg.Roles["phobos"].Access["cloud"]
	if svc.ClientCredentials == nil || svc.ClientCredentials.ClientID != id || svc.ClientCredentials.Scope != "read" || svc.Key != "CLOUD_SECRET" {
		t.Fatalf("saved service: %+v %+v", svc, svc.ClientCredentials)
	}
	if !slices.Equal(acc.Methods, []string{"GET"}) || !slices.Equal(acc.Paths, []string{"/v1/locations"}) {
		t.Fatalf("grant: %+v", acc)
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["CLOUD_SECRET"] != secret {
		t.Fatal("the secret was not stored")
	}
	if strings.Contains(e.audit.String()+e.everyPage("/access", "/services/cloud", "/keys/CLOUD_SECRET"), secret) {
		t.Fatal("the secret shows in the audit log or on a page")
	}
}

// TestFiledClientIDIsNotReplacedOnApproval: the card showed the agent's
// client ID, so a posted one changes nothing.
func TestFiledClientIDIsNotReplacedOnApproval(t *testing.T) {
	e := newEnv(t)
	req := e.proposeService(requests.NewService{Name: "cloud", Base: "https://api.example.com", Auth: policy.AuthOAuth2ClientCredentials,
		ClientCredentials: &policy.ClientCredentials{TokenURL: "https://api.example.com/token", ClientID: "shown"}})
	if w := e.approve(req, url.Values{"key": {newKeyChoice}, "new_key": {"CLOUD_SECRET"}, "client_id": {"other"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	if got := e.proxy.Config().Services["cloud"].ClientCredentials.ClientID; got != "shown" {
		t.Fatalf("client ID %q, want the one on the card", got)
	}
}
