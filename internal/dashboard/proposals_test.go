package dashboard

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
)

// propose files phobos's proposal of service "echo" at the test API.
func (e *env) propose() requests.Request {
	e.t.Helper()
	e.backend.Requests = requests.Open(filepath.Join(e.t.TempDir(), "requests.json"))
	cfg := e.proxy.Config()
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", Note: "transcripts",
		NewService: &requests.NewService{Name: "echo", Base: cfg.Services["api"].Base, Auth: policy.AuthBearer, TestPath: "/v1/check"}},
		cfg.AccessList, "100.64.0.20", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return req
}

func TestApprovingAProposedServiceWithAnExistingKey(t *testing.T) {
	e := newEnv(t)
	req := e.propose()
	page := e.request("GET", "/access", nil).Body.String()
	for _, want := range []string{"A new service <b>echo</b>", e.proxy.Config().Services["api"].Base, "Authorization: Bearer",
		"not HTTPS", `<option>API_KEY</option>`, `name="new_key" value="ECHO_API_KEY"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("request card lacks %q:\n%s", want, page)
		}
	}
	before, _ := os.ReadFile(e.proxy.Config().AccessFile)
	// No key picked, or a key not in the list: refused, nothing changes.
	for _, key := range []string{"", "OTHER_KEY"} {
		w := e.request("POST", "/requests/"+req.ID, url.Values{"answer": {"approve"}, "password": {password}, "key": {key}})
		if w.Code != http.StatusConflict {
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
	w := e.request("POST", "/requests/"+req.ID, url.Values{"answer": {"approve"}, "password": {password}, "key": {"API_KEY"}})
	if w.Header().Get("Location") != "/access?done=approved" {
		t.Fatalf("approve: %d %s", w.Code, w.Header().Get("Location"))
	}
	// Full access to the new service, which sends the picked key.
	e.seenAuth.Store("")
	if code := e.call("DELETE", "/echo/any/path", token); code != 200 || e.seenAuth.Load() != "Bearer "+oldValue {
		t.Fatalf("after approval: %d, upstream saw %q", code, e.seenAuth.Load())
	}
	svc := e.proxy.Config().Services["echo"]
	if svc.Key != "API_KEY" || svc.TestPath != "/v1/check" {
		t.Fatalf("service saved as %+v", svc)
	}
	if a := e.audit.String(); !strings.Contains(a, `"new_service":"echo"`) || !strings.Contains(a, `"new_service_key":"API_KEY"`) {
		t.Fatalf("approval audit lacks the service or key: %s", a)
	}
}

func TestApprovingAProposedServiceThatWaitsForItsKey(t *testing.T) {
	e := newEnv(t)
	req := e.propose()
	approve := func(newKey string) *http.Response {
		return e.request("POST", "/requests/"+req.ID, url.Values{"answer": {"approve"}, "password": {password}, "key": {"new"}, "new_key": {newKey}}).Result()
	}
	// A name that is a stored key would send that key: it must be picked
	// from the list, knowingly.
	for _, name := range []string{"API_KEY", "bad name", "ECHO.part"} {
		if r := approve(name); r.StatusCode != http.StatusConflict {
			t.Fatalf("new key %q: %d %s", name, r.StatusCode, r.Header.Get("Location"))
		}
	}
	if r := approve("ECHO_API_KEY"); r.Header.Get("Location") != "/access?done=approved-waiting" {
		t.Fatalf("approve: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if page := e.request("GET", "/access?done=approved-waiting", nil).Body.String(); !strings.Contains(page, "works once you add its key") {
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
	w := e.request("POST", "/requests/"+req.ID, url.Values{"answer": {"approve"}, "password": {password}, "key": {"API_KEY"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "exists already") {
		t.Fatalf("approve over a taken name: %d %s", w.Code, w.Body.String())
	}
	if got := e.proxy.Config().Services["echo"].Base; got != "https://other.example.com" {
		t.Fatalf("the existing service was replaced: base %s", got)
	}
}
