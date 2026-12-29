package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"

	"github.com/gitmoot/keyring/internal/store"
)

// noticeTokenKey is the notice token's store key in newEnv's rules.
const noticeTokenKey = "KEYRING_NOTIFY_TOKEN"

// A request containing a skipped seal grant and a new service waiting
// for its key must wake the requesting seat, not tell the owner on Gram
// or report that all requested permissions are ready.
func TestApprovalNotifiesTheSeat(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.newEVM("wallet", "", "")
	const bearer = "approval-token-0123456789abcdef"
	delivered := make(chan map[string]string, 8)
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if r.Method != "POST" || r.URL.Path != "/notify" || r.Header.Get("Authorization") != "Bearer "+bearer ||
			json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid delivery to the notice listener")
		}
		delivered <- body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer listener.Close()
	if err := store.Set(e.backend.StorePath, noticeTokenKey, bearer); err != nil {
		t.Fatal(err)
	}
	cfg := *e.proxy.Config()
	cfg.Notify = &policy.Notify{Channel: policy.NotifyGram, URL: listener.URL + "/notify", TokenKey: noticeTokenKey}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(&cfg, keys)
	e.backend.Requests = requests.Open(filepath.Join(t.TempDir(), "requests.json"))
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", Services: []string{"names", "wallet", "api"}, Note: "private-note",
		NewService: &requests.NewService{Name: "echo", Base: cfg.Services["api"].Base, Auth: policy.AuthBearer}},
		cfg.AccessList, "100.64.0.20", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w := e.approve(req, url.Values{"key": {"not-stored"}}); w.Code != http.StatusConflict {
		t.Fatalf("invalid choice: %d", w.Code)
	}
	if w := e.approve(req, url.Values{"key": {"+new"}, "new_key": {"ECHO_API_KEY"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("approve: %d", w.Code)
	}
	select {
	case body := <-delivered:
		msg := body["approval"]
		if len(body) != 3 || body["seat"] != req.Role || body["request_id"] != req.ID ||
			!strings.Contains(msg, req.ID) || !strings.Contains(msg, "echo") || !strings.Contains(msg, "api") ||
			!strings.Contains(msg, "needs its key") || !strings.Contains(msg, "Seal permissions were not granted") ||
			!strings.Contains(msg, "EVM wallet access was not granted") {
			t.Fatalf("wrong recipient or grant summary: %v", body)
		}
		for _, private := range []string{"private-note", "ECHO_API_KEY", "names", cfg.Services["api"].Base, oldValue, bearer} {
			if strings.Contains(msg, private) {
				t.Errorf("approval disclosed %q", private)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no approval reached the seat listener")
	}
}

// Owner, 2026-11-26: the Bitcoin service page shows the signature notice
// channel (Gram, the only one offered) and sends a test notice after the
// password, audited; the token is named, never shown, not even on request.
func TestSignatureNoticesOnTheServicePage(t *testing.T) {
	e := newEnv(t)
	addMainnet(e)
	const token = "notice-token-0123456789abcdef"
	if err := store.Set(e.backend.StorePath, noticeTokenKey, token); err != nil {
		t.Fatal(err)
	}
	page := e.request("GET", "/services/btc-main", nil).Body.String()
	for _, want := range []string{"<h2>Signature notices</h2>", "<dt>Channel</dt><dd>Gram</dd>", "/notify</dd>", "<dt>Channels offered</dt><dd>Gram</dd>",
		`action="/services/btc-main/test-notice"`, noticeTokenKey + " <span class=\"mute\">never shown</span>"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the service page lacks %q", want)
		}
	}
	if strings.Contains(page, token) {
		t.Fatal("the service page shows the notice token")
	}
	e.seenAuth.Store("")
	if w := e.request("POST", "/services/btc-main/test-notice", url.Values{"password": {"wrong"}}); w.Code != http.StatusForbidden || e.seenAuth.Load() != "" {
		t.Fatalf("without the password: %d, relay saw %q", w.Code, e.seenAuth.Load())
	}
	w := e.request("POST", "/services/btc-main/test-notice", url.Values{"password": {password}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Test notice sent: it should reach you on Gram shortly.") {
		t.Fatalf("test notice: %d %s", w.Code, w.Body.String())
	}
	if e.seenAuth.Load() != "Bearer "+token {
		t.Fatal("the relay did not get the notice token")
	}
	if !strings.Contains(e.audit.String(), `"admin":"signature_notice_test"`) || !strings.Contains(e.audit.String(), `"sent":true`) || strings.Contains(e.audit.String(), token) {
		t.Fatalf("audit: %s", e.audit.String())
	}
	// The relay refusing it shows on the page and in the audit.
	e.status.Store(http.StatusBadGateway)
	w = e.request("POST", "/services/btc-main/test-notice", url.Values{"password": {password}})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "The test notice was not sent: the relay answered HTTP 502") || !strings.Contains(e.audit.String(), `"sent":false`) {
		t.Fatalf("refused test notice: %d", w.Code)
	}
	// Never shown.
	if w := e.request("POST", "/keys/"+noticeTokenKey+"/reveal", url.Values{"password": {password}}); w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "?error=never-shown") {
		t.Fatalf("reveal: %d %s", w.Code, w.Header().Get("Location"))
	}
	// Its name follows the rules file: rename, delete and renaming another
	// key to it are refused (it can only be replaced).
	for path, form := range map[string]url.Values{
		"/keys/" + noticeTokenKey + "/rename": {"new_name": {"OTHER"}},
		"/keys/" + noticeTokenKey + "/delete": {},
		"/keys/API_KEY/rename":                {"new_name": {noticeTokenKey}},
	} {
		form.Set("password", password)
		if w := e.request("POST", path, form); !strings.HasSuffix(w.Header().Get("Location"), "?error=notice-token") {
			t.Fatalf("%s: %d %s", path, w.Code, w.Header().Get("Location"))
		}
	}
	key := e.request("GET", "/keys/"+noticeTokenKey+"?error=never-shown", nil).Body.String()
	if strings.Contains(key, "/reveal") || !strings.Contains(key, "The signature notice token is never shown") || strings.Contains(key, token) {
		t.Fatal("the key page offers to show the notice token")
	}
}
