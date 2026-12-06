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

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// sealCall makes phobos's seal call op on service names.
func (e *env) sealCall(op string, body map[string]string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/_keyring/seal/names/"+op, bytes.NewReader(raw))
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set(server.TokenHeader, token)
	w := httptest.NewRecorder()
	e.proxy.ServeHTTP(w, r)
	return w
}

// newSeal creates the seal service names and opens the proxy's seal state.
func (e *env) newSeal() {
	e.t.Helper()
	if err := e.proxy.OpenSeal(e.backend.StorePath); err != nil {
		e.t.Fatal(err)
	}
	w := e.request("POST", "/new/seal", url.Values{"service": {"names"}, "password": {password}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/services/names?done=seal-created" {
		e.t.Fatalf("create seal service: %d %s", w.Code, w.Body)
	}
}

func TestSealServiceFromCreateToRevealDone(t *testing.T) {
	e := newEnv(t)
	if w := e.request("POST", "/new/seal", url.Values{"service": {"names"}, "password": {"wrong"}}); w.Code != http.StatusForbidden {
		t.Fatalf("create without the password: %d", w.Code)
	}
	e.newSeal()
	svc := e.proxy.Config().Services["names"]
	keys, _ := store.Load(e.backend.StorePath)
	first := keys["NAMES.1"]
	if svc.Auth != policy.AuthAESGCMSeal || svc.Key != "NAMES" || !seal.IsKey(first) {
		t.Fatalf("service %+v, value is a seal key: %v", svc, seal.IsKey(first))
	}
	if w := e.request("POST", "/new/seal", url.Values{"service": {"names2"}, "key": {"NAMES"}, "password": {password}}); w.Code != http.StatusConflict {
		t.Fatalf("a second seal service on the same key: %d", w.Code)
	}

	// The grant editor: no ops is a message, not a crash.
	w := e.saveCell("phobos", "names", url.Values{"on": {"yes"}, "mode": {"full"}, "paths": {"/"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Tick at least one seal op") {
		t.Fatalf("grant without ops: %d", w.Code)
	}
	w = e.saveCell("phobos", "names", url.Values{"on": {"yes"}, "mode": {"full"}, "paths": {"/"}, "seal_op": {"encrypt", "reveal"}, "max_reveals": {"9"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "from 1 to 5") {
		t.Fatalf("grant with 9 reveals a day: %d", w.Code)
	}
	w = e.saveCell("phobos", "names", url.Values{"on": {"yes"}, "mode": {"full"}, "paths": {"/"}, "seal_op": {"encrypt", "reveal"}, "max_reveals": {"2"}, "max_matches": {"40"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("grant with ops: %d %s", w.Code, w.Body)
	}
	grant := e.proxy.Config().Roles["phobos"].Access["names"]
	if !slices.Equal(grant.SealOps, []string{"encrypt", "reveal"}) || grant.SealMaxRevealsPerDay != 2 || grant.SealMaxMatchesPerDay != 0 {
		t.Fatalf("grant = %+v", grant)
	}
	if page := e.request("GET", "/access/phobos/names", nil).Body.String(); !strings.Contains(page, `name="seal_op" value="reveal" checked`) {
		t.Fatal("the grant editor does not show the ticked ops")
	}

	// A reveal waits on the service page with its plaintext.
	const name = "Ada Lovelace"
	enc := e.sealCall("encrypt", map[string]string{"plaintext": name, "aad": "case-1"})
	var s struct{ CT, Nonce, KeyID string }
	if enc.Code != 200 || json.Unmarshal(enc.Body.Bytes(), &struct {
		CT    *string `json:"ct"`
		Nonce *string `json:"nonce"`
		KeyID *string `json:"key_id"`
	}{&s.CT, &s.Nonce, &s.KeyID}) != nil {
		t.Fatalf("encrypt: %d %s", enc.Code, enc.Body)
	}
	if w := e.sealCall("reveal", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "case-1", "purpose": "rights_request", "ticket": "RR-42"}); w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	if strings.Contains(e.audit.String(), name) {
		t.Fatal("the audit log holds the name")
	}
	page := e.request("GET", "/services/names", nil).Body.String()
	for _, want := range []string{name, "RR-42", "NAMES.1", "Rotate"} {
		if !strings.Contains(page, want) {
			t.Fatalf("service page lacks %q", want)
		}
	}
	if strings.Contains(page, first) || !strings.Contains(e.audit.String(), "seal_reveals_shown") {
		t.Fatal("the page shows the key, or showing the reveal was not audited")
	}

	// Rotate: a new current value; the old one still opens the reveal.
	if w := e.request("POST", "/services/names/seal-rotate", url.Values{"password": {"wrong"}}); w.Code != http.StatusForbidden {
		t.Fatalf("rotate without the password: %d", w.Code)
	}
	if w := e.request("POST", "/services/names/seal-rotate", url.Values{"password": {password}}); w.Header().Get("Location") != "/services/names?done=seal-rotated" {
		t.Fatalf("rotate: %d %s", w.Code, w.Body)
	}
	keys, _ = store.Load(e.backend.StorePath)
	if !seal.IsKey(keys["NAMES.2"]) || keys["NAMES.1"] != first {
		t.Fatal("rotation did not add NAMES.2 beside NAMES.1")
	}
	var again struct {
		KeyID string `json:"key_id"`
	}
	if w := e.sealCall("encrypt", map[string]string{"plaintext": "x", "aad": "a"}); json.Unmarshal(w.Body.Bytes(), &again) != nil || !strings.HasPrefix(again.KeyID, "NAMES.2~") {
		t.Fatalf("encrypt after rotation: %s", w.Body)
	}
	if !strings.Contains(e.request("GET", "/services/names", nil).Body.String(), name) {
		t.Fatal("the reveal no longer opens after rotation")
	}

	// Done removes the reveal.
	reveals := sealReveals(t, e.proxy, "names")
	if len(reveals) != 1 {
		t.Fatalf("reveals = %d", len(reveals))
	}
	done := "/services/names/seal-reveals/" + reveals[0].ID + "/done"
	if w := e.request("POST", done, url.Values{"password": {"wrong"}}); w.Code != http.StatusForbidden || len(sealReveals(t, e.proxy, "names")) != 1 {
		t.Fatalf("done without the password: %d", w.Code)
	}
	if w := e.request("POST", done, url.Values{"password": {password}}); w.Header().Get("Location") != "/services/names?done=seal-done" {
		t.Fatalf("done: %d %s", w.Code, w.Body)
	}
	page = e.request("GET", "/services/names", nil).Body.String()
	if strings.Contains(page, name) || !strings.Contains(page, "No reveals waiting.") {
		t.Fatal("the reveal is still shown")
	}
	if w := e.request("POST", done, url.Values{"password": {password}}); w.Code != http.StatusNotFound {
		t.Fatalf("done twice: %d", w.Code)
	}

	// Seal values keep their names, and removing one needs a confirmation.
	if w := e.request("POST", "/keys/NAMES/rename", url.Values{"new_name": {"PEOPLE"}, "password": {password}}); w.Header().Get("Location") != "/keys/NAMES?error=seal-rename" {
		t.Fatalf("rename: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/NAMES/remove-value", url.Values{"part": {"1"}, "password": {password}}); !strings.Contains(w.Header().Get("Location"), "seal-remove-confirm") {
		t.Fatalf("remove without confirming: %d %s", w.Code, w.Header().Get("Location"))
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["NAMES.1"] != first {
		t.Fatal("NAMES.1 was removed without confirming")
	}
	if w := e.request("POST", "/keys/NAMES/remove-value", url.Values{"part": {"1"}, "confirm_seal": {"yes"}, "password": {password}}); w.Code != http.StatusSeeOther {
		t.Fatalf("remove confirmed: %d", w.Code)
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["NAMES.1"] != "" {
		t.Fatal("NAMES.1 was not removed")
	}
}

func TestSealKeyIsNeverPasted(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	pasted, _ := seal.Generate()
	before, _ := store.Load(e.backend.StorePath)
	w := e.request("POST", "/keys", url.Values{"name": {"STOLEN"}, "value": {pasted}, "password": {password}})
	if strings.Contains(w.Body.String(), pasted) || strings.Contains(w.Header().Get("Location"), pasted) {
		t.Fatal("the pasted key is shown back")
	}
	if !strings.Contains(w.Body.String(), "never typed or pasted") && !strings.Contains(w.Header().Get("Location"), "seal-pasted") {
		t.Fatalf("new key with a seal value: %d %s %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	w = e.request("POST", "/keys/API_KEY/add-value", url.Values{"part": {"9"}, "value": {pasted}, "password": {password}})
	if !strings.Contains(w.Header().Get("Location"), "seal-pasted") {
		t.Fatalf("value with a seal key: %d %s", w.Code, w.Header().Get("Location"))
	}
	if after, _ := store.Load(e.backend.StorePath); len(after) != len(before) {
		t.Fatal("a pasted seal key was stored")
	}
	// Connecting a key as a seal service is refused: the keyring makes the key.
	w = e.request("POST", "/keys/API_KEY/connect", url.Values{"service": {"other"}, "auth": {policy.AuthAESGCMSeal}, "password": {password}})
	if _, ok := e.proxy.Config().Services["other"]; ok || w.Code == http.StatusSeeOther {
		t.Fatalf("connect as a seal service: %d", w.Code)
	}
}

func TestApprovingARequestNeverGrantsSealOps(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.backend.Requests = requests.Open(filepath.Join(t.TempDir(), "requests.json"))
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", Services: []string{"api", "names"}}, e.proxy.Config().AccessList, "x", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.proxy.Config().AccessFile)
	w := e.request("POST", "/requests/"+req.ID, url.Values{"answer": {"approve"}, "password": {password}})
	if w.Header().Get("Location") != "/access?done=approved&seal=skipped" {
		t.Fatalf("approve: %d %s", w.Code, w.Header().Get("Location"))
	}
	if after, _ := os.ReadFile(e.proxy.Config().AccessFile); bytes.Equal(before, after) {
		t.Fatal("the other service was not granted")
	}
	if _, ok := e.proxy.Config().Roles["phobos"].Access["names"]; ok {
		t.Fatal("approving a request granted a seal service")
	}
	if page := e.request("GET", "/access?done=approved&seal=skipped", nil).Body.String(); !strings.Contains(page, "a request never gives seal ops") || strings.Contains(page, "works once you add its key") {
		t.Fatal("the owner is not told to set the seal ops, and only that")
	}
}

func TestSealGrantEditorRequireTicketAndEncryptCap(t *testing.T) {
	e := newEnv(t)
	e.newSeal()

	// Bad encrypt cap and require_ticket with rewrap-only are rejected cleanly.
	w := e.saveCell("phobos", "names", url.Values{"on": {"yes"}, "mode": {"full"}, "paths": {"/"}, "seal_op": {"encrypt"}, "max_encrypts": {"0"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "encrypts per day") {
		t.Fatalf("max_encrypts=0: %d %s", w.Code, w.Body)
	}
	w = e.saveCell("phobos", "names", url.Values{"on": {"yes"}, "mode": {"full"}, "paths": {"/"}, "seal_op": {"rewrap"}, "seal_require_ticket": {"yes"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "single-use ticket") {
		t.Fatalf("require_ticket with rewrap only: %d %s", w.Code, w.Body)
	}

	// Save with encrypt cap + require_ticket and verify round-trip in form and config.
	w = e.saveCell("phobos", "names", url.Values{
		"on": {"yes"}, "mode": {"full"}, "paths": {"/"},
		"seal_op": {"encrypt", "match"}, "max_encrypts": {"15"}, "max_matches": {"50"},
		"seal_require_ticket": {"yes"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("save grant: %d %s", w.Code, w.Body)
	}
	grant := e.proxy.Config().Roles["phobos"].Access["names"]
	if !grant.SealRequireTicket || grant.SealMaxEncryptsPerDay != 15 || grant.SealMaxMatchesPerDay != 50 {
		t.Fatalf("grant = %+v", grant)
	}
	page := e.request("GET", "/access/phobos/names", nil).Body.String()
	for _, want := range []string{
		`name="seal_require_ticket" value="yes" checked`,
		`Require a single-use ticket on encrypt, match and reveal`,
		`name="max_encrypts" inputmode="numeric" value="15"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("grant editor page missing %q", want)
		}
	}

	// Unticking require_ticket and clearing max_encrypts clears both on save.
	w = e.saveCell("phobos", "names", url.Values{
		"on": {"yes"}, "mode": {"full"}, "paths": {"/"},
		"seal_op": {"encrypt", "match"}, "max_encrypts": {""}, "max_matches": {"50"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("clear fields: %d %s", w.Code, w.Body)
	}
	grant = e.proxy.Config().Roles["phobos"].Access["names"]
	if grant.SealRequireTicket || grant.SealMaxEncryptsPerDay != 0 {
		t.Fatalf("grant after clear = %+v", grant)
	}
}
