package dashboard

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

func sealReveals(t *testing.T, h *server.Handler, service string) []server.SealRevealView {
	t.Helper()
	views, err := h.SealReveals(service)
	if err != nil {
		t.Fatal(err)
	}
	return views
}

// grantSeal gives phobos every seal op on names.
func (e *env) grantSeal() {
	e.t.Helper()
	w := e.saveCell("phobos", "names", url.Values{"on": {"yes"}, "mode": {"full"}, "paths": {"/"}, "seal_op": {"encrypt", "match", "reveal", "rewrap"}, "max_reveals": {"5"}, "max_matches": {"40"}})
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("grant seal ops: %d %s", w.Code, w.Body)
	}
}

// Creating a seal service validates and saves a copy of the running rules:
// the consent settings the running config holds keep their parsed forms.
func TestSealCreateLeavesRunningConsent(t *testing.T) {
	e := newEnv(t)
	sum := sha256.Sum256([]byte("api-token"))
	cfg := e.proxy.Config()
	rules := cfg.Rules
	rules.Consent = &policy.Consent{Listen: "127.0.0.1:7710", PublicURL: "https://consent.example", APIListen: "127.0.0.1:7711",
		APIAllowSources: []string{"10.0.0.0/8"}, APITokenSHA256: hex.EncodeToString(sum[:])}
	next := &policy.Config{Rules: rules, AccessList: cfg.AccessList}
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	keys, _ := store.Load(e.backend.StorePath)
	e.proxy.Swap(next, keys)
	running := e.proxy.Config().Rules.Consent
	public := func() uintptr { return reflect.ValueOf(running).Elem().FieldByName("public").Pointer() }
	before := public()
	if before == 0 {
		t.Fatal("the running consent settings were not validated")
	}
	e.newSeal()
	if public() != before {
		t.Fatal("creating a seal service rewrote the running consent settings")
	}
}

// Deleting a key that holds seal values needs its own confirmation, and a
// seal key made again under the same name never reuses a number.
func TestSealKeyDeleteConfirmsAndNumbersStay(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	for _, form := range []url.Values{
		{"password": {password}},
		{"password": {password}, "remove_services": {"yes"}},
	} {
		w := e.request("POST", "/keys/NAMES/delete", form)
		if !strings.Contains(w.Header().Get("Location"), "error=seal-delete-confirm") {
			t.Fatalf("delete without confirm_seal: %d %s", w.Code, w.Header().Get("Location"))
		}
	}
	if keys, _ := store.Load(e.backend.StorePath); !seal.IsKey(keys["NAMES.1"]) {
		t.Fatal("an unconfirmed delete removed the seal key")
	}
	if page := e.request("GET", "/keys/NAMES", nil).Body.String(); !strings.Contains(page, `name="confirm_seal"`) {
		t.Fatal("the delete form has no seal confirmation")
	}
	w := e.request("POST", "/keys/NAMES/delete", url.Values{"password": {password}, "remove_services": {"yes"}, "confirm_seal": {"yes"}})
	if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("confirmed delete: %d %s", w.Code, w.Header().Get("Location"))
	}
	if _, ok := e.proxy.Config().Services["names"]; ok {
		t.Fatal("the seal service is still there")
	}
	e.newSeal()
	keys, _ := store.Load(e.backend.StorePath)
	if _, reused := keys["NAMES.1"]; reused || !seal.IsKey(keys["NAMES.2"]) {
		t.Fatal("the recreated seal key reused NAMES.1")
	}
}

// The page says why the reveals cannot be shown, rather than that none wait.
func TestSealPageSaysInboxUnavailable(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	if err := os.WriteFile(server.SealRevealsPath(e.backend.StorePath), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = e.proxy.OpenSeal(e.backend.StorePath)
	page := e.request("GET", "/services/names", nil).Body.String()
	if !strings.Contains(page, "reveal inbox unavailable: ") || strings.Contains(page, "No reveals waiting") {
		t.Fatal("the page hides that the reveals file was refused")
	}
}

// Only reveals whose plaintext was shown are audited as shown; a shown one
// has an exact Copy.
func TestSealRevealsShownAuditsShownOnly(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.grantSeal()
	const name = "Ada  Lovelace "
	enc := e.sealCall("encrypt", map[string]string{"plaintext": name, "aad": "case-1"})
	var s struct {
		CT    string `json:"ct"`
		Nonce string `json:"nonce"`
		KeyID string `json:"key_id"`
	}
	if enc.Code != 200 || json.Unmarshal(enc.Body.Bytes(), &s) != nil {
		t.Fatalf("encrypt: %d %s", enc.Code, enc.Body)
	}
	if w := e.sealCall("reveal", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "case-1", "purpose": "rights_request", "ticket": "RR-1"}); w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	shown := sealReveals(t, e.proxy, "names")[0].ID
	// A second reveal whose key is gone: it cannot be shown.
	path := server.SealRevealsPath(e.backend.StorePath)
	var file struct {
		Version int                 `json:"version"`
		Reveals []server.SealReveal `json:"reveals"`
	}
	raw, _ := os.ReadFile(path)
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	gone := file.Reveals[0]
	gone.ID, gone.KeyID = "0000feedface0000", "NAMES.9"
	file.Reveals = append(file.Reveals, gone)
	raw, _ = json.Marshal(file)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.proxy.OpenSeal(e.backend.StorePath); err != nil {
		t.Fatal(err)
	}
	e.audit.Reset()
	page := e.request("GET", "/services/names", nil).Body.String()
	if !strings.Contains(page, `data-exact="`+base64.StdEncoding.EncodeToString([]byte(name))+`"`) || !strings.Contains(page, "<textarea id=\"seal-"+shown) {
		t.Fatal("the reveal has no exact copy in a text area")
	}
	var rec struct {
		Count   int      `json:"count"`
		Reveals []string `json:"reveals"`
	}
	for _, line := range strings.Split(e.audit.String(), "\n") {
		if strings.Contains(line, "seal_reveals_shown") {
			_ = json.Unmarshal([]byte(line), &rec)
		}
	}
	if rec.Count != 1 || len(rec.Reveals) != 1 || rec.Reveals[0] != shown {
		t.Fatalf("seal_reveals_shown = %+v", rec)
	}
}

// A seal key anywhere in an uploaded file is refused, in every branch.
func TestUploadRefusesSealKeyAnywhere(t *testing.T) {
	k, _ := seal.Generate()
	for name, c := range map[string]string{
		"notes.txt":  "first line\n" + k + "\n",
		"key.pem":    "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + k,
		"key.p8":     k + "\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"plain.pem":  "comment " + k,
		"middle.txt": "a" + seal.Prefix + "b",
	} {
		if _, msg := inspectKeyFile(name, []byte(c)); msg != errSealPasted.Error() {
			t.Errorf("%s: %q", name, msg)
		}
	}
}
