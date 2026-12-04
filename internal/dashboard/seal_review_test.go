package dashboard

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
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

// sealCT is an encrypt answer.
type sealCT struct {
	CT    string `json:"ct"`
	Nonce string `json:"nonce"`
	KeyID string `json:"key_id"`
}

// sealEncrypt encrypts plaintext under the seal service names.
func (e *env) sealEncrypt(plaintext string) sealCT {
	e.t.Helper()
	var s sealCT
	w := e.sealCall("encrypt", map[string]string{"plaintext": plaintext, "aad": "case-1"})
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil {
		e.t.Fatalf("encrypt: %d %s", w.Code, w.Body)
	}
	return s
}

var sealRevealSeq atomic.Int64

// sealReveal asks for a reveal of s with a fresh single-use ticket.
func (e *env) sealReveal(s sealCT) *httptest.ResponseRecorder {
	ticket := fmt.Sprintf("RR-%d", sealRevealSeq.Add(1))
	return e.sealCall("reveal", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "case-1", "purpose": "rights_request", "ticket": ticket})
}

// Deleting a key that holds seal values needs its own confirmation and
// drops the removed service's pending reveals. A seal key made again under
// the same name, even after an ordinary key used it, gets a new key_id: an
// old ciphertext never names it.
func TestSealKeyDeleteDropsRevealsAndRecreatesNewKeyID(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.grantSeal()
	old := e.sealEncrypt("Ada")
	if w := e.sealReveal(old); w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	for _, form := range []url.Values{
		{"password": {password}, "confirm_in_use": {"yes"}},
		{"password": {password}, "confirm_in_use": {"yes"}, "remove_services": {"yes"}},
	} {
		w := e.request("POST", "/keys/NAMES/delete", form)
		if !strings.Contains(w.Header().Get("Location"), "error=seal-delete-confirm") {
			t.Fatalf("delete without confirm_seal: %d %s", w.Code, w.Header().Get("Location"))
		}
	}
	if keys, _ := store.Load(e.backend.StorePath); !seal.IsKey(keys["NAMES.1"]) {
		t.Fatal("an unconfirmed delete removed the seal key")
	}
	page := e.request("GET", "/keys/NAMES", nil).Body.String()
	if !strings.Contains(page, `name="confirm_seal"`) || !strings.Contains(page, "pending reveals") {
		t.Fatal("the delete form has no seal confirmation, or does not say reveals go")
	}
	w := e.request("POST", "/keys/NAMES/delete", url.Values{"password": {password}, "confirm_in_use": {"yes"}, "remove_services": {"yes"}, "confirm_seal": {"yes"}})
	if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("confirmed delete: %d %s", w.Code, w.Header().Get("Location"))
	}
	if _, ok := e.proxy.Config().Services["names"]; ok {
		t.Fatal("the seal service is still there")
	}
	// An ordinary key takes the name, then goes.
	if w := e.request("POST", "/keys", url.Values{"name": {"NAMES"}, "value": {"ordinary"}, "password": {password}}); w.Code != http.StatusSeeOther {
		t.Fatalf("ordinary key: %d %s", w.Code, w.Body)
	}
	if w := e.request("POST", "/keys/NAMES/delete", url.Values{"password": {password}, "remove_services": {"yes"}}); w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("delete the ordinary key: %d %s", w.Code, w.Header().Get("Location"))
	}
	e.newSeal()
	e.grantSeal()
	if views := sealReveals(t, e.proxy, "names"); len(views) != 0 {
		t.Fatalf("the removed service's reveals came back with the new one: %+v", views)
	}
	fresh := e.sealEncrypt("Ada")
	if fresh.KeyID == old.KeyID || !strings.HasPrefix(fresh.KeyID, "NAMES.1~") {
		t.Fatalf("key_id %s after %s: the recreated key is named like the deleted one", fresh.KeyID, old.KeyID)
	}
	if w := e.sealReveal(old); w.Code == 200 {
		t.Fatal("a ciphertext under the deleted key was accepted")
	}
}

// Move up on the key page changes which seal key encrypt uses.
func TestSealMoveUpChangesCurrent(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.grantSeal()
	if w := e.request("POST", "/services/names/seal-rotate", url.Values{"password": {password}}); w.Code != http.StatusSeeOther {
		t.Fatalf("rotate: %d %s", w.Code, w.Body)
	}
	if s := e.sealEncrypt("x"); !strings.HasPrefix(s.KeyID, "NAMES.2~") {
		t.Fatalf("after rotation encrypt uses %s", s.KeyID)
	}
	if w := e.request("POST", "/keys/NAMES/move-up", url.Values{"part": {"1"}, "password": {password}}); w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("move up: %d %s", w.Code, w.Header().Get("Location"))
	}
	if s := e.sealEncrypt("x"); !strings.HasPrefix(s.KeyID, "NAMES.1~") {
		t.Fatalf("after Move up encrypt uses %s", s.KeyID)
	}
}

// A key holding a seal key is guarded by its values even when no service
// names it: no adding, replacing or renaming, and removal needs the box.
func TestSealGuardsFollowValuesNotServices(t *testing.T) {
	e := newEnv(t)
	k, err := seal.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(e.backend.StorePath, "ORPHAN.1", k); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(e.backend.StorePath, "ORPHAN.2", "plain"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		form url.Values
		want string
	}{
		{"add-value", url.Values{"value": {"x"}}, "error=seal-edit"},
		{"replace", url.Values{"part": {"2"}, "value": {"y"}}, "error=seal-edit"},
		{"rename", url.Values{"new_name": {"ORPHAN_B"}}, "error=seal-rename"},
		{"rename-value", url.Values{"part": {"2"}, "new_part": {"b"}}, "error=seal-rename"},
		{"remove-value", url.Values{"part": {"2"}}, "error=seal-remove-confirm"},
	} {
		c.form.Set("password", password)
		w := e.request("POST", "/keys/ORPHAN/"+c.path, c.form)
		if !strings.Contains(w.Header().Get("Location"), c.want) {
			t.Fatalf("%s: %d %s, want %s", c.path, w.Code, w.Header().Get("Location"), c.want)
		}
	}
	keys, _ := store.Load(e.backend.StorePath)
	if _, renamed := keys["ORPHAN_B.1"]; renamed || keys["ORPHAN.1"] != k || keys["ORPHAN.2"] != "plain" || len(keys) != 2+countOther(keys, "ORPHAN") {
		t.Fatal("a refused change was stored")
	}
}

// countOther counts the stored values not under key name.
func countOther(keys map[string]string, name string) int {
	n := 0
	for stored := range keys {
		if base, _ := store.SplitPart(stored); base != name {
			n++
		}
	}
	return n
}

// A seal key's page hides Add, Replace, Rename and the seed options; its
// removal form picks nothing by itself and offers a stray plain value, so
// a key that fails closed can be repaired.
func TestSealKeyPageRepairsAndHidesEdits(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	if err := store.Set(e.backend.StorePath, "NAMES", "stray"); err != nil {
		t.Fatal(err)
	}
	page := e.request("GET", "/keys/NAMES", nil).Body.String()
	for _, hidden := range []string{`/keys/NAMES/add-value"`, `/keys/NAMES/replace"`, `/keys/NAMES/rename"`, `/keys/NAMES/rename-value"`, "bitcoin_network", "bitcoin_passphrase"} {
		if strings.Contains(page, hidden) {
			t.Fatalf("the seal key's page offers %s", hidden)
		}
	}
	for _, want := range []string{`<select name="part" required><option value="" selected disabled>`, `<option value="-">NAMES (not a seal key)</option>`} {
		if !strings.Contains(page, want) {
			t.Fatalf("the removal form lacks %s", want)
		}
	}
	if w := e.request("POST", "/keys/NAMES/remove-value", url.Values{"part": {"-"}, "password": {password}}); !strings.Contains(w.Header().Get("Location"), "error=seal-remove-confirm") {
		t.Fatalf("remove without the box: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/NAMES/remove-value", url.Values{"part": {"-"}, "confirm_seal": {"yes"}, "password": {password}}); strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("remove the stray value: %d %s", w.Code, w.Header().Get("Location"))
	}
	keys, _ := store.Load(e.backend.StorePath)
	if _, ok := keys["NAMES"]; ok || !seal.IsKey(keys["NAMES.1"]) {
		t.Fatal("the stray value stayed, or the seal key went")
	}
}

// HEAD on a seal service's page neither decrypts nor audits a reveal.
func TestSealServiceHeadShowsNoReveals(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.grantSeal()
	if w := e.sealReveal(e.sealEncrypt("Ada")); w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	w := e.request("HEAD", "/services/names", nil)
	if w.Code != http.StatusOK || w.Body.Len() != 0 || strings.Contains(e.audit.String(), "seal_reveals_shown") {
		t.Fatalf("HEAD: %d, %d bytes, audit %s", w.Code, w.Body.Len(), e.audit.String())
	}
}

// The first seal key is written only when nothing is stored under its key.
func TestSealKeyClaim(t *testing.T) {
	for _, taken := range []string{"NAMES", "NAMES.1", "NAMES.x"} {
		keys := map[string]string{taken: "v"}
		if err := sealKeyClaim("NAMES", "NAMES.1", "k")(keys); !errors.Is(err, errSealKeyTaken) || keys[taken] != "v" || len(keys) != 1 {
			t.Fatalf("%s stored: %v %v", taken, err, keys)
		}
	}
	keys := map[string]string{"NAMESX.1": "v", "OTHER": "w"}
	if err := sealKeyClaim("NAMES", "NAMES.1", "k")(keys); err != nil || keys["NAMES.1"] != "k" || len(keys) != 3 {
		t.Fatalf("free name: %v %v", err, keys)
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
