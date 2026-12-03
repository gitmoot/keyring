package dashboard

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// A reveal left when its service is removed completely (the reveals file
// could not be saved then) does not stop the deletion; the Agents page
// lists it, never opened, and the owner marks it done there. A live
// service's reveal is never marked done from there.
func TestSealOrphanRevealsOnAgentsPage(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.grantSeal()
	if w := e.sealReveal(e.sealEncrypt("Ada Lovelace")); w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	path := server.SealRevealsPath(e.backend.StorePath)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "busy"), 0o700); err != nil {
		t.Fatal(err)
	}
	w := e.request("POST", "/keys/NAMES/delete", url.Values{"password": {password}, "confirm_in_use": {"yes"}, "remove_services": {"yes"}, "confirm_seal": {"yes"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/access?error=seal-orphans-left#seal-orphans" {
		t.Fatalf("delete with an unsaved purge: %d %s", w.Code, w.Header().Get("Location"))
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["NAMES.1"] != "" {
		t.Fatal("a failed purge stopped the key's deletion")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	orphans := e.proxy.SealOrphanReveals()
	if len(orphans) != 1 {
		t.Fatalf("orphans = %+v", orphans)
	}
	done := "/seal-reveals/names/" + orphans[0].ID + "/done"
	page := e.request("GET", "/access?error=seal-orphans-left", nil).Body.String()
	for _, want := range []string{"Reveals for removed services", "service removed", `action="` + done + `"`, "mark them done below"} {
		if !strings.Contains(page, want) {
			t.Fatalf("Agents page lacks %q", want)
		}
	}
	if strings.Contains(page, "Ada Lovelace") {
		t.Fatal("an orphan reveal was opened")
	}
	if w := e.request("POST", done, url.Values{"password": {"wrong"}}); w.Header().Get("Location") != "/access?error=seal-orphan-pass#seal-orphans" || len(e.proxy.SealOrphanReveals()) != 1 {
		t.Fatalf("done without the password: %s", w.Header().Get("Location"))
	}
	if w := e.request("POST", done, url.Values{"password": {password}}); w.Header().Get("Location") != "/access?done=seal-orphan-done" {
		t.Fatalf("done: %d %s", w.Code, w.Header().Get("Location"))
	}
	if left := e.proxy.SealOrphanReveals(); len(left) != 0 || !strings.Contains(e.audit.String(), `"service_removed":true`) {
		t.Fatalf("after done: %+v", left)
	}

	e.newSeal()
	e.grantSeal()
	if w := e.sealReveal(e.sealEncrypt("Ada")); w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	live := sealReveals(t, e.proxy, "names")
	if w := e.request("POST", "/seal-reveals/names/"+live[0].ID+"/done", url.Values{"password": {password}}); w.Header().Get("Location") != "/access?error=seal-orphan-gone#seal-orphans" {
		t.Fatalf("a live reveal done from the Agents page: %s", w.Header().Get("Location"))
	}
	if len(sealReveals(t, e.proxy, "names")) != 1 {
		t.Fatal("a live reveal was removed from the Agents page")
	}
}

// The seal service page shows the reveals even when the key notes cannot
// be read, and says what it could not read.
func TestSealPageInboxWithoutKeyNotes(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.grantSeal()
	if w := e.sealReveal(e.sealEncrypt("Ada Lovelace")); w.Code != 200 {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	if err := os.WriteFile(e.backend.MetaPath, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := e.request("GET", "/services/names", nil)
	if page := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(page, "The key notes could not be read.") || !strings.Contains(page, "Ada Lovelace") {
		t.Fatalf("seal page with unreadable notes: %d %s", w.Code, page)
	}
}

// A refused seal service form comes back empty: no submitted value, a seal
// key least of all, is written back into it.
func TestSealRejectedSettingsNotEchoed(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	k, _ := seal.Generate()
	for name, form := range map[string]url.Values{
		"service": {"service": {k}},
		"key":     {"service": {"fresh"}, "key": {k}},
		"project": {"service": {"fresh"}, "project": {"x" + k}},
		"pasted":  {"pasted": {`{"service":"fresh","auth":"aes-gcm-seal","project":"` + k + `"}`}},
		"escaped": {"pasted": {`{"service":"fresh","auth":"aes-gcm-seal","project":"keyring\u002dseal-v1:x"}`}},
	} {
		form.Set("password", password)
		w := e.request("POST", "/new/seal", form)
		if body := w.Body.String(); w.Code != http.StatusBadRequest || strings.Contains(body, seal.Prefix) || !strings.Contains(body, "never typed or pasted") {
			t.Fatalf("%s: %d %s", name, w.Code, body)
		}
	}
	// Refused for another reason, the typed fields are not echoed either.
	w := e.request("POST", "/new/seal", url.Values{"service": {"names"}, "project": {"typedproject"}, "password": {password}})
	if body := w.Body.String(); w.Code != http.StatusConflict || strings.Contains(body, "typedproject") {
		t.Fatalf("taken name: %d %s", w.Code, body)
	}
	if _, ok := e.proxy.Config().Services["fresh"]; ok {
		t.Fatal("a refused form created a service")
	}
}

// Upload with Replace never replaces a seal value, even a bare one no
// service names.
func TestUploadNeverReplacesSealValue(t *testing.T) {
	e := newEnv(t)
	k, _ := seal.Generate()
	if err := store.Set(e.backend.StorePath, "DETACHED", k); err != nil {
		t.Fatal(err)
	}
	file, _ := p8(t)
	w := e.upload(map[string]string{"name": "DETACHED", "password": password, "replace": "yes"}, "k.p8", file, e.csrf)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "holds seal keys") {
		t.Fatalf("upload over a seal value: %d %s", w.Code, w.Body)
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["DETACHED"] != k {
		t.Fatal("the seal value was replaced")
	}
}

// When every value of a seal key is damaged the page says to remove them,
// not only to rotate.
func TestSealPageSaysDamagedValuesGo(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	if err := store.Set(e.backend.StorePath, "NAMES.1", "junk"); err != nil {
		t.Fatal(err)
	}
	page := e.request("GET", "/services/names", nil).Body.String()
	if !strings.Contains(page, "is damaged") || !strings.Contains(page, "remove the damaged values") || strings.Contains(page, "No seal key is stored") {
		t.Fatalf("seal page with only damaged values:\n%s", page)
	}
}

// Rotate is refused while any value under the seal key is damaged: the
// owner removes the damaged values first.
func TestSealRotateRefusedWhileDamaged(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	if err := store.Set(e.backend.StorePath, "NAMES.old", "junk"); err != nil {
		t.Fatal(err)
	}
	before, _ := store.Load(e.backend.StorePath)
	w := e.request("POST", "/services/names/seal-rotate", url.Values{"password": {password}})
	if body := w.Body.String(); w.Code != http.StatusConflict || !strings.Contains(body, "NAMES.old") || !strings.Contains(body, "Remove the damaged values on the key&#39;s page first") || strings.Contains(body, "junk") {
		t.Fatalf("rotate with a damaged value: %d %s", w.Code, body)
	}
	if after, _ := store.Load(e.backend.StorePath); len(after) != len(before) {
		t.Fatalf("rotate with a damaged value stored a key: %d values, %d before", len(after), len(before))
	}
}

// Approving a request that skips a seal service and adds a service waiting
// for its key says both.
func TestApprovingMixedRequestSaysBoth(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	e.backend.Requests = requests.Open(filepath.Join(t.TempDir(), "requests.json"))
	cfg := e.proxy.Config()
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", Services: []string{"names"},
		NewService: &requests.NewService{Name: "echo", Base: cfg.Services["api"].Base, Auth: policy.AuthBearer}},
		cfg.AccessList, "100.64.0.20", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := e.approve(req, url.Values{"key": {"+new"}, "new_key": {"ECHO_API_KEY"}}).Result()
	loc := r.Header.Get("Location")
	if loc != "/access?done=approved&key=waiting&seal=skipped" {
		t.Fatalf("approve: %d %s", r.StatusCode, loc)
	}
	// Each flag says its own sentence, once.
	page := e.request("GET", loc, nil).Body.String()
	if strings.Count(page, "a request never gives seal ops") != 1 || strings.Count(page, "works once you add its key") != 1 {
		t.Fatal("the mixed approval does not say both, once each")
	}
}
