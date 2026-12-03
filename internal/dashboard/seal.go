package dashboard

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// Seal services (gitmoot/keyring#221): the keyring generates their keys
// here, on the owner's dashboard, and never shows them; a seal key is never
// typed or pasted. Rotate puts a new key first, and the owner reads the
// reveals agents asked for on the service's page, the one place their
// plaintext is shown.

// errSealPasted: a value pasted or typed anywhere starts with the seal key
// prefix.
var errSealPasted = errors.New("a seal key is never typed or pasted; the keyring generates seal keys")

// errSealRename: an edit would rename or move a seal key's value, which
// every ciphertext under it names as its key_id.
var errSealRename = errors.New("seal keys and their values keep their names")

func registerSeal(b *Backend) {
	b.Admin.Handle("POST /new/seal", b.addSeal)
	b.Admin.Handle("POST /services/{name}/seal-rotate", b.rotateSeal)
	b.Admin.Handle("POST /services/{name}/seal-reveals/{id}/done", b.sealRevealDone)
	b.Admin.Handle("POST /seal-reveals/{service}/{id}/done", b.sealOrphanDone)
	// The reveals are shown here, so agents may ask for them now.
	b.Proxy.ServeSealInbox()
}

// sealRevealShown is a reveal as the page shows it: Exact is its plaintext
// in base64, which Copy uses, as on the reveal page.
type sealRevealShown struct {
	server.SealRevealView
	Exact string
}

// sealHeld reports whether a stored value under key name (name or
// name.<part>) is a seal key, or looks like one.
func sealHeld(keys map[string]string, name string) bool {
	for stored, value := range keys {
		if base, _ := store.SplitPart(stored); base == name && seal.HasPrefix(value) {
			return true
		}
	}
	return false
}

// sealKey reports whether key name is a seal key: a stored value under it
// holds a seal key, or a seal service names it. The value content decides
// even when no service names the key (#222), so it cannot be added to,
// replaced or renamed like an ordinary key.
func (b *Backend) sealKey(keys map[string]string, name string) bool {
	return sealHeld(keys, name) || b.Proxy.Config().SealKeyOf(name) != ""
}

// dropSealReveals deletes the pending reveals of removed seal services.
func (b *Backend) dropSealReveals(services []string) error {
	var errs []error
	for _, service := range services {
		errs = append(errs, b.Proxy.DropSealReveals(service))
	}
	return errors.Join(errs...)
}

// sealSettings are the settings an agent may hand the owner to paste.
type sealSettings struct {
	Service string `json:"service"`
	Auth    string `json:"auth"`
	Key     string `json:"key,omitempty"`
	Project string `json:"project,omitempty"`
}

// sealKeyName is the key a seal service gets when none is named:
// openapi-names gets OPENAPI_NAMES.
func sealKeyName(service string) string {
	name := strings.ToUpper(strings.ReplaceAll(service, "-", "_"))
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		name = "SEAL_" + name
	}
	return name
}

// renderNewSeal shows the new key page with msg on the seal form, which
// always comes back empty: whatever was typed or pasted (a seal key, say)
// is never written back into the page.
func (b *Backend) renderNewSeal(w http.ResponseWriter, sid string, status int, msg string) {
	b.render(w, status, "newkey", sid, map[string]any{"MaxParts": maxParts, "SealError": msg})
}

// addSeal creates a seal service with a new key of its own, KEY.<n>.
func (b *Backend) addSeal(w http.ResponseWriter, r *http.Request, sid string) {
	f := sealSettings{Service: strings.TrimSpace(r.PostFormValue("service")), Key: strings.TrimSpace(r.PostFormValue("key")),
		Project: strings.TrimSpace(r.PostFormValue("project"))}
	again := func(status int, msg string) { b.renderNewSeal(w, sid, status, msg) }
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to create the seal service.")
		return
	}
	if pasted := strings.TrimSpace(r.PostFormValue("pasted")); pasted != "" {
		var p sealSettings
		dec := json.NewDecoder(strings.NewReader(pasted))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil || dec.Decode(&struct{}{}) != io.EOF || p.Auth != policy.AuthAESGCMSeal {
			again(http.StatusBadRequest, `Paste one JSON object with "service", "auth": "aes-gcm-seal" and optionally "key" and "project". Nothing was saved.`)
			return
		}
		f = sealSettings{Service: strings.TrimSpace(p.Service), Key: strings.TrimSpace(p.Key), Project: strings.TrimSpace(p.Project)}
	}
	// Refused before any message can quote a field.
	for _, v := range []string{f.Service, f.Key, f.Project, r.PostFormValue("pasted")} {
		if strings.Contains(v, seal.Prefix) {
			again(http.StatusBadRequest, "A seal key is never typed or pasted: the keyring generates the service's seal key. Nothing was saved.")
			return
		}
	}
	if f.Service == "" {
		again(http.StatusBadRequest, "Name the service.")
		return
	}
	if f.Key == "" {
		f.Key = sealKeyName(f.Service)
	}
	if base, part := store.SplitPart(f.Key); part != "" || !store.ValidName(base) {
		again(http.StatusBadRequest, "The key name must be letters, digits and _, not starting with a digit: the service's seal keys are its values.")
		return
	}
	b.Mu.Lock()
	defer b.Mu.Unlock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	if _, taken := next.Services[f.Service]; taken {
		again(http.StatusConflict, "A service named "+f.Service+" exists already. Pick another name.")
		return
	}
	keys, err := store.Load(b.StorePath)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	for stored := range keys {
		if base, _ := store.SplitPart(stored); base == f.Key {
			again(http.StatusConflict, "A key named "+f.Key+" exists already: a seal service gets a new key of its own. Pick another key name.")
			return
		}
	}
	next.Services[f.Service] = policy.Service{Key: f.Key, Auth: policy.AuthAESGCMSeal, Project: f.Project}
	cfg := &policy.Config{Rules: b.ownRules(), AccessList: next}
	if err := cfg.Validate(); err != nil {
		again(http.StatusBadRequest, err.Error())
		return
	}
	before, err := b.loadMeta()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	// The key is new: its first value is .1. A ciphertext of an earlier key
	// of this name never opens under it: its key_id names the key itself
	// (seal.KeyID).
	last := 0
	part := nextNumber(&last, map[string]bool{})
	full := f.Key + "." + part
	value, err := seal.Generate()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	keys[full] = value
	if err := b.Proxy.CheckStoredKeyChange(next, keys); err != nil {
		again(http.StatusBadRequest, err.Error())
		return
	}
	meta := maps.Clone(before)
	if meta == nil {
		meta = map[string]KeyMeta{}
	}
	now := b.Now().UTC()
	meta[f.Key] = KeyMeta{UpdatedAt: &now, CreatedAt: &now, Values: []ValueNote{{Name: part}}, LastNumber: last}
	if err := writeMeta(b.MetaPath, meta); err != nil {
		b.fail(w, sid, err)
		return
	}
	undoMeta := func(err error) error {
		if metaErr := writeMeta(b.MetaPath, before); metaErr != nil {
			err = errors.Join(err, fmt.Errorf("putting the key notes back failed too: %w", metaErr))
		}
		return err
	}
	// Checked again under the store's lock, so a value written under the
	// key since it was loaded is never joined by a seal key. Fenced: the
	// access file and store published can remove or replace another seal
	// service (a hand edit not yet applied).
	err = b.Proxy.SealFence(func() error {
		published, err := store.Update(b.StorePath, sealKeyClaim(f.Key, full, value))
		if err != nil {
			return err
		}
		saved, err := policy.SaveAccess(b.ownRules(), next)
		if err != nil {
			if delErr := store.Delete(b.StorePath, full); delErr != nil {
				err = errors.Join(err, fmt.Errorf("removing the new seal key failed too: %w", delErr))
			}
			return err
		}
		b.Proxy.SwapWithOrder(saved, published, valueOrder(meta))
		return nil
	})
	if errors.Is(err, errSealKeyTaken) {
		if metaErr := writeMeta(b.MetaPath, before); metaErr != nil {
			b.fail(w, sid, metaErr)
			return
		}
		again(http.StatusConflict, "A key named "+f.Key+" exists already: a seal service gets a new key of its own. Pick another key name.")
		return
	}
	if err != nil {
		b.fail(w, sid, undoMeta(err))
		return
	}
	b.Admin.Audit("seal_service_created", sid, map[string]any{"service": f.Service, "key": full})
	http.Redirect(w, r, "/services/"+f.Service+"?done=seal-created", http.StatusSeeOther)
}

// errSealKeyTaken: a value is stored under the key a new seal service
// would generate its keys under.
var errSealKeyTaken = errors.New("the seal key's name is taken")

// sealKeyClaim is the store change that creates a seal service's first key
// full under key: refused with errSealKeyTaken when any value is stored
// under key, bare or under any part.
func sealKeyClaim(key, full, value string) func(map[string]string) error {
	return func(keys map[string]string) error {
		for stored := range keys {
			if base, _ := store.SplitPart(stored); base == key {
				return errSealKeyTaken
			}
		}
		keys[full] = value
		return nil
	}
}

// sealService is the seal service name, or false after a 404.
func (b *Backend) sealService(w http.ResponseWriter, r *http.Request, sid string) (string, policy.Service, bool) {
	name := r.PathValue("name")
	svc, ok := b.Proxy.Config().Services[name]
	if !ok || svc.Auth != policy.AuthAESGCMSeal {
		b.notFound(w, sid)
		return "", svc, false
	}
	return name, svc, true
}

// rotateSeal makes a new seal key and puts it first in its key's list:
// encrypt and rewrap use it from now on, and the older keys still open
// their ciphertexts.
func (b *Backend) rotateSeal(w http.ResponseWriter, r *http.Request, sid string) {
	confirmed := b.Admin.Confirm(sid, r.PostFormValue("password"))
	b.Mu.Lock()
	defer b.Mu.Unlock()
	name, svc, ok := b.sealService(w, r, sid)
	if !ok {
		return
	}
	if !confirmed {
		b.renderService(w, sid, http.StatusForbidden, formOf(name, svc), "", "Enter your dashboard password to rotate the seal key.", "")
		return
	}
	row, _, err := b.row(svc.Key)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	if len(row.Parts) >= maxParts {
		b.renderService(w, sid, http.StatusConflict, formOf(name, svc), "",
			fmt.Sprintf("%s has %d values, the most a key holds: rewrap the ciphertexts under the oldest one, remove it on the key's page, then rotate.", svc.Key, maxParts), "")
		return
	}
	keys, err := store.Load(b.StorePath)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	// A damaged value refuses every call whatever key is first: rotating
	// would only add a key no call can use until it is removed.
	if broken := policy.SealBroken(svc, keys); len(broken) > 0 {
		b.renderService(w, sid, http.StatusConflict, formOf(name, svc), "",
			"Not rotated: "+svc.Key+" has damaged values ("+strings.Join(broken, ", ")+"), not seal keys the keyring generated, so every call is refused. Remove the damaged values on the key's page first, then rotate.", "")
		return
	}
	before, err := b.loadMeta()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	last := before[svc.Key].LastNumber
	taken := map[string]bool{}
	var notes []ValueNote
	for _, p := range row.Parts {
		taken[p.Name] = true
		noteNumber(&last, p.Name)
	}
	if len(row.Parts) > 0 {
		notes = row.notes()
	}
	part := nextNumber(&last, taken)
	full := svc.Key + "." + part
	value, err := seal.Generate()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	keys[full] = value
	cfg := b.Proxy.Config()
	if err := b.Proxy.CheckStoredKeyChange(cfg.AccessList, keys); err != nil {
		b.renderService(w, sid, http.StatusBadRequest, formOf(name, svc), "", err.Error(), "")
		return
	}
	meta := maps.Clone(before)
	if meta == nil {
		meta = map[string]KeyMeta{}
	}
	m := meta[svc.Key]
	m.Values = append([]ValueNote{{Name: part}}, notes...)
	m.LastNumber = max(m.LastNumber, last)
	now := b.Now().UTC()
	m.UpdatedAt = &now
	meta[svc.Key] = m
	// Fenced: once the rotation returns, no encrypt answers with the key
	// it put second.
	if err := b.Proxy.SealFence(func() error {
		if err := writeMeta(b.MetaPath, meta); err != nil {
			return err
		}
		if err := store.Move(b.StorePath, nil, map[string]string{full: value}); err != nil {
			if metaErr := writeMeta(b.MetaPath, before); metaErr != nil {
				err = errors.Join(err, fmt.Errorf("putting the key notes back failed too: %w", metaErr))
			}
			return err
		}
		b.Proxy.SwapWithOrder(cfg, keys, valueOrder(meta))
		return nil
	}); err != nil {
		b.fail(w, sid, err)
		return
	}
	b.Admin.Audit("seal_key_rotated", sid, map[string]any{"service": name, "key": full})
	http.Redirect(w, r, "/services/"+name+"?done=seal-rotated", http.StatusSeeOther)
}

// sealRevealDone removes a reveal the owner dealt with.
func (b *Backend) sealRevealDone(w http.ResponseWriter, r *http.Request, sid string) {
	confirmed := b.Admin.Confirm(sid, r.PostFormValue("password"))
	name, svc, ok := b.sealService(w, r, sid)
	if !ok {
		return
	}
	if !confirmed {
		b.renderService(w, sid, http.StatusForbidden, formOf(name, svc), "", "Enter your dashboard password to mark the reveal done.", "")
		return
	}
	id := r.PathValue("id")
	if err := b.Proxy.SealRevealDone(name, id); errors.Is(err, server.ErrNoSealReveal) {
		b.renderService(w, sid, http.StatusNotFound, formOf(name, svc), "", "That reveal is not waiting any more.", "")
		return
	} else if err != nil {
		b.fail(w, sid, err)
		return
	}
	b.Admin.Audit("seal_reveal_done", sid, map[string]any{"service": name, "reveal": id})
	http.Redirect(w, r, "/services/"+name+"?done=seal-done", http.StatusSeeOther)
}

// sealOrphanDone removes, from the Agents page, a reveal waiting for a seal
// service that no longer exists. Only such a reveal: one of a live service
// is marked done on its page, where its plaintext is shown.
func (b *Backend) sealOrphanDone(w http.ResponseWriter, r *http.Request, sid string) {
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		http.Redirect(w, r, "/access?error=seal-orphan-pass#seal-orphans", http.StatusSeeOther)
		return
	}
	service, id := r.PathValue("service"), r.PathValue("id")
	orphan := func(rv server.SealReveal) bool { return rv.Service == service && rv.ID == id }
	if !slices.ContainsFunc(b.Proxy.SealOrphanReveals(), orphan) {
		http.Redirect(w, r, "/access?error=seal-orphan-gone#seal-orphans", http.StatusSeeOther)
		return
	}
	if err := b.Proxy.SealRevealDone(service, id); errors.Is(err, server.ErrNoSealReveal) {
		http.Redirect(w, r, "/access?error=seal-orphan-gone#seal-orphans", http.StatusSeeOther)
		return
	} else if err != nil {
		http.Redirect(w, r, "/access?error=seal-orphan-saved#seal-orphans", http.StatusSeeOther)
		return
	}
	b.Admin.Audit("seal_reveal_done", sid, map[string]any{"service": service, "reveal": id, "service_removed": true})
	http.Redirect(w, r, "/access?done=seal-orphan-done", http.StatusSeeOther)
}

// sealPage is what the service page shows for a seal service: its keys by
// name (never a value) and the reveals waiting for the owner, with their
// plaintext. Showing them is audited, by reveal id.
func (b *Backend) sealPage(sid, name string, svc policy.Service) map[string]any {
	data := map[string]any{}
	keys, err := store.Load(b.StorePath)
	if err != nil {
		data["SealKeyError"] = "The key store could not be read."
	} else if meta, err := b.loadMeta(); err != nil {
		data["SealKeyError"] = "The key notes could not be read."
	} else {
		broken := policy.SealBroken(svc, keys)
		// A damaged numbered value is listed as damaged, never as a key.
		ids := slices.DeleteFunc(policy.SealValues(svc, keys, valueOrder(meta)[svc.Key]), func(n string) bool { return slices.Contains(broken, n) })
		switch {
		case len(ids) == 0 && len(broken) > 0:
			// Rotating would not help: the damaged values refuse every
			// call until they are removed.
			data["SealKeyError"] = "Every stored value of " + svc.Key + " is damaged, so every call is refused: remove the damaged values (listed below) on the key's page, then rotate to make a seal key."
		case len(ids) == 0:
			data["SealKeyError"] = "No seal key is stored, so every call is refused: rotate to make one."
		default:
			data["SealCurrent"], data["SealOlder"] = ids[0], ids[1:]
		}
		data["SealBroken"] = broken
	}
	views, err := b.Proxy.SealReveals(name)
	if err != nil {
		data["SealInboxError"] = err.Error()
		return data
	}
	reveals := make([]sealRevealShown, 0, len(views))
	var shown []string
	for _, rv := range views {
		reveals = append(reveals, sealRevealShown{SealRevealView: rv, Exact: base64.StdEncoding.EncodeToString([]byte(rv.Plaintext))})
		if rv.Problem == "" {
			shown = append(shown, rv.ID)
		}
	}
	data["SealReveals"] = reveals
	if len(shown) > 0 {
		slices.Sort(shown)
		b.Admin.Audit("seal_reveals_shown", sid, map[string]any{"service": name, "count": len(shown), "reveals": shown})
	}
	return data
}
