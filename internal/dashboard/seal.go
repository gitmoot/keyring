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

	"github.com/gitmoot/keyring/internal/evm"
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

// errSealEdit: an edit would add a value to a seal key, whose values only
// the keyring generates.
var errSealEdit = errors.New("seal keys get values only from the keyring")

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

// keyStored reports whether a value of key name is stored in keys, bare or
// under a part. A name a service waits for, with nothing stored, is not.
func keyStored(keys map[string]string, name string) bool {
	for stored := range keys {
		if base, _ := store.SplitPart(stored); base == name {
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

// commitGeneratedKey writes key notes, claims a newly generated key in the
// store and saves next inside one seal fence (rolling back the stored key on a
// SaveAccess failure, and restoring key notes on any failure), then swaps the
// saved config and keys into the proxy. Callers hold b.Mu.
func (b *Backend) commitGeneratedKey(
	next policy.AccessList,
	storeKey string,
	setMeta func(meta map[string]KeyMeta),
	claim func(keys map[string]string) error,
	swap func(saved *policy.Config, keys map[string]string, meta map[string]KeyMeta),
) error {
	before, err := b.loadMeta()
	if err != nil {
		return err
	}
	meta := maps.Clone(before)
	if meta == nil {
		meta = map[string]KeyMeta{}
	}
	setMeta(meta)
	if err := writeMeta(b.MetaPath, meta); err != nil {
		return err
	}
	err = b.Proxy.SealFence(func() error {
		keys, err := store.Update(b.StorePath, claim)
		if err != nil {
			return err
		}
		saved, err := policy.SaveAccess(b.rules(), next)
		if err != nil {
			if delErr := store.Delete(b.StorePath, storeKey); delErr != nil {
				err = errors.Join(err, fmt.Errorf("removing the generated key failed too: %w", delErr))
			}
			return err
		}
		swap(saved, keys, meta)
		return nil
	})
	if err != nil {
		if metaErr := b.metaBack(before); metaErr != nil {
			// Do not wrap err: callers must report the failed restore via
			// b.fail rather than matching errRefused / errSealKeyTaken.
			return fmt.Errorf("%s\n%w", err, metaErr)
		}
		return err
	}
	return nil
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
		if evm.HasPrefix(v) || strings.Contains(v, evm.Prefix) {
			again(http.StatusBadRequest, errEVMPasted.Error())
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
	if keyStored(keys, f.Key) {
		again(http.StatusConflict, "A key named "+f.Key+" exists already: a seal service gets a new key of its own. Pick another key name.")
		return
	}
	next.Services[f.Service] = policy.Service{Key: f.Key, Auth: policy.AuthAESGCMSeal, Project: f.Project}
	cfg := &policy.Config{Rules: b.rules(), AccessList: next}
	if err := cfg.Validate(); err != nil {
		again(http.StatusBadRequest, err.Error())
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
	// Inside one seal fence: the key is claimed and checked on the store
	// read the write makes, so a value written under the key since it was
	// loaded is never joined by a seal key; the access file is saved once
	// the key is stored (and the key removed again if that fails); both are
	// published together.
	var refusal string
	err = b.commitGeneratedKey(
		next,
		full,
		func(meta map[string]KeyMeta) {
			now := b.Now().UTC()
			meta[f.Key] = KeyMeta{UpdatedAt: &now, CreatedAt: &now, Values: []ValueNote{{Name: part}}, LastNumber: last}
		},
		func(keys map[string]string) error {
			if err := sealKeyClaim(keys, f.Key, full, value); err != nil {
				return err
			}
			if err := b.Proxy.CheckStoredKeyChange(next, keys); err != nil {
				refusal = err.Error()
				return errRefused
			}
			return nil
		},
		func(saved *policy.Config, keys map[string]string, meta map[string]KeyMeta) {
			b.Proxy.SwapWithOrder(saved, keys, valueOrder(meta))
		},
	)
	if err != nil {
		switch {
		case errors.Is(err, errSealKeyTaken):
			again(http.StatusConflict, "A key named "+f.Key+" exists already: a seal service gets a new key of its own. Pick another key name.")
		case errors.Is(err, errRefused):
			again(http.StatusBadRequest, refusal)
		default:
			b.fail(w, sid, err)
		}
		return
	}
	b.Admin.Audit("seal_service_created", sid, map[string]any{"service": f.Service, "key": full})
	http.Redirect(w, r, "/services/"+f.Service+"?done=seal-created", http.StatusSeeOther)
}

// errSealKeyTaken: a value is stored under the key a new seal service
// would generate its keys under.
var errSealKeyTaken = errors.New("the seal key's name is taken")

// sealKeyClaim creates a seal service's first key full under key in keys:
// refused with errSealKeyTaken when any value is stored under key, bare or
// under any part.
func sealKeyClaim(keys map[string]string, key, full, value string) error {
	if keyStored(keys, key) {
		return errSealKeyTaken
	}
	keys[full] = value
	return nil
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
	// The new key's number and the list it heads come from the key's row;
	// the checks are made again on the store read the write makes.
	row, _, err := b.row(svc.Key)
	if err != nil {
		b.fail(w, sid, err)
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
	if err := writeMeta(b.MetaPath, meta); err != nil {
		b.fail(w, sid, err)
		return
	}
	// Once the rotation returns, no encrypt answers with the key it put
	// second.
	var status int
	var refusal string
	err = CommitStore(b.Proxy, b.StorePath, StoreChange{
		Order: valueOrder(meta),
		Edit: func(cfg *policy.Config, keys map[string]string) error {
			if in := cfg.Services[name]; in.Auth != policy.AuthAESGCMSeal || in.Key != svc.Key {
				status, refusal = http.StatusConflict, "Not rotated: the service changed meanwhile. Open it again."
				return errRefused
			}
			if parts, _ := keyParts(cfg, keys, svc.Key, before[svc.Key]); len(parts) >= maxParts {
				status, refusal = http.StatusConflict, fmt.Sprintf("%s has %d values, the most a key holds: rewrap the ciphertexts under the oldest one, remove it on the key's page, then rotate.", svc.Key, maxParts)
				return errRefused
			}
			// A damaged value refuses every call whatever key is first:
			// rotating would only add a key no call can use until it is
			// removed.
			if broken := policy.SealBroken(svc, keys); len(broken) > 0 {
				status, refusal = http.StatusConflict, "Not rotated: "+svc.Key+" has damaged values ("+strings.Join(broken, ", ")+"), not seal keys the keyring generated, so every call is refused. Remove the damaged values on the key's page first, then rotate."
				return errRefused
			}
			if err := store.MoveIn(keys, nil, map[string]string{full: value}); err != nil {
				return err
			}
			if err := b.Proxy.CheckStoredKeyChange(cfg.AccessList, keys); err != nil {
				status, refusal = http.StatusBadRequest, err.Error()
				return errRefused
			}
			return nil
		},
	})
	if err != nil {
		if metaErr := b.metaBack(before); metaErr != nil {
			b.fail(w, sid, errors.Join(err, metaErr))
			return
		}
		if errors.Is(err, errRefused) {
			b.renderService(w, sid, status, formOf(name, svc), "", refusal, "")
			return
		}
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
