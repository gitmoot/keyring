package dashboard

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// Access requests: agents file them at the keyring (server.RequestsPath);
// the owner approves or declines each here. Approving gives the agent full
// access to the services it named, creating it (with its own token's
// fingerprint) when it is new. A request may propose a new service (#216):
// approving adds it with the key the owner picks here, never one the agent
// named, since the key goes wherever the service's base points.

// fullAccess is what "give this agent this API" means: every method, every
// path, no daily limit.
func fullAccess() policy.Access {
	return policy.Access{Methods: slices.Clone(fullMethods), Paths: []string{"/"}}
}

// pendingRequests is shown on the Agents page; nil when requests are off. A
// requests file that cannot be read is reported, not shown as empty.
func (b *Backend) pendingRequests() ([]requests.Request, error) {
	if b.Requests == nil {
		return nil, nil
	}
	return b.Requests.Pending()
}

var requestNotices = map[string]string{
	"approved": "Approved. The agent can call those APIs now.",
	"declined": "Request declined.",
}

// requestNotice is the notice after a request was answered (done), with
// what an approval left to the owner, each flag on its own: seal=skipped,
// seal services the request named (a request never gives seal ops), and
// key=waiting, a new service without its key yet.
func requestNotice(q url.Values) string {
	if q.Get("done") != "approved" {
		return requestNotices[q.Get("done")]
	}
	var left []string
	if q.Get("seal") == "skipped" {
		left = append(left, "Seal services were not granted: a request never gives seal ops. Open the agent's grant for each seal service on this page and tick the ops it needs.")
	}
	if q.Get("key") == "waiting" {
		left = append(left, "The new service works once you add its key on the Keys page or the agent stores it once with keyring store-key.")
	}
	if len(left) == 0 {
		return requestNotices["approved"]
	}
	return "Approved. " + strings.Join(left, " ")
}

// newKeyChoice is the key chooser's "a new key, added later": not a valid
// key name, so no stored key can submit the same value.
const newKeyChoice = "+new"

// keyFits reports whether the stored key name may be picked for the
// proposed service svc, given the access list in force and the notice
// token key: a non-empty value that, sent in a header, is free of line
// breaks and control characters (server.HeaderSafe), that is not a Bitcoin
// private key, and that policy lets one more service share
// (AccessList.CheckKeySharing: no OAuth refresh token or client secret, no
// pooled or signing key, no notice token). These are the checks approval's
// Validate and CheckStoredKeyChange run for a plain bearer, header or query
// service, so the chooser never offers what approval refuses, and approving
// never yields a service whose every call fails before it is sent. All of
// them only read. A name a service only waits for, or the bare name of a key
// with several values, is not in the store and never offered.
func keyFits(access policy.AccessList, notifyToken string, keys map[string]string, svc *requests.NewService, name string) bool {
	value, stored := keys[name]
	if !stored || value == "" || svc.Auth != policy.AuthQuery && !server.HeaderSafe(value) || bitcoin.IsKey(value) || seal.IsKey(value) {
		return false
	}
	return access.CheckKeySharing(svc.Name, svc.Service(name), notifyToken) == nil
}

// proposedKeyChoices is the chooser of the proposed service svc; taken is
// true (and choices empty) when a service of that name exists by now
// (approval would refuse any key).
func proposedKeyChoices(access policy.AccessList, notifyToken string, keys map[string]string, svc *requests.NewService) (choices []string, taken bool) {
	if _, taken := access.Services[svc.Name]; taken {
		return nil, true
	}
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		if keyFits(access, notifyToken, keys, svc, name) {
			choices = append(choices, name)
		}
	}
	return choices, false
}

// proposedKey is the key the owner picked for the proposed service svc: a
// stored key that fits it, or the name of a new key to add later that no
// stored key or other service uses.
func (b *Backend) proposedKey(r *http.Request, svc *requests.NewService, keys map[string]string, access policy.AccessList) (name string, waiting bool, msg string) {
	notifyToken := b.Proxy.Config().NotifyTokenKey()
	choice := r.PostFormValue("key")
	if choice != newKeyChoice {
		if !keyFits(access, notifyToken, keys, svc, choice) {
			return "", false, "pick the key the new service sends, or a name for a key you add later."
		}
		return choice, false, ""
	}
	name = strings.TrimSpace(r.PostFormValue("new_key"))
	if !store.ValidName(name) || strings.Contains(name, ".") {
		return "", false, "name the key to add later with letters, digits and _, starting with a letter or _, like EXAMPLE_API_KEY."
	}
	// A key with several values may have one that fits and one that does
	// not: the list is the guide whenever any value is in it.
	exists, fits := false, false
	for stored := range keys {
		if base, _ := store.SplitPart(stored); base == name {
			exists = true
			fits = fits || keyFits(access, notifyToken, keys, svc, stored)
		}
	}
	switch {
	case exists && fits:
		return "", false, "a key named " + name + " exists: pick it (or one of its values) from the list instead."
	case exists:
		return "", false, "a key named " + name + " exists but this service cannot send it: give the new key another name."
	}
	for svcName, other := range access.Services {
		for _, k := range other.KeyNames() {
			if base, _ := store.SplitPart(k); base == name {
				return "", false, "service " + svcName + " already uses a key named " + name + ": give the new key another name."
			}
		}
	}
	return name, true, ""
}

// suggestedKey is the name offered for a proposed service's key; a key name
// starts with a letter, so 1password gives KEY_1PASSWORD_API_KEY.
func suggestedKey(service string) string {
	name := strings.ToUpper(strings.ReplaceAll(service, "-", "_")) + "_API_KEY"
	if name[0] >= '0' && name[0] <= '9' {
		name = "KEY_" + name
	}
	return name
}

// suggestedBitcoinKey is the key name generated for a proposed test-network
// Bitcoin signing service: uppercase with dashes as underscores (btc-signet
// -> BTC_SIGNET), prefixed with KEY_ when the service name starts with a digit.
func suggestedBitcoinKey(service string) string {
	name := strings.ToUpper(strings.ReplaceAll(service, "-", "_"))
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		name = "KEY_" + name
	}
	return name
}

func (b *Backend) answerRequest(w http.ResponseWriter, r *http.Request, sid string) {
	id := r.PathValue("id")
	if b.Requests == nil {
		http.NotFound(w, r)
		return
	}
	approve := r.PostFormValue("answer") == "approve"
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		http.Redirect(w, r, "/access?error=password", http.StatusSeeOther)
		return
	}
	b.Mu.Lock()
	defer b.Mu.Unlock()
	// The request stays pending until it is answered: a refused approval
	// (a mistyped mainnet confirmation, a changed access list) leaves it
	// where it was, and only a decline or a saved approval takes it.
	pending, err := b.Requests.Pending()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	i := slices.IndexFunc(pending, func(p requests.Request) bool { return p.ID == id })
	if i < 0 {
		http.Redirect(w, r, "/access?error=gone", http.StatusSeeOther)
		return
	}
	req := pending[i]
	take := func() bool {
		_, ok, err := b.Requests.Take(id)
		if err != nil {
			b.fail(w, sid, err)
			return false
		}
		if !ok {
			http.Redirect(w, r, "/access?error=gone", http.StatusSeeOther)
		}
		return ok
	}
	fields := map[string]any{"request": req.ID, "role": req.Role, "from": req.From}
	if len(req.Services) > 0 {
		fields["services"] = req.Services
	}
	if len(req.Projects) > 0 {
		fields["projects"] = req.Projects
	}
	if s := req.NewService; s != nil {
		fields["new_service"] = s.Name
		if s.IsBitcoin() {
			fields["new_service_network"] = s.Network
		} else {
			fields["new_service_base"] = s.Base
		}
	}
	if !approve {
		if !take() {
			return
		}
		b.Admin.Audit("request_declined", sid, fields)
		http.Redirect(w, r, "/access?done=declined", http.StatusSeeOther)
		return
	}
	refuse := func(msg string) {
		b.render(w, http.StatusConflict, "error", sid, map[string]any{"Error": "Cannot approve: " + msg})
	}
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err == nil {
		// The access list may have changed since it was filed.
		err = requests.Check(req, next)
	}
	if err != nil {
		refuse(err.Error())
		return
	}
	role, exists := next.Roles[req.Role]
	if !exists {
		role = policy.Role{TokenSHA256: req.Fingerprint, Access: map[string]policy.Access{}}
	}
	if role.Access == nil {
		role.Access = map[string]policy.Access{}
	}
	// A mainnet Bitcoin service gets the sats limits posted for it, which
	// its typed name and daily limit confirm (owner, 2026-11-26).
	limits := map[string][2]int64{}
	// A seal service is never granted by a request: its grant lists seal
	// ops and caps only the owner picks, in the grant editor (#221).
	var sealSkipped []string
	for _, svc := range req.Services {
		if next.Services[svc].Auth == policy.AuthAESGCMSeal {
			sealSkipped = append(sealSkipped, svc)
			continue
		}
		acc := fullAccess()
		if next.Services[svc].BitcoinMainnet() {
			var msg string
			if acc, msg = mainnetGrantFromForm(r, svc); msg != "" {
				refuse(msg)
				return
			}
			limits[svc] = [2]int64{acc.BitcoinMaxSatsPerTx, acc.BitcoinMaxSatsPerDay}
		}
		role.Access[svc] = acc
	}
	for _, p := range req.Projects {
		if role.Projects == nil {
			role.Projects = map[string]policy.Access{}
		}
		role.Projects[p] = fullAccess()
	}
	waiting := false
	if s := req.NewService; s != nil {
		role.Access[s.Name] = fullAccess()
	}
	next.Roles[req.Role] = role
	if s := req.NewService; s != nil && s.IsBitcoin() {
		if !bitcoin.IsTestNetwork(s.Network) {
			refuse("mainnet Bitcoin signing services cannot be proposed; mainnet keys must be imported by the owner.")
			return
		}
		keyName := suggestedBitcoinKey(s.Name)
		if !store.ValidName(keyName) {
			refuse("generated key name " + keyName + " is not valid.")
			return
		}
		for svcName, other := range next.Services {
			for _, k := range other.KeyNames() {
				if base, _ := store.SplitPart(k); base == keyName {
					refuse("service " + svcName + " already uses a key named " + keyName + ".")
					return
				}
			}
		}
		if next.Services == nil {
			next.Services = map[string]policy.Service{}
		}
		next.Services[s.Name] = s.Service(keyName)
		if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
			refuse(err.Error())
			return
		}
		generatedKey, fingerprint, err := bitcoin.GenerateTestMasterKey(s.Network)
		if err != nil {
			b.fail(w, sid, err)
			return
		}
		before, err := b.loadMeta()
		if err != nil {
			b.fail(w, sid, err)
			return
		}
		meta := maps.Clone(before)
		if meta == nil {
			meta = map[string]KeyMeta{}
		}
		now := b.Now().UTC()
		meta[keyName] = KeyMeta{UpdatedAt: &now, CreatedAt: &now}
		if err := writeMeta(b.MetaPath, meta); err != nil {
			b.fail(w, sid, err)
			return
		}
		var msg string
		err = b.Proxy.SealFence(func() error {
			keys, err := store.Update(b.StorePath, func(keys map[string]string) error {
				if keyStored(keys, keyName) {
					msg = "a key named " + keyName + " already exists."
					return errRefused
				}
				if err := store.MoveIn(keys, nil, map[string]string{keyName: generatedKey}); err != nil {
					return err
				}
				if err := b.Proxy.CheckStoredKeyChange(next, keys); err != nil {
					return err
				}
				if problem := bitcoinKeyProblem(next, s.Name, keys); problem != "" {
					msg = problem
					return errRefused
				}
				return nil
			})
			if err != nil {
				return err
			}
			saved, err := policy.SaveAccess(b.rules(), next)
			if err != nil {
				if delErr := store.Delete(b.StorePath, keyName); delErr != nil {
					err = errors.Join(err, fmt.Errorf("removing the generated key failed too: %w", delErr))
				}
				return err
			}
			b.Proxy.Swap(saved, keys)
			return nil
		})
		if err != nil {
			if metaErr := b.metaBack(before); metaErr != nil {
				b.fail(w, sid, errors.Join(err, metaErr))
				return
			}
			if errors.Is(err, errRefused) {
				refuse(msg)
				return
			}
			if refused := (*policy.StoredKeyError)(nil); errors.As(err, &refused) {
				refuse(refused.Error())
				return
			}
			b.fail(w, sid, err)
			return
		}
		fields["new_service_key"] = keyName
		fields["new_service_key_generated"] = true
		fields["new_service_fingerprint"] = fingerprint
		b.Admin.Audit("key_generated", sid, map[string]any{
			"key":         keyName,
			"network":     s.Network,
			"fingerprint": fingerprint,
			"service":     s.Name,
		})
	} else {
		// The proposed service's key is picked, and the whole change checked, on
		// the keys the save puts in force: a choice another writer undid
		// meanwhile (the picked key removed, a name to add later now stored)
		// saves nothing and leaves the request pending. Saved first, so a failed
		// save leaves the request pending as it was.
		var msg string
		err = b.saveAndApplyChecked(next, func(next *policy.AccessList, keys map[string]string) error {
			if s := req.NewService; s != nil {
				var key string
				if key, waiting, msg = b.proposedKey(r, s, keys, *next); msg != "" {
					return errRefused
				}
				next.Services[s.Name] = s.Service(key)
				fields["new_service_key"], fields["new_service_key_waiting"] = key, waiting
			}
			if err := (&policy.Config{Rules: b.rules(), AccessList: *next}).Validate(); err != nil {
				msg = err.Error()
				return errRefused
			}
			return nil
		})
		if errors.Is(err, errRefused) {
			refuse(msg)
			return
		}
		if refused := (*policy.StoredKeyError)(nil); errors.As(err, &refused) {
			refuse(refused.Error())
			return
		}
		if err != nil {
			b.fail(w, sid, err)
			return
		}
	}
	if len(limits) > 0 {
		fields["bitcoin_limits"] = limits
	}
	fields["new_agent"] = !exists
	if len(sealSkipped) > 0 {
		fields["seal_not_granted"] = sealSkipped
	}
	b.Admin.Audit("request_approved", sid, fields)
	if _, _, err := b.Requests.Take(id); err != nil {
		b.fail(w, sid, fmt.Errorf("the access was granted, but the request could not be removed from the queue: %w", err))
		return
	}
	done := url.Values{"done": {"approved"}}
	if len(sealSkipped) > 0 {
		done.Set("seal", "skipped")
	}
	if waiting {
		done.Set("key", "waiting")
	}
	http.Redirect(w, r, "/access?"+done.Encode(), http.StatusSeeOther)
}
