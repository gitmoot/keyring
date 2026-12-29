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
	"github.com/gitmoot/keyring/internal/evm"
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
// named, since the key goes wherever the service's base points. For that
// service the agent gets the limits it asked for, or full access without them.

// fullAccess is what "give this agent this API" means: every method, every
// path, no daily limit.
func fullAccess() policy.Access {
	return policy.Access{Methods: slices.Clone(fullMethods), Paths: []string{"/"}}
}

// r2Access is the minimal grant for an r2-temp-credentials service: POST on
// its credentials path only.
func r2Access() policy.Access {
	return policy.Access{Methods: []string{"POST"}, Paths: []string{"/credentials"}}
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
	if q.Get("evm") == "skipped" {
		left = append(left, "EVM wallet access was not granted. Set the agent's wallet permissions separately on this page.")
	}
	if q.Get("seal") == "skipped" {
		left = append(left, "Seal services were not granted: a request never gives seal ops. Open the agent's grant for each seal service on this page and tick the ops it needs.")
	}
	if q.Get("key") == "waiting" {
		left = append(left, "The new service works once you add its key on the Keys page or the agent stores it with keyring store-key.")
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
	if !stored || value == "" {
		return false
	}
	if svc.IsR2() {
		if r2KeyFormatProblem(value) != "" {
			return false
		}
	} else if svc.Auth != policy.AuthQuery && !server.HeaderSafe(value) || bitcoin.IsKey(value) || seal.IsKey(value) || evm.HasPrefix(value) {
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

// keyDefault is the approval card's preselected key and the short note shown
// next to the key menu. Key is "" when "A new key" stays selected.
type keyDefault struct {
	Key      string
	Services []string
	Several  bool
}

// Note returns the plain-English hint shown beside the key menu, or "" when
// no existing service matches.
func (d keyDefault) Note() string {
	if d.Key != "" {
		if len(d.Services) == 1 {
			return "This key is already used by service " + d.Services[0] + " for the same server; choose 'A new key' if this service should have its own."
		}
		return "This key is already used by services " + strings.Join(d.Services, ", ") + " for the same server; choose 'A new key' if this service should have its own."
	}
	if d.Several {
		return "Stored keys for this server already exist; pick one from the list if this service should share it."
	}
	return ""
}

type urlOrigin struct {
	scheme, host, port string
}

// baseOrigin returns the normalised scheme, host and port of raw, folding
// default ports (80 for http, 443 for https) so explicit and implicit default
// ports compare equal.
func baseOrigin(raw string) (urlOrigin, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return urlOrigin{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return urlOrigin{scheme: scheme, host: host, port: port}, true
}

// proposedKeyDefault preselects an offered stored key when exactly one
// distinct offered key already backs an existing service of the same kind on
// the same server: an agent chooses the base, so credentials used elsewhere
// must never be preselected for it (#315). R2 and Bitcoin proposals are left
// unchanged.
func proposedKeyDefault(access policy.AccessList, choices []string, svc *requests.NewService) keyDefault {
	if svc == nil || len(choices) == 0 || svc.IsBitcoin() || svc.IsR2() {
		return keyDefault{}
	}
	switch svc.Auth {
	case policy.AuthBearer, policy.AuthHeader, policy.AuthQuery, policy.AuthOAuth2ClientCredentials:
	default:
		return keyDefault{}
	}
	wantOrigin, ok := baseOrigin(svc.Base)
	if !ok {
		return keyDefault{}
	}
	offered := make(map[string]bool, len(choices))
	for _, c := range choices {
		offered[c] = true
	}
	byKey := map[string][]string{}
	for _, svcName := range sortedNames(access.Services) {
		existing := access.Services[svcName]
		// Never preselect a pooled key's bare name, and only consider keys
		// the menu already offers.
		if existing.KeyPool || existing.Auth != svc.Auth || !offered[existing.Key] {
			continue
		}
		if svc.IsClientCredentials() && !existing.ClientCredentials.Equal(svc.ClientCredentials) {
			continue
		}
		if got, ok := baseOrigin(existing.Base); !ok || got != wantOrigin {
			continue
		}
		byKey[existing.Key] = append(byKey[existing.Key], svcName)
	}
	switch len(byKey) {
	case 0:
		return keyDefault{}
	case 1:
		for key, svcs := range byKey {
			return keyDefault{Key: key, Services: svcs}
		}
	default:
		return keyDefault{Several: true}
	}
	return keyDefault{}
}

// proposedKey is the key the owner picked for the proposed service svc: a
// stored key that fits it, or the name of a new key to add later that no
// stored key or other service uses.
func (b *Backend) proposedKey(r *http.Request, svc *requests.NewService, keys map[string]string, access policy.AccessList) (name string, waiting bool, msg string) {
	notifyToken := b.Proxy.Config().NotifyTokenKey()
	choice := r.PostFormValue("key")
	if choice != newKeyChoice {
		if !keyFits(access, notifyToken, keys, svc, choice) {
			if svc.IsR2() {
				if value, stored := keys[choice]; stored && value != "" {
					if err := access.CheckKeySharing(svc.Name, svc.Service(choice), notifyToken); err != nil {
						return "", false, "key " + choice + " cannot be shared with another service: pick an unused R2 key or create a new key."
					}
					if msg := r2KeyFormatProblem(value); msg != "" {
						return "", false, msg
					}
				}
				return "", false, "pick an unused R2 key in ACCESS_KEY_ID:SECRET_ACCESS_KEY format, or name a new key."
			}
			return "", false, "pick the key the new service sends, or a name for a key you add later."
		}
		// A changed name says the owner wants a key of its own (#316).
		if typed := strings.TrimSpace(r.PostFormValue("new_key")); typed != "" && typed != suggestedKey(svc.Name) {
			return "", false, "choose 'A new key' to use the name you typed, or leave the name as it was to use the selected key."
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

type bitcoinKeyConflict struct {
	Key     string // generated key name
	Service string // existing service using it, if any
}

// bitcoinKeyInUse reports whether keyName is already claimed by an existing
// service in services (in sorted order) or present in keys (when non-nil).
func bitcoinKeyInUse(services map[string]policy.Service, keys map[string]string, keyName string) *bitcoinKeyConflict {
	for _, svcName := range sortedNames(services) {
		for _, k := range services[svcName].KeyNames() {
			if base, _ := store.SplitPart(k); base == keyName {
				return &bitcoinKeyConflict{Key: keyName, Service: svcName}
			}
		}
	}
	if keyStored(keys, keyName) {
		return &bitcoinKeyConflict{Key: keyName}
	}
	return nil
}

// enterClientID puts the client ID the owner typed into req's proposal, on a
// copy: the pending request stays as filed. It returns why it cannot. A
// secret typed as the ID too is refused, since the ID is shown to agents; a
// secret already stored is refused inside the save (idIsStoredKey).
func enterClientID(r *http.Request, req *requests.Request) string {
	id := strings.TrimSpace(r.PostFormValue("client_id"))
	if id == "" {
		return "enter the client ID, together with the client secret."
	}
	if id == strings.TrimSpace(r.PostFormValue("new_key_value")) {
		return "the client ID and the client secret are the same: enter each in its own field."
	}
	s := req.NewService.WithClientID(id)
	if err := s.Check(); err != nil {
		return err.Error()
	}
	req.NewService = &s
	return ""
}

const idIsStoredKeyMessage = "the client ID is the value of a stored key, and agents can see a client ID: enter the ID the provider shows."

// idIsStoredKey reports whether the client ID the owner entered for s is the
// value of a stored key.
func idIsStoredKey(s *requests.NewService, keys map[string]string) bool {
	for _, value := range keys {
		if strings.TrimSpace(value) == s.ClientCredentials.ClientID {
			return true
		}
	}
	return false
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
	var idProblem string
	idEntered := approve && req.NewService != nil && req.NewService.NeedsClientID()
	if idEntered {
		idProblem = enterClientID(r, &req)
	}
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
		} else if s.IsR2() && s.R2 != nil {
			fields["new_service_r2_bucket"] = s.R2.Bucket
			fields["new_service_r2_prefix"] = s.R2.Prefix
			fields["new_service_r2_permission"] = s.R2.Permission
			fields["new_service_r2_ttl"] = s.R2.EffectiveTTL()
			if s.R2.Jurisdiction != "" {
				fields["new_service_r2_jurisdiction"] = s.R2.Jurisdiction
			}
		} else if s.IsClientCredentials() && s.ClientCredentials != nil {
			fields["new_service_base"] = s.Base
			fields["new_service_token_url"] = s.ClientCredentials.TokenURL
			fields["new_service_client_id"] = s.ClientCredentials.ClientID
		} else {
			fields["new_service_base"] = s.Base
		}
		if s.Limits != nil {
			fields["new_service_limits"] = s.Limits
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
	if idProblem != "" {
		refuse(idProblem)
		return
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
	// Only the owner can choose these permissions in the grant editor.
	var sealSkipped, evmSkipped []string
	for _, svc := range req.Services {
		switch next.Services[svc].Auth {
		case policy.AuthEVM:
			evmSkipped = append(evmSkipped, svc)
			continue
		case policy.AuthAESGCMSeal:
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
		if s.IsR2() {
			role.Access[s.Name] = r2Access()
		} else if acc, limited := s.LimitedAccess(); limited {
			role.Access[s.Name] = acc
		} else {
			role.Access[s.Name] = fullAccess()
		}
	}
	next.Roles[req.Role] = role
	if s := req.NewService; s != nil && s.IsBitcoin() {
		keyName := suggestedBitcoinKey(s.Name)
		if !store.ValidName(keyName) {
			refuse("generated key name " + keyName + " is not valid.")
			return
		}
		if c := bitcoinKeyInUse(next.Services, nil, keyName); c != nil {
			refuse("service " + c.Service + " already uses a key named " + c.Key + ".")
			return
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
		var msg string
		err = b.commitGeneratedKey(
			next,
			keyName,
			func(meta map[string]KeyMeta) {
				now := b.Now().UTC()
				meta[keyName] = KeyMeta{UpdatedAt: &now, CreatedAt: &now}
			},
			func(keys map[string]string) error {
				if c := bitcoinKeyInUse(nil, keys, keyName); c != nil {
					msg = "a key named " + c.Key + " already exists."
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
			},
			func(saved *policy.Config, keys map[string]string, _ map[string]KeyMeta) {
				b.Proxy.Swap(saved, keys)
			},
		)
		if err != nil {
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
	} else if s := req.NewService; s != nil && (s.IsR2() || s.IsClientCredentials()) && strings.TrimSpace(r.PostFormValue("new_key_value")) != "" {
		if r.PostFormValue("key") != newKeyChoice {
			if s.IsClientCredentials() {
				refuse("choose 'A new key' to store the client secret you typed, or leave the client secret empty to use the selected key.")
			} else {
				refuse("leave the new key value empty when picking an existing key from the list.")
			}
			return
		}
		rawVal := r.PostFormValue("new_key_value")
		val, valErr := checkValue(rawVal)
		if valErr != nil {
			if s.IsR2() {
				refuse(r2KeyFormatMessage)
			} else {
				refuse(valErr.Error())
			}
			return
		}
		if s.IsR2() {
			if msg := r2KeyFormatProblem(val); msg != "" {
				refuse(msg)
				return
			}
		}
		keyName := strings.TrimSpace(r.PostFormValue("new_key"))
		if !store.ValidName(keyName) || strings.Contains(keyName, ".") {
			refuse("name the key with letters, digits and _, starting with a letter or _, like EXAMPLE_API_KEY.")
			return
		}
		if next.Services == nil {
			next.Services = map[string]policy.Service{}
		}
		next.Services[s.Name] = s.Service(keyName)
		if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
			refuse(err.Error())
			return
		}
		var msg string
		err = b.commitGeneratedKey(
			next,
			keyName,
			func(meta map[string]KeyMeta) {
				now := b.Now().UTC()
				meta[keyName] = KeyMeta{UpdatedAt: &now, CreatedAt: &now}
			},
			func(keys map[string]string) error {
				// Validate against the store and access list inside the fence.
				checkAccess := next
				checkAccess.Services = maps.Clone(next.Services)
				delete(checkAccess.Services, s.Name)
				if _, _, msg = b.proposedKey(r, s, keys, checkAccess); msg != "" {
					return errRefused
				}
				if idEntered && idIsStoredKey(s, keys) {
					msg = idIsStoredKeyMessage
					return errRefused
				}
				if err := store.MoveIn(keys, nil, map[string]string{keyName: val}); err != nil {
					return err
				}
				if err := b.Proxy.CheckStoredKeyChange(next, keys); err != nil {
					return err
				}
				return nil
			},
			func(saved *policy.Config, keys map[string]string, _ map[string]KeyMeta) {
				b.Proxy.Swap(saved, keys)
			},
		)
		if err != nil {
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
		fields["new_service_key_stored"] = true
		b.Admin.Audit("key_added", sid, map[string]any{"key": keyName, "service": s.Name})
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
				if idEntered && idIsStoredKey(s, keys) {
					msg = idIsStoredKeyMessage
					return errRefused
				}
				if next.Services == nil {
					next.Services = map[string]policy.Service{}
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
	if len(evmSkipped) > 0 {
		fields["evm_not_granted"] = evmSkipped
	}
	b.Admin.Audit("request_approved", sid, fields)
	// Access is already in force even if removing the card fails. Notify
	// once per decision, never once per service or when all were skipped.
	if len(req.Services) > len(sealSkipped)+len(evmSkipped) || len(req.Projects) > 0 || req.NewService != nil {
		b.Proxy.NotifyApproval(req.Role, req.ID, approvalMessage(req, sealSkipped, evmSkipped, waiting))
	}
	if _, _, err := b.Requests.Take(id); err != nil {
		b.fail(w, sid, fmt.Errorf("the access was granted, but the request could not be removed from the queue: %w", err))
		return
	}
	done := url.Values{"done": {"approved"}}
	if len(sealSkipped) > 0 {
		done.Set("seal", "skipped")
	}
	if len(evmSkipped) > 0 {
		done.Set("evm", "skipped")
	}
	if waiting {
		done.Set("key", "waiting")
	}
	http.Redirect(w, r, "/access?"+done.Encode(), http.StatusSeeOther)
}

// Only validated names and the keyring's own request ID go to the seat.
// Never forward the note, the fingerprint, the URL or any key settings.
func approvalMessage(req requests.Request, sealSkipped, evmSkipped []string, waiting bool) string {
	var grants []string
	if s := req.NewService; s != nil {
		grants = append(grants, s.Name)
	}
	for _, name := range req.Services {
		if !slices.Contains(sealSkipped, name) && !slices.Contains(evmSkipped, name) {
			grants = append(grants, name)
		}
	}
	for _, name := range req.Projects {
		grants = append(grants, "project "+name)
	}
	msg := "Keyring approved request " + req.ID
	if names := strings.Join(grants, ", "); len(names) <= 700 {
		msg += ": " + names
	} else {
		msg += fmt.Sprintf(" (%d grants; see keyring services)", len(grants))
	}
	msg += "."
	if waiting {
		msg += " The new service still needs its key."
	}
	if len(sealSkipped) > 0 {
		msg += " Seal permissions were not granted."
	}
	if len(evmSkipped) > 0 {
		msg += " EVM wallet access was not granted."
	}
	return msg
}
