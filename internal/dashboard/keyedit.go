package dashboard

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

// Editing a key's values on its page (owner, 2026-11-22): add a value (names
// are optional: one added without a name gets the key's next number), label
// it, move it up the list (a key pool tries the values in list order),
// rename the key or a value, and remove a value. Every service that names a
// moved value is changed with it, so it keeps working; values never appear in
// a page, a message, the key notes or the audit log.

// keyEditErrors are the messages for the ?error= codes of these forms.
// {service} is replaced by the service named in ?service=, {value} by the
// store name in ?value=.
var keyEditErrors = map[string]string{
	"name":                      "The new name must be letters, digits and _, not starting with a digit.",
	"name-taken":                "A key with that name exists already. Pick another name.",
	"value-name":                "Name the value with lowercase letters, digits or _ (at most 32), or leave the name empty.",
	"value-taken":               "This key has a value with that name already. Pick another name.",
	"value-unknown":             "This key has no value with that name.",
	"value-plain":               "This key has one value without a name. Add a second value to give both numbers.",
	"value-only":                "This is the key's only value. To remove it, use Delete below.",
	"value-used":                "{service} sends this value. Change or remove that service first, then remove the value.",
	"bitcoin-key":               "{service} would use {value}, which is a Bitcoin key: it can only be used by a Bitcoin signing service. Nothing was saved.",
	"bitcoin-incompatible":      "{service} cannot sign with this new key (check network and key kind: extended key vs WIF, and mainnet/test-network separation). Nothing was saved.",
	"seed-phrase":               "That looks like a Bitcoin seed phrase: add it under Add key with its Bitcoin network selected instead. Nothing was saved.",
	"seed-word":                 "not a valid seed phrase (word {word} unknown)",
	"seed-derive":               "could not derive master key from seed phrase",
	"label":                     fmt.Sprintf("A label is at most %d characters, on one line.", maxLabel),
	"too-many":                  fmt.Sprintf("A key has at most %d values. Remove one first.", maxParts),
	"seal-key":                  "{service} would use {value}, which is a seal key: only its seal service uses it. Nothing was saved.",
	"not-seal-key":              "{service} is a seal service: its key holds only seal keys the keyring generated, and {value} would not be one. Use Rotate on the service's page for a new seal key. Nothing was saved.",
	"bitfinex-key":              "{service} would use {value}, which holds the APIKEY:SECRET of a Bitfinex service: only bitfinex-hmac services use it. Nothing was saved.",
	"bitfinex-notice":           "The signature notice token {value} would hold the APIKEY:SECRET of a Bitfinex service, and a notice would send it. Nothing was saved.",
	"client-credentials":        "{service} would use {value}, which holds the client secret of an OAuth client-credentials service: only services of that kind with the same settings use it. Nothing was saved.",
	"client-credentials-notice": "The signature notice token {value} would hold the client secret of an OAuth client-credentials service, and a notice would send it. Nothing was saved.",
	"seal-pasted":               "A seal key is never typed or pasted: the keyring generates seal keys (create a seal service, or use Rotate on its page). Nothing was saved.",
	"seal-rename":               "Seal keys and their values keep their names: every ciphertext names its value (key_id). Nothing was saved.",
	"seal-edit":                 "This key holds seal keys: the keyring generates them, so its values are never added or replaced here. Use Rotate on its seal service's page for a new seal key. Nothing was saved.",
	"seal-remove-confirm":       "Removing a seal value makes every ciphertext under it unreadable: rewrap them first, then tick the box to confirm. Nothing was removed.",
	"seal-delete-confirm":       "This key holds seal keys: deleting it makes every ciphertext under them unreadable. Tick the box to confirm. Nothing was deleted.",
	"evm-pasted":                "An EVM key is never typed or pasted: the keyring generates EVM keys (create an EVM service under Add key). Nothing was saved.",
	"evm-rename":                "EVM keys keep their names and cannot be renamed or moved. Nothing was saved.",
	"evm-edit":                  "This key holds an EVM key: the keyring generates EVM keys, so they are never added, replaced or edited here. Nothing was saved.",
	"evm-remove-value":          "An EVM key cannot have values removed individually. Nothing was removed.",
	"evm-delete-confirm":        "This key holds an unrecoverable EVM key with no backup: deleting it permanently loses access to any funds at its address. Tick the box to confirm. Nothing was deleted.",
	"evm-key":                   "{service} would use {value}, which is an EVM key: only its EVM service uses it. Nothing was saved.",
	"evm-notice":                "The signature notice token {value} would hold an EVM key. Nothing was saved.",
	"not-evm-key":               "{service} is an EVM service: its key holds only the EVM key the keyring generated, and {value} would not be one. Nothing was saved.",
}

// bitcoinErrorCodes maps each sentinel error from internal/bitcoin to its
// redirect error code in one place, so keyEditErrors and redirectSeedError
// cannot drift.
var bitcoinErrorCodes = []struct {
	code string
	err  error
}{
	{"seed-checksum", bitcoin.ErrMnemonicChecksum},
	{"seed-count", bitcoin.ErrMnemonicWordCount},
	{"seed-passphrase", bitcoin.ErrPassphraseNotMnemonic},
	{"seed-nonascii", bitcoin.ErrPassphraseNonASCII},
	{"seed-network", bitcoin.ErrInvalidNetwork},
	{"seed-key-format", bitcoin.ErrKeyFormat},
	{"seed-key-network", bitcoin.ErrKeyNetwork},
	{"seed-key-depth", bitcoin.ErrKeyDepth},
	{"seed-key-uncompr", bitcoin.ErrKeyUncompr},
}

func init() {
	for _, entry := range bitcoinErrorCodes {
		keyEditErrors[entry.code] = entry.err.Error()
	}
}

// keyEditError is the message for an error code of these forms, or "".
func (b *Backend) keyEditError(q url.Values) string {
	msg := keyEditErrors[q.Get("error")]
	if strings.Contains(msg, "{service}") {
		svc := "A service"
		if name := q.Get("service"); name != "" {
			if _, ok := b.Proxy.Config().Services[name]; ok {
				svc = "Service " + name
			}
		}
		msg = strings.ReplaceAll(msg, "{service}", svc)
	}
	if strings.Contains(msg, "{value}") {
		value := "a value"
		if name := q.Get("value"); store.ValidName(name) {
			value = name
		}
		msg = strings.ReplaceAll(msg, "{value}", value)
	}
	if strings.Contains(msg, "{word}") {
		word := "?"
		if n, err := strconv.Atoi(q.Get("word")); err == nil && n >= 1 && n <= 24 {
			word = strconv.Itoa(n)
		}
		msg = strings.ReplaceAll(msg, "{word}", word)
	}
	return msg
}

// redirectSeedError sends the browser back to key name's page with a safe
// error code for a bitcoin import/validation failure, never echoing any word or secret.
func redirectSeedError(w http.ResponseWriter, r *http.Request, name string, err error) {
	q := url.Values{}
	var unknownWord *bitcoin.UnknownMnemonicWordError
	if errors.As(err, &unknownWord) {
		q.Set("error", "seed-word")
		q.Set("word", strconv.Itoa(unknownWord.Position))
		http.Redirect(w, r, "/keys/"+name+"?"+q.Encode(), http.StatusSeeOther)
		return
	}
	for _, entry := range bitcoinErrorCodes {
		if errors.Is(err, entry.err) {
			q.Set("error", entry.code)
			http.Redirect(w, r, "/keys/"+name+"?"+q.Encode(), http.StatusSeeOther)
			return
		}
	}
	q.Set("error", "seed-derive")
	http.Redirect(w, r, "/keys/"+name+"?"+q.Encode(), http.StatusSeeOther)
}

// refusedStoredKey sends the browser back to key name's page with the
// message for err when it is a *policy.StoredKeyError (a Bitcoin or seal
// key where it may not be), errSealRename, errSealEdit or a moveRefused,
// and reports whether it did.
func refusedStoredKey(w http.ResponseWriter, r *http.Request, name string, err error) bool {
	if errors.Is(err, errSealRename) {
		http.Redirect(w, r, "/keys/"+name+"?error=seal-rename", http.StatusSeeOther)
		return true
	}
	if errors.Is(err, errSealEdit) {
		http.Redirect(w, r, "/keys/"+name+"?error=seal-edit", http.StatusSeeOther)
		return true
	}
	if errors.Is(err, errEVMRename) {
		http.Redirect(w, r, "/keys/"+name+"?error=evm-rename", http.StatusSeeOther)
		return true
	}
	if errors.Is(err, errEVMEdit) {
		http.Redirect(w, r, "/keys/"+name+"?error=evm-edit", http.StatusSeeOther)
		return true
	}
	if refused := (moveRefused{}); errors.As(err, &refused) {
		http.Redirect(w, r, "/keys/"+name+"?error="+refused.code, http.StatusSeeOther)
		return true
	}
	var refused *policy.StoredKeyError
	if !errors.As(err, &refused) {
		return false
	}
	code := "bitcoin-key"
	switch refused.Kind {
	case policy.KeyUseEVM:
		code = "evm-key"
		if refused.Notice {
			code = "evm-notice"
		}
	case policy.KeyUseNotEVM:
		code = "not-evm-key"
	case policy.KeyUseSeal:
		code = "seal-key"
	case policy.KeyUseNotSeal:
		code = "not-seal-key"
	case policy.KeyUseBitfinex:
		code = "bitfinex-key"
		if refused.Notice {
			code = "bitfinex-notice"
		}
	case policy.KeyUseClientCredentials:
		code = "client-credentials"
		if refused.Notice {
			code = "client-credentials-notice"
		}
	}
	http.Redirect(w, r, "/keys/"+name+"?"+url.Values{"error": {code}, "service": {refused.Service}, "value": {refused.Key}}.Encode(), http.StatusSeeOther)
	return true
}

// connectRedirect sends a browser that opened the connect form's address
// (a GET of /keys/{name}/connect) to the key's page, where the form is.
func (b *Backend) connectRedirect(w http.ResponseWriter, r *http.Request, _ string) {
	http.Redirect(w, r, "/keys/"+url.PathEscape(r.PathValue("name")), http.StatusSeeOther)
}

// renameRefs points every key reference of the services in access (key,
// extra_headers, oauth2.client_secret_key) that moves to its new name, and
// returns the services it changed, sorted. A key pool names the key itself,
// so it follows a renamed key but not its plain value becoming KEY.1.
func renameRefs(access *policy.AccessList, moves map[string]string) (services []string, accessChanged bool) {
	for name, svc := range access.Services {
		if len(svc.KeyNames()) == 0 {
			continue // gcloud: no stored key
		}
		touched := false
		if to, ok := moves[svc.Key]; ok && !(svc.KeyPool && strings.Contains(to, ".")) {
			svc.Key, touched = to, true
		}
		if len(svc.ExtraHeaders) > 0 {
			extra := maps.Clone(svc.ExtraHeaders)
			for header, ref := range extra {
				if to, ok := moves[ref]; ok {
					extra[header], touched = to, true
				}
			}
			svc.ExtraHeaders = extra
		}
		if svc.OAuth2 != nil {
			if to, ok := moves[svc.OAuth2.ClientSecretKey]; ok && svc.OAuth2.ClientSecretKey != "" {
				o := *svc.OAuth2
				o.ClientSecretKey, touched = to, true
				svc.OAuth2 = &o
			}
		}
		if touched {
			access.Services[name] = svc
			services = append(services, name)
			accessChanged = true
		}
	}
	for _, op := range oauthProviders {
		if c := op.GetClient(*access); c != nil && c.ClientSecretKey != "" {
			if to, ok := moves[c.ClientSecretKey]; ok {
				cp := *c
				cp.ClientSecretKey = to
				op.SetClient(access, &cp)
				accessChanged = true
			}
		}
	}
	sort.Strings(services)
	return services, accessChanged
}

// moveValues renames stored values (old name -> new name), adds new ones
// (name -> value), points every service reference at the new names and
// applies notes to the key notes, which hold each key's value order; it
// returns the services changed. The new access list is checked first; the
// key notes are written next and put back if the change fails before the
// access list is written. The whole change runs inside one seal fence and
// is published once, at its end, with its value order. The store change is
// checked (seal values never move nor gain values; a *policy.StoredKeyError
// if a service other than a Bitcoin signing service would use a Bitcoin key)
// on the map the write reads, and the proxy gets the map on disk. A change
// that puts no value (renamed names with nothing stored) changes the access
// list only: it takes no store lock. When no service reference moves, the
// store changes in one atomic write. Otherwise the store gets the values
// under their new names while keeping the old ones, then the access list is
// written, and only then are the old names removed: at every step the
// access list names stored values. A failure before the access list is
// written undoes what was written before it; one after it leaves at most a
// stale copy under an old name that no service sends (a pool follows its
// renamed key), and publishes the map with both names. Callers hold b.Mu.
func (b *Backend) moveValues(moves, add map[string]string, notes func(meta map[string]KeyMeta)) ([]string, error) {
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		return nil, err
	}
	services, accessChanged := renameRefs(&next, moves)
	if accessChanged {
		if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
			return nil, err
		}
	}
	before, err := b.loadMeta()
	if err != nil {
		return nil, err
	}
	meta := maps.Clone(before)
	notes(meta)
	if err := writeMeta(b.MetaPath, meta); err != nil {
		return nil, err
	}
	// stored: the moves of values the write found stored; put: the values
	// under their new names and the added ones.
	var stored, put map[string]string
	// stage checks the change on keys, the store read inside the fence, and
	// edits them: the values under their new names (the old names go too
	// when no service moves). Every check that decides the change runs here,
	// on that read; the callers' earlier reads only pick an early error page.
	stage := func(cfg *policy.Config, keys map[string]string) error {
		// A ciphertext names its seal value (key_id): seal values never
		// move, and a seal key gets no value here. The stored values
		// decide, so a seal key no service names is held too.
		for from := range moves {
			base, _ := store.SplitPart(from)
			if sealHeld(keys, base) || cfg.SealKeyOf(base) != "" || next.SealKeyOf(from) != "" {
				return errSealRename
			}
			if evmHeld(keys, base) || evmKeyOf(cfg.Services, base) != "" || evmKeyOf(next.Services, from) != "" {
				return errEVMRename
			}
		}
		for to, v := range add {
			if base, _ := store.SplitPart(to); sealHeld(keys, base) || cfg.SealKeyOf(base) != "" {
				return errSealEdit
			}
			if base, _ := store.SplitPart(to); evmHeld(keys, base) || evmKeyOf(cfg.Services, base) != "" {
				return errEVMEdit
			}
			if r2KeyInvalidForServices(cfg.Services, to, v) {
				return moveRefused{code: "r2-format"}
			}
		}
		if err := checkMoves(cfg, keys, moves, add); err != nil {
			return err
		}
		stored, put = map[string]string{}, maps.Clone(add)
		if put == nil {
			put = map[string]string{}
		}
		for from, to := range moves {
			if v, ok := keys[from]; ok {
				stored[from] = to
				put[to] = v
			}
		}
		if !accessChanged {
			if err := store.MoveIn(keys, stored, add); err != nil {
				return err
			}
			// No service but a Bitcoin signing service may use a Bitcoin
			// key (an added value joins a key pool).
			if err := b.Proxy.CheckStoredKeyChange(cfg.AccessList, keys); err != nil {
				return err
			}
		} else {
			if err := store.MoveIn(keys, nil, put); err != nil {
				return err
			}
			after := maps.Clone(keys)
			for from := range stored {
				delete(after, from)
			}
			if err := b.Proxy.CheckStoredKeyChange(next, after); err != nil {
				return err
			}
		}
		if len(put) == 0 {
			return store.ErrUnchanged
		}
		return nil
	}
	order := valueOrder(meta)
	var cleanup error
	err = b.Proxy.SealFence(func() error {
		cfg := b.Proxy.Config()
		keys, err := store.Load(b.StorePath)
		if err != nil {
			return err
		}
		// This read only decides whether the store is written. A change
		// that puts no value (nothing it moves is stored, nothing added)
		// writes no store, so takes no store lock (its directory may not
		// even exist): it is staged on this read. Otherwise it is staged on
		// the map the write reads, under the store's lock.
		writes := len(add) > 0
		for from := range moves {
			_, ok := keys[from]
			writes = writes || ok
		}
		if writes {
			keys, err = store.Update(b.StorePath, func(keys map[string]string) error { return stage(cfg, keys) })
		} else {
			err = stage(cfg, keys)
		}
		if err != nil && !errors.Is(err, store.ErrUnchanged) {
			return err
		}
		if accessChanged {
			if cfg, err = policy.SaveAccess(b.rules(), next); err != nil {
				if len(put) > 0 {
					if delErr := store.DeleteAll(b.StorePath, slices.Collect(maps.Keys(put))); delErr != nil {
						err = errors.Join(err, fmt.Errorf("removing the values under their new names failed too: %w", delErr))
					}
				}
				return err
			}
			if len(stored) > 0 {
				cleaned, err := store.Update(b.StorePath, func(keys map[string]string) error {
					for from := range stored {
						delete(keys, from)
					}
					return nil
				})
				if err != nil {
					cleanup = fmt.Errorf("the values have their new names, but removing the old names failed: %w", err)
				} else {
					keys = cleaned
				}
			}
		}
		b.Proxy.SwapWithMeta(cfg, keys, order, valueLabels(meta))
		return nil
	})
	if err != nil {
		return nil, errors.Join(err, b.metaBack(before))
	}
	return services, cleanup
}

// moveRefused: the store read inside the seal fence no longer has a name a
// change moves, or has a name it would give; nothing is written and the
// key's page shows code.
type moveRefused struct{ code string }

func (e moveRefused) Error() string { return "change refused: " + e.code }

// checkMoves checks moves (old name -> new name) and the names add gives
// against names (keyNamesOf: every name stored or sent by a service) and
// checkMoves checks moves and add against cfg and keys, the store read
// inside the fence. Every moved name is still its key's (a key's bare name
// may be moved without being stored while its key has a name), and no new
// name is taken: neither the name itself nor, for a key renamed, any name
// of its new key, bare or part. Names the change moves away do not count
// as taken.
func checkMoves(cfg *policy.Config, keys, moves, add map[string]string) error {
	for to := range add {
		if _, ok := keys[to]; ok {
			if _, away := moves[to]; !away {
				return moveRefused{"value-taken"}
			}
		}
	}
	if len(moves) == 0 {
		return nil
	}
	wantBases := make(map[string]bool, len(moves)*2)
	for from, to := range moves {
		fromBase, _ := store.SplitPart(from)
		toBase, _ := store.SplitPart(to)
		wantBases[fromBase] = true
		wantBases[toBase] = true
	}
	names := map[string]bool{}
	held := map[string]bool{}  // bases with a name
	taken := map[string]bool{} // bases with a name that stays
	visitKeyNames(cfg, keys, func(base string) bool { return wantBases[base] }, func(n, base, _ string, _ bool) {
		names[n] = true
		held[base] = true
		if _, moved := moves[n]; !moved {
			taken[base] = true
		}
	})
	for from, to := range moves {
		fromBase, part := store.SplitPart(from)
		if !names[from] && (part != "" || !held[fromBase]) {
			return moveRefused{"value-unknown"}
		}
		toBase, _ := store.SplitPart(to)
		if toBase != fromBase && taken[toBase] {
			return moveRefused{"name-taken"}
		}
		if names[to] {
			if _, away := moves[to]; !away {
				return moveRefused{"value-taken"}
			}
		}
	}
	return nil
}

// moveNotes moves the dashboard's notes (status, dates, file kind, value
// list) in meta with renamed names.
func moveNotes(meta map[string]KeyMeta, moves map[string]string) {
	moved := map[string]KeyMeta{}
	for from, to := range moves {
		if m, ok := meta[from]; ok {
			delete(meta, from)
			moved[to] = m
		}
	}
	maps.Copy(meta, moved)
}

// setNotes sets the key's value list (and highest number) in meta.
func setNotes(meta map[string]KeyMeta, key string, notes []ValueNote, last int) {
	m := meta[key]
	m.Values = notes
	m.LastNumber = max(m.LastNumber, last)
	meta[key] = m
}

// saveNotes stores the key's value list (and highest number) in its notes.
func (b *Backend) saveNotes(key string, notes []ValueNote, last int) error {
	meta, err := b.loadMeta()
	if err != nil {
		return err
	}
	setNotes(meta, key, notes, last)
	return b.saveMeta(meta)
}

// editGate checks what every key edit form checks first, called with b.Mu
// held: the password, and that the key is not the signature notice token,
// which the rules file names and the dashboard cannot change, so its name
// and values stay as they are (it can be replaced). back sends the browser
// to the key's page with an error code; ok is false when a response was
// written.
func (b *Backend) editGate(w http.ResponseWriter, r *http.Request, sid string) (back func(code string), ok bool) {
	name := r.PathValue("name")
	back = func(code string) { http.Redirect(w, r, "/keys/"+name+"?error="+code, http.StatusSeeOther) }
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		back("password")
		return back, false
	}
	if name == b.Proxy.Config().NotifyTokenKey() {
		back("notice-token")
		return back, false
	}
	return back, true
}

// editStart is the common start of these forms, called with b.Mu held:
// editGate, then the key's row and the store read it was built from. ok is
// false when a response was written.
func (b *Backend) editStart(w http.ResponseWriter, r *http.Request, sid string) (row keyRow, keys map[string]string, back func(code string), ok bool) {
	if back, ok = b.editGate(w, r, sid); !ok {
		return row, nil, back, false
	}
	row, keys, found, err := b.storedRow(r.PathValue("name"))
	if err != nil || !found {
		b.unknownKey(w, r, sid, err)
		return row, nil, back, false
	}
	return row, keys, back, true
}

// partIndex is the position of value part in the row's list, or -1.
func partIndex(row keyRow, part string) int {
	return slices.IndexFunc(row.Parts, func(p keyPart) bool { return p.Name == part })
}

// addValue adds one value to a key, last in its list. Without a name it gets
// the key's next number. A key's one plain value becomes a numbered value
// first (KEY becomes KEY.1, the new one KEY.2), and every service that sent
// KEY sends KEY.1, in the same step.
func (b *Backend) addValue(w http.ResponseWriter, r *http.Request, sid string) {
	name := r.PathValue("name")
	raw := r.PostFormValue("value")
	value, err := checkValue(raw)
	part := strings.ToLower(strings.TrimSpace(r.PostFormValue("part")))
	label, labelMsg := checkLabel(r.PostFormValue("label"))
	b.Mu.Lock()
	defer b.Mu.Unlock()
	row, keys, back, ok := b.editStart(w, r, sid)
	if !ok {
		return
	}
	if bitcoin.IsMnemonic(raw) {
		back("seed-phrase")
		return
	}
	if b.sealKey(keys, name) {
		back("seal-edit")
		return
	}
	if b.evmKey(keys, name) {
		back("evm-edit")
		return
	}
	switch {
	case errors.Is(err, errValueControl):
		back("value-control")
		return
	case errors.Is(err, errSealPasted):
		back("seal-pasted")
		return
	case errors.Is(err, errEVMPasted):
		back("evm-pasted")
		return
	case err != nil:
		back("value")
		return
	case part != "" && !store.ValidPart(part):
		back("value-name")
		return
	case labelMsg != "":
		back("label")
		return
	case partIndex(row, part) >= 0:
		back("value-taken")
		return
	case len(row.Parts) >= maxParts:
		back("too-many")
		return
	}
	meta, err := b.loadMeta()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	last := meta[name].LastNumber
	taken := map[string]bool{part: part != ""}
	for _, p := range row.Parts {
		taken[p.Name] = true
		noteNumber(&last, p.Name)
	}
	noteNumber(&last, part)
	moves := map[string]string{}
	var notes []ValueNote
	target := ""
	switch {
	case len(row.Parts) > 0:
		notes = row.notes()
	case row.baseStored:
		// The plain value becomes the first numbered value.
		first := nextNumber(&last, taken)
		moves[name] = name + "." + first
		notes = []ValueNote{{Name: first, Label: row.Label}}
	case part == "":
		// A key with no value yet: its first one is a plain value, as on Add.
		target = name
	}
	if target == "" {
		if part == "" {
			part = nextNumber(&last, taken)
		}
		target = name + "." + part
	}
	notes = append(notes, ValueNote{Name: part, Label: label})
	services, err := b.moveValues(moves, map[string]string{target: value}, func(meta map[string]KeyMeta) { setNotes(meta, name, notes, last) })
	if err != nil {
		if !refusedStoredKey(w, r, name, err) {
			b.fail(w, sid, err)
		}
		return
	}
	b.Admin.Audit("key_value_added", sid, map[string]any{"key": target, "moved": moves, "services": services})
	http.Redirect(w, r, "/keys/"+name+"?done=value-added", http.StatusSeeOther)
}

// labelValue sets or clears the label of one value of a key.
func (b *Backend) labelValue(w http.ResponseWriter, r *http.Request, sid string) {
	name := r.PathValue("name")
	part := strings.TrimSpace(r.PostFormValue("part"))
	label, msg := checkLabel(r.PostFormValue("label"))
	b.Mu.Lock()
	defer b.Mu.Unlock()
	row, _, back, ok := b.editStart(w, r, sid)
	if !ok {
		return
	}
	if msg != "" {
		back("label")
		return
	}
	notes := row.notes()
	i := slices.IndexFunc(notes, func(n ValueNote) bool { return n.Name == part })
	if i < 0 {
		back("value-unknown")
		return
	}
	notes[i].Label = label
	if err := b.saveNotes(name, notes, 0); err != nil {
		b.fail(w, sid, err)
		return
	}
	full := name
	if part != "" {
		full += "." + part
	}
	b.Admin.Audit("key_value_labelled", sid, map[string]any{"key": full})
	http.Redirect(w, r, "/keys/"+name+"?done=value-labelled", http.StatusSeeOther)
}

// moveValueUp moves one value of a key a place up its list: a key pool
// tries it before the value it passes.
func (b *Backend) moveValueUp(w http.ResponseWriter, r *http.Request, sid string) {
	name := r.PathValue("name")
	part := strings.TrimSpace(r.PostFormValue("part"))
	b.Mu.Lock()
	defer b.Mu.Unlock()
	row, _, back, ok := b.editStart(w, r, sid)
	if !ok {
		return
	}
	i := partIndex(row, part)
	switch {
	case len(row.Parts) == 0:
		back("value-plain")
		return
	case i < 0:
		back("value-unknown")
		return
	}
	if i > 0 {
		notes := row.notes()
		notes[i-1], notes[i] = notes[i], notes[i-1]
		if err := b.saveNotes(name, notes, 0); err != nil {
			b.fail(w, sid, err)
			return
		}
		b.Admin.Audit("key_value_moved", sid, map[string]any{"key": name + "." + part, "position": i})
	}
	http.Redirect(w, r, "/keys/"+name+"?done=value-moved", http.StatusSeeOther)
}

// renameKey gives a key a new name: all its values move (MODAL.id becomes
// NEW.id) and every service that uses them follows.
func (b *Backend) renameKey(w http.ResponseWriter, r *http.Request, sid string) {
	name := r.PathValue("name")
	newName := strings.TrimSpace(r.PostFormValue("new_name"))
	b.Mu.Lock()
	defer b.Mu.Unlock()
	row, _, back, ok := b.editStart(w, r, sid)
	if !ok {
		return
	}
	if newName == b.Proxy.Config().NotifyTokenKey() {
		back("notice-token")
		return
	}
	if base, part := store.SplitPart(newName); part != "" || !store.ValidName(base) {
		back("name")
		return
	}
	if _, taken, err := b.row(newName); err != nil {
		b.fail(w, sid, err)
		return
	} else if taken {
		back("name-taken")
		return
	}
	moves := map[string]string{name: newName}
	for _, p := range row.Parts {
		moves[p.Full] = newName + "." + p.Name
	}
	services, err := b.moveValues(moves, nil, func(meta map[string]KeyMeta) { moveNotes(meta, moves) })
	if err != nil {
		if !refusedStoredKey(w, r, name, err) {
			b.fail(w, sid, err)
		}
		return
	}
	b.Admin.Audit("key_renamed", sid, map[string]any{"key": name, "new_name": newName, "services": services})
	http.Redirect(w, r, "/keys/"+newName+"?done=renamed", http.StatusSeeOther)
}

// renameValue renames one value of a key (KEY.a to KEY.b); it keeps its
// place in the list and services that use it follow.
func (b *Backend) renameValue(w http.ResponseWriter, r *http.Request, sid string) {
	name := r.PathValue("name")
	part := strings.TrimSpace(r.PostFormValue("part"))
	newPart := strings.ToLower(strings.TrimSpace(r.PostFormValue("new_part")))
	b.Mu.Lock()
	defer b.Mu.Unlock()
	row, _, back, ok := b.editStart(w, r, sid)
	if !ok {
		return
	}
	i := partIndex(row, part)
	switch {
	case len(row.Parts) == 0:
		back("value-plain")
		return
	case i < 0:
		back("value-unknown")
		return
	case !store.ValidPart(newPart):
		back("value-name")
		return
	case partIndex(row, newPart) >= 0:
		back("value-taken")
		return
	}
	from := name + "." + part
	moves := map[string]string{from: name + "." + newPart}
	notes := row.notes()
	notes[i].Name = newPart
	last := 0
	noteNumber(&last, newPart)
	services, err := b.moveValues(moves, nil, func(meta map[string]KeyMeta) {
		moveNotes(meta, moves)
		setNotes(meta, name, notes, last)
	})
	if err != nil {
		if !refusedStoredKey(w, r, name, err) {
			b.fail(w, sid, err)
		}
		return
	}
	b.Admin.Audit("key_value_renamed", sid, map[string]any{"key": from, "new_name": moves[from], "services": services})
	http.Redirect(w, r, "/keys/"+name+"?done=value-renamed", http.StatusSeeOther)
}

// removeValue deletes one value of a key with several. A value a service
// names is kept: its key, an extra header or an OAuth client secret. A key
// pool names the key, so a pooled value just leaves the pool. The key's last
// value goes with Delete. The value is chosen, checked (last value, seal
// key, services) and deleted on the store read the deletion writes, and
// that store is what the proxy gets.
func (b *Backend) removeValue(w http.ResponseWriter, r *http.Request, sid string) {
	name := r.PathValue("name")
	part := strings.TrimSpace(r.PostFormValue("part"))
	confirmed := r.PostFormValue("confirm_seal") == "yes"
	b.Mu.Lock()
	defer b.Mu.Unlock()
	back, ok := b.editGate(w, r, sid)
	if !ok {
		return
	}
	// The notes only order the key's values: unreadable, the value is still
	// removed and the notes are left as they are.
	meta, metaErr := b.loadMeta()
	var (
		parts   []keyPart
		full    string
		bare    bool
		refusal string // the error code shown on the key's page
		usedBy  string // the service that names the value
	)
	refuse := func(code string) error { refusal = code; return errRefused }
	// Once the value is gone, no seal call still answers with it.
	err := CommitStore(b.Proxy, b.StorePath, StoreChange{Edit: func(cfg *policy.Config, keys map[string]string) error {
		var baseStored bool
		parts, baseStored = keyParts(cfg, keys, name, meta[name])
		if evmHeld(keys, name) || evmKeyOf(cfg.Services, name) != "" {
			return refuse("evm-remove-value")
		}
		isSeal := sealHeld(keys, name) || cfg.SealKeyOf(name) != ""
		// Under a seal key, "-" is its plain value: never a seal key
		// (those are numbered), so removing it repairs a key that fails
		// closed.
		bare = isSeal && part == "-" && baseStored
		if len(parts) == 0 {
			if !baseStored {
				return refuse("value-unknown")
			}
			return refuse("value-only")
		}
		p := partIndex(keyRow{Parts: parts}, part)
		if !bare && (p < 0 || !parts[p].HasValue) {
			return refuse("value-unknown")
		}
		stored := btoi(baseStored)
		for _, p := range parts {
			stored += btoi(p.HasValue)
		}
		if stored <= 1 {
			return refuse("value-only")
		}
		full = name + "." + part
		if bare {
			full = name
		}
		if isSeal && !confirmed {
			return refuse("seal-remove-confirm")
		}
		if slices.Contains(cfg.AccessList.ClientSecretKeys(), full) {
			return refuse("oauth-client")
		}
		for _, sname := range sortedNames(cfg.Services) {
			svc := cfg.Services[sname]
			// A seal service names its key, not one value of it.
			if bare && svc.Auth == policy.AuthAESGCMSeal {
				continue
			}
			if slices.Contains(svc.KeyNames(), full) {
				usedBy = sname
				return errRefused
			}
		}
		delete(keys, full)
		return nil
	}})
	switch {
	case errors.Is(err, errRefused) && usedBy != "":
		http.Redirect(w, r, "/keys/"+name+"?"+url.Values{"error": {"value-used"}, "service": {usedBy}}.Encode(), http.StatusSeeOther)
		return
	case errors.Is(err, errRefused):
		back(refusal)
		return
	case err != nil:
		b.fail(w, sid, err)
		return
	}
	if metaErr == nil {
		if !bare {
			delete(meta, full)
			m := meta[name]
			m.Values = slices.DeleteFunc(keyRow{Parts: parts}.notes(), func(n ValueNote) bool { return n.Name == part })
			m.AddedBy = ""
			meta[name] = m
			_ = b.saveMeta(meta)
		} else if m, ok := meta[name]; ok && m.AddedBy != "" {
			m.AddedBy = ""
			meta[name] = m
			_ = b.saveMeta(meta)
		}
	}
	b.Admin.Audit("key_value_removed", sid, map[string]any{"key": full})
	http.Redirect(w, r, "/keys/"+name+"?done=value-removed", http.StatusSeeOther)
}

func btoi(v bool) int {
	if v {
		return 1
	}
	return 0
}
