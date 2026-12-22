package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	// KeysPrefix handles write-only agent key storage:
	// POST /_keyring/keys/<service> with JSON {"value":"..."}.
	KeysPrefix = "/_keyring/keys/"
	// AgentKeyMaxBytes caps a key value stored by an agent.
	AgentKeyMaxBytes = 8 << 10
	// AgentKeyBodyLimit caps the JSON request body for KeysPrefix.
	AgentKeyBodyLimit = 16 << 10
)

// AgentKeyCheck is the identity and target key resolved by
// ValidateAgentKeyStore, used for persistence and audit records.
type AgentKeyCheck struct {
	Role    string
	Project string
	Key     string
}

// AgentKeyRefusal is a safe, secret-free HTTP refusal returned by
// ValidateAgentKeyStore or the agent key saver callback.
type AgentKeyRefusal struct {
	Status int
	Note   string
}

func (e *AgentKeyRefusal) Error() string { return e.Note }

// AgentKeySaver persists an agent-supplied key value under the single store
// change lock, re-checking caller, grant, service eligibility, key sharing,
// other roles, and emptiness against the config and keys current at that
// moment.
type AgentKeySaver func(token, service, value string, now time.Time) (AgentKeyCheck, error)

// SetAgentKeySaver installs the single-writer callback used by
// POST /_keyring/keys/<service>. Must be set before serving. When unset
// (e.g. instance mode), the route answers 404.
func (h *Handler) SetAgentKeySaver(fn AgentKeySaver) {
	h.saveAgentKey = fn
}

// trimOneTrailingNewline strips at most one trailing LF or CRLF.
func trimOneTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\r\n") {
		return s[:len(s)-2]
	}
	return strings.TrimSuffix(s, "\n")
}

// ValidateAgentKeyValue trims one trailing newline and checks that the value
// is non-empty, within AgentKeyMaxBytes, a legal HTTP header value, and not a
// refused Bitcoin or seal key. Returned errors never contain the value, its
// length, or a prefix.
func ValidateAgentKeyValue(raw string) (string, error) {
	val := trimOneTrailingNewline(raw)
	if val == "" {
		return "", &AgentKeyRefusal{Status: http.StatusBadRequest, Note: "value is empty"}
	}
	if len(val) > AgentKeyMaxBytes {
		return "", &AgentKeyRefusal{Status: http.StatusRequestEntityTooLarge, Note: "value exceeds maximum size"}
	}
	if !HeaderSafe(val) {
		return "", &AgentKeyRefusal{Status: http.StatusBadRequest, Note: "value contains a line break or control character"}
	}
	if err := policy.RefuseStoredKeys(val); err != nil {
		return "", &AgentKeyRefusal{Status: http.StatusBadRequest, Note: err.Error()}
	}
	return val, nil
}

// agentCanStoreKey checks whether roleName (with role) may store the initial
// key for service against cfg and keys at now.
func agentCanStoreKey(cfg *policy.Config, keys map[string]string, roleName string, role policy.Role, service string, now time.Time) (AgentKeyCheck, error) {
	snap := &snapshot{config: cfg, keys: keys}
	svc, _, status, note := snap.grant(roleName, role, service, now)
	res := AgentKeyCheck{Role: roleName, Project: svc.Project}
	if status != 0 {
		return res, &AgentKeyRefusal{Status: status, Note: note}
	}
	res.Key = svc.Key

	// Only plain bearer, header, or query services with a single primary key
	// (no extra_headers, no Google/Workspace account, no OAuth2/signing/seal/
	// egress/apns/bitfinex/gcloud).
	if svc.Auth != policy.AuthBearer && svc.Auth != policy.AuthHeader && svc.Auth != policy.AuthQuery {
		return res, &AgentKeyRefusal{Status: http.StatusForbidden, Note: "this service does not accept an agent-supplied key; the owner must add it"}
	}
	if len(svc.ExtraHeaders) > 0 || svc.GoogleAccount != "" || svc.OAuth2 != nil || svc.Key == "" || !store.ValidName(svc.Key) {
		return res, &AgentKeyRefusal{Status: http.StatusForbidden, Note: "this service does not accept an agent-supplied key; the owner must add it"}
	}

	base, _ := store.SplitPart(svc.Key)

	// Key must not be the notify token key or a default OAuth client secret.
	if nk := cfg.NotifyTokenKey(); nk != "" {
		if nb, _ := store.SplitPart(nk); nk == svc.Key || nb == base {
			return res, &AgentKeyRefusal{Status: http.StatusForbidden, Note: "this key is reserved for signature notices; the owner must add it"}
		}
	}
	for _, ck := range cfg.ClientSecretKeys() {
		if cb, _ := store.SplitPart(ck); ck == svc.Key || cb == base {
			return res, &AgentKeyRefusal{Status: http.StatusForbidden, Note: "this key is shared with an OAuth client; the owner must add it"}
		}
	}

	// No other service may reference this key name in any way.
	for otherName, other := range cfg.Services {
		if otherName == service {
			continue
		}
		for _, k := range other.KeyNames() {
			if kb, _ := store.SplitPart(k); k == svc.Key || kb == base {
				return res, &AgentKeyRefusal{Status: http.StatusForbidden, Note: "this key is shared with another service; the owner must add it"}
			}
		}
	}

	// No other role may have access to this service (direct or via project).
	for otherRoleName, otherRole := range cfg.Roles {
		if otherRoleName == roleName {
			continue
		}
		if _, ok := cfg.AccessFor(otherRole, service); ok {
			return res, &AgentKeyRefusal{Status: http.StatusForbidden, Note: "another role has access to this service; the owner must add the key"}
		}
	}

	// Nothing may be stored for this key, including key-pool parts (KEY.part).
	for k, v := range keys {
		if v == "" {
			continue
		}
		if kb, _ := store.SplitPart(k); k == svc.Key || kb == base {
			return res, &AgentKeyRefusal{Status: http.StatusConflict, Note: "key already has a stored value; only the owner can replace it"}
		}
	}

	return res, nil
}

// ValidateAgentKeyStore checks every precondition for storing value into
// service on behalf of the caller identified by token against cfg and keys at
// now. Intended to be called inside CommitStore under the change lock.
func ValidateAgentKeyStore(cfg *policy.Config, keys map[string]string, token, service, value string, now time.Time) (AgentKeyCheck, error) {
	snap := &snapshot{config: cfg, keys: keys}
	roleName, role, status, note := snap.caller(token, now)
	if status != 0 {
		return AgentKeyCheck{Role: roleName}, &AgentKeyRefusal{Status: status, Note: note}
	}
	res, err := agentCanStoreKey(cfg, keys, roleName, role, service, now)
	if err != nil {
		return res, err
	}
	if _, err := ValidateAgentKeyValue(value); err != nil {
		return res, err
	}
	return res, nil
}

func decodeAgentKeyRequest(w http.ResponseWriter, body io.ReadCloser) (string, error) {
	var req struct {
		Value *string `json:"value"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, body, AgentKeyBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return "", &AgentKeyRefusal{Status: http.StatusRequestEntityTooLarge, Note: "request body too large"}
		}
		// Never echo decoder error text: it may include bytes from the body.
		return "", &AgentKeyRefusal{Status: http.StatusBadRequest, Note: `invalid JSON body: expected {"value":"..."}`}
	}
	if _, extra := dec.Token(); extra != io.EOF {
		return "", &AgentKeyRefusal{Status: http.StatusBadRequest, Note: `invalid JSON body: expected {"value":"..."}`}
	}
	if req.Value == nil {
		return "", &AgentKeyRefusal{Status: http.StatusBadRequest, Note: `invalid JSON body: expected {"value":"..."}`}
	}
	return ValidateAgentKeyValue(*req.Value)
}

func (h *Handler) storeAgentKey(w http.ResponseWriter, r *http.Request, snap *snapshot, from string, now time.Time) {
	w.Header().Set("Cache-Control", "no-store")
	service := strings.TrimPrefix(r.URL.Path, KeysPrefix)
	rec := auditRecord{
		Time:    now.UTC().Format(time.RFC3339),
		Source:  from,
		Method:  r.Method,
		Path:    r.URL.Path,
		Service: service,
	}
	defer func() {
		rec.Ms = h.now().Sub(now).Milliseconds()
		h.writeAudit(rec)
	}()
	fail := func(status int, note string) {
		rec.Status, rec.Note = status, note
		http.Error(w, http.StatusText(status)+": "+note, status)
	}

	if h.saveAgentKey == nil {
		fail(http.StatusNotFound, "agent key storage is off")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(http.StatusMethodNotAllowed, "storing a key requires POST")
		return
	}
	if r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || service == "" || strings.Contains(service, "/") {
		fail(http.StatusBadRequest, "path must be /_keyring/keys/<service> without a query")
		return
	}

	token := r.Header.Get(TokenHeader)
	roleName, role, status, note := snap.caller(token, now)
	rec.Role = roleName
	if status != 0 {
		fail(status, note)
		return
	}

	// Fast-fail on current snapshot before reading body; everything is
	// re-checked under the change lock against the live config and store.
	if check, err := agentCanStoreKey(snap.config, snap.keys, roleName, role, service, now); err != nil {
		rec.Project = check.Project
		rec.Key = check.Key
		var ref *AgentKeyRefusal
		if errors.As(err, &ref) {
			fail(ref.Status, ref.Note)
			return
		}
		fail(http.StatusForbidden, "request refused")
		return
	} else {
		rec.Project = check.Project
		rec.Key = check.Key
	}

	value, err := decodeAgentKeyRequest(w, r.Body)
	if err != nil {
		var ref *AgentKeyRefusal
		if errors.As(err, &ref) {
			fail(ref.Status, ref.Note)
			return
		}
		fail(http.StatusBadRequest, `invalid JSON body: expected {"value":"..."}`)
		return
	}

	res, err := h.saveAgentKey(token, service, value, now)
	if res.Role != "" {
		rec.Role = res.Role
	}
	if res.Project != "" {
		rec.Project = res.Project
	}
	if res.Key != "" {
		rec.Key = res.Key
	}
	if err != nil {
		var ref *AgentKeyRefusal
		if errors.As(err, &ref) {
			fail(ref.Status, ref.Note)
			return
		}
		fail(http.StatusInternalServerError, "could not save key")
		return
	}

	rec.Status = http.StatusCreated
	rec.Note = "stored"
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"service": service,
		"key":     res.Key,
	})
}
