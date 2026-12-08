package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

// ServicesPath lists and searches the services (owner, 2026-11-22): GET,
// optional ?search=. With a role token (through a relay:
// /<role>/_keyring/services) the answer says which services the role may use
// and how; without one (a new agent, like RequestsPath) it lists the services
// any agent may ask for. Services in a client-owned project are listed only
// to roles with access to them.
const ServicesPath = "/_keyring/services"

// ServiceEntry is one service as an agent sees it. It includes the service's
// non-secret settings (never any key value, header value, OAuth secret,
// signing/seal key material, or notice token) and, when granted to a pooled
// service, per-value pool health.
type ServiceEntry struct {
	Name     string `json:"name"`
	Provider string `json:"provider,omitempty"`
	Auth     string `json:"auth"`
	// Kind is proxy (call the API through it), sign (get a signature or
	// short-lived token), tunnel (egress proxy) or login (connected by the
	// owner, not called).
	Kind    string `json:"kind"`
	Project string `json:"project,omitempty"`
	// Granted: the calling role may use it now.
	Granted bool     `json:"granted"`
	Methods []string `json:"methods,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	// Call is the path to call after the relay's /<role>, when granted. A
	// tunnel has none: its WebSocket upgrade does not pass the relay.
	Call string `json:"call,omitempty"`
	// Settings holds the non-secret configuration of the service, shown to
	// a caller with a role token for every service it sees listed.
	Settings *ServiceSettings `json:"settings,omitempty"`
	// Pool holds per-value health for a granted key-pool service, in pool
	// order. Never shown for non-granted services.
	Pool []PoolMember `json:"pool,omitempty"`
}

// ServiceSettings is the non-secret configuration of a listed service.
type ServiceSettings struct {
	Base         string          `json:"base,omitempty"`
	Auth         string          `json:"auth,omitempty"`
	Header       string          `json:"header,omitempty"`
	Param        string          `json:"param,omitempty"`
	Scheme       string          `json:"scheme,omitempty"`
	Key          string          `json:"key,omitempty"`
	KeyPool      bool            `json:"key_pool,omitempty"`
	KeyValues    int             `json:"key_values,omitempty"`
	Test         string          `json:"test,omitempty"`
	FixedHeaders []string        `json:"fixed_headers,omitempty"`
	ExtraHeaders []string        `json:"extra_headers,omitempty"`
	ForwardRole  bool            `json:"forward_role,omitempty"`
	TLSPin       bool            `json:"tls_pin,omitempty"`
	OAuth2       *OAuth2Settings `json:"oauth2,omitempty"`
}

// OAuth2Settings holds the public OAuth2 client settings of a service (never
// the client secret or refresh token).
type OAuth2Settings struct {
	TokenURL string `json:"token_url,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

// PoolMember is one pooled value's health as a granted agent sees it.
type PoolMember struct {
	Name          string `json:"name"`
	Label         string `json:"label,omitempty"`
	State         string `json:"state"`
	Until         string `json:"until,omitempty"`
	Reason        string `json:"reason,omitempty"`
	CallsToday    int    `json:"calls_today"`
	RefusalsToday int    `json:"refusals_today"`
	LastUsed      string `json:"last_used,omitempty"`
}

// askHint is how an agent asks the owner for a service it may not use.
func askHint(role, service string) string {
	if role == "" {
		role = "<role>"
	}
	if service == "" {
		service = "<name>"
	}
	return "ask the owner with: keyring request --upstream <keyring URL> --role " + role + " --service " + service
}

func serviceKind(s policy.Service) string {
	switch {
	case s.Auth == policy.AuthAESGCMSeal:
		return "seal"
	case s.SignOnly():
		return "sign"
	case s.Auth == policy.AuthEgressProxy:
		return "tunnel"
	case s.Auth == policy.AuthGcloudLogin:
		return "login"
	}
	return "proxy"
}

func serviceCall(name string, s policy.Service) string {
	switch s.Auth {
	case policy.AuthAppleAdsSign:
		return "POST " + appleAdsSignPath
	case policy.AuthAppStoreConnectSign:
		return "POST " + appStoreConnectSignPath
	case policy.AuthEd25519Sign, policy.AuthSignInWithAppleSign:
		return "POST " + ed25519SignPrefix + name
	case policy.AuthMinisignSign:
		return "POST " + minisignPrefix + name
	case policy.AuthBitcoinPSBTSign:
		return "POST " + bitcoinPrefix + name + "/" + bitcoinSignAction
	case policy.AuthAESGCMSeal:
		return "POST " + sealPrefix + name + "/<" + strings.Join(policy.SealOps, "|") + ">"
	case policy.AuthEgressProxy, policy.AuthGcloudLogin:
		return ""
	}
	return "/" + name + "/<path>"
}

func (h *Handler) listServices(w http.ResponseWriter, r *http.Request, snap *snapshot, from string, now time.Time) {
	rec := auditRecord{Time: now.UTC().Format(time.RFC3339), Source: from, Method: r.Method, Path: ServicesPath}
	defer func() { h.writeAudit(rec) }()
	fail := func(status int, msg string) {
		rec.Status, rec.Note = status, msg
		http.Error(w, http.StatusText(status)+": "+msg, status)
	}
	if r.Method != http.MethodGet {
		fail(http.StatusMethodNotAllowed, "the service list is GET only")
		return
	}
	var role *policy.Role
	if token := r.Header.Get(TokenHeader); token != "" {
		name, rl, ok := snap.config.RoleForToken(token)
		if !ok {
			fail(http.StatusUnauthorized, "unknown role token")
			return
		}
		rec.Role = name
		if rl.Expired(now) {
			fail(http.StatusUnauthorized, "role expired")
			return
		}
		role = &rl
	}
	search := r.URL.Query().Get("search")
	cfg := snap.config
	var usage []Usage
	usageLoaded := false
	entries := []ServiceEntry{}
	for _, name := range cfg.SearchServices(role, search, now) {
		svc := cfg.Services[name]
		e := ServiceEntry{
			Name:     name,
			Provider: svc.Provider(),
			Auth:     svc.Auth,
			Kind:     serviceKind(svc),
			Project:  svc.Project,
		}
		if role != nil {
			// Settings go to agents only (owner, 2026-12-08): a caller
			// without a role token is not an agent yet.
			e.Settings = serviceSettings(svc, snap.keys)
			if acc, ok := cfg.AccessFor(*role, name); ok && !acc.Expired(now) && cfg.ProjectStopped(svc, now) == "" {
				e.Granted, e.Methods, e.Paths, e.Call = true, acc.EffectiveMethods(), slices.Clone(acc.Paths), serviceCall(name, svc)
				if svc.KeyPool {
					if !usageLoaded {
						usage = h.Usage()
						usageLoaded = true
					}
					e.Pool = h.servicePoolHealth(svc, snap, usage)
				}
			}
		}
		entries = append(entries, e)
	}
	rec.Status = http.StatusOK
	rec.Note = "services list"
	if search != "" {
		rec.Note += ": " + strings.TrimSpace(truncate(search, 80))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"role": rec.Role, "search": search, "services": entries,
		"ask": "for a service you may not use yet, " + askHint(rec.Role, ""),
	})
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func serviceSettings(svc policy.Service, keys map[string]string) *ServiceSettings {
	st := &ServiceSettings{
		Base:        svc.Base,
		Auth:        svc.Auth,
		Header:      svc.Header,
		Param:       svc.Param,
		Scheme:      svc.Scheme,
		Key:         svc.Key,
		KeyPool:     svc.KeyPool,
		KeyValues:   countKeyValues(svc, keys),
		ForwardRole: svc.ForwardRole,
		TLSPin:      svc.TLSPinSHA256 != "",
	}
	if svc.TestPath != "" {
		st.Test = svc.TestRequestMethod() + " " + svc.TestPath
	}
	if len(svc.FixedHeaders) > 0 {
		st.FixedHeaders = slices.Sorted(maps.Keys(svc.FixedHeaders))
	}
	if len(svc.ExtraHeaders) > 0 {
		st.ExtraHeaders = slices.Sorted(maps.Keys(svc.ExtraHeaders))
	}
	if svc.OAuth2 != nil && (svc.OAuth2.TokenURL != "" || svc.OAuth2.ClientID != "") {
		st.OAuth2 = &OAuth2Settings{
			TokenURL: svc.OAuth2.TokenURL,
			ClientID: svc.OAuth2.ClientID,
		}
	}
	return st
}

func countKeyValues(svc policy.Service, keys map[string]string) int {
	if svc.Key == "" {
		return 0
	}
	base, part := store.SplitPart(svc.Key)
	if part != "" {
		if keys[svc.Key] != "" {
			return 1
		}
		return 0
	}
	n := 0
	for name, val := range keys {
		if val == "" {
			continue
		}
		if b, p := store.SplitPart(name); b == base && p != "" {
			n++
		}
	}
	if n > 0 {
		return n
	}
	if keys[base] != "" {
		return 1
	}
	return 0
}

func (h *Handler) servicePoolHealth(svc policy.Service, snap *snapshot, usage []Usage) []PoolMember {
	members := policy.PoolMembers(svc, snap.keys, snap.order[svc.Key])
	if len(members) == 0 {
		return nil
	}
	out := make([]PoolMember, 0, len(members))
	for _, member := range members {
		st := h.PoolKeyStatus(member)
		m := PoolMember{
			Name:          member,
			Label:         snap.labels[member],
			RefusalsToday: st.FailuresToday,
		}
		switch st.State {
		case "working":
			m.State = "working"
		case "cooling":
			m.State = "busy"
			if !st.Until.IsZero() {
				m.Until = st.Until.UTC().Format(time.RFC3339)
			}
		case "failing":
			m.State = "failing"
			m.Reason = st.Reason
			if !st.Until.IsZero() {
				m.Until = st.Until.UTC().Format(time.RFC3339)
			}
		default:
			m.State = "ready"
		}
		var last time.Time
		for _, u := range usage {
			if u.Key == member {
				m.CallsToday += u.Calls
				if u.LastUsed.After(last) {
					last = u.LastUsed
				}
			}
		}
		if !last.IsZero() {
			m.LastUsed = last.UTC().Format(time.RFC3339)
		}
		out = append(out, m)
	}
	return out
}
