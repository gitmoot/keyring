package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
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
	// KeyMissing is true when the service has no stored key and the calling
	// role may store one itself via StoreKey.
	KeyMissing bool `json:"key_missing,omitempty"`
	// StoreKey is the CLI command for the calling role to store the initial
	// key when KeyMissing is true.
	StoreKey string `json:"store_key,omitempty"`
}

// ServiceSettings is the non-secret configuration of a listed service.
type ServiceSettings struct {
	Origin            string                     `json:"origin,omitempty"`
	Auth              string                     `json:"auth,omitempty"`
	Header            string                     `json:"header,omitempty"`
	Param             string                     `json:"param,omitempty"`
	Scheme            string                     `json:"scheme,omitempty"`
	Key               string                     `json:"key,omitempty"`
	KeyPool           bool                       `json:"key_pool,omitempty"`
	KeyValues         int                        `json:"key_values,omitempty"`
	HasTest           bool                       `json:"has_test,omitempty"`
	FixedHeaders      []string                   `json:"fixed_headers,omitempty"`
	ExtraHeaders      []string                   `json:"extra_headers,omitempty"`
	ForwardRole       bool                       `json:"forward_role,omitempty"`
	TLSPin            bool                       `json:"tls_pin,omitempty"`
	OAuth2            *OAuth2Settings            `json:"oauth2,omitempty"`
	ClientCredentials *ClientCredentialsSettings `json:"client_credentials,omitempty"`
	R2                *R2Settings                `json:"r2,omitempty"`

	// WebSocketKeyPath: WebSocket calls get the key at this path in the
	// first message (#255).
	WebSocketKeyPath string `json:"websocket_key_path,omitempty"`
	// WebSocket: WebSocket upgrades are passed on with the key in the
	// handshake (#276).
	WebSocket bool `json:"websocket,omitempty"`
}

// OAuth2Settings holds the public OAuth2 client settings of a service (never
// the client secret or refresh token, and never any path/query on token_url).
type OAuth2Settings struct {
	TokenOrigin string `json:"token_origin,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
}

// ClientCredentialsSettings holds the non-secret configuration of an
// oauth2-client-credentials service (never the client secret).
type ClientCredentialsSettings struct {
	TokenURL string `json:"token_url,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Body     string `json:"body,omitempty"`
}

// R2Settings holds the non-secret configuration of an r2-temp-credentials
// service.
type R2Settings struct {
	AccountID    string `json:"account_id"`
	Bucket       string `json:"bucket"`
	Prefix       string `json:"prefix"`
	Permission   string `json:"permission"`
	TTLSeconds   int    `json:"ttl_seconds"`
	Jurisdiction string `json:"jurisdiction,omitempty"`
	Endpoint     string `json:"endpoint"`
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
	case policy.AuthEVM:
		return "GET " + evmPrefix + name + "/address"
	case policy.AuthAESGCMSeal:
		return "POST " + sealPrefix + name + "/<" + strings.Join(policy.SealOps, "|") + ">"
	case policy.AuthR2TempCredentials:
		return "POST " + r2Prefix + name + "/" + r2CredentialsAction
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
	var usage map[[2]string]keyUsageSummary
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
			var members []string
			keyValues := 0
			if acc, ok := cfg.AccessFor(*role, name); ok && !acc.Expired(now) && cfg.ProjectStopped(svc, now) == "" {
				e.Granted, e.Methods, e.Paths, e.Call = true, acc.EffectiveMethods(), slices.Clone(acc.Paths), serviceCall(name, svc)
				if svc.KeyPool {
					members = policy.PoolMembers(svc, snap.keys, snap.order[svc.Key])
					keyValues = len(members)
					if usage == nil {
						usage = h.poolUsageByServiceKey(now)
					}
					e.Pool = h.servicePoolHealth(name, svc, members, snap, now, usage)
				}
				if h.saveAgentKey != nil {
					if _, err := agentCanStoreKey(cfg, snap.keys, rec.Role, *role, name, now); err == nil {
						e.KeyMissing = true
						e.StoreKey = "keyring store-key --role " + rec.Role + " --service " + name
					}
				}
			}
			if !e.Granted || !svc.KeyPool {
				keyValues = policy.KeyValueCount(svc, snap.keys)
			}
			e.Settings = serviceSettings(svc, keyValues)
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

// urlOrigin returns scheme://host (including port if present), stripping any
// userinfo, path, query, or fragment so embedded URL credentials cannot leak.
func urlOrigin(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

func serviceSettings(svc policy.Service, keyValues int) *ServiceSettings {
	svc.DropUnusedKeyPlace() // an older or hand-edited access file may hold one
	st := &ServiceSettings{
		Origin:      urlOrigin(svc.Base),
		Auth:        svc.Auth,
		Header:      svc.Header,
		Param:       svc.Param,
		Scheme:      svc.Scheme,
		Key:         svc.Key,
		KeyPool:     svc.KeyPool,
		KeyValues:   keyValues,
		HasTest:     svc.TestPath != "",
		ForwardRole: svc.ForwardRole,
		TLSPin:      svc.TLSPinSHA256 != "",

		WebSocketKeyPath: svc.WebSocketKeyPath,
		WebSocket:        svc.WebSocket,
	}
	if len(svc.FixedHeaders) > 0 {
		st.FixedHeaders = slices.Sorted(maps.Keys(svc.FixedHeaders))
	}
	if len(svc.ExtraHeaders) > 0 {
		st.ExtraHeaders = slices.Sorted(maps.Keys(svc.ExtraHeaders))
	}
	if svc.OAuth2 != nil {
		tokenOrigin := urlOrigin(svc.OAuth2.TokenURL)
		if tokenOrigin != "" || svc.OAuth2.ClientID != "" {
			st.OAuth2 = &OAuth2Settings{
				TokenOrigin: tokenOrigin,
				ClientID:    svc.OAuth2.ClientID,
			}
		}
	}
	if svc.ClientCredentials != nil {
		st.ClientCredentials = &ClientCredentialsSettings{
			TokenURL: svc.ClientCredentials.TokenURL,
			ClientID: svc.ClientCredentials.ClientID,
			Scope:    svc.ClientCredentials.Scope,
			Body:     svc.ClientCredentials.EffectiveBody(),
		}
	}
	if svc.R2 != nil {
		st.R2 = &R2Settings{
			AccountID:    svc.R2.AccountID,
			Bucket:       svc.R2.Bucket,
			Prefix:       svc.R2.Prefix,
			Permission:   svc.R2.Permission,
			TTLSeconds:   svc.R2.EffectiveTTL(),
			Jurisdiction: svc.R2.Jurisdiction,
			Endpoint:     svc.R2.Endpoint(),
		}
	}
	return st
}

func (h *Handler) servicePoolHealth(serviceName string, svc policy.Service, members []string, snap *snapshot, now time.Time, usage map[[2]string]keyUsageSummary) []PoolMember {
	if len(members) == 0 {
		return nil
	}
	out := make([]PoolMember, 0, len(members))
	for _, member := range members {
		m := PoolMember{
			Name:  member,
			Label: snap.labels[member],
		}
		if u, ok := usage[[2]string{serviceName, member}]; ok {
			m.CallsToday = u.callsToday
			if !u.lastUsed.IsZero() {
				m.LastUsed = u.lastUsed.UTC().Format(time.RFC3339)
			}
		}
		if unsendableKey(svc, snap.keys[member], snap.keys) != "" {
			m.State = "failing"
			m.Reason = "cannot be sent by this service"
			out = append(out, m)
			continue
		}
		st := h.poolKeyRuntimeStatus(serviceName, member, snap.gens[member], now)
		m.RefusalsToday = st.FailuresToday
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
		out = append(out, m)
	}
	return out
}
