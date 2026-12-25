// Package requests keeps access requests that agents file with the keyring
// and the owner approves or declines in the dashboard. A request may also
// propose a new service (#216). A request changes nothing by itself: it is a
// proposal, kept in a file next to the store.
package requests

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/fileutil"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/r2"
)

const (
	// MaxPending bounds the file: an agent filing requests in a loop cannot
	// fill the disk or bury real requests.
	MaxPending  = 20
	maxServices = 30
	maxNote     = 300

	// ErrorCodeAgentExists is the stable machine code when a request supplies a
	// token fingerprint for a role that already exists.
	ErrorCodeAgentExists = "agent_exists"
)

// CodedError carries a stable machine refusal code alongside its human text.
type CodedError struct {
	Code string
	Msg  string
}

func (e *CodedError) Error() string { return e.Msg }

// ErrorCode returns the stable machine code of err, or "" if none.
func ErrorCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

var fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Request asks for an agent (a role) to use some services with full access.
// Fingerprint is set only for a new agent: the SHA-256 of the token the
// agent made on its own machine. A request never changes an existing
// agent's token.
type Request struct {
	ID          string   `json:"id"`
	Role        string   `json:"role"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Services    []string `json:"services"`
	// NewService proposes a service to add; approving adds it with a key the
	// owner picks, and gives the agent the limits it asked for, or full
	// access without them.
	NewService *NewService `json:"new_service,omitempty"`
	// Projects asks for access to whole projects, services added to them
	// later included (#111).
	Projects []string  `json:"projects,omitempty"`
	Note     string    `json:"note,omitempty"`
	From     string    `json:"from"` // the address that filed it
	Filed    time.Time `json:"filed"`
}

// NewService is a service an agent proposes: a proxy API (where calls go and
// how the key is sent), a test-network Bitcoin signing service (auth
// bitcoin-psbt-sign with network regtest, testnet or signet), or a Cloudflare
// R2 temporary-credentials service (auth r2-temp-credentials with r2 settings).
// Which key is used is never the agent's choice: for a proxy or R2 service the
// owner picks an unshared existing key or enters/names a new key when
// approving; for a Bitcoin service approving generates a fresh random key
// inside the keyring. A test path is not part of it: the key page's Test picks
// among a shared key's services, so an agent's path would not reliably test
// this one; the owner sets it on the service page.
type NewService struct {
	Name    string     `json:"name"`
	Base    string     `json:"base,omitempty"`
	Auth    string     `json:"auth"`
	Header  string     `json:"header,omitempty"`
	Param   string     `json:"param,omitempty"`
	Scheme  string     `json:"scheme,omitempty"`
	Network string     `json:"network,omitempty"`
	R2      *r2.Config `json:"r2,omitempty"`
	// ClientCredentials may leave the client ID out: a provider shows ID and
	// secret together, once, so the owner enters both when approving (#308).
	ClientCredentials *policy.ClientCredentials `json:"client_credentials,omitempty"`
	// Limits is all the agent asks for; nil asks for full access (#308).
	Limits *Limits `json:"limits,omitempty"`
}

const (
	maxLimitPaths    = 20
	maxLimitPathSize = 200
)

// Limits is the access a proposal asks for: the methods and paths it needs,
// and optionally a cap on calls per UTC day. The approval card shows it and
// approving grants exactly it.
type Limits struct {
	Methods       []string `json:"methods"`
	Paths         []string `json:"paths"`
	DailyRequests int      `json:"daily_requests,omitempty"`
}

// check refuses limits that would not limit (nothing named) and paths the
// owner's card could not show as they are.
func (l Limits) check() error {
	if len(l.Methods) == 0 || len(l.Paths) == 0 {
		return errors.New("limits name at least one method and one path")
	}
	if len(l.Paths) > maxLimitPaths {
		return fmt.Errorf("limits name at most %d paths", maxLimitPaths)
	}
	for i, m := range l.Methods {
		if slices.Contains(l.Methods[:i], m) {
			return fmt.Errorf("limits: method %q listed twice", m)
		}
	}
	for i, p := range l.Paths {
		if len(p) > maxLimitPathSize || strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return fmt.Errorf("limits: path %q must be printable ASCII without spaces, at most %d characters", p, maxLimitPathSize)
		}
		if strings.ContainsAny(p, `?#;\`) {
			return fmt.Errorf("limits: path %q must be a path only: without a query, #, ; or \\", p)
		}
		if slices.Contains(l.Paths[:i], p) {
			return fmt.Errorf("limits: path %q listed twice", p)
		}
	}
	if err := l.access().Check(); err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	return nil
}

func (l Limits) access() policy.Access {
	return policy.Access{Methods: slices.Clone(l.Methods), Paths: slices.Clone(l.Paths), DailyRequests: l.DailyRequests}
}

// AllPaths reports limits that still allow every path.
func (l Limits) AllPaths() bool { return slices.Contains(l.Paths, "/") }

func (l *Limits) equal(o *Limits) bool {
	if l == nil || o == nil {
		return l == o
	}
	return slices.Equal(l.Methods, o.Methods) && slices.Equal(l.Paths, o.Paths) && l.DailyRequests == o.DailyRequests
}

// LimitedAccess is the grant n asks for, and whether it asked for limits.
func (n NewService) LimitedAccess() (policy.Access, bool) {
	if n.Limits == nil {
		return policy.Access{}, false
	}
	return n.Limits.access(), true
}

// IsBitcoin reports whether this proposes a test-network Bitcoin signing service.
func (n NewService) IsBitcoin() bool { return n.Auth == policy.AuthBitcoinPSBTSign }

// IsR2 reports whether this proposes a Cloudflare R2 temporary-credentials service.
func (n NewService) IsR2() bool { return n.Auth == policy.AuthR2TempCredentials }

// IsClientCredentials reports whether this proposes an oauth2-client-credentials service.
func (n NewService) IsClientCredentials() bool { return n.Auth == policy.AuthOAuth2ClientCredentials }

// NeedsClientID reports a client-credentials proposal without its client ID,
// which the owner then enters with the secret when approving.
func (n NewService) NeedsClientID() bool {
	return n.IsClientCredentials() && n.ClientCredentials != nil && n.ClientCredentials.ClientID == ""
}

// WithClientID is n with the client ID the owner entered.
func (n NewService) WithClientID(id string) NewService {
	cc := *n.ClientCredentials
	cc.ClientID = id
	n.ClientCredentials = &cc
	return n
}

// TokenURLDifferentHost reports whether this client-credentials proposal sends
// the client secret to a different host than the API base URL.
func (n NewService) TokenURLDifferentHost() bool {
	if !n.IsClientCredentials() || n.ClientCredentials == nil {
		return false
	}
	return n.ClientCredentials.DifferentHost(n.Base)
}

// ClientCredentialsBodyLabel returns the token request encoding in plain English.
func (n NewService) ClientCredentialsBodyLabel() string {
	if n.ClientCredentials != nil && n.ClientCredentials.EffectiveBody() == "json" {
		return "JSON"
	}
	return "form"
}

// NetworkLabel is the capitalised test-network name for the approval card.
func (n NewService) NetworkLabel() string {
	switch n.Network {
	case bitcoin.Signet:
		return "Signet"
	case bitcoin.Testnet:
		return "Testnet"
	case bitcoin.Regtest:
		return "Regtest"
	default:
		return n.Network
	}
}

// R2Lifetime formats the effective R2 credential lifetime in plain English.
func (n NewService) R2Lifetime() string {
	ttl := n.R2.EffectiveTTL()
	if ttl%60 == 0 {
		if m := ttl / 60; m == 1 {
			return "1 minute"
		} else {
			return fmt.Sprintf("%d minutes", m)
		}
	}
	return fmt.Sprintf("%d seconds", ttl)
}

// R2Can describes the R2 object permission in plain English for the approval card.
func (n NewService) R2Can() string {
	if n.R2 != nil && n.R2.Permission == r2.PermissionObjectReadOnly {
		return "read and list only"
	}
	return "read, list, write, overwrite and delete"
}

// R2TokenPermission names the Cloudflare R2 API token permission to choose.
func (n NewService) R2TokenPermission() string {
	if n.R2 != nil && n.R2.Permission == r2.PermissionObjectReadOnly {
		return "Object Read Only"
	}
	return "Object Read & Write"
}

// R2JurisdictionLabel returns the non-default jurisdiction name, or "".
func (n NewService) R2JurisdictionLabel() string {
	if n.R2 == nil || n.R2.Jurisdiction == "" || n.R2.Jurisdiction == r2.JurisdictionDefault {
		return ""
	}
	return n.R2.Jurisdiction
}

// Check validates the proposed service fields, including Bitcoin and R2 rules.
func (n NewService) Check() error {
	if !n.IsBitcoin() && n.Network != "" {
		return fmt.Errorf("service %s: network is only used with auth bitcoin-psbt-sign", n.Name)
	}
	if !n.IsR2() && n.R2 != nil {
		return fmt.Errorf("service %s: r2 settings are only used with auth r2-temp-credentials", n.Name)
	}
	if !n.IsClientCredentials() && n.ClientCredentials != nil {
		return fmt.Errorf("service %s: client_credentials settings are only used with auth oauth2-client-credentials", n.Name)
	}
	if n.IsBitcoin() && (n.Base != "" || n.Header != "" || n.Param != "" || n.Scheme != "") {
		return fmt.Errorf("service %s: bitcoin-psbt-sign does not take base, header, param or scheme", n.Name)
	}
	if n.IsR2() && (n.Base != "" || n.Header != "" || n.Param != "" || n.Scheme != "" || n.Network != "") {
		return fmt.Errorf("service %s: r2-temp-credentials does not take base, header, param, scheme or network", n.Name)
	}
	if n.IsClientCredentials() && (n.Header != "" || n.Param != "" || n.Scheme != "" || n.Network != "" || n.R2 != nil) {
		return fmt.Errorf("service %s: oauth2-client-credentials does not take header, param, scheme, network or r2", n.Name)
	}
	if n.Limits != nil {
		if n.IsBitcoin() || n.IsR2() {
			return fmt.Errorf("service %s: %s does not take limits", n.Name, n.Auth)
		}
		if err := n.Limits.check(); err != nil {
			return fmt.Errorf("service %s: %w", n.Name, err)
		}
	}
	if n.NeedsClientID() {
		n = n.WithClientID("ENTERED_WHEN_APPROVING") // the other settings are checked now
	}
	return policy.CheckProposedService(n.Name, n.Service(""))
}

// Service is the service to add, using key.
func (n NewService) Service(key string) policy.Service {
	if n.IsBitcoin() {
		return policy.Service{
			Key:  key,
			Auth: n.Auth,
			Bitcoin: &policy.Bitcoin{
				Network: n.Network,
				Paths:   slices.Clone(bitcoin.TestPresets.Taproot),
			},
		}
	}
	if n.IsR2() {
		var r2Copy *r2.Config
		if n.R2 != nil {
			c := *n.R2
			r2Copy = &c
		}
		return policy.Service{
			Key:  key,
			Auth: n.Auth,
			R2:   r2Copy,
		}
	}
	if n.IsClientCredentials() {
		var ccCopy *policy.ClientCredentials
		if n.ClientCredentials != nil {
			c := *n.ClientCredentials
			ccCopy = &c
		}
		return policy.Service{
			Base:              n.Base,
			Key:               key,
			Auth:              n.Auth,
			ClientCredentials: ccCopy,
		}
	}
	return policy.Service{Base: n.Base, Key: key, Auth: n.Auth, Header: n.Header, Param: n.Param, Scheme: n.Scheme}
}

// SentAs says how the key is sent, for the owner's approval card.
func (n NewService) SentAs() string {
	switch n.Auth {
	case policy.AuthHeader:
		return "header " + n.Header
	case policy.AuthQuery:
		return "query parameter " + n.Param
	}
	return "Authorization: " + n.Service("").AuthorizationScheme()
}

// Plain reports a base that is not HTTPS: the key would cross the network
// unencrypted. The scheme is compared as parsed, so HTTPS:// counts.
func (n NewService) Plain() bool {
	u, err := url.Parse(n.Base)
	return err != nil || u.Scheme != "https"
}

// Store is the requests file. Its methods are safe for concurrent use.
type Store struct {
	path string
	mu   sync.Mutex
}

func Open(path string) *Store { return &Store{path: path} }

func (s *Store) load() ([]Request, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Request
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	return out, nil
}

func (s *Store) save(list []Request) error {
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return fileutil.WriteAtomic(s.path, append(raw, '\n'), 0o600)
}

// Pending lists open requests, oldest first.
func (s *Store) Pending() ([]Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Check validates a request against the running access list: known
// services, a proposed service whose name is free, a fingerprint exactly when
// the agent is new, no token already in use. It is run when filing and again
// when approving.
func Check(r Request, access policy.AccessList) error {
	if !policy.ValidRoleName(r.Role) {
		return fmt.Errorf("role %q: letters, digits, dot, dash or underscore, starting with a letter or digit", r.Role)
	}
	n := len(r.Services) + len(r.Projects)
	if r.NewService != nil {
		n++
	}
	if n == 0 || n > maxServices {
		return fmt.Errorf("ask for 1 to %d services or projects", maxServices)
	}
	if s := r.NewService; s != nil {
		if err := s.Check(); err != nil {
			return err
		}
		if _, taken := access.Services[s.Name]; taken {
			return fmt.Errorf("service %s exists already: ask for access to it with --service instead", s.Name)
		}
	}
	known := map[string]bool{}
	for _, svc := range access.Services {
		if svc.Project != "" {
			known[svc.Project] = true
		}
	}
	for name := range access.Projects {
		known[name] = true
	}
	seenProject := map[string]bool{}
	for _, p := range r.Projects {
		if !known[p] {
			return fmt.Errorf("unknown project %q", p)
		}
		if seenProject[p] {
			return fmt.Errorf("project %q listed twice", p)
		}
		seenProject[p] = true
	}
	seen := map[string]bool{}
	for _, svc := range r.Services {
		if _, ok := access.Services[svc]; !ok {
			return fmt.Errorf("unknown service %q%s", svc, access.DidYouMean(nil, svc, time.Time{}))
		}
		if seen[svc] {
			return fmt.Errorf("service %q listed twice", svc)
		}
		seen[svc] = true
	}
	if len(r.Note) > maxNote {
		return fmt.Errorf("note longer than %d characters", maxNote)
	}
	existing, exists := access.Roles[r.Role]
	switch {
	case exists && r.Fingerprint != "":
		if existing.TokenSHA256 == r.Fingerprint {
			return &CodedError{Code: ErrorCodeAgentExists, Msg: fmt.Sprintf("agent %s already exists; a request cannot change its token", r.Role)}
		}
		return &CodedError{Code: ErrorCodeAgentExists, Msg: fmt.Sprintf("agent %s exists with a different token fingerprint; a request cannot change its token", r.Role)}
	case !exists && !fingerprint.MatchString(r.Fingerprint):
		return fmt.Errorf("new agent %s needs its token's sha256 (64 lowercase hex characters, from keyring new-token)", r.Role)
	}
	for name, role := range access.Roles {
		if r.Fingerprint != "" && role.TokenSHA256 == r.Fingerprint {
			return fmt.Errorf("agent %s already uses this token", name)
		}
	}
	return nil
}

// File adds a checked request and returns it with its ID. A request equal
// to a pending one (same role, fingerprint and services) is not filed twice.
func (s *Store) File(r Request, access policy.AccessList, from string, now time.Time) (Request, error) {
	r.Services = append([]string(nil), r.Services...)
	sort.Strings(r.Services)
	r.Projects = append([]string(nil), r.Projects...)
	sort.Strings(r.Projects)
	if len(r.Projects) == 0 {
		r.Projects = nil
	}
	if err := Check(r, access); err != nil {
		return Request{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load()
	if err != nil {
		return Request{}, err
	}
	for _, p := range list {
		if p.Role == r.Role && p.Fingerprint == r.Fingerprint && slices.Equal(p.Services, r.Services) && slices.Equal(p.Projects, r.Projects) && sameNewService(p.NewService, r.NewService) {
			return p, nil
		}
		if r.Fingerprint != "" && p.Role == r.Role && p.Fingerprint != r.Fingerprint {
			return Request{}, fmt.Errorf("a request for new agent %s with another token is already waiting; the owner answers it first", r.Role)
		}
	}
	if len(list) >= MaxPending {
		return Request{}, fmt.Errorf("%d requests are already waiting for the owner", MaxPending)
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return Request{}, err
	}
	r.ID, r.From, r.Filed = hex.EncodeToString(id), from, now.UTC()
	if err := s.save(append(list, r)); err != nil {
		return Request{}, err
	}
	return r, nil
}

// Take removes and returns the request with id, if it is pending.
func (s *Store) Take(id string) (Request, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load()
	if err != nil {
		return Request{}, false, err
	}
	for i, r := range list {
		if r.ID == id {
			return r, true, s.save(append(list[:i], list[i+1:]...))
		}
	}
	return Request{}, false, nil
}

func sameNewService(a, b *NewService) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Name == b.Name &&
		a.Base == b.Base &&
		a.Auth == b.Auth &&
		a.Header == b.Header &&
		a.Param == b.Param &&
		a.Scheme == b.Scheme &&
		a.Network == b.Network &&
		(a.R2 == b.R2 || (a.R2 != nil && b.R2 != nil && *a.R2 == *b.R2)) &&
		a.ClientCredentials.Equal(b.ClientCredentials) &&
		a.Limits.equal(b.Limits)
}
