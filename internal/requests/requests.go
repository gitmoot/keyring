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
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/fileutil"
	"github.com/gitmoot/keyring/internal/policy"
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
	// owner picks, and gives the agent full access to it.
	NewService *NewService `json:"new_service,omitempty"`
	// Projects asks for access to whole projects, services added to them
	// later included (#111).
	Projects []string  `json:"projects,omitempty"`
	Note     string    `json:"note,omitempty"`
	From     string    `json:"from"` // the address that filed it
	Filed    time.Time `json:"filed"`
}

// NewService is a service an agent proposes: either a proxy API (where calls
// go and how the key is sent) or a test-network Bitcoin signing service
// (auth bitcoin-psbt-sign with network regtest, testnet or signet). Which key
// is used is never the agent's choice: for a proxy service the owner picks an
// existing key or a name for a key added later when approving; for a Bitcoin
// service approving generates a fresh random key inside the keyring. A test
// path is not part of it: the key page's Test picks among a shared key's
// services, so an agent's path would not reliably test this one; the owner
// sets it on the service page.
type NewService struct {
	Name    string `json:"name"`
	Base    string `json:"base,omitempty"`
	Auth    string `json:"auth"`
	Header  string `json:"header,omitempty"`
	Param   string `json:"param,omitempty"`
	Scheme  string `json:"scheme,omitempty"`
	Network string `json:"network,omitempty"`
}

// IsBitcoin reports whether this proposes a test-network Bitcoin signing service.
func (n NewService) IsBitcoin() bool { return n.Auth == policy.AuthBitcoinPSBTSign }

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

// Check validates the proposed service fields, including Bitcoin network rules.
func (n NewService) Check() error {
	if !n.IsBitcoin() && n.Network != "" {
		return fmt.Errorf("service %s: network is only used with auth bitcoin-psbt-sign", n.Name)
	}
	if n.IsBitcoin() && (n.Base != "" || n.Header != "" || n.Param != "" || n.Scheme != "") {
		return fmt.Errorf("service %s: bitcoin-psbt-sign does not take base, header, param or scheme", n.Name)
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
	return a == b || a != nil && b != nil && *a == *b
}
