// Package server is the keyring's proxy: it checks each request against the
// rules, adds the service's key, forwards the request, hides the key if the
// service echoes it, and writes one audit line.
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gitmoot/keyring/internal/framing"
	"github.com/gitmoot/keyring/internal/gcloudexec"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/store"
	"github.com/gitmoot/keyring/internal/workspace"
)

const (
	// TokenHeader carries the caller's role token. It is never forwarded.
	TokenHeader = "X-Keyring-Token"
	HealthPath  = "/_keyring/health"
	// RequestsPath takes access requests from the allowed sources (POST, JSON
	// {"role","fingerprint","services","note"}). The owner approves them in
	// the dashboard; filing one grants nothing.
	RequestsPath = "/_keyring/requests"
)

// Handler serves proxied API calls.
type Handler struct {
	// snap holds the rules, access list and keys in use. Each request reads
	// it once, so a reload never mixes old and new settings in one request.
	snap atomic.Pointer[snapshot]
	// requests, when set, takes access requests at RequestsPath.
	requests *requests.Store
	// pool is what is known about each value of a pooled key.
	pool poolBook
	// auditSearch lets one audit search (AuditPath) run at a time.
	auditSearch sync.Mutex
	audit       io.Writer
	client      *http.Client
	// pinned holds one client per tls_pin_sha256 value (see clientFor).
	pinned sync.Map
	now    func() time.Time

	mu     sync.Mutex
	day    string
	counts map[[2]string]int
	// bytes counts tunnel bytes per role and service on day.
	bytes map[[2]string]int64

	// dialProxy reaches a person's proxy (dialPublic outside tests).
	dialProxy proxyDialer

	usage usageBook

	oauth         oauthCache
	oauthNotices  oauthNoticesBook
	google        googleCache
	googleHistory googleHistory
	bitcoinSpend  bitcoinSpend
	evmOrders     evmOrders
	// bitfinexNonces serializes the Bitfinex calls of each API key and
	// numbers them (sendBitfinex), saved in <store>.bitfinex-nonces.json.
	bitfinexNonces bitfinexNonces
	seal           sealBook
	// Set before serving: the container seals SDK changes before token use.
	googleCommand func(context.Context, policy.GoogleAccount, *gcloudexec.RenewalTrace) (string, error)
	// Set before serving in the container: seals Google's answer to call
	// seq (refused on 401, accepted below 400) with the login, within ctx.
	googleRefusal func(ctx context.Context, a policy.GoogleAccount, refused bool, seq uint64)
	// Set before serving: persists a rotated OAuth2 refresh token through
	// the single store-writer lock and fence.
	saveRefreshToken func(service, keyName string, expected policy.OAuth2, oldToken, newToken string) (bool, error)
	// Set before serving in an instance: records a provider rejection or
	// successful renewal in sealed state so status survives restarts.
	onOAuthResult func(keyName, refresh, secret string, rejected bool, reason string)
	// Set before serving: persists an agent-supplied key for an empty service
	// through the single store-writer lock and fence.
	saveAgentKey AgentKeySaver

	auditMu   sync.Mutex
	workspace workspace.Boundary // fixed before serving in container mode
}

// SetOAuthRefreshSaver installs the single-writer callback used to persist
// rotated OAuth2 refresh tokens returned by a token endpoint. Must be set
// before serving.
func (h *Handler) SetOAuthRefreshSaver(fn func(service, keyName string, expected policy.OAuth2, oldToken, newToken string) (bool, error)) {
	h.saveRefreshToken = fn
}

// SetOAuthResult installs the callback invoked when an OAuth2 token endpoint
// rejects a refresh token or client (rejected=true) or issues an access token
// (rejected=false). Transient failures do not invoke it. Must be set before
// serving.
func (h *Handler) SetOAuthResult(fn func(keyName, refresh, secret string, rejected bool, reason string)) {
	h.onOAuthResult = fn
}

// SetGoogleCommand installs the container credential boundary before serving.
// File-mode hosts keep the existing isolated subprocess path.
func (h *Handler) SetGoogleCommand(command func(context.Context, policy.GoogleAccount, *gcloudexec.RenewalTrace) (string, error)) {
	h.googleCommand = command
}

// SetGoogleRefusal installs the container's record of Google refusing (401)
// or accepting the tokens of a binding, before serving.
func (h *Handler) SetGoogleRefusal(record func(ctx context.Context, a policy.GoogleAccount, refused bool, seq uint64)) {
	h.googleRefusal = record
}

type snapshot struct {
	config *policy.Config
	keys   map[string]string
	// order is each key's list order of its value names (key -> parts),
	// kept by the dashboard; a pool tries the values in this order. It is
	// published with keys, so a request never pairs renamed values with an
	// old order.
	order map[string][]string
	// labels maps a full store key name (e.g. "GEMINI_KEY.2" or "GEMINI_KEY")
	// to its dashboard label, shown in pool health for granted services.
	labels map[string]string
	// gens numbers each value in keys; it changes whenever the value does
	// (poolBook.generations), so pool state is tied to one stored value.
	gens               map[string]uint64
	appleAdsKey        *ecdsa.PrivateKey
	appStoreConnectKey *ecdsa.PrivateKey
	// signInWithAppleKeys holds the parsed key of each sign-in-with-apple-sign
	// service; a missing or unusable key is nil.
	signInWithAppleKeys map[string]*ecdsa.PrivateKey
	// apns holds a token minter per apns service; one whose key and identity
	// are unchanged is carried over by Swap, cached token included.
	apns map[string]*apnsSigner
	// refusedValues are the values of keys that policy.RefuseStoredKeys
	// refuses (refusedValues), with the error a call is refused with for
	// one: a service never sends one (sendsRefusedKey).
	refusedValues map[string]error
	// ccValues maps each stored secret value of an oauth2-client-credentials
	// service to the ClientCredentials settings that own it (#306).
	ccValues map[string][]*policy.ClientCredentials
	// bitcoinKeyClash names, per Bitcoin signing service whose key also
	// signs on the other side of mainnet, that other service
	// (policy.AccessList.BitcoinKeyOnOtherNetwork): it signs nothing.
	bitcoinKeyClash map[string]string
	// seal indexes each seal service's keys (indexSeal); rebuilt whenever
	// the keys or their order change.
	seal map[string]sealIndex
}

// New builds a handler. keys maps key names to values; audit receives one JSON
// line per call.
func New(config *policy.Config, keys map[string]string, audit io.Writer) *Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Never send keys through an environment-configured proxy.
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 5 * time.Minute
	h := &Handler{
		audit: audit,
		client: &http.Client{
			Transport: transport,
			// A redirect could point anywhere; hand it back to the caller.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:       time.Now,
		counts:    map[[2]string]int{},
		bytes:     map[[2]string]int64{},
		dialProxy: dialPublic,
	}
	h.Swap(config, keys)
	return h
}

// errTLSPin is the handshake error for a certificate that does not match the
// service's tls_pin_sha256.
var errTLSPin = errors.New("upstream certificate does not match tls_pin_sha256")

// pinnedTLSConfig trusts exactly the leaf certificate whose DER SHA-256 is
// want; a nil want trusts nothing.
func pinnedTLSConfig(want []byte) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Chain and hostname checks are replaced by the exact pin below.
		InsecureSkipVerify: true,
		// VerifyConnection runs on every handshake, resumed ones included.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(want) != sha256.Size || len(cs.PeerCertificates) == 0 {
				return errTLSPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errTLSPin
			}
			return nil
		},
	}
}

// clientFor returns the client for svc: the shared one (system CA roots) for
// an unpinned service, or one that trusts exactly the pinned certificate.
func (h *Handler) clientFor(svc policy.Service) *http.Client {
	if svc.TLSPinSHA256 == "" {
		return h.client
	}
	if c, ok := h.pinned.Load(svc.TLSPinSHA256); ok {
		return c.(*http.Client)
	}
	// validate() refuses malformed pins; one that slipped through trusts
	// nothing rather than falling back to no check.
	want, _ := hex.DecodeString(svc.TLSPinSHA256)
	transport := h.client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = pinnedTLSConfig(want)
	c, _ := h.pinned.LoadOrStore(svc.TLSPinSHA256, &http.Client{Transport: transport, CheckRedirect: h.client.CheckRedirect})
	return c.(*http.Client)
}

// Config returns the settings in use.
func (h *Handler) Config() *policy.Config { return h.snap.Load().config }

// TestView binds the settings in force, a store read taken alongside them,
// and the APIKEY:SECRET values the proxy signs Bitfinex calls with from the
// same snapshot, so TestKey and SendNotice always judge refusals against
// all three together.
type TestView struct {
	config *policy.Config
	keys   map[string]string
	live   map[string]bool
	liveCC map[string][]*policy.ClientCredentials
}

// Config returns the settings bound to v.
func (v TestView) Config() *policy.Config { return v.config }

// Keys returns the stored values bound to v.
func (v TestView) Keys() map[string]string { return v.keys }

// TestView captures the settings in use and the APIKEY:SECRET values the
// proxy signs Bitfinex calls with now from one snapshot, bound to keys (the
// store read taken alongside it). Pass the returned view to TestKey or
// SendNotice.
func (h *Handler) TestView(keys map[string]string) TestView {
	snap := h.snap.Load()
	return TestView{
		config: snap.config,
		keys:   keys,
		live:   snap.config.BitfinexValues(snap.keys),
		liveCC: snap.config.ClientCredentialsValues(snap.keys),
	}
}

// CheckStoredKeyChange refuses settings next with stored values keys when,
// compared with the settings and keys in use, they add a use of a stored
// Bitcoin key by a service other than a Bitcoin signing service
// (policy.CheckAddedStoredKeys). A use already in force is refused at
// request time instead, and blocks no change.
func (h *Handler) CheckStoredKeyChange(next policy.AccessList, keys map[string]string) error {
	in := h.snap.Load()
	return next.CheckAddedStoredKeys(keys, in.config.AccessList, in.keys, in.config.NotifyTokenKey())
}

// SetValueOrder sets each key's list order of its value names (key ->
// parts), which key pools try in that order from the next call on. A seal
// key's first value is the one encrypt uses: an order that can change it
// is set inside SealFence, with the store write it follows.
func (h *Handler) SetValueOrder(order map[string][]string) {
	h.pool.mu.Lock()
	defer h.pool.mu.Unlock()
	next := *h.snap.Load()
	next.order = order
	next.seal = indexSeal(next.config, next.keys, order)
	h.snap.Store(&next)
}

// SetValueMeta sets value order and labels together in one snapshot.
func (h *Handler) SetValueMeta(order map[string][]string, labels map[string]string) {
	h.pool.mu.Lock()
	defer h.pool.mu.Unlock()
	next := *h.snap.Load()
	next.order = order
	next.labels = labels
	next.seal = indexSeal(next.config, next.keys, order)
	h.snap.Store(&next)
}

// Swap replaces the settings and keys for every later request, keeping the
// value order and labels. config must be validated. Requests already running
// keep what they started with; daily counts carry over. A change that can
// retire a seal value or service is published inside SealFence, with its store
// write.
func (h *Handler) Swap(config *policy.Config, keys map[string]string) {
	h.SwapWithMeta(config, keys, nil, nil)
}

// SwapWithOrder is Swap with a new value order, published together.
func (h *Handler) SwapWithOrder(config *policy.Config, keys map[string]string, order map[string][]string) {
	h.SwapWithMeta(config, keys, order, nil)
}

// SwapWithMeta is Swap with optional new value order and labels, published
// together in one snapshot. A nil order or nil labels keeps the previous one.
func (h *Handler) SwapWithMeta(config *policy.Config, keys map[string]string, order map[string][]string, labels map[string]string) {
	if old := h.snap.Load(); old != nil {
		if order == nil {
			order = old.order
		}
		if labels == nil {
			labels = old.labels
		}
	}
	snap := &snapshot{
		config:        config,
		keys:          keys,
		order:         order,
		labels:        labels,
		refusedValues: refusedValues(keys, config.BitfinexValues(keys)),
		ccValues:      config.ClientCredentialsValues(keys),
	}
	if svc, ok := config.Services["apple-ads"]; ok && svc.Auth == policy.AuthAppleAdsSign {
		snap.appleAdsKey = parseAppleSigningKey(keys[svc.Key])
	}
	if svc, ok := config.Services["appstoreconnect"]; ok && svc.Auth == policy.AuthAppStoreConnectSign {
		snap.appStoreConnectKey = parseAppleSigningKey(keys[svc.Key])
	}
	snap.signInWithAppleKeys = map[string]*ecdsa.PrivateKey{}
	snap.bitcoinKeyClash = map[string]string{}
	snap.seal = indexSeal(config, keys, order)
	for name, svc := range config.Services {
		if svc.Auth == policy.AuthSignInWithAppleSign {
			snap.signInWithAppleKeys[name] = parseAppleSigningKey(keys[svc.Key])
		}
		if other := config.BitcoinKeyOnOtherNetwork(name, keys); other != "" {
			snap.bitcoinKeyClash[name] = other
		}
	}
	old := h.snap.Load()
	var previous map[string]*apnsSigner
	if old != nil {
		previous = old.apns
	}
	snap.apns = apnsSigners(config, keys, previous)
	// Published with the pool locked: an answer is recorded only for the
	// value generation stored when it is recorded (poolEntry).
	h.pool.mu.Lock()
	snap.gens = h.pool.generations(h.snap.Load(), keys)
	h.snap.Store(snap)
	h.pool.mu.Unlock()
	if old != nil {
		h.forgetChangedOAuthClients(old, snap)
	}
	h.retainOAuth(config, keys)
	h.retainGoogle(config)
	h.pruneOAuthNotices(config, keys)
}

type auditRecord struct {
	Time    string `json:"time"`
	Source  string `json:"source"`
	Role    string `json:"role,omitempty"`
	Service string `json:"service,omitempty"`
	// Project is the service's project, if it has one (#111).
	Project string `json:"project,omitempty"`
	Method  string `json:"method"`
	Path    string `json:"path,omitempty"`
	Status  int    `json:"status"`
	Bytes   int64  `json:"bytes"`
	Ms      int64  `json:"ms"`
	Note    string `json:"note,omitempty"`
	// Key, KeyLabel and Attempts, for a key-pool service: the store key
	// (never its value) that sent the call, its dashboard label at the time
	// of the call (#253: labels can change later), and how many values were
	// tried.
	Key      string `json:"key,omitempty"`
	KeyLabel string `json:"key_label,omitempty"`
	Attempts int    `json:"attempts,omitempty"`
	// Digest and TrustedComment record what a minisign-sign request asked
	// to sign (BLAKE2b-512 hex, as b2sum prints it).
	Digest         string `json:"digest,omitempty"`
	TrustedComment string `json:"trusted_comment,omitempty"`
	// Bitcoin records one PSBT signature: network, txid, inputs signed and
	// the sats it spends (#187).
	Bitcoin *BitcoinAudit `json:"bitcoin,omitempty"`
	// R2 records one minted R2 temporary credential without any secret (#287).
	R2 *R2Audit `json:"r2,omitempty"`
}

// SetRequests turns on RequestsPath, filing into store. Call before serving.
func (h *Handler) SetRequests(store *requests.Store) { h.requests = store }

func (h *Handler) fileRequest(w http.ResponseWriter, r *http.Request, snap *snapshot, from string, now time.Time) {
	rec := auditRecord{Time: now.UTC().Format(time.RFC3339), Source: from, Method: r.Method, Path: RequestsPath}
	defer func() { h.writeAudit(rec) }()
	fail := func(status int, msg string) {
		rec.Status, rec.Note = status, msg
		http.Error(w, http.StatusText(status)+": "+msg, status)
	}
	if h.requests == nil {
		fail(http.StatusNotFound, "access requests are off")
		return
	}
	if r.Method != http.MethodPost {
		fail(http.StatusMethodNotAllowed, "POST a JSON request")
		return
	}
	var req requests.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err == nil {
		if _, extra := dec.Token(); extra != io.EOF {
			err = errors.New("data after the request")
		}
	}
	if err != nil {
		fail(http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	req.Fingerprint = strings.ToLower(req.Fingerprint)
	filed, err := h.requests.File(req, snap.config.AccessList, from, now)
	if err != nil {
		if code := requests.ErrorCode(err); code != "" {
			rec.Status, rec.Note = http.StatusBadRequest, err.Error()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "code": code})
			return
		}
		fail(http.StatusBadRequest, err.Error())
		return
	}
	asked := append(append([]string(nil), filed.Services...), projectLabels(filed.Projects)...)
	if s := filed.NewService; s != nil {
		if s.IsBitcoin() {
			asked = append(asked, "new-service:"+s.Name+"=bitcoin:"+s.Network)
		} else if s.IsR2() && s.R2 != nil {
			asked = append(asked, "new-service:"+s.Name+"=r2:"+s.R2.Bucket+"/"+s.R2.Prefix)
		} else if s.IsClientCredentials() && s.ClientCredentials != nil {
			asked = append(asked, "new-service:"+s.Name+"=oauth2-client-credentials:"+s.Base)
		} else {
			asked = append(asked, "new-service:"+s.Name+"="+s.Base)
		}
	}
	rec.Status, rec.Role, rec.Note = http.StatusAccepted, filed.Role, "request "+filed.ID+" filed: "+strings.Join(asked, ",")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"id": filed.ID, "status": "waiting for the owner to approve it in the dashboard"})
}

// caller is the role whose token a call carries, as snap has it at now:
// 401 and its note when no role has the token or the role expired. name
// is set once the token is known, for the audit line.
func (snap *snapshot) caller(token string, now time.Time) (name string, role policy.Role, status int, note string) {
	name, role, ok := snap.config.RoleForToken(token)
	if !ok {
		return "", role, http.StatusUnauthorized, "unknown role token"
	}
	if role.Expired(now) {
		return name, role, http.StatusUnauthorized, "role expired"
	}
	return name, role, 0, ""
}

// grant is the grant of role (named name) on service, with the service, as
// snap has them at now: 403 and its note when the role may not see the
// service, has no grant on it, the grant expired or the service's project
// stopped. The service is set whenever it exists, for the audit line.
func (snap *snapshot) grant(name string, role policy.Role, service string, now time.Time) (policy.Service, policy.Access, int, string) {
	svc, known := snap.config.Services[service]
	access, allowed := snap.config.AccessFor(role, service)
	switch {
	// A service this role may not even see (a client-owned project's) gets
	// the same answer as a name that is not a service.
	case !known || !snap.config.ServiceVisible(&role, service, now):
		return svc, access, http.StatusForbidden, "no service named " + truncate(service, 64) + snap.config.DidYouMean(&role, service, now) +
			"; list them with: keyring services --role " + name + " [--search WORDS]"
	case !allowed:
		return svc, access, http.StatusForbidden, "role may not use this service; " + askHint(name, service)
	case access.Expired(now):
		return svc, access, http.StatusForbidden, "access to this service expired"
	}
	// A paused or expired project refuses every call to its services before
	// any key is used or any quota is spent; keys and access stay as they are.
	if why := snap.config.ProjectStopped(svc, now); why != "" {
		return svc, access, http.StatusForbidden, projectStoppedNote(svc.Project, why)
	}
	return svc, access, 0, ""
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	snap := h.snap.Load()
	addr, ok := remoteAddr(r.RemoteAddr)
	if !ok || !snap.config.SourceAllowed(addr) {
		// Not logged: a stranger could otherwise fill the audit log.
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.Path == HealthPath {
		_, _ = io.WriteString(w, "ok\n")
		return
	}
	if r.URL.Path == RequestsPath {
		h.fileRequest(w, r, snap, addr.String(), start)
		return
	}
	if r.URL.Path == ServicesPath {
		h.listServices(w, r, snap, addr.String(), start)
		return
	}
	if strings.HasPrefix(r.URL.Path, KeysPrefix) {
		h.storeAgentKey(w, r, snap, addr.String(), start)
		return
	}
	var abort bool
	defer func() {
		if abort {
			panic(http.ErrAbortHandler)
		}
	}()
	rec := auditRecord{Time: start.UTC().Format(time.RFC3339), Source: addr.String(), Method: r.Method}
	defer func() {
		rec.Ms = h.now().Sub(start).Milliseconds()
		h.writeAudit(rec)
		if _, known := snap.config.Services[rec.Service]; known && rec.Role != "" {
			h.usage.record(rec.Role, rec.Service, rec.Key, rec.Status, start)
		}
	}()
	// sealOp is set once the path is a seal call: every refusal from then
	// on is JSON {"error": ...}, as serveSeal's are.
	var sealOp string
	var evmMethod string
	fail := func(status int, note string) {
		rec.Status, rec.Note = status, note
		if sealOp != "" || evmMethod != "" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": note})
			return
		}
		http.Error(w, http.StatusText(status)+": "+note, status)
	}

	roleName, role, status, note := snap.caller(r.Header.Get(TokenHeader), start)
	rec.Role = roleName
	if status != 0 {
		fail(status, note)
		return
	}
	if r.URL.Path == AuditPath {
		h.serveAuditSearch(w, r, snap, role.AuditRead, &rec, fail)
		return
	}
	if r.URL.Path == UsagePath {
		h.serveRoleUsage(w, r, roleName, role.UsageRead, &rec, fail)
		return
	}
	var accountID string
	var accountErr error
	r, accountID, accountErr = workspaceRequest(r)
	if accountErr != nil {
		rec.Note = "invalid account path"
		rec.Status = workspace.WriteError(w, accountErr)
		return
	}
	if accountID != "" && h.workspace == nil {
		rec.Status, rec.Note = http.StatusNotFound, "accounts unavailable"
		workspace.WriteError(w, workspace.Failure(http.StatusNotFound, "accounts_unavailable"))
		return
	}
	service, rest, ok := splitPath(r.URL, snap.config.Services, func(name string) bool {
		_, granted := snap.config.AccessFor(role, name)
		return granted
	})
	var signingKey *ecdsa.PrivateKey
	var signMessage []byte
	var minisignReq minisignRequest
	var bitcoinAction string
	var bitcoinSign bitcoinSignRequest
	var bitcoinQuery bitcoinAddressQuery
	var signingAuth string
	switch r.URL.Path {
	case appleAdsSignPath:
		service, rest, ok = "apple-ads", "/", true
		signingAuth, signingKey = policy.AuthAppleAdsSign, snap.appleAdsKey
	case appStoreConnectSignPath:
		service, rest, ok = "appstoreconnect", "/", true
		signingAuth, signingKey = policy.AuthAppStoreConnectSign, snap.appStoreConnectKey
	}
	if signService := ed25519SignService(r.URL.Path); signService != "" && signingAuth == "" {
		service, rest, ok = signService, "/", true
		signingAuth = policy.AuthEd25519Sign
		// The same path shape signs a Sign in with Apple client secret when
		// that is what the named service is.
		if svc, exists := snap.config.Services[signService]; exists && svc.Auth == policy.AuthSignInWithAppleSign {
			signingAuth, signingKey = policy.AuthSignInWithAppleSign, snap.signInWithAppleKeys[signService]
		}
	}
	if signService := minisignService(r.URL.Path); signService != "" && signingAuth == "" {
		service, rest, ok = signService, "/", true
		signingAuth = policy.AuthMinisignSign
	}
	if signService, action := bitcoinRoute(r.URL.Path); signService != "" && signingAuth == "" {
		// The action is the path a grant may limit: "/sign-psbt" or
		// "/addresses".
		service, rest, ok = signService, "/"+action, true
		signingAuth, bitcoinAction = policy.AuthBitcoinPSBTSign, action
	}
	if signService, op, method := evmRoute(r.URL.Path, r.Method); signService != "" && signingAuth == "" {
		service, rest, ok = signService, op, true
		signingAuth, evmMethod = policy.AuthEVM, method
	}
	if signService, op := sealRoute(r.URL.Path); signService != "" && signingAuth == "" {
		// The operation is the path a grant may limit: "/encrypt", ...
		service, rest, ok = signService, "/"+op, true
		signingAuth, sealOp = policy.AuthAESGCMSeal, op
	}
	if signService, r2OK := r2Route(r.URL.Path); r2OK && signingAuth == "" {
		service, rest, ok = signService, "/"+r2CredentialsAction, true
		signingAuth = policy.AuthR2TempCredentials
	}
	signing := signingAuth != ""
	rec.Service, rec.Path = service, rest
	if !ok {
		fail(http.StatusBadRequest, "path must be /<service>/<path> in plain printable ASCII, without .., ;, % after decoding, or encoded / . \\")
		return
	}
	svc, access, status, note := snap.grant(roleName, role, service, start)
	// Every audit line for a project's service names the project, the
	// refusals below included (#111).
	rec.Project = svc.Project
	if status != 0 {
		fail(status, note)
		return
	}
	if signing {
		bitcoinAddresses := bitcoinAction == bitcoinAddressesAction
		if r.URL.EscapedPath() != r.URL.Path || (r.URL.RawQuery != "" || r.URL.ForceQuery) && !bitcoinAddresses {
			fail(http.StatusBadRequest, "signing requires the exact path without a query")
			return
		}
		minisignExport := signingAuth == policy.AuthMinisignSign && r.Method == http.MethodGet
		if signingAuth == policy.AuthEVM {
			if r.Method != evmMethod {
				fail(http.StatusMethodNotAllowed, "method not allowed for this EVM operation")
				return
			}
		} else if bitcoinAddresses {
			if r.Method != http.MethodGet {
				fail(http.StatusMethodNotAllowed, "bitcoin addresses requires GET")
				return
			}
		} else if r.Method != http.MethodPost && !minisignExport {
			fail(http.StatusMethodNotAllowed, "signing requires POST")
			return
		}
		if svc.Auth != signingAuth {
			fail(http.StatusForbidden, "service is not configured for signing")
			return
		}
		if signingAuth == policy.AuthEd25519Sign {
			var reqErr error
			signMessage, reqErr = decodeEd25519Request(r.Body)
			if reqErr != nil {
				fail(http.StatusBadRequest, reqErr.Error())
				return
			}
		} else if signingAuth == policy.AuthMinisignSign && !minisignExport {
			var reqErr error
			minisignReq, reqErr = decodeMinisignRequest(r.Body, svc.Minisign.TrustedCommentPrefix)
			if reqErr != nil {
				fail(http.StatusBadRequest, reqErr.Error())
				return
			}
			rec.Digest, rec.TrustedComment = minisignReq.DigestHex, minisignReq.TrustedComment
		} else if bitcoinAddresses {
			var reqErr error
			if bitcoinQuery, reqErr = decodeBitcoinAddresses(r.URL.RawQuery); reqErr != nil {
				fail(http.StatusBadRequest, reqErr.Error())
				return
			}
		} else if bitcoinAction == bitcoinSignAction {
			var reqErr error
			if bitcoinSign, reqErr = decodeBitcoinSign(r.Body); reqErr != nil {
				fail(http.StatusBadRequest, reqErr.Error())
				return
			}
		} else if signingAuth == policy.AuthAESGCMSeal || signingAuth == policy.AuthEVM {
			// Read the body only after the operation is known granted.
		} else if signingAuth == policy.AuthR2TempCredentials {
			if reqErr := decodeR2CredentialsRequest(r.Body); reqErr != nil {
				fail(http.StatusBadRequest, reqErr.Error())
				return
			}
		} else {
			var probe [1]byte
			if n, err := io.ReadFull(r.Body, probe[:]); n != 0 || err != io.EOF {
				fail(http.StatusBadRequest, "signing requires an empty body")
				return
			}
		}
	} else if svc.SignOnly() {
		fail(http.StatusForbidden, "sign-only service cannot proxy requests")
		return
	}
	if svc.Auth == policy.AuthGcloudLogin {
		fail(http.StatusForbidden, "Google login is a consent-only service")
		return
	}
	if snap.config.ContainerMode && svc.Auth == policy.AuthGcloud {
		var prefixes []string
		methodAllowed := r.Method == http.MethodGet || r.Method == http.MethodPost
		switch service {
		case "google-me-drive":
			prefixes = []string{"/about", "/files", "/changes", "/drives"}
		case "google-me-upload":
			prefixes = []string{"/files"}
			methodAllowed = r.Method == http.MethodPost || r.Method == http.MethodPatch
		case "google-me-sheets":
			prefixes = []string{"/spreadsheets"}
		}
		pathAllowed := false
		for _, prefix := range prefixes {
			if rest == prefix || strings.HasPrefix(rest, prefix+"/") {
				pathAllowed = true
				break
			}
		}
		if !methodAllowed || !pathAllowed {
			fail(http.StatusForbidden, "request is outside the container Google API boundary")
			return
		}
		if _, connected := snap.config.GoogleAccounts[svc.GoogleAccount]; !connected {
			fail(http.StatusServiceUnavailable, "Google account is not connected; use its private connection page")
			return
		}
		for _, segment := range strings.Split(rest, "/") {
			if segment == "permissions" {
				fail(http.StatusForbidden, "Google permission-management endpoints are not allowed")
				return
			}
		}
		if service == "google-me-upload" {
			const uploadLimit = 17 << 20
			if r.ContentLength > uploadLimit {
				fail(http.StatusRequestEntityTooLarge, "Google upload exceeds the request limit")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, uploadLimit)
		}
	}
	// Other services keep forwarding every path, /_tunnel included.
	tunnel := svc.Auth == policy.AuthEgressProxy
	if tunnel && rest != TunnelPath {
		fail(http.StatusNotFound, "an egress-proxy service only opens tunnels at /<service>/_tunnel")
		return
	}
	// A Bitfinex call other than POST, or a withdrawal, is refused at once,
	// whatever the grant says, before the body is read or the call
	// counted, judged on the method and URL that would be signed and sent;
	// that same URL is the one sent. The answer closes the connection: on
	// a connection kept open, Go reads the unread body before it answers,
	// and waits as long as the caller holds the body back.
	var bfxChecked bitfinexCall
	if svc.Auth == policy.AuthBitfinex {
		var refusal *bitfinexRefusal
		checked, err := bitfinexCheck(svc, r.Method, rest, r.URL.RawQuery)
		if errors.As(err, &refusal) {
			w.Header().Set("Connection", "close")
			if refusal == errBitfinexMethod {
				w.Header().Set("Allow", http.MethodPost)
			}
			fail(refusal.status, refusal.note)
			return
		}
		bfxChecked = checked
	}
	if svc.Auth == policy.AuthOAuth2ClientCredentials {
		if svc.ClientCredentials == nil || isTokenEndpoint(outboundURL(svc, rest), svc.ClientCredentials.TokenURL) {
			w.Header().Set("Connection", "close")
			fail(http.StatusForbidden, errTokenEndpoint.Error())
			return
		}
	}
	if !access.AllowsMethod(r.Method) {
		fail(http.StatusForbidden, "method not allowed for this role")
		return
	}
	if !access.AllowsPath(rest) {
		fail(http.StatusForbidden, "path not allowed for this role")
		return
	}
	if signingAuth == policy.AuthAESGCMSeal {
		h.serveSeal(w, r, service, access, sealOp, &rec)
		return
	}
	if signingAuth == policy.AuthEVM {
		h.serveEVM(w, r, snap, access, &rec, fail)
		return
	}
	var selected *workspace.Selection
	if h.workspace != nil && workspace.Service(service) {
		var err error
		selected, err = h.workspace.Acquire(r.Context(), accountID, r.Header.Get(workspace.GenerationHeader), roleName, r.Header.Get(TokenHeader), service, r.Method, rest)
		if err != nil {
			rec.Note = "account selection refused"
			rec.Status = workspace.WriteError(w, err)
			return
		}
		if selected != nil {
			svc = selected.Service
			access.DailyRequests = selected.DailyRequests
		}
	}
	releaseAccount := func() {
		if selected != nil && selected.Release != nil {
			selected.Release()
			selected.Release = nil
		}
	}
	defer releaseAccount()
	key := snap.keys[svc.Key]
	if selected != nil {
		key = selected.Refresh
	}
	members := policy.PoolMembers(svc, snap.keys, snap.order[svc.Key])
	if len(members) > 0 {
		key = snap.keys[members[0]]
	}
	// A pool sends only the values that can go out; one with a line break
	// is skipped (the key page shows it failing). The Cloudflare asset
	// upload sends the caller's token and no pool value, so it takes no part
	// in the pool.
	var pool []string
	if len(members) > 0 && !cloudflareAssetsUpload(svc, r.Method, rest) {
		if pool = sendable(svc, members, snap.keys); len(pool) == 0 {
			base, _ := store.SplitPart(svc.Key)
			fail(http.StatusServiceUnavailable, "no value of stored key "+base+" can be sent: each contains a line break or control character; replace them in the dashboard")
			return
		}
		key = snap.keys[pool[0]]
	}
	if key == "" && svc.Auth != policy.AuthGcloud {
		fail(http.StatusServiceUnavailable, "key not loaded")
		return
	}
	for _, name := range svc.ExtraHeaders {
		if snap.keys[name] == "" {
			fail(http.StatusServiceUnavailable, "key not loaded")
			return
		}
	}
	// Changes never let a service other than a Bitcoin signing service use
	// a Bitcoin key (policy.CheckStoredKeys), but settings and a store
	// loaded as they are (serve, a reload, an unlocked instance) may: such
	// a call is refused here, before anything is sent or charged.
	if err := snap.sendsRefusedKey(svc, key, members); err != nil {
		fail(http.StatusServiceUnavailable, err.Error())
		return
	}
	// A Bitfinex value is "APIKEY:SECRET"; a malformed one is named, never
	// shown, and nothing is sent or charged.
	var bfxKey bitfinexKey
	if svc.Auth == policy.AuthBitfinex {
		var valid bool
		if bfxKey, valid = parseBitfinexKey(key); !valid {
			fail(http.StatusBadGateway, "stored key "+svc.Key+" is not APIKEY:SECRET (two nonempty parts without spaces); replace it in the dashboard")
			return
		}
	}
	// A key that goes in a header must be a legal header value. Go refuses to
	// send one with a line break or control character, and that used to come
	// back as "upstream unreachable"; say what is wrong and name the key, never
	// its text (#109). Nothing was sent, so nothing is charged.
	if name := unsendableKey(svc, key, snap.keys); name != "" {
		fail(http.StatusServiceUnavailable, "stored key "+name+" contains a line break or control character; replace it in the dashboard")
		return
	}
	// Cloudflare's static-asset upload is authenticated by a short-lived token
	// that the same deploy got earlier; only that one call carries the
	// caller's token instead of the account token (#104).
	var callerUploadToken string
	if cloudflareAssetsUpload(svc, r.Method, rest) {
		token, ok := callerBearer(r.Header)
		if !ok {
			fail(http.StatusUnauthorized, "Cloudflare asset upload needs the deploy's upload token as Authorization: Bearer")
			return
		}
		callerUploadToken = token
	}
	// A Bitfinex call is signed over its whole body, so the body is read
	// before anything is charged or sent.
	var bfxBody []byte
	if svc.Auth == policy.AuthBitfinex {
		if r.ContentLength > bitfinexBodyLimit {
			fail(http.StatusRequestEntityTooLarge, "a Bitfinex call body is at most 1 MiB")
			return
		}
		var readErr error
		bfxBody, readErr = io.ReadAll(io.LimitReader(r.Body, bitfinexBodyLimit+1))
		if readErr != nil {
			fail(http.StatusBadRequest, "request body could not be read")
			return
		}
		if len(bfxBody) > bitfinexBodyLimit {
			fail(http.StatusRequestEntityTooLarge, "a Bitfinex call body is at most 1 MiB")
			return
		}
	}
	day, charged := h.take(roleName, service, access.DailyRequests, start)
	if !charged {
		fail(http.StatusTooManyRequests, "daily limit reached")
		return
	}
	if tunnel {
		h.openTunnel(w, r, svc, key, roleName, service, access, start, day, &rec, fail, &abort)
		return
	}
	if signingAuth == policy.AuthBitcoinPSBTSign {
		h.serveBitcoin(w, snap, svc, key, roleName, service, access, bitcoinAction, bitcoinSign, bitcoinQuery, day, &rec, fail)
		return
	}
	if signingAuth == policy.AuthR2TempCredentials {
		h.serveR2Credentials(w, svc, key, roleName, service, access, start, day, &rec, fail)
		return
	}
	if signingAuth == policy.AuthEd25519Sign {
		signKey, keyErr := parseEd25519Key(key)
		if keyErr != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusServiceUnavailable, "Ed25519 signing unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		rec.Status = http.StatusOK
		sink := &countingWriter{w: w}
		_ = json.NewEncoder(sink).Encode(signEd25519(signKey, signMessage))
		rec.Bytes = sink.n
		return
	}
	if signingAuth == policy.AuthMinisignSign {
		signKey, keyErr := parseEd25519Key(key)
		if keyErr != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusServiceUnavailable, "minisign signing unavailable")
			return
		}
		var reply any = minisignPublic(signKey)
		if r.Method == http.MethodPost {
			signed, signErr := signMinisign(signKey, service, minisignReq)
			if signErr != nil {
				h.refund(roleName, service, access.DailyRequests, day)
				fail(http.StatusServiceUnavailable, "minisign signing unavailable")
				return
			}
			reply = signed
		} else {
			rec.Note = "public key"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		rec.Status = http.StatusOK
		sink := &countingWriter{w: w}
		_ = json.NewEncoder(sink).Encode(reply)
		rec.Bytes = sink.n
		return
	}
	if signing {
		token, expires, err := signAppleToken(signingKey, svc, role, access, start)
		if err != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusServiceUnavailable, "Apple signing unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		rec.Status = http.StatusOK
		sink := &countingWriter{w: w}
		_ = json.NewEncoder(sink).Encode(struct {
			Token     string `json:"token"`
			ExpiresAt string `json:"expires_at"`
		}{token, expires.UTC().Format(time.RFC3339)})
		rec.Bytes = sink.n
		return
	}

	upstreamKey, alsoRedact := key, []string(nil)
	var googleSeq uint64 // orders Google's answer to this call
	var oauthActiveRefresh string
	if svc.Auth == policy.AuthOAuth2 {
		refresh, secret := oauthSecrets(svc, snap.keys)
		svcName := service
		if selected != nil {
			refresh, secret = selected.Refresh, selected.Secret
			svcName = ""
		}
		token, activeRefresh, err := h.accessToken(r.Context(), svcName, svc, refresh, secret)
		if err != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			switch {
			case errors.Is(err, errOAuthRejected):
				msg := err.Error()
				if isOAuthProviderRejected(err) {
					if h.oauthNoticeSent(refresh) {
						msg += " — the owner must sign in again and has been told"
					} else {
						msg += " — the owner must sign in again"
					}
				}
				fail(http.StatusServiceUnavailable, msg)
			case isDrainCut(r.Context()):
				fail(http.StatusBadGateway, "keyring stopping")
			case r.Context().Err() != nil:
				fail(http.StatusBadGateway, "client went away")
			default:
				fail(http.StatusBadGateway, err.Error())
			}
			return
		}
		oauthActiveRefresh = activeRefresh
		current := h.snap.Load()
		currentService, exists := current.config.Services[service]
		if selected == nil && (!exists || currentService.Auth != policy.AuthOAuth2 || currentService.Key != svc.Key ||
			!currentService.OAuth2.Equal(svc.OAuth2) || (current.keys[svc.Key] != refresh && current.keys[svc.Key] != activeRefresh) ||
			current.keys[svc.OAuth2.ClientSecretKey] != secret) {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusServiceUnavailable, "OAuth connection changed during renewal")
			return
		}
		// The refresh token and client secret never go upstream; they are
		// masked too in case a service mirrors something unexpected.
		alsoRedact = []string{refresh, secret}
		if activeRefresh != "" && activeRefresh != refresh {
			alsoRedact = append(alsoRedact, activeRefresh)
		}
		upstreamKey = token
	}
	if svc.Auth == policy.AuthOAuth2ClientCredentials {
		token, err := h.clientCredentialsToken(r.Context(), *svc.ClientCredentials, key)
		if err != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			switch {
			case errors.Is(err, errOAuthRejected):
				fail(http.StatusServiceUnavailable, err.Error())
			case isDrainCut(r.Context()):
				fail(http.StatusBadGateway, "keyring stopping")
			case r.Context().Err() != nil:
				fail(http.StatusBadGateway, "client went away")
			default:
				fail(http.StatusBadGateway, err.Error())
			}
			return
		}
		current := h.snap.Load()
		currentService, exists := current.config.Services[service]
		if !exists || currentService.Auth != policy.AuthOAuth2ClientCredentials || currentService.Key != svc.Key ||
			!currentService.ClientCredentials.Equal(svc.ClientCredentials) || current.keys[svc.Key] != key {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusServiceUnavailable, "OAuth connection changed during renewal")
			return
		}
		// The client secret never goes upstream; redact it too in case a
		// service mirrors something unexpected.
		alsoRedact = []string{key}
		upstreamKey = token
	}
	if svc.Auth == policy.AuthAPNs {
		// The .p8 never leaves: Apple gets a provider token minted from it.
		token, err := snap.apns[service].token(h.now)
		if err != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusServiceUnavailable, "stored key "+svc.Key+" is not a usable APNs .p8 key; replace it in the dashboard")
			return
		}
		upstreamKey, alsoRedact = token, []string{key}
	}
	if svc.Auth == policy.AuthBitfinex {
		// Only the API key and signature go upstream; both parts of the
		// value stay masked in the reply.
		alsoRedact = []string{bfxKey.apiKey, bfxKey.secret}
	}
	header := outboundHeader(r.Header, svc)
	if svc.Auth == policy.AuthGcloud {
		account := snap.config.GoogleAccounts[svc.GoogleAccount]
		token, seq, err := h.googleToken(r.Context(), svc.GoogleAccount, account)
		if err != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			var failure *GoogleFailure
			if !errors.As(err, &failure) || !failure.valid() {
				failure = googleFailure("unknown", "command")
			}
			w.Header().Set(GoogleCauseHeader, failure.Category)
			w.Header().Set(GoogleStageHeader, failure.Stage)
			w.Header().Set(GoogleRecoveryHeader, failure.Recovery())
			fail(http.StatusBadGateway, failure.Error())
			return
		}
		if snap.config.ContainerMode && h.snap.Load().config.GoogleAccounts[svc.GoogleAccount] != account {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusServiceUnavailable, "Google connection changed during renewal")
			return
		}
		upstreamKey, googleSeq = token, seq
		if account.QuotaProject != "" {
			header.Set("X-Goog-User-Project", account.QuotaProject)
		}
	}
	if snap.config.ContainerMode {
		// The supervisor removes it; never pass the router's proof on even
		// if one slipped through.
		header.Del(policy.CallerHeader)
	}
	for name, storeKey := range svc.ExtraHeaders {
		value := snap.keys[storeKey]
		header.Set(name, value)
		alsoRedact = append(alsoRedact, value)
	}
	// The account token (upstreamKey) stays masked in the reply either way;
	// the upload call is the one request that does not send it. Its token is
	// a Bearer token, so the stored key's scheme goes with the stored key.
	sendKey, sendSvc := upstreamKey, svc
	if callerUploadToken != "" {
		sendKey, sendSvc.Scheme = callerUploadToken, ""
	}
	if svc.ForwardRole {
		header.Set(policy.RoleHeader, roleName)
	}
	// Every value of a pooled key stays masked in the reply.
	for _, name := range members {
		alsoRedact = append(alsoRedact, snap.keys[name])
	}
	// A service with websocket_key_path (#255) or websocket (#276) takes
	// WebSocket upgrades; without either an upgrade is not passed on and
	// the call goes out as a plain request.
	if (svc.WebSocketKeyPath != "" || svc.WebSocket) && isWebSocketUpgrade(r) {
		releaseAccount()
		h.openKeyedSocket(w, r, sendSvc, sendKey, rest, header, secretForms(append([]string{upstreamKey}, alsoRedact...)...), roleName, service, access, day, &rec, fail, &abort)
		return
	}
	// A key pool tries its values in turn; any other service has one.
	tries := []string{""}
	var body *replayable
	if pool != nil {
		tries = h.pool.order(pool, snap.gens, start)
		var readErr error
		if body, readErr = readReplayable(r); readErr != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(http.StatusBadRequest, "request body could not be read")
			return
		}
	}
	if selected != nil {
		if err := h.workspace.Revalidate(r.Context(), selected); err != nil {
			h.refund(roleName, service, access.DailyRequests, day)
			rec.Note = "account binding changed"
			rec.Status = workspace.WriteError(w, err)
			return
		}
	}
	var resp *http.Response
	var err error
	if svc.Auth == policy.AuthBitfinex {
		// A Bitfinex key is never pooled (key_pool needs bearer, header or
		// query authentication, policy.Service.validate): one builder signs
		// and sends the one call, the key's calls in turn. It refuses a call
		// it gives up on before taking a nonce, and never retries one whose
		// outcome is unknown.
		resp, err = h.sendBitfinex(r.Context(), svc, bfxKey, bfxChecked, header, bfxBody)
		var refusal *bitfinexRefusal
		if errors.As(err, &refusal) {
			h.refund(roleName, service, access.DailyRequests, day)
			fail(refusal.status, refusal.note)
			return
		}
	} else {
		for i, name := range tries {
			reqBody, length, value := io.Reader(r.Body), r.ContentLength, sendKey
			if name != "" {
				value = snap.keys[name]
				reqBody, length = body.body(r.ContentLength)
				rec.Key, rec.KeyLabel, rec.Attempts = name, snap.labels[name], i+1
			}
			var out *http.Request
			out, err = buildOutbound(r.Context(), sendSvc, value, r.Method, rest, r.URL.RawQuery, header.Clone(), reqBody, length)
			if errors.Is(err, errBadQuery) {
				h.refund(roleName, service, access.DailyRequests, day)
				fail(http.StatusBadRequest, "malformed query string")
				return
			}
			if err != nil {
				fail(http.StatusBadGateway, "could not build upstream request")
				return
			}
			resp, err = h.clientFor(svc).Do(out)
			if err != nil || name == "" {
				break
			}
			got := h.now()
			v := judge(svc, resp, got)
			switch {
			case v.keyProblem:
				h.poolFailed(service, name, snap.gens[name], resp.StatusCode, v, got)
			case resp.StatusCode < 400:
				h.poolWorked(name, snap.gens[name], got)
			}
			if !v.keyProblem || i == len(tries)-1 || body.once() || isDrainCut(r.Context()) {
				break
			}
			// The provider refused this value before doing anything: send
			// the same request with the next one.
			resp.Body.Close()
		}
	}
	releaseAccount()
	if err != nil {
		if isDrainCut(r.Context()) {
			rec.Note = drainCutNote
			abort = true
			return
		}
		// The call never reached the service: do not charge the limit. The
		// error text can include the URL, and so a query-string key.
		h.refund(roleName, service, access.DailyRequests, day)
		if errors.Is(err, errTLSPin) {
			fail(http.StatusBadGateway, "upstream certificate does not match the pinned certificate")
			return
		}
		fail(http.StatusBadGateway, "upstream unreachable")
		return
	}
	defer resp.Body.Close()
	if svc.Auth == policy.AuthOAuth2 && resp.StatusCode == http.StatusUnauthorized {
		// The token may have been revoked before it expired: mint a new
		// one on the next call.
		refresh, secret := oauthSecrets(svc, snap.keys)
		if selected != nil {
			refresh, secret = selected.Refresh, selected.Secret
		} else if oauthActiveRefresh != "" {
			refresh = oauthActiveRefresh
		}
		h.dropAccessToken(svc, refresh, secret, upstreamKey)
	}
	if svc.Auth == policy.AuthOAuth2ClientCredentials && resp.StatusCode == http.StatusUnauthorized {
		h.dropClientCredentialsToken(*svc.ClientCredentials, key, upstreamKey)
	}
	if svc.Auth == policy.AuthGcloud {
		// A 401 invalidates only the token used and marks the account
		// refused; never replay an ambiguous write.
		h.googleAnswered(r.Context(), snap.config.GoogleAccounts[svc.GoogleAccount], upstreamKey, googleSeq, resp.StatusCode)
	}
	// The transport already decoded gzip. Any other encoding would hide an
	// echoed key from the redactor, so such a reply is not passed on.
	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		fail(http.StatusBadGateway, "upstream used an encoding the keyring cannot check")
		return
	}

	forms := secretForms(append([]string{upstreamKey}, alsoRedact...)...)
	copyHeaders := func() {
		for name, values := range resp.Header {
			if reservedGoogleHeader(name) || hopByHop[http.CanonicalHeaderKey(name)] || strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Content-Encoding") {
				continue
			}
			for _, v := range values {
				w.Header().Add(name, maskString(v, forms))
			}
		}
	}
	if !r.ProtoAtLeast(1, 1) && r.Method != http.MethodHead {
		// An HTTP/1.0 reply has no chunks, so a closed connection is its
		// only end and a cut stream would look complete. Such a caller
		// gets the whole answer with its length, or a 502. (A HEAD reply
		// has no body to cut and keeps the streaming path below.)
		// Both what is read and what masking makes of it are capped, so
		// the buffer never grows past the limit.
		body := &cappedBuffer{max: framing.HTTP10AnswerLimit}
		upstream := &io.LimitedReader{R: resp.Body, N: framing.HTTP10AnswerLimit + 1}
		red := newRedactor(body, forms)
		_, err := io.Copy(red, upstream)
		if err == nil {
			err = red.Close()
		}
		if errors.Is(err, errAnswerTooLarge) || (err == nil && upstream.N == 0) {
			fail(http.StatusBadGateway, "answer too large for an HTTP/1.0 caller")
			return
		}
		if err != nil {
			if isDrainCut(r.Context()) {
				rec.Note = drainCutNote
				abort = true
				return
			}
			fail(http.StatusBadGateway, "upstream read failed")
			return
		}
		copyHeaders()
		w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
		w.WriteHeader(resp.StatusCode)
		rec.Status = resp.StatusCode
		n, err := w.Write(body.Bytes())
		rec.Bytes = int64(n)
		if err != nil {
			rec.Note = "client went away"
		}
		return
	}
	copyHeaders()
	w.WriteHeader(resp.StatusCode)
	rec.Status = resp.StatusCode
	flusher, _ := w.(http.Flusher)
	sink := &countingWriter{w: w}
	red := newRedactor(sink, forms)
	buf := make([]byte, 32<<10)
	upstreamBroke := false
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := red.Write(buf[:n]); err != nil {
				rec.Note = "client went away"
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				if isDrainCut(r.Context()) {
					rec.Note = drainCutNote
				} else {
					rec.Note = "upstream read failed"
				}
				upstreamBroke = true
			}
			break
		}
	}
	_ = red.Close()
	if flusher != nil {
		flusher.Flush()
	}
	rec.Bytes = sink.n
	if upstreamBroke {
		// A cut upstream stream must reach the caller as a broken
		// connection, never a clean end that looks complete. The deferred
		// audit and usage writes run before the outer defer aborts.
		abort = true
	}
}

// ErrDrainCut is the context cancel cause set when the server drain cuts an
// in-flight call after its shutdown grace period.
var ErrDrainCut = errors.New("keyring stopping")

const drainCutNote = "cut: keyring stopping, the call may have been sent"

func isDrainCut(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), ErrDrainCut)
}

var errBadQuery = errors.New("malformed query string")

// buildOutbound makes the request sent to the service: the checked path below
// the service base (escaped again by net/url, never the caller's raw text),
// the query, and the key placed the way the service expects. The proxy and
// the key test both use it, for every service but a bitfinex-hmac one, whose
// request only sendBitfinex builds, signs and sends.
func buildOutbound(ctx context.Context, svc policy.Service, key, method, rest, rawQuery string, header http.Header, body io.Reader, length int64) (*http.Request, error) {
	if svc.SignOnly() {
		return nil, errors.New("sign-only service cannot proxy requests")
	}
	if svc.Auth == policy.AuthBitfinex {
		return nil, errors.New("a Bitfinex request is built, signed and sent by sendBitfinex")
	}
	if svc.Auth == policy.AuthGcloudLogin {
		return nil, errors.New("Google login is a consent-only service")
	}
	target := outboundURL(svc, rest)
	if svc.Auth == policy.AuthOAuth2ClientCredentials && (svc.ClientCredentials == nil || isTokenEndpoint(target, svc.ClientCredentials.TokenURL)) {
		return nil, errTokenEndpoint
	}
	target.RawQuery = rawQuery
	if svc.Auth == policy.AuthGcloud {
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return nil, errBadQuery
		}
		for name := range q {
			switch strings.ToLower(name) {
			case "access_token", "oauth_token", "key", "userproject":
				delete(q, name)
			}
		}
		target.RawQuery = q.Encode()
	}
	// Replace every casing and repeated caller value, including noncanonical
	// map keys from in-process callers. Constants are not response secrets.
	for name, value := range svc.FixedHeaders {
		for incoming := range header {
			if strings.EqualFold(incoming, name) {
				delete(header, incoming)
			}
		}
		header.Set(name, value)
	}
	switch svc.Auth {
	case policy.AuthAPNs:
		header.Set("Authorization", "bearer "+key)
	case policy.AuthBearer:
		header.Set("Authorization", svc.AuthorizationScheme()+" "+key)
	case policy.AuthOAuth2, policy.AuthOAuth2ClientCredentials, policy.AuthGcloud:
		header.Set("Authorization", "Bearer "+key)
	case policy.AuthHeader:
		header.Set(svc.Header, key)
	case policy.AuthQuery:
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return nil, errBadQuery
		}
		for name := range q {
			if strings.EqualFold(name, svc.Param) {
				delete(q, name)
			}
		}
		q.Set(svc.Param, key)
		target.RawQuery = q.Encode()
	}
	out, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	out.Header = header
	out.ContentLength = length
	return out, nil
}

// outboundURL is the service base with the checked path below it (escaped
// again by net/url), no query yet.
func outboundURL(svc policy.Service, rest string) *url.URL {
	target := svc.BaseURL()
	target.Path = strings.TrimSuffix(target.Path, "/") + rest
	target.RawPath = ""
	return target
}

// TestKey sends the test request of the service named service in view and
// returns the status code. The service, the key sent (keys[svc.Key]), the
// values it names and the values it may not send (refusedValues) all come
// from view, never from the settings in force now: a key renamed since the
// caller's read cannot pair the new names with the old store. The values it
// may not send are judged on view's store, even when it is ahead of the
// proxy's (keyring set before a reload), and include the live Bitfinex
// signing values captured in view (Handler.TestView): after a rotation on
// disk only, a value the proxy still signs with can sit in keys under
// another name that no bitfinex-hmac service of cfg names. It never returns
// the reply body, which could echo the key. For an oauth2 service, the key
// is the refresh token: the test mints an access token with it and the
// client secret in keys.
func (h *Handler) TestKey(ctx context.Context, view TestView, service string) (int, error) {
	cfg, keys := view.config, view.keys
	svc, ok := cfg.Services[service]
	if !ok {
		return 0, fmt.Errorf("no service %s", service)
	}
	bitfinex := cfg.BitfinexValues(keys)
	for v := range view.live {
		if bitfinex == nil {
			bitfinex = map[string]bool{}
		}
		bitfinex[v] = true
	}
	ccVals := cfg.ClientCredentialsValues(keys)
	for v, owners := range view.liveCC {
		for _, o := range owners {
			ccVals = policy.AddClientCredentialsOwner(ccVals, v, o)
		}
	}
	snap := &snapshot{config: cfg, keys: keys, refusedValues: refusedValues(keys, bitfinex), ccValues: ccVals}
	resp, err := h.testRequest(ctx, snap, svc, keys[svc.Key])
	if err != nil {
		return 0, err
	}
	return closeTest(resp), nil
}

// testRequest sends the service's test request with key, using the settings
// and keys of snap; the caller closes the answer.
func (h *Handler) testRequest(ctx context.Context, snap *snapshot, svc policy.Service, key string) (*http.Response, error) {
	if svc.SignOnly() {
		return nil, errors.New("sign-only service has no upstream test")
	}
	if err := snap.sendsRefusedKey(svc, key, nil); err != nil {
		return nil, err
	}
	if svc.TestPath == "" {
		return nil, errors.New("the service has no test request")
	}
	if why := snap.config.ProjectStopped(svc, h.now()); why != "" {
		return nil, errors.New(projectStoppedNote(svc.Project, why))
	}
	if svc.Auth == policy.AuthOAuth2 {
		_, secret := oauthSecrets(svc, snap.keys)
		token, _, err := h.accessToken(ctx, "", svc, key, secret)
		if err != nil {
			return nil, err
		}
		key = token
	}
	if svc.Auth == policy.AuthOAuth2ClientCredentials {
		testPath, _, _ := strings.Cut(svc.TestPath, "?")
		if svc.ClientCredentials == nil || isTokenEndpoint(outboundURL(svc, testPath), svc.ClientCredentials.TokenURL) {
			return nil, errTokenEndpoint
		}
		token, err := h.clientCredentialsToken(ctx, *svc.ClientCredentials, key)
		if err != nil {
			return nil, err
		}
		key = token
	}
	method := svc.TestRequestMethod()
	path, query, _ := strings.Cut(svc.TestPath, "?")
	header := http.Header{"User-Agent": {"keyring-test"}}
	for name, storeKey := range svc.ExtraHeaders {
		value := snap.keys[storeKey]
		if value == "" {
			return nil, errors.New("key not loaded")
		}
		header.Set(name, value)
	}
	var googleAccount policy.GoogleAccount
	var googleSeq uint64 // orders Google's answer to this call
	if svc.Auth == policy.AuthGcloud {
		googleAccount = snap.config.GoogleAccounts[svc.GoogleAccount]
		token, seq, err := h.googleToken(ctx, svc.GoogleAccount, googleAccount)
		if err != nil {
			return nil, err
		}
		key, googleSeq = token, seq
		if googleAccount.QuotaProject != "" {
			header.Set("X-Goog-User-Project", googleAccount.QuotaProject)
		}
	}
	if name := unsendableKey(svc, key, snap.keys); name != "" {
		return nil, errors.New("stored key " + name + " contains a line break or control character")
	}
	if svc.Auth == policy.AuthBitfinex {
		// Bitfinex's authenticated endpoints are POST with a signed JSON
		// body; the call is checked, then waits its turn on the key, like
		// a proxied one.
		call, err := bitfinexCheck(svc, method, path, query)
		if err != nil {
			return nil, err
		}
		bfxKey, valid := parseBitfinexKey(key)
		if !valid {
			return nil, errors.New("stored key " + svc.Key + " is not APIKEY:SECRET")
		}
		header.Set("Content-Type", "application/json")
		resp, err := h.sendBitfinex(ctx, svc, bfxKey, call, header, []byte("{}"))
		var refusal *bitfinexRefusal
		if errors.As(err, &refusal) {
			return nil, err
		}
		if err != nil {
			return nil, errors.New("service unreachable")
		}
		return resp, nil
	}
	out, err := buildOutbound(ctx, svc, key, method, path, query, header, http.NoBody, 0)
	if err != nil {
		return nil, err
	}
	resp, err := h.clientFor(svc).Do(out)
	if err != nil {
		// The error text can include the URL, and so a query-string key.
		if errors.Is(err, errTLSPin) {
			return nil, errors.New("service certificate does not match the pinned certificate")
		}
		return nil, errors.New("service unreachable")
	}
	if svc.Auth == policy.AuthGcloud {
		h.googleAnswered(ctx, googleAccount, key, googleSeq, resp.StatusCode)
	}
	return resp, nil
}

// ErrNoPoolValue is TestPool's error when the key pool has no value that
// can be sent.
var ErrNoPoolValue = errors.New("the key pool has no value that can be sent")

// ErrPoolChanged is TestPool's error when the service is no longer a key
// pool on the key the caller chose it for.
var ErrPoolChanged = errors.New("the key's values or the service changed during the test")

// PoolValues are what a pool test was ordered and sent by: the service, its
// key, its settings, and every value that could be sent, in list order,
// with its generation (snapshot.gens) and the credential it held.
type PoolValues struct {
	service, key string
	settings     string
	values       []poolValue
}

type poolValue struct {
	name  string
	gen   uint64
	value string
}

// poolValues are the values of the key pool service named service, chosen
// as a pool on key, that snap can send, with the service's settings: what
// it sends, where and how (base URL, auth, test request, TLS pin, egress).
func poolValues(snap *snapshot, service, key string) (policy.Service, string, []string, error) {
	svc, ok := snap.config.Services[service]
	if !ok || !svc.KeyPool || svc.Key != key {
		return svc, "", nil, ErrPoolChanged
	}
	settings, err := json.Marshal(svc)
	if err != nil {
		return svc, "", nil, err
	}
	return svc, string(settings), sendable(svc, policy.PoolMembers(svc, snap.keys, snap.order[svc.Key]), snap.keys), nil
}

// TestPool sends the test request of the key pool service named service,
// which the caller chose as a pool on key, as a call through it would go
// now. One snapshot of the settings, keys and value order binds the key,
// the service and its values: the values in the order a call tries them,
// moving on only when the service refused a value the way a call moves on
// (judge). It returns the last answer's status and the values that set the
// order, which PoolCurrent checks before the result is kept. It never
// returns a reply body, which could echo a key.
func (h *Handler) TestPool(ctx context.Context, service, key string) (int, PoolValues, error) {
	snap := h.snap.Load()
	svc, settings, pool, err := poolValues(snap, service, key)
	if err != nil {
		return 0, PoolValues{}, err
	}
	tries := h.pool.order(pool, snap.gens, time.Now())
	if len(tries) == 0 {
		return 0, PoolValues{}, ErrNoPoolValue
	}
	values := PoolValues{service, key, settings, make([]poolValue, len(pool))}
	for i, name := range pool {
		values.values[i] = poolValue{name, snap.gens[name], snap.keys[name]}
	}
	var resp *http.Response
	for i, name := range tries {
		resp, err = h.testRequest(ctx, snap, svc, snap.keys[name])
		if err != nil {
			return 0, values, err
		}
		if i == len(tries)-1 || !judge(svc, resp, h.now()).keyProblem {
			break
		}
		// Like a call, close a refused answer unread past what judge
		// needed: its body may be slow, and the next value is waiting.
		resp.Body.Close()
	}
	return closeTest(resp), values, nil
}

// PoolCurrent reports whether a pool test still describes the pool, the
// one freshness check for a result. Two pools must equal the tested one:
// the same service settings, and value by value in list order:
//   - the pool built from config, keys and order, the settings, store and
//     value order as on disk, which the proxy loads at its next reload
//     (keyring set can change the store before then): the same names with
//     the same credentials;
//   - the proxy's pool now: the same names at the same generations. A value
//     replaced since, even if set back to the same bytes, has a new
//     generation and may be tried in another place.
//
// A value added, removed, replaced or moved, or a service changed, fails it.
func (h *Handler) PoolCurrent(v PoolValues, config *policy.Config, keys map[string]string, order map[string][]string) bool {
	_, settings, disk, err := poolValues(&snapshot{config: config, keys: keys, order: order}, v.service, v.key)
	if err != nil || settings != v.settings || len(disk) != len(v.values) {
		return false
	}
	for i, name := range disk {
		if v.values[i].name != name || v.values[i].value != keys[name] {
			return false
		}
	}
	snap := h.snap.Load()
	_, settings, live, err := poolValues(snap, v.service, v.key)
	if err != nil || settings != v.settings || len(live) != len(v.values) {
		return false
	}
	for i, name := range live {
		if v.values[i].name != name || v.values[i].gen != snap.gens[name] {
			return false
		}
	}
	return true
}

// closeTest drains and closes a test answer and returns its status.
func closeTest(resp *http.Response) int {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	return resp.StatusCode
}

// splitPath takes "/<service>/<rest>" and returns the service and the
// decoded rest. The rest is accepted only in a plain form that every server
// reads the same way: printable ASCII after one decode, no "%" left (double
// encoding), no ";" (path parameters such as "..;"), no backslash, no "." or
// ".." segment, and no encoded "/", "." or "\" in the request.
// Google account services also accept spaces (Sheets A1 tab names); other
// services retain their existing no-whitespace rule. buildOutbound re-escapes
// the decoded path before sending it upstream.
func splitPath(u *url.URL, services map[string]policy.Service, granted func(string) bool) (service, rest string, ok bool) {
	escaped := u.EscapedPath()
	lower := strings.ToLower(escaped)
	if !strings.HasPrefix(escaped, "/") || strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", "", false
	}
	service, tail, _ := strings.Cut(strings.TrimPrefix(escaped, "/"), "/")
	if service == "" {
		return "", "", false
	}
	rest, err := url.PathUnescape("/" + tail)
	if err != nil {
		return service, "", false
	}
	// Ungranted names must not reveal their auth kind through a space probe.
	allowSpace := granted(service) && services[service].Auth == policy.AuthGcloud
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c < 0x20 || (c == 0x20 && !allowSpace) || c > 0x7e || c == '%' || c == ';' || c == '\\' {
			return service, "", false
		}
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "." || seg == ".." {
			return service, "", false
		}
	}
	return service, rest, true
}

var hopByHop = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true,
	"Proxy-Authenticate": true, "Proxy-Authorization": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// outboundHeader copies the caller's headers without hop-by-hop headers, edge
// metadata, the role token, or anything that could replace a credential.
func outboundHeader(in http.Header, svc policy.Service) http.Header {
	out := in.Clone()
	for _, field := range in.Values("Connection") {
		for _, name := range strings.Split(field, ",") {
			out.Del(strings.TrimSpace(name))
		}
	}
	for name := range hopByHop {
		out.Del(name)
	}
	// Edge identity belongs to the inbound hop. In particular Cloudflare
	// upstreams reject CF-Connecting-IP from another edge (Error 1000).
	// Keep a fixed list: CF-Access-Client-* can be service credentials.
	for _, name := range [...]string{
		"CF-Connecting-IP", "CF-Connecting-IPv6", "CF-IPCountry", "CF-Ray",
		"CF-Visitor", "CF-EW-Via", "CF-Pseudo-IPv4", "CDN-Loop",
		"True-Client-IP", "X-Forwarded-For", "X-Forwarded-Proto", "X-Real-IP",
	} {
		out.Del(name)
	}
	out.Del(TokenHeader)
	out.Del(policy.RoleHeader)
	out.Del(workspace.GenerationHeader)
	out.Del("Authorization")
	out.Del("Cookie")
	if svc.Auth == policy.AuthGcloud {
		out.Del("X-Goog-Api-Key")
	}
	// Let the transport negotiate compression and decode it, so the
	// redactor sees plain text.
	out.Del("Accept-Encoding")
	if svc.Auth == policy.AuthHeader {
		out.Del(svc.Header)
	}
	for name := range svc.ExtraHeaders {
		out.Del(name)
	}
	return out
}

// openTunnel connects through the person's proxy and, once connected,
// upgrades the request to a WebSocket that carries the TCP bytes. A failure
// before the upgrade is an HTTP status and is not charged: the call is
// refunded on day, the UTC day take counted it on.
func (h *Handler) openTunnel(w http.ResponseWriter, r *http.Request, svc policy.Service, credential, role, service string, access policy.Access, start time.Time, day string, rec *auditRecord, fail func(int, string), abort *bool) {
	e := svc.EgressProxy
	host, port, status, msg := tunnelTarget(r, e)
	if status == 0 && !isWebSocketUpgrade(r) {
		status, msg = http.StatusBadRequest, "a tunnel needs a WebSocket upgrade"
	}
	if status == 0 && access.DailyBytes > 0 && !h.addBytes(role, service, 0, access.DailyBytes, start) {
		status, msg = http.StatusTooManyRequests, "daily byte limit reached"
	}
	if status != 0 {
		h.refund(role, service, access.DailyRequests, day)
		fail(status, msg)
		return
	}
	rec.Note = "tunnel " + net.JoinHostPort(host, strconv.Itoa(port))
	proxy, cred, err := e.Resolve(credential)
	if err != nil {
		h.refund(role, service, access.DailyRequests, day)
		fail(http.StatusServiceUnavailable, "proxy not connected: "+err.Error()+"; connect it again")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	upstream, err := dialThroughProxy(ctx, h.dialProxy, &proxy, cred, host, port)
	cancel()
	if err != nil {
		if isDrainCut(r.Context()) {
			rec.Note = drainCutNote
			*abort = true
			return
		}
		h.refund(role, service, access.DailyRequests, day)
		// The error text names no credential, but keep it generic.
		if errors.Is(err, errProxyRefused) {
			fail(http.StatusBadGateway, "the proxy refused the tunnel (check the proxy credential and destination)")
		} else {
			fail(http.StatusBadGateway, "the proxy is unreachable")
		}
		return
	}
	var st tunnelStats
	allow := func(n int64) bool {
		return access.DailyBytes <= 0 || h.addBytes(role, service, n, access.DailyBytes, h.now())
	}
	rec.Status = http.StatusSwitchingProtocols
	if hijacked, err := pipeTunnel(w, r, upstream, e, allow, &st); err != nil {
		// The tunnel never carried a byte: not charged.
		upstream.Close()
		h.refund(role, service, access.DailyRequests, day)
		if !hijacked {
			fail(http.StatusInternalServerError, "could not upgrade")
		} else {
			rec.Status, rec.Note = 499, rec.Note+" client went away during the upgrade"
		}
		return
	}
	rec.Bytes = st.up.Load() + st.down.Load()
	rec.Note += fmt.Sprintf(" closed %d, up %d down %d", st.close, st.up.Load(), st.down.Load())
}

// addBytes counts n tunnel bytes and reports whether the total stays within
// limit (n = 0 asks whether any bytes are left).
func (h *Handler) addBytes(role, service string, n, limit int64, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.chargeDay(now)
	k := [2]string{role, service}
	if h.bytes[k]+n > limit || (n == 0 && h.bytes[k] >= limit) {
		return false
	}
	h.bytes[k] += n
	return true
}

// chargeDay is the UTC day a call that read the clock at now is counted
// on: now's, moving the counts to it, or the day the counts are on when
// now's is before it, so a call that read the clock just before midnight
// never takes the counts back a day. h.mu is held.
func (h *Handler) chargeDay(now time.Time) string {
	return h.moveDay(now.UTC().Format(time.DateOnly))
}

// moveDay moves the counts to UTC day ("2006-01-02") unless they are on a
// later one, and returns the day they are on. h.mu is held.
func (h *Handler) moveDay(day string) string {
	if day < h.day {
		return h.day
	}
	if day != h.day {
		h.day, h.counts, h.bytes = day, map[[2]string]int{}, map[[2]string]int64{}
	}
	return day
}

// refund gives back a call that never reached the service, counted on the
// UTC day take returned, if the counts are still on it.
func (h *Handler) refund(role, service string, limit int, day string) {
	if limit <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	k := [2]string{role, service}
	if day == h.day && h.counts[k] > 0 {
		h.counts[k]--
	}
}

// take counts one call and reports whether it is within the daily limit,
// with the UTC day it is counted on (chargeDay): the day its refund names.
// Without a limit nothing is counted, nor refunded.
func (h *Handler) take(role, service string, limit int, now time.Time) (string, bool) {
	if limit <= 0 {
		return "", true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	day := h.chargeDay(now)
	return day, h.countCall(role, service, limit)
}

// countCall counts one call on the counts' day if it stays within limit.
// h.mu is held.
func (h *Handler) countCall(role, service string, limit int) bool {
	k := [2]string{role, service}
	if h.counts[k] >= limit {
		return false
	}
	h.counts[k]++
	return true
}

// DailyCount is one role's calls to one service on one UTC day, as counted
// against its daily limit.
type DailyCount struct {
	Role    string `json:"role"`
	Service string `json:"service"`
	Count   int    `json:"count"`
	// Bytes is tunnel bytes, for egress-proxy services.
	Bytes int64 `json:"bytes,omitempty"`
}

// DailyCounts returns today's counts (UTC day "2006-01-02"), so a supervisor
// can keep them while the process is stopped.
func (h *Handler) DailyCounts(now time.Time) (string, []DailyCount) {
	day := now.UTC().Format("2006-01-02")
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []DailyCount{}
	if h.day != day {
		return day, out
	}
	keys := map[[2]string]bool{}
	for k, n := range h.counts {
		keys[k] = keys[k] || n > 0
	}
	for k, n := range h.bytes {
		keys[k] = keys[k] || n > 0
	}
	for k, used := range keys {
		if used {
			out = append(out, DailyCount{Role: k[0], Service: k[1], Count: h.counts[k], Bytes: h.bytes[k]})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return out[i].Service < out[j].Service
	})
	return day, out
}

// RestoreDailyCounts adds back counts kept by a supervisor. Counts for
// another day than today are ignored; for each pair the higher of the kept
// and current count wins, so a restore never gives a role more calls.
func (h *Handler) RestoreDailyCounts(day string, counts []DailyCount, now time.Time) {
	today := now.UTC().Format("2006-01-02")
	if day != today {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.day != today {
		h.day, h.counts, h.bytes = today, map[[2]string]int{}, map[[2]string]int64{}
	}
	for _, c := range counts {
		k := [2]string{c.Role, c.Service}
		if c.Count > h.counts[k] {
			h.counts[k] = c.Count
		}
		if c.Bytes > h.bytes[k] {
			h.bytes[k] = c.Bytes
		}
	}
}

func (h *Handler) writeAudit(rec auditRecord) {
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	_, _ = h.audit.Write(append(line, '\n'))
}

func remoteAddr(hostport string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// errAnswerTooLarge is cappedBuffer's refusal to grow past its limit.
var errAnswerTooLarge = errors.New("answer too large")

// cappedBuffer holds at most max bytes; a write past that is refused whole.
// Its capacity never exceeds max either, so a full answer keeps no more than
// max bytes of memory. Only Write, Len and Bytes exist: nothing bypasses the cap.
type cappedBuffer struct {
	buf []byte
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if len(b.buf)+len(p) > b.max {
		return 0, errAnswerTooLarge
	}
	if need := len(b.buf) + len(p); need > cap(b.buf) {
		grown := make([]byte, len(b.buf), min(max(2*cap(b.buf), need, 4096), b.max))
		copy(grown, b.buf)
		b.buf = grown
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *cappedBuffer) Len() int      { return len(b.buf) }
func (b *cappedBuffer) Bytes() []byte { return b.buf }

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// projectStoppedNote is the fixed refusal for a call to a stopped project.
// "project_paused" is the stable code; an expired project counts as paused.
func projectStoppedNote(project, why string) string {
	return "project_paused: project " + project + " is " + why
}

// projectLabels names requested projects in an audit note: "project:NAME".
func projectLabels(projects []string) []string {
	out := make([]string, len(projects))
	for i, p := range projects {
		out[i] = "project:" + p
	}
	return out
}
