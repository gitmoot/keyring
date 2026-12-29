// Package policy reads and checks the keyring's rules: where it listens, who
// may connect, which services exist, and what each role may do with them.
package policy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/fileutil"
	"github.com/gitmoot/keyring/internal/minisign"
	"github.com/gitmoot/keyring/internal/plainhttp"
	"github.com/gitmoot/keyring/internal/r2"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/store"
)

// Auth kinds: how a service expects its key.
const (
	AuthBearer       = "bearer"         // Authorization: Bearer <key>
	AuthHeader       = "header"         // <Header>: <key>
	AuthQuery        = "query"          // ?<Param>=<key>
	AuthAppleAdsSign = "apple-ads-sign" // Local ES256 signing only; never proxy the key.
	// AuthSignInWithAppleSign signs a Sign in with Apple client secret
	// (ES256, aud https://appleid.apple.com) locally; never proxies the key.
	AuthSignInWithAppleSign = "sign-in-with-apple-sign"
	AuthAppStoreConnectSign = "app-store-connect-sign"
	AuthEd25519Sign         = "ed25519-sign" // Local Ed25519 signing only; never proxy the key.
	// AuthMinisignSign signs BLAKE2b-512 digests as minisign signatures with
	// a restricted trusted comment; the Ed25519 key never leaves.
	AuthMinisignSign = "minisign-sign"
	// AuthBitcoinPSBTSign signs Bitcoin PSBTs with an imported key on the
	// service's network and paths (#187); the key never leaves.
	AuthBitcoinPSBTSign = "bitcoin-psbt-sign"
	// AuthEVM keeps a generated EOA on the owner device. No raw signing.
	AuthEVM = "evm-polymarket"
	// AuthAESGCMSeal seals short texts (names) with AES-256-GCM keys the
	// keyring generates, and compares or reveals them inside (#221); the
	// key never leaves and a plaintext never goes back to a caller.
	AuthAESGCMSeal = "aes-gcm-seal"
	// AuthR2TempCredentials mints short-lived Cloudflare R2 temporary S3
	// credentials locally, locked to one bucket and prefix (#287); the parent
	// R2 token never leaves the keyring.
	AuthR2TempCredentials = "r2-temp-credentials"
	// AuthOAuth2 sends Authorization: Bearer <access token>, minted from the
	// refresh token stored under Key; the refresh token never goes upstream.
	AuthOAuth2 = "oauth2"
	// AuthOAuth2ClientCredentials sends Authorization: Bearer <access token>,
	// minted via grant_type=client_credentials from ClientCredentials and the
	// client secret stored under Key; the secret never goes upstream (#306).
	AuthOAuth2ClientCredentials = "oauth2-client-credentials"
	// AuthGcloud mints a Google token using a root-configured account.
	AuthGcloud = "gcloud"
	// AuthGcloudLogin is the container's consent-only Drive connection.
	AuthGcloudLogin = "gcloud-login"
	// AuthEgressProxy opens TCP tunnels through a person's own proxy; the
	// proxy credential stored under Key goes only to that proxy.
	AuthEgressProxy = "egress-proxy"
	// AuthAPNs proxies to Apple Push Notification service with
	// "authorization: bearer <JWT>", an ES256 provider token minted from the
	// .p8 key stored under Key; the .p8 never goes upstream.
	AuthAPNs = "apns"
	// AuthBitfinex signs each call to Bitfinex's REST v2 API with the
	// "APIKEY:SECRET" value stored under Key (bfx-apikey, bfx-nonce,
	// bfx-signature: HMAC-SHA384); the secret never goes upstream, and
	// withdrawals are refused whatever the grant says.
	AuthBitfinex = "bitfinex-hmac"
)

// BitfinexBase is the only base a bitfinex-hmac service may have.
const BitfinexBase = "https://api.bitfinex.com"

// Rules is the root-owned rules file: the network boundary. The service can
// read it but not change it.
type Rules struct {
	// Listen is one specific IP and port. Wildcard addresses are refused.
	Listen string `json:"listen"`
	// AllowSources lists the addresses or CIDR ranges allowed to connect.
	AllowSources []string `json:"allow_sources"`
	AuditLog     string   `json:"audit_log"`
	// AccessFile is the absolute path of the access file.
	AccessFile string `json:"access_file"`
	// AdminListen, when set, serves the dashboard on this loopback address
	// only. The proxy never serves the dashboard, and this listener never
	// serves the proxy.
	AdminListen string `json:"admin_listen,omitempty"`
	// AdminPasswordFile is the absolute path of the dashboard password hash,
	// written by root with "keyring admin-password".
	AdminPasswordFile string `json:"admin_password_file,omitempty"`
	// AdminHTTPS, when set, also serves the dashboard under a DNS name through
	// an HTTPS proxy on this machine, to the listed devices only.
	AdminHTTPS *AdminHTTPS `json:"admin_https,omitempty"`
	// Consent, when set, lets the owners of keys connect services
	// themselves through single-use links (see Consent). Off by default.
	Consent *Consent `json:"consent,omitempty"`
	// GoogleAccounts is privileged host configuration, never dashboard input.
	GoogleAccounts map[string]GoogleAccount `json:"google_accounts,omitempty"`
	// Notify, when set, is where a notice goes for every mainnet Bitcoin
	// signature (#187): the channel the owner picked and how to reach it.
	// A mainnet service exists only with it.
	Notify *Notify `json:"notify,omitempty"`
}

// AdminHTTPS is the dashboard's name behind a local HTTPS proxy. The proxy
// connects to admin_listen and puts the client's IP in the X-Keyring-Client
// header (replacing any the client sent); requests for Host are refused unless
// that IP is one of Devices.
type AdminHTTPS struct {
	Host    string   `json:"host"`
	Devices []string `json:"devices"`
}

// Notice channels: how a mainnet signature notice reaches the owner.
const (
	// NotifyGram posts the notice to a relay's notify listener ("keyring
	// relay --notify-listen"), which hands it to herdr gram send.
	NotifyGram = "gram"
)

// NotifyChannels are the channels the owner can pick, in the order offered.
var NotifyChannels = []string{NotifyGram}

// Notify is the owner's signature notice setting. For the gram channel the
// keyring POSTs {"text": "..."} to URL with "Authorization: Bearer <token>",
// the token being the stored key TokenKey. The token goes only there: it is
// never shown and no service may use it.
type Notify struct {
	Channel  string `json:"channel"`
	URL      string `json:"url"`
	TokenKey string `json:"token_key"`
}

func (n *Notify) validate() error {
	if !slices.Contains(NotifyChannels, n.Channel) {
		return fmt.Errorf("notify: channel %q is not supported; supported channels: %s", n.Channel, strings.Join(NotifyChannels, ", "))
	}
	u, err := url.Parse(n.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("notify: url %q: want scheme://host:port/path", n.URL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		// The bearer token must not cross any other network in clear.
		if !plainhttp.Allowed(u.Hostname()) {
			return fmt.Errorf("notify: url %q: plain http only to a tailnet (100.64.0.0/10) or loopback IP; otherwise use https", n.URL)
		}
	default:
		return fmt.Errorf("notify: url %q: want http or https", n.URL)
	}
	if !store.ValidName(n.TokenKey) || strings.Contains(n.TokenKey, ".") {
		return fmt.Errorf("notify: token_key %q is not a valid key name (one value, no .part)", n.TokenKey)
	}
	return nil
}

// NotifyTokenKey is the store key of the notice token, "" without notify.
func (c *Config) NotifyTokenKey() string {
	if c.Notify == nil {
		return ""
	}
	return c.Notify.TokenKey
}

// Equal reports whether a and b are the same settings (nil is off).
func (a *AdminHTTPS) Equal(b *AdminHTTPS) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Host == b.Host && slices.Equal(a.Devices, b.Devices)
}

// Consent turns on consent links. The pages are served on Listen, normally
// behind an HTTPS reverse proxy at PublicURL: the link pages and the OAuth
// callback only. The API that creates links and deletes keys is served on
// APIListen, to APIAllowSources only, for callers holding the API token.
// Neither listener serves the proxy or the dashboard.
type Consent struct {
	Listen          string   `json:"listen"`
	PublicURL       string   `json:"public_url"`
	APIListen       string   `json:"api_listen"`
	APIAllowSources []string `json:"api_allow_sources"`
	// APITokenSHA256 is the hex SHA-256 of the API token (keyring new-token).
	APITokenSHA256 string `json:"api_token_sha256"`
	// ReturnOrigins are the https origins a link may send the person back
	// to after connecting (return_url); none = no link carries one.
	ReturnOrigins []string `json:"return_origins,omitempty"`

	public       *url.URL
	apiSources   []netip.Prefix
	anySource    bool // container mode: no source check (see Config.ContainerMode)
	onAdminHTTPS bool // public_url shares admin_https.host
}

// OnAdminHTTPS reports whether consent pages are also mounted on the
// dashboard's HTTPS host (public_url shares admin_https.host).
func (k *Consent) OnAdminHTTPS() bool { return k != nil && k.onAdminHTTPS }

// Equal reports whether a and b are the same settings (nil is off).
func (a *Consent) Equal(b *Consent) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Listen == b.Listen && a.PublicURL == b.PublicURL && a.APIListen == b.APIListen &&
		slices.Equal(a.APIAllowSources, b.APIAllowSources) && a.APITokenSHA256 == b.APITokenSHA256 &&
		slices.Equal(a.ReturnOrigins, b.ReturnOrigins)
}

// ReturnAllowed reports whether link u, already parsed, may be a return
// URL: https, no user info, and its origin exactly one of ReturnOrigins.
func (a *Consent) ReturnAllowed(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Opaque != "" {
		return false
	}
	return slices.Contains(a.ReturnOrigins, u.Scheme+"://"+u.Host)
}

// PublicBase returns the parsed public_url of validated settings.
func (a *Consent) PublicBase() *url.URL {
	u := *a.public
	return &u
}

// APISourceAllowed reports whether addr may call the consent API.
func (a *Consent) APISourceAllowed(addr netip.Addr) bool {
	if a.anySource {
		return true
	}
	addr = addr.Unmap()
	for _, p := range a.apiSources {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// APITokenMatches reports whether token is the consent API token.
func (a *Consent) APITokenMatches(token string) bool {
	sum := sha256.Sum256([]byte(token))
	return token != "" && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(a.APITokenSHA256)) == 1
}

// AccessList is the access file: which services exist and what each role may
// do. The service owns it, so access can change without touching the rules.
type AccessList struct {
	Services map[string]Service `json:"services"`
	Roles    map[string]Role    `json:"roles"`
	// Projects holds the settings of projects that need any: pause, expiry,
	// client ownership. A project exists as soon as a service names it; one
	// without settings is simply running (#111).
	Projects map[string]Project `json:"projects,omitempty"`
	// GoogleClient holds the default Google OAuth client for the dashboard's
	// "Connect a Google account" page (#263). Nothing at runtime reads it.
	GoogleClient *OAuthClient `json:"google_client,omitempty"`
	// MicrosoftClient holds the default Microsoft Entra OAuth client for the
	// dashboard's "Connect a Microsoft 365 account" page (#267). Nothing at
	// runtime reads it.
	MicrosoftClient *OAuthClient `json:"microsoft_client,omitempty"`
}

func (a AccessList) googleClientSecretKey() string {
	if a.GoogleClient == nil {
		return ""
	}
	return a.GoogleClient.ClientSecretKey
}

func (a AccessList) microsoftClientSecretKey() string {
	if a.MicrosoftClient == nil {
		return ""
	}
	return a.MicrosoftClient.ClientSecretKey
}

// ClientSecretKeys returns the non-empty default OAuth client secret key names
// referenced by a (google_client and microsoft_client).
func (a AccessList) ClientSecretKeys() []string {
	var out []string
	if k := a.googleClientSecretKey(); k != "" {
		out = append(out, k)
	}
	if k := a.microsoftClientSecretKey(); k != "" && !slices.Contains(out, k) {
		out = append(out, k)
	}
	return out
}

// KeyNames returns every distinct key name referenced by a: service keys,
// extra headers, service OAuth2 client secrets, and default OAuth client
// secrets (google_client and microsoft_client).
func (a AccessList) KeyNames() []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, sname := range slices.Sorted(maps.Keys(a.Services)) {
		for _, k := range a.Services[sname].KeyNames() {
			add(k)
		}
	}
	for _, k := range a.ClientSecretKeys() {
		add(k)
	}
	return out
}

// Project groups services that belong to one client or engagement. Pausing it,
// or letting it expire, refuses every call to its services without deleting
// any key or access.
type Project struct {
	Paused      bool       `json:"paused,omitempty"`
	Expires     *time.Time `json:"expires,omitempty"`
	ClientOwned bool       `json:"client_owned,omitempty"`
}

// AccessFor is role's access to the named service: its own grant for the
// service if it has one, otherwise its grant for the service's project. A
// project grant has no sats limits or seal operations, so it never reaches
// a mainnet Bitcoin service or a seal service: only the role's own grant
// does.
func (a AccessList) AccessFor(role Role, name string) (Access, bool) {
	if acc, ok := role.Access[name]; ok {
		return acc, true
	}
	if svc, ok := a.Services[name]; ok && svc.Project != "" && !svc.BitcoinMainnet() && svc.Auth != AuthAESGCMSeal && svc.Auth != AuthEVM {
		acc, ok := role.Projects[svc.Project]
		return acc, ok
	}
	return Access{}, false
}

// Grants lists every service role may use, with the access that applies,
// project grants expanded to the project's current services.
func (a AccessList) Grants(role Role) map[string]Access {
	out := make(map[string]Access, len(role.Access))
	for name := range a.Services {
		if acc, ok := a.AccessFor(role, name); ok {
			out[name] = acc
		}
	}
	return out
}

// ProjectStopped reports why calls to svc are refused at now: "" when the
// service has no project or its project is running, otherwise "paused" or
// "expired".
func (a AccessList) ProjectStopped(svc Service, now time.Time) string {
	if svc.Project == "" {
		return ""
	}
	p := a.Projects[svc.Project]
	switch {
	case p.Paused:
		return "paused"
	case p.Expires != nil && !now.Before(*p.Expires):
		return "expired"
	}
	return ""
}

// Config is the rules and the access list together, validated.
type Config struct {
	Rules
	AccessList

	// ContainerMode is set only by "keyring instance --container", never by
	// a file: the instance runs in a container reached only through its
	// supervisor (at Cloudflare, the person's Durable Object), so it may
	// listen on a wildcard address and checks no source address. See
	// CallerHeader.
	ContainerMode bool `json:"-"`

	sources []netip.Prefix
}

// CallerHeader carries the router's proof of identity to the supervisor in
// container mode. The supervisor checks and removes it; the keyring never
// forwards it upstream either.
const CallerHeader = "X-Keyring-Caller"

// listenAddr parses an IP:port a listener uses. A wildcard address is only
// allowed in container mode.
func (c *Config) listenAddr(field, value string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(value)
	if err != nil || addr.Port() == 0 {
		return addr, fmt.Errorf("%s %q: want IP:port", field, value)
	}
	if addr.Addr().IsUnspecified() && !c.ContainerMode {
		return addr, fmt.Errorf("%s %q: use one specific address, not a wildcard", field, value)
	}
	return addr, nil
}

// sameSocket reports whether two listeners would need the same port on the
// same address; a wildcard address holds the port on every address.
func sameSocket(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && (a.Addr() == b.Addr() || a.Addr().IsUnspecified() || b.Addr().IsUnspecified())
}

// sourcesFor parses an allow list. In container mode the list must be empty:
// every request arrives through the supervisor, so a source address proves
// nothing.
func (c *Config) sourcesFor(field string, list []string) ([]netip.Prefix, error) {
	if c.ContainerMode {
		if len(list) > 0 {
			return nil, fmt.Errorf("%s must be empty in container mode: requests arrive only through the supervisor", field)
		}
		return nil, nil
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%s is empty", field)
	}
	return parseSources(field, list)
}

// DropUnusedKeyPlace clears a header or param name that auth does not use. A
// key typed into the wrong field would otherwise be stored and listed in clear.
func (s *Service) DropUnusedKeyPlace() {
	if s.Auth != AuthHeader {
		s.Header = ""
	}
	if s.Auth != AuthQuery {
		s.Param = ""
	}
}

type Service struct {
	// Base is the API origin (and optional base path) requests are sent to.
	Base   string `json:"base,omitempty"`
	Key    string `json:"key"`
	Auth   string `json:"auth"`
	Header string `json:"header,omitempty"`
	// Scheme is the Authorization scheme of an auth "bearer" service: one
	// HTTP token such as "Key" (Higgsfield: Authorization: Key <id:secret>).
	// Empty means "Bearer".
	Scheme string `json:"scheme,omitempty"`
	// ExtraHeaders maps additional upstream credential headers to store key names.
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
	// FixedHeaders contains literal nonsecret constants, never store key names.
	FixedHeaders map[string]string `json:"fixed_headers,omitempty"`
	// Project names the project the service belongs to, if any (#111).
	Project       string `json:"project,omitempty"`
	Param         string `json:"param,omitempty"`
	GoogleAccount string `json:"google_account,omitempty"`
	// TestMethod and TestPath make a harmless request that shows whether the
	// key works (the dashboard's Test button). TestPath may carry a query.
	TestMethod      string           `json:"test_method,omitempty"`
	TestPath        string           `json:"test_path,omitempty"`
	AppleAds        *AppleAds        `json:"apple_ads,omitempty"`
	SignInWithApple *SignInWithApple `json:"sign_in_with_apple,omitempty"`
	AppStoreConnect *AppStoreConnect `json:"app_store_connect,omitempty"`
	// TLSPinSHA256, when set, is the lowercase hex SHA-256 of the upstream's
	// leaf certificate (DER). The keyring then trusts exactly that
	// certificate for this service instead of the system CA roots, so a
	// self-signed upstream can be used. https only.
	TLSPinSHA256 string `json:"tls_pin_sha256,omitempty"`
	// OAuth2 tells an oauth2 service how to turn its stored refresh token
	// into access tokens.
	OAuth2 *OAuth2 `json:"oauth2,omitempty"`
	// ClientCredentials tells an oauth2-client-credentials service how to
	// exchange its client_id and stored client secret for short-lived bearer
	// tokens (#306).
	ClientCredentials *ClientCredentials `json:"client_credentials,omitempty"`
	// EgressProxy configures an egress-proxy service.
	EgressProxy *EgressProxy `json:"egress_proxy,omitempty"`
	// Minisign restricts what a minisign-sign service signs.
	Minisign *Minisign `json:"minisign,omitempty"`
	// Bitcoin restricts what a bitcoin-psbt-sign service signs.
	Bitcoin *Bitcoin `json:"bitcoin,omitempty"`
	// R2 fixes the account, bucket, prefix, permission, lifetime and
	// jurisdiction of an r2-temp-credentials service (#287).
	R2 *r2.Config `json:"r2,omitempty"`
	// APNs fixes the public identity of an APNs auth key (auth apns).
	APNs *APNs `json:"apns,omitempty"`
	// ForwardRole sends the calling role's name upstream in RoleHeader, so
	// a service the fleet runs itself can tell callers apart (Jarvis
	// 488215: macserve saw every relay caller as the same client). Off by
	// default: a third-party API has no use for role names.
	ForwardRole bool `json:"forward_role,omitempty"`
	// KeyPool makes every value of the key named by Key a candidate (owner,
	// 2026-11-22): Key names the key itself ("CLAUDE_KEYS"), its values
	// (CLAUDE_KEYS.1, CLAUDE_KEYS.2) are tried in the key's list order, and a
	// value the provider rejects (bad or out-of-credit key, rate limit) is set
	// aside for a while and the call is sent again with the next. A value
	// added to the key later joins the pool. See PoolMembers.
	KeyPool bool `json:"key_pool,omitempty"`
	// WebSocketKeyPath opens WebSocket calls to the service with the key
	// at this dotted path ("data.auth.apiToken") in the first message the
	// caller sends, a JSON object, for an API that reads its token there
	// and not from a header (Northflank command exec, #255). The field
	// must already hold a string; whatever the caller put there is
	// replaced. Empty (and WebSocket false): a WebSocket upgrade is not
	// passed on.
	WebSocketKeyPath string `json:"websocket_key_path,omitempty"`
	// WebSocket passes WebSocket upgrades on with the key in the handshake
	// as usual (bearer, header or query), with no first-message rewrite
	// (#276).
	WebSocket bool `json:"websocket,omitempty"`

	base *url.URL
}

// RoleHeader carries the calling role's name to a service with ForwardRole.
// The keyring drops any caller-sent copy on every call, so it cannot be
// forged through the keyring.
const RoleHeader = "X-Keyring-Role"

// AppleAds fixes the public identity of the Apple Ads client secret.
type AppleAds struct {
	ClientID string `json:"client_id"`
	TeamID   string `json:"team_id"`
	KeyID    string `json:"key_id"`
}

// SignInWithApple fixes the public identity of a Sign in with Apple client
// secret: the token's sub (the app's bundle ID or Services ID), iss (team ID)
// and kid (key ID).
type SignInWithApple struct {
	ClientID string `json:"client_id"`
	TeamID   string `json:"team_id"`
	KeyID    string `json:"key_id"`
}

// appleClientID is a bundle ID or Services ID: reverse-DNS letters, digits,
// '.' and '-'.
var appleClientID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,154}$`)

// AppStoreConnect fixes the public identity of an App Store Connect API key.
type AppStoreConnect struct {
	IssuerID string `json:"issuer_id"`
	KeyID    string `json:"key_id"`
}

// APNs fixes the public identity of an Apple push (.p8) key: the token's kid
// and iss.
type APNs struct {
	KeyID  string `json:"key_id"`
	TeamID string `json:"team_id"`
}

// apnsID is Apple's 10-character key and team identifier form.
var apnsID = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// Minisign limits a minisign-sign service: every trusted comment it signs
// starts with TrustedCommentPrefix (e.g. "herdr-preview "), so the key signs
// only that product's releases.
type Minisign struct {
	TrustedCommentPrefix string `json:"trusted_comment_prefix"`
}

// Bitcoin limits a bitcoin-psbt-sign service (#187): the network its key
// and every output belong to, and either the derivation paths an extended
// key (tprv/xprv) signs for or, for a single WIF key, its script kind.
// Sighash lists the sighash types it signs; empty means default and all.
type Bitcoin struct {
	Network string   `json:"network"`
	Paths   []string `json:"paths,omitempty"`
	Script  string   `json:"script,omitempty"`
	Sighash []string `json:"sighash,omitempty"`
}

// Rules checks the settings and returns them ready for signing.
func (b *Bitcoin) Rules() (*bitcoin.Rules, error) {
	return bitcoin.NewRules(b.Network, b.Paths, b.Script, b.Sighash)
}

// Mainnet Bitcoin signing (owner, 2026-11-26; #187 phase 2). Every grant on
// a mainnet bitcoin-psbt-sign service sets both sats limits, each above 0
// and at most its hard ceiling, the per-PSBT one at most the daily one
// (CheckBitcoinMainnetGrant); no mainnet PSBT is signed whose fee is above
// BitcoinMainnetMaxFeeSats or whose fee rate is above
// BitcoinMainnetMaxFeeRate (BitcoinMainnetFeeRefusal).
const (
	BitcoinMainnetMaxSatsPerTx  = 200_000
	BitcoinMainnetMaxSatsPerDay = 1_000_000
	BitcoinMainnetMaxFeeSats    = 50_000
	// BitcoinMainnetMaxFeeRate is in sat/vB of the finalised transaction,
	// over a size it is never below (bitcoin.Plan.VBytes).
	BitcoinMainnetMaxFeeRate = 200
)

// BitcoinMainnet reports whether s is a bitcoin-psbt-sign service on mainnet.
func (s Service) BitcoinMainnet() bool {
	return s.Auth == AuthBitcoinPSBTSign && s.Bitcoin != nil && s.Bitcoin.Network == bitcoin.Mainnet
}

// CheckBitcoinMainnetGrant refuses a grant on a mainnet service without
// both sats limits, with one above its ceiling, or with a per-PSBT limit
// above the daily one.
func CheckBitcoinMainnetGrant(a Access) error {
	switch {
	case a.BitcoinMaxSatsPerTx <= 0 || a.BitcoinMaxSatsPerDay <= 0:
		return errors.New("a grant on a mainnet Bitcoin service needs bitcoin_max_sats_per_tx and bitcoin_max_sats_per_day, both above 0")
	case a.BitcoinMaxSatsPerTx > BitcoinMainnetMaxSatsPerTx:
		return fmt.Errorf("bitcoin_max_sats_per_tx is above the mainnet ceiling of %d sats", BitcoinMainnetMaxSatsPerTx)
	case a.BitcoinMaxSatsPerDay > BitcoinMainnetMaxSatsPerDay:
		return fmt.Errorf("bitcoin_max_sats_per_day is above the mainnet ceiling of %d sats", BitcoinMainnetMaxSatsPerDay)
	case a.BitcoinMaxSatsPerTx > a.BitcoinMaxSatsPerDay:
		return errors.New("bitcoin_max_sats_per_tx is above bitcoin_max_sats_per_day")
	}
	return nil
}

// The refusals of the mainnet fee cap, fixed texts.
var (
	BitcoinFeeOverCap     = fmt.Sprintf("fee cap: the fee is over %d sats (mainnet)", BitcoinMainnetMaxFeeSats)
	BitcoinFeeRateOverCap = fmt.Sprintf("fee cap: the fee rate is over %d sat/vB (mainnet; size counted at its smallest: the signed inputs' shortest signatures, other inputs without their witness)", BitcoinMainnetMaxFeeRate)
)

// BitcoinMainnetFeeRefusal is why a mainnet PSBT paying fee sats with a
// finalised size never below vbytes is not signed, or "". A size of 0 is
// refused.
func BitcoinMainnetFeeRefusal(fee, vbytes int64) string {
	switch {
	case fee > BitcoinMainnetMaxFeeSats:
		return BitcoinFeeOverCap
	case vbytes <= 0 || fee > BitcoinMainnetMaxFeeRate*vbytes:
		return BitcoinFeeRateOverCap
	}
	return ""
}

// BitcoinKeyOnOtherNetwork returns the first by name of the other
// bitcoin-psbt-sign services that signs on the other side of mainnet
// (mainnet against a test network) with the secret of service name's key
// (bitcoin.SameKey), or "". Mainnet and the test networks never share a key.
func (a AccessList) BitcoinKeyOnOtherNetwork(name string, keys map[string]string) string {
	svc := a.Services[name]
	value, ok := keys[svc.Key]
	if svc.Auth != AuthBitcoinPSBTSign || svc.Bitcoin == nil || !ok {
		return ""
	}
	found := ""
	for otherName, other := range a.Services {
		if otherName == name || other.Auth != AuthBitcoinPSBTSign || other.Bitcoin == nil || other.BitcoinMainnet() == svc.BitcoinMainnet() {
			continue
		}
		if (found == "" || otherName < found) && bitcoin.SameKey(value, keys[other.Key]) {
			found = otherName
		}
	}
	return found
}

// ErrBitcoinKeyRefused refuses to send a stored Bitcoin private key anywhere
// (RefuseStoredKeys).
var ErrBitcoinKeyRefused = errors.New("bitcoin key refused")

var ErrEVMKeyRefused = errors.New("EVM signing key refused")

// ErrSealKeyRefused refuses to send a stored seal key anywhere
// (RefuseStoredKeys).
var ErrSealKeyRefused = errors.New("seal key refused")

// ErrBitfinexKeyRefused refuses to send the stored value of a bitfinex-hmac
// service's key ("APIKEY:SECRET") from any other service or OAuth flow
// (#235): Bitfinex services sign with it, and nothing ever sends it.
var ErrBitfinexKeyRefused = errors.New("bitfinex key refused")

// ErrClientCredentialsKeyRefused refuses to send the stored value of an
// oauth2-client-credentials service's client secret from a service of another
// kind or with different client_credentials settings (#306).
var ErrClientCredentialsKeyRefused = errors.New("oauth2-client-credentials secret refused")

// BitfinexValues are the stored values of the keys of the bitfinex-hmac
// services of a, which only bitfinex-hmac services may use (StoredKeyUses,
// ErrBitfinexKeyRefused); nil when there are none. Unlike a Bitcoin or seal
// key, such a value is known by the service using it, not by its form.
func (a AccessList) BitfinexValues(keys map[string]string) map[string]bool {
	var values map[string]bool
	for _, svc := range a.Services {
		if v := keys[svc.Key]; svc.Auth == AuthBitfinex && v != "" {
			if values == nil {
				values = map[string]bool{}
			}
			values[v] = true
		}
	}
	return values
}

// ClientCredentialsValues maps each non-empty stored secret value of an
// oauth2-client-credentials service of a to the ClientCredentials settings
// that use it (nil when there are none). Only oauth2-client-credentials
// services with equal settings may use such a value (#306).
func (a AccessList) ClientCredentialsValues(keys map[string]string) map[string][]*ClientCredentials {
	var values map[string][]*ClientCredentials
	for _, name := range slices.Sorted(maps.Keys(a.Services)) {
		svc := a.Services[name]
		if svc.Auth != AuthOAuth2ClientCredentials || svc.ClientCredentials == nil {
			continue
		}
		if v := keys[svc.Key]; v != "" {
			values = AddClientCredentialsOwner(values, v, svc.ClientCredentials)
		}
	}
	return values
}

// AddClientCredentialsOwner adds cc to the settings that own value in values
// (made when nil), unless equal settings are there already.
func AddClientCredentialsOwner(values map[string][]*ClientCredentials, value string, cc *ClientCredentials) map[string][]*ClientCredentials {
	if values == nil {
		values = map[string][]*ClientCredentials{}
	}
	if !slices.ContainsFunc(values[value], cc.Equal) {
		values[value] = append(values[value], cc)
	}
	return values
}

// RefuseStoredKeys is the one check every outbound use of stored
// credentials passes, other than a Bitcoin signing service's: the values
// about to be sent (a service's key, pool value or extra header to its
// upstream or in its test request; a refresh token or client secret to an
// OAuth provider for a refresh, a code exchange or a revoke). It returns
// ErrBitcoinKeyRefused, before anything is sent, when one of them is a
// Bitcoin private key, and ErrSealKeyRefused when one is a seal key (#221),
// which nothing ever sends. Changes may not add such a use
// (CheckStoredKeys), but settings and keys loaded as they are can hold
// one; this stops it.
func RefuseStoredKeys(values ...string) error {
	for _, v := range values {
		if strings.Contains(v, evm.Prefix) {
			return ErrEVMKeyRefused
		}
		if bitcoin.IsKey(v) {
			return ErrBitcoinKeyRefused
		}
		if seal.IsKey(v) {
			return ErrSealKeyRefused
		}
	}
	return nil
}

// Kinds of StoredKeyError besides a Bitcoin key ("").
const (
	// KeyUseSeal: a service other than the key's seal service would use a
	// seal key.
	KeyUseSeal   = "seal"
	KeyUseEVM    = "evm"
	KeyUseNotEVM = "not-evm"
	// KeyUseNotSeal: a seal service's key holds a value that is not a seal
	// key the keyring generated, or not under a number (KEY.1, KEY.2, ...).
	KeyUseNotSeal = "not-seal"
	// KeyUseBitfinex: a service other than a bitfinex-hmac one would use
	// the value of a bitfinex-hmac service's key (#235).
	KeyUseBitfinex = "bitfinex"
	// KeyUseClientCredentials: a service of another kind, or with different
	// client_credentials settings, would use the value of an
	// oauth2-client-credentials service's secret (#306).
	KeyUseClientCredentials = "client-credentials"
)

// StoredKeyError refuses settings in which a service other than a Bitcoin
// signing service would use a stored Bitcoin private key: a proxy service
// would send it upstream as its credential, a Workspace account to Google
// as its refresh token. With Kind it refuses the same for seal keys (#221):
// a seal key used by any other service (KeyUseSeal), or a seal service's
// key holding a value the keyring did not generate (KeyUseNotSeal), and for
// the value of a bitfinex-hmac service's key used by a service of another
// kind or held by the signature notice token (KeyUseBitfinex, #235).
type StoredKeyError struct {
	Service string // the service that would use the key, or
	Account string // the alias of the Workspace account that would, or
	Notice  bool   // the signature notice, whose token Key is
	Key     string // the store name of the key, never its value
	Kind    string // "" (a Bitcoin key), KeyUseSeal, KeyUseNotSeal or KeyUseBitfinex
}

func (e *StoredKeyError) Error() string {
	if e.Notice {
		if e.Kind == KeyUseEVM {
			return "notify: an EVM key cannot be a notice token"
		}
		if e.Kind == KeyUseClientCredentials {
			return fmt.Sprintf("notify: the notice token %s holds the client secret of an oauth2-client-credentials service; a notice would send it", e.Key)
		}
		return fmt.Sprintf("notify: the notice token %s holds the APIKEY:SECRET of a bitfinex-hmac service; a notice would send it, and only bitfinex-hmac services may use it", e.Key)
	}
	who := "service " + e.Service
	if e.Account != "" {
		who = "Workspace account " + e.Account
	}
	switch e.Kind {
	case KeyUseEVM:
		return fmt.Sprintf("%s: %s is reserved for EVM signing", who, e.Key)
	case KeyUseNotEVM:
		return fmt.Sprintf("%s: %s must be a single owner-generated EVM key matching its grant", who, e.Key)
	case KeyUseSeal:
		return fmt.Sprintf("%s: %s is a seal key; it can only be used by its seal service", who, e.Key)
	case KeyUseNotSeal:
		return fmt.Sprintf("%s: %s is not a seal key the keyring generated under a number (KEY.1, KEY.2, ...); a seal service's key holds only those (rotate on its page for a new one)", who, e.Key)
	case KeyUseBitfinex:
		return fmt.Sprintf("%s: %s holds the APIKEY:SECRET of a bitfinex-hmac service; it can only be used by bitfinex-hmac services", who, e.Key)
	case KeyUseClientCredentials:
		return fmt.Sprintf("%s: %s holds the client secret of an oauth2-client-credentials service; it can only be used by oauth2-client-credentials services with the same client_credentials settings", who, e.Key)
	}
	return fmt.Sprintf("%s: %s is a Bitcoin key; it can only be used by a Bitcoin signing service", who, e.Key)
}

// CheckStoredKeys returns a *StoredKeyError when a service, or the
// signature notice whose token is notifyToken ("" without notify), would
// use a stored key it may not (StoredKeyUses): a Bitcoin private key
// outside a bitcoin-psbt-sign service, a seal key outside its seal service,
// or a Bitfinex APIKEY:SECRET outside the bitfinex-hmac services.
// Validation does not read the store, so every place that changes settings
// or stored values calls it, or CheckAddedStoredKeys, before anything is
// written.
func (a AccessList) CheckStoredKeys(keys map[string]string, notifyToken string) error {
	if uses := a.StoredKeyUses(keys, notifyToken); len(uses) > 0 {
		return &uses[0]
	}
	return nil
}

// CheckAddedStoredKeys is CheckStoredKeys for a change from the settings
// before with the stored values beforeKeys: it refuses only a use the change
// adds (AddedStoredKeyUse).
func (a AccessList) CheckAddedStoredKeys(keys map[string]string, before AccessList, beforeKeys map[string]string, notifyToken string) error {
	uses := a.StoredKeyUses(keys, notifyToken)
	if len(uses) == 0 {
		return nil
	}
	return AddedStoredKeyUse(uses, keys, before.StoredKeyUses(beforeKeys, notifyToken), beforeKeys)
}

// AddedStoredKeyUse returns the first of uses, of the stored values keys,
// that is not one of kept, of beforeKeys, as a *StoredKeyError; nil when
// there is none. A use is kept when the same service or Workspace account
// uses the same key name, holding the same value. A use already in force
// (settings and a store loaded as they are) is refused at request time
// instead (RefuseStoredKeys); it never blocks another change, nor the
// change that fixes it.
func AddedStoredKeyUse(uses []StoredKeyError, keys map[string]string, kept []StoredKeyError, beforeKeys map[string]string) error {
	for _, u := range uses {
		if !slices.Contains(kept, u) || beforeKeys[u.Key] != keys[u.Key] {
			return &u
		}
	}
	return nil
}

// StoredKeyUses lists, by service then key name, every use of a stored
// Bitcoin private key by a service other than a bitcoin-psbt-sign one, of
// a seal key by a service other than an aes-gcm-seal one, and of a value
// of a bitfinex-hmac service's key (BitfinexValues, under any name) by a
// service other than a bitfinex-hmac one: one of its KeyNames, or, for a
// key pool, any value of its key. It also lists each value of a seal
// service's key that is not a seal key (KeyUseNotSeal), then the notice
// token notifyToken ("" without notify) when it holds such a Bitfinex
// value (noticeTokenUse).
func (a AccessList) StoredKeyUses(keys map[string]string, notifyToken string) []StoredKeyError {
	var found, sealed, evmKeys, bitfinex, ccKeys []string
	bitfinexValues := a.BitfinexValues(keys)
	ccValues := a.ClientCredentialsValues(keys)
	for name, value := range keys {
		if bitcoin.IsKey(value) {
			found = append(found, name)
		}
		if seal.IsKey(value) {
			sealed = append(sealed, name)
		}
		if strings.Contains(value, evm.Prefix) {
			evmKeys = append(evmKeys, name)
		}
		if bitfinexValues[value] {
			bitfinex = append(bitfinex, name)
		}
		if len(ccValues[value]) > 0 {
			ccKeys = append(ccKeys, name)
		}
	}
	slices.Sort(found)
	slices.Sort(sealed)
	slices.Sort(evmKeys)
	slices.Sort(bitfinex)
	slices.Sort(ccKeys)
	var uses []StoredKeyError
	for _, name := range slices.Sorted(maps.Keys(a.Services)) {
		svc := a.Services[name]
		if svc.Auth == AuthAESGCMSeal {
			for _, key := range SealBroken(svc, keys) {
				uses = append(uses, StoredKeyError{Service: name, Key: key, Kind: KeyUseNotSeal})
			}
			continue
		}
		names := svc.KeyNames()
		add := func(list []string, kind string) {
			for _, key := range list {
				base, _ := store.SplitPart(key)
				if slices.Contains(names, key) || svc.KeyPool && base == svc.Key {
					uses = append(uses, StoredKeyError{Service: name, Key: key, Kind: kind})
				}
			}
		}
		if svc.Auth != AuthBitcoinPSBTSign {
			add(found, "")
		}
		add(sealed, KeyUseSeal)
		if svc.Auth == AuthEVM {
			addr, err := evm.Address(keys[svc.Key])
			if err != nil || !a.evmSignerMatches(name, addr) {
				uses = append(uses, StoredKeyError{Service: name, Key: svc.Key, Kind: KeyUseNotEVM})
			}
		} else {
			add(evmKeys, KeyUseEVM)
		}
		if svc.Auth != AuthBitfinex {
			add(bitfinex, KeyUseBitfinex)
		}
		for _, key := range ccKeys {
			base, _ := store.SplitPart(key)
			if !slices.Contains(names, key) && !(svc.KeyPool && base == svc.Key) {
				continue
			}
			owners := ccValues[keys[key]]
			compatible := svc.Auth == AuthOAuth2ClientCredentials && svc.ClientCredentials != nil &&
				len(owners) == 1 && owners[0].Equal(svc.ClientCredentials)
			if !compatible {
				uses = append(uses, StoredKeyError{Service: name, Key: key, Kind: KeyUseClientCredentials})
			}
		}
	}
	if notifyToken != "" && strings.Contains(keys[notifyToken], evm.Prefix) {
		uses = append(uses, StoredKeyError{Notice: true, Key: notifyToken, Kind: KeyUseEVM})
	}
	if u := noticeTokenUse(bitfinexValues, keys, notifyToken); u != nil {
		uses = append(uses, *u)
	}
	if notifyToken != "" && len(ccValues[keys[notifyToken]]) > 0 {
		uses = append(uses, StoredKeyError{Notice: true, Key: notifyToken, Kind: KeyUseClientCredentials})
	}
	return uses
}

// noticeTokenUse is the use of the notice token notifyToken ("" without
// notify) when its stored value is one of bitfinexValues (BitfinexValues):
// a signature notice would send that APIKEY:SECRET as its bearer token; nil
// otherwise. The token is judged by its value, not only by its name
// (checkKeySharing), as the same value may be stored under any name.
func noticeTokenUse(bitfinexValues map[string]bool, keys map[string]string, notifyToken string) *StoredKeyError {
	if notifyToken == "" || !bitfinexValues[keys[notifyToken]] {
		return nil
	}
	return &StoredKeyError{Notice: true, Key: notifyToken, Kind: KeyUseBitfinex}
}

// RefuseNoticeToken is the *StoredKeyError a signature notice is refused
// with, before anything is sent, when the stored value of its token
// notifyToken is the APIKEY:SECRET of a bitfinex-hmac service of a (#235)
// or one of also, further values only bitfinex-hmac services may use (the
// ones the proxy signs with now, when keys is a store read ahead of it);
// nil otherwise. Changes may not add such a token (CheckAddedStoredKeys),
// but settings and keys loaded as they are can hold one; this stops it.
func (a AccessList) RefuseNoticeToken(keys map[string]string, notifyToken string, also map[string]bool) error {
	if strings.Contains(keys[notifyToken], evm.Prefix) {
		return ErrEVMKeyRefused
	}
	if u := noticeTokenUse(a.BitfinexValues(keys), keys, notifyToken); u != nil {
		return u
	}
	if u := noticeTokenUse(also, keys, notifyToken); u != nil {
		return u
	}
	if notifyToken != "" && len(a.ClientCredentialsValues(keys)[keys[notifyToken]]) > 0 {
		return &StoredKeyError{Notice: true, Key: notifyToken, Kind: KeyUseClientCredentials}
	}
	return nil
}

// ClientCredentials configures an oauth2-client-credentials service (#306):
// the keyring exchanges ClientID and the stored client secret at TokenURL
// (grant_type=client_credentials) for a short-lived bearer token.
type ClientCredentials struct {
	TokenURL string `json:"token_url"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope,omitempty"`
	// Body selects the token request encoding: "form" (default) or "json".
	Body string `json:"body,omitempty"`
}

// EffectiveBody returns "form" when Body is empty, or Body otherwise.
func (c *ClientCredentials) EffectiveBody() string {
	if c == nil || c.Body == "" {
		return "form"
	}
	return c.Body
}

// Equal reports whether c and p are equivalent client-credentials settings.
func (c *ClientCredentials) Equal(p *ClientCredentials) bool {
	if c == nil || p == nil {
		return c == p
	}
	return c.TokenURL == p.TokenURL && c.ClientID == p.ClientID && c.Scope == p.Scope &&
		c.EffectiveBody() == p.EffectiveBody()
}

// OAuth2 is the public half of an OAuth client: the refresh token and client
// secret stay in the store.
type OAuth2 struct {
	// TokenURL is the provider's token endpoint, e.g.
	// https://oauth2.googleapis.com/token.
	TokenURL string `json:"token_url"`
	ClientID string `json:"client_id"`
	// ClientSecretKey names the store key holding the client secret; empty
	// for a public client.
	ClientSecretKey string `json:"client_secret_key,omitempty"`

	// Sign-in through a consent link (optional). AuthURL is the provider's
	// authorization endpoint; Scopes and AuthParams are added to it (for
	// Google, auth_params {"access_type": "offline", "prompt": "consent"}
	// so that a refresh token is returned). The link never chooses them.
	AuthURL string `json:"auth_url,omitempty"`
	// DeviceAuthURL is the provider's RFC 8628 device authorization endpoint
	// (optional), used by the dashboard's device code sign-in.
	DeviceAuthURL string            `json:"device_auth_url,omitempty"`
	Scopes        []string          `json:"scopes,omitempty"`
	AuthParams    map[string]string `json:"auth_params,omitempty"`
	// RevokeURL, when set, is told about a refresh token being deleted
	// through the consent API (RFC 7009).
	RevokeURL string `json:"revoke_url,omitempty"`
}

// Equal reports whether o and p are the same settings.
func (o *OAuth2) Equal(p *OAuth2) bool {
	if o == nil || p == nil {
		return o == p
	}
	return o.TokenURL == p.TokenURL && o.ClientID == p.ClientID && o.ClientSecretKey == p.ClientSecretKey &&
		o.AuthURL == p.AuthURL && o.DeviceAuthURL == p.DeviceAuthURL &&
		slices.Equal(o.Scopes, p.Scopes) && maps.Equal(o.AuthParams, p.AuthParams) && o.RevokeURL == p.RevokeURL
}

// reservedAuthParams are set by the keyring on every sign-in.
var reservedAuthParams = map[string]bool{
	"response_type": true, "client_id": true, "redirect_uri": true, "scope": true,
	"state": true, "code_challenge": true, "code_challenge_method": true,
}

// CanSignIn reports whether a consent link can run the provider sign-in.
// A secretless service with a device_auth_url is a provider public client
// (the Microsoft page makes these): its sign-in cannot return to the keyring's
// callback, so it never gets a consent link, even if an older config still
// carries auth_url. Other secretless clients keep consent links.
func (o *OAuth2) CanSignIn() bool {
	return o != nil && o.AuthURL != "" && (o.ClientSecretKey != "" || o.DeviceAuthURL == "")
}

// CanDeviceSignIn reports whether the dashboard can run RFC 8628 device sign-in.
func (o *OAuth2) CanDeviceSignIn() bool { return o != nil && o.DeviceAuthURL != "" }

func (o *OAuth2) validateSignIn() error {
	if o.AuthURL != "" {
		if _, err := upstreamURL("oauth2 auth_url", o.AuthURL); err != nil {
			return err
		}
	}
	if o.DeviceAuthURL != "" {
		if _, err := upstreamURL("oauth2 device_auth_url", o.DeviceAuthURL); err != nil {
			return err
		}
	}
	if o.AuthURL == "" && len(o.AuthParams) > 0 {
		return errors.New("oauth2 auth_params need auth_url")
	}
	if o.AuthURL == "" && o.DeviceAuthURL == "" && len(o.Scopes) > 0 {
		return errors.New("oauth2 scopes need auth_url or device_auth_url")
	}
	for _, s := range o.Scopes {
		if !printableToken(s, 512) {
			return fmt.Errorf("oauth2 scope %q: want printable ASCII without spaces", s)
		}
	}
	for k, v := range o.AuthParams {
		if !printableToken(k, 64) || reservedAuthParams[k] || len(v) > 512 {
			return fmt.Errorf("oauth2 auth_params %q: not allowed (the keyring sets response_type, client_id, redirect_uri, scope, state and PKCE)", k)
		}
	}
	if o.RevokeURL != "" {
		if _, err := upstreamURL("oauth2 revoke_url", o.RevokeURL); err != nil {
			return err
		}
	}
	return nil
}

// printableToken: 1 to max printable ASCII characters, no spaces.
func printableToken(s string, max int) bool {
	return s != "" && len(s) <= max && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

// DifferentHost reports whether the client secret goes to another host than
// base, the API address (false without settings).
func (c *ClientCredentials) DifferentHost(base string) bool {
	if c == nil {
		return false
	}
	bu, err1 := url.Parse(base)
	tu, err2 := url.Parse(c.TokenURL)
	if err1 != nil || err2 != nil {
		return true
	}
	return !strings.EqualFold(strings.TrimSuffix(bu.Hostname(), "."), strings.TrimSuffix(tu.Hostname(), "."))
}

// printableScope: 1 to max printable ASCII characters (spaces allowed, no
// leading/trailing whitespace or control characters).
func printableScope(s string, max int) bool {
	if s == "" || len(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// KeyNames are all store keys the service needs, never their values.
func (s Service) KeyNames() []string {
	if s.Auth == AuthGcloud {
		return nil // credentials live in the host's private gcloud directory
	}
	if s.OAuth2 != nil && s.OAuth2.ClientSecretKey != "" {
		return []string{s.Key, s.OAuth2.ClientSecretKey}
	}
	if len(s.ExtraHeaders) != 0 {
		names := make([]string, 1, 1+len(s.ExtraHeaders))
		names[0] = s.Key
		for _, key := range s.ExtraHeaders {
			names = append(names, key)
		}
		slices.Sort(names[1:])
		return names
	}
	return []string{s.Key}
}

// Proxy kinds for egress-proxy services.
const (
	ProxyHTTPConnect = "http-connect"
	ProxySOCKS5      = "socks5"
)

// EgressProxy is the person's own proxy. The credential ("user:password")
// is the service's key.
type EgressProxy struct {
	Type string `json:"type"`
	// Address is host:port of the proxy. An IP address must be public; a
	// name is checked again when it resolves. Empty: the person gives the
	// address together with the credential (a consent link), and the key
	// holds both as a proxy URL (see Resolve).
	Address string `json:"address,omitempty"`
	// TLS wraps the connection to the proxy in TLS (for http-connect).
	TLS bool `json:"tls,omitempty"`
	// Ports are the destination ports allowed; default [443].
	Ports []int `json:"ports,omitempty"`
	// IdleSeconds closes a tunnel with no bytes either way (default 300);
	// MaxSeconds ends any tunnel (default 3600).
	IdleSeconds int `json:"idle_seconds,omitempty"`
	MaxSeconds  int `json:"max_seconds,omitempty"`
}

// CheckProxyAddress checks a proxy's host:port: a DNS name or a public IP,
// and a port.
func CheckProxyAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 {
		return fmt.Errorf("address %q: want host:port", address)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !PublicAddr(a) {
			return fmt.Errorf("address %q: a private, loopback or reserved address is not allowed", address)
		}
	} else if !tunnelName.MatchString(host) {
		return fmt.Errorf("address %q: want a DNS name or public IP", address)
	}
	return nil
}

// ProxyURL is what a person-provided proxy is stored as: one value holding
// the type, address and credential, so they are set and deleted together and
// a credential is only ever sent to the address given with it.
// Schemes: http (http-connect), https (http-connect over TLS), socks5.
func ProxyURL(proxyType string, tls bool, address, user, password string) (string, error) {
	scheme := map[string]string{ProxyHTTPConnect: "http", ProxySOCKS5: "socks5"}[proxyType]
	if scheme == "" || (tls && proxyType != ProxyHTTPConnect) {
		return "", errors.New("proxy type: want http-connect or socks5")
	}
	if tls {
		scheme = "https"
	}
	if err := CheckProxyAddress(address); err != nil {
		return "", err
	}
	if !proxyUser(user) || len(password) > 255 || strings.ContainsAny(password, "\r\n") {
		return "", errors.New("proxy username: 1-255 characters without : or spaces; password at most 255 characters")
	}
	u := url.URL{Scheme: scheme, User: url.UserPassword(user, password), Host: address}
	return u.String(), nil
}

func proxyUser(user string) bool {
	return user != "" && len(user) <= 255 && !strings.ContainsAny(user, ": \t\r\n")
}

// Resolve returns the proxy to use and its credential ("user:password"),
// given the service's stored key. With an address in config the key is the
// credential; without one the key is a ProxyURL the person gave, checked
// again here.
func (e *EgressProxy) Resolve(key string) (EgressProxy, string, error) {
	if e.Address != "" {
		return *e, key, nil
	}
	u, err := url.Parse(key)
	if err != nil || u.User == nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return EgressProxy{}, "", errors.New("the stored proxy settings are not valid")
	}
	out := *e
	switch u.Scheme {
	case "http":
		out.Type, out.TLS = ProxyHTTPConnect, false
	case "https":
		out.Type, out.TLS = ProxyHTTPConnect, true
	case "socks5":
		out.Type, out.TLS = ProxySOCKS5, false
	default:
		return EgressProxy{}, "", errors.New("the stored proxy settings are not valid")
	}
	if e.Type != "" && out.Type != e.Type {
		return EgressProxy{}, "", errors.New("the stored proxy type does not match the service")
	}
	if err := CheckProxyAddress(u.Host); err != nil {
		return EgressProxy{}, "", err
	}
	pass, _ := u.User.Password()
	if !proxyUser(u.User.Username()) {
		return EgressProxy{}, "", errors.New("the stored proxy settings are not valid")
	}
	out.Address = u.Host
	return out, u.User.Username() + ":" + pass, nil
}

// AllowedPorts returns the destination ports allowed.
func (e *EgressProxy) AllowedPorts() []int {
	if len(e.Ports) == 0 {
		return []int{443}
	}
	return e.Ports
}

// Idle and Max return the tunnel time limits.
func (e *EgressProxy) Idle() time.Duration { return seconds(e.IdleSeconds, 300) }
func (e *EgressProxy) Max() time.Duration  { return seconds(e.MaxSeconds, 3600) }

func seconds(n, def int) time.Duration {
	if n == 0 {
		n = def
	}
	return time.Duration(n) * time.Second
}

// PublicAddr reports whether a is an address a tunnel or proxy may reach:
// not private, loopback, link-local, multicast, unspecified, CGNAT (which
// holds Tailscale's range), benchmarking or reserved.
func PublicAddr(a netip.Addr) bool {
	// A zone names a local interface and is ignored by every check below
	// (and dropped on the wire), so an address with one is never public.
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	// IPv6: only global unicast, so deprecated and translation forms that
	// carry an IPv4 address (::/96, ::ffff:0:0:0/96, ...) are out by default.
	if a.Is6() && !globalUnicast6.Contains(a) {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var globalUnicast6 = netip.MustParsePrefix("2000::/3")

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	// IPv6 forms that carry or reach an IPv4 address: NAT64, 6to4, Teredo.
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// TunnelHost checks a tunnel destination name or address.
func TunnelHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return PublicAddr(a)
	}
	return len(host) <= 253 && tunnelName.MatchString(host)
}

var tunnelName = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$`)

// SignOnly services never send their private key to an upstream.
func (s Service) SignOnly() bool {
	switch s.Auth {
	case AuthAppleAdsSign, AuthAppStoreConnectSign, AuthSignInWithAppleSign,
		AuthEd25519Sign, AuthMinisignSign, AuthBitcoinPSBTSign, AuthAESGCMSeal, AuthR2TempCredentials, AuthEVM:
		return true
	}
	return false
}

type Role struct {
	// TokenSHA256 is the hex SHA-256 of the role's token (keyring new-token).
	TokenSHA256 string            `json:"token_sha256"`
	Expires     *time.Time        `json:"expires,omitempty"`
	Access      map[string]Access `json:"access"`
	// Projects grants access to every service of a project, including
	// services added to it later, with the same limits (#111). A grant in
	// Access for a single service takes precedence over its project's grant.
	Projects map[string]Access `json:"projects,omitempty"`
	// AuditRead lets the role search the audit log (every agent's calls and
	// dashboard events, never values) at the keyring's /_keyring/audit. Off
	// unless the owner allows it on the agent's page (owner, 2026-11-15).
	AuditRead bool `json:"audit_read,omitempty"`
	// UsageRead lets the role read every agent's call counts per day and
	// service at /_keyring/usage?roles=all: no paths, times or key names. Off
	// unless the owner allows it on the agent's page.
	UsageRead bool `json:"usage_read,omitempty"`
}

type Access struct {
	// Methods allowed; empty means GET, HEAD and POST.
	Methods []string `json:"methods,omitempty"`
	// Paths are allowed path prefixes below the service base; "/" allows all.
	Paths []string `json:"paths"`
	// DailyRequests caps calls per UTC day; 0 means no cap.
	DailyRequests int `json:"daily_requests,omitempty"`
	// DailyBytes caps tunnel bytes (both ways) per UTC day for an
	// egress-proxy service; 0 means no cap.
	DailyBytes int64 `json:"daily_bytes,omitempty"`
	// BitcoinMaxSatsPerTx and BitcoinMaxSatsPerDay cap what a
	// bitcoin-psbt-sign grant signs: outputs not paying back to the key plus
	// the fee, per PSBT and per UTC day; 0 means no cap (test networks only:
	// a mainnet grant sets both, CheckBitcoinMainnetGrant).
	BitcoinMaxSatsPerTx  int64 `json:"bitcoin_max_sats_per_tx,omitempty"`
	BitcoinMaxSatsPerDay int64 `json:"bitcoin_max_sats_per_day,omitempty"`
	// An explicit EVM service grant without EVM is address-only.
	EVM *evm.Grant `json:"evm,omitempty"`
	// SealOps are the operations a grant on an aes-gcm-seal service allows
	// (encrypt, match, reveal, rewrap; CheckSealGrant), with daily caps on
	// encrypt (optional), match and reveal per UTC day, and optional
	// single-use ticket enforcement (SealRequireTicket). Only a role's own
	// grant reaches a seal service, never a project grant.
	SealOps               []string `json:"seal_ops,omitempty"`
	SealMaxEncryptsPerDay int      `json:"seal_max_encrypts_per_day,omitempty"`
	SealMaxMatchesPerDay  int      `json:"seal_max_matches_per_day,omitempty"`
	SealMaxRevealsPerDay  int      `json:"seal_max_reveals_per_day,omitempty"`
	SealRequireTicket     bool     `json:"seal_require_ticket,omitempty"`
	// Expires ends this access (the role keeps its others); nil means never.
	Expires *time.Time `json:"expires,omitempty"`
}

var (
	dnsName     = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	serviceName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	roleName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	headerName  = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	tokenHash   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	methods     = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
)

// ErrNeedsMigration: the rules file still holds services or roles.
var ErrNeedsMigration = errors.New("rules file still holds services and roles; move them to the access file with: keyring migrate")

// Load reads the rules file and the access file it names, and validates both.
func Load(rulesPath string) (*Config, error) {
	rules, err := LoadRules(rulesPath)
	if err != nil {
		return nil, err
	}
	access, err := LoadAccess(rules.AccessFile)
	if err != nil {
		return nil, err
	}
	cfg := &Config{Rules: rules, AccessList: access}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadRules reads the rules file without validating its values.
func LoadRules(path string) (Rules, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Rules{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Rules{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, ok := fields["services"]; ok {
		return Rules{}, fmt.Errorf("%s: %w", path, ErrNeedsMigration)
	}
	if _, ok := fields["roles"]; ok {
		return Rules{}, fmt.Errorf("%s: %w", path, ErrNeedsMigration)
	}
	var rules Rules
	if err := decodeStrict(raw, &rules); err != nil {
		return Rules{}, fmt.Errorf("%s: %w", path, err)
	}
	if !filepath.IsAbs(rules.AccessFile) {
		return Rules{}, fmt.Errorf("%s: access_file must be an absolute path", path)
	}
	return rules, nil
}

// LoadAccess reads an access file. Like the key store, it must not be open to
// other users.
func LoadAccess(path string) (AccessList, error) {
	info, err := os.Stat(path)
	if err != nil {
		return AccessList{}, err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return AccessList{}, fmt.Errorf("%s is open to other users (mode %04o); run chmod 600 %s", path, perm, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return AccessList{}, err
	}
	var access AccessList
	if err := decodeStrict(raw, &access); err != nil {
		return AccessList{}, fmt.Errorf("%s: %w", path, err)
	}
	// Both lists may be left out of the file; callers add to them.
	if access.Services == nil {
		access.Services = map[string]Service{}
	}
	if access.Roles == nil {
		access.Roles = map[string]Role{}
	}
	return access, nil
}

// ConvertNamedValuePools rewrites, in access, each key_pool service that
// names one value of its key (key "CLAUDE_KEYS.main", the only form v0.14.18
// accepted) to name the key itself, as a pool now must. It returns, per key,
// the value name such a pool sent first (key -> part), so the caller can
// keep that value first in the key's list; nil when nothing changed. Two
// such pools of one key with different first values cannot both keep theirs
// (a key has one list order): that is an error naming them, and access is
// left as it was.
func ConvertNamedValuePools(access *AccessList) (map[string]string, error) {
	var first map[string]string
	by := map[string]string{} // key -> the service whose first value it keeps
	converted := map[string]Service{}
	for _, name := range slices.Sorted(maps.Keys(access.Services)) {
		svc := access.Services[name]
		key, part, named := strings.Cut(svc.Key, ".")
		if !svc.KeyPool || !named {
			continue
		}
		if first == nil {
			first = map[string]string{}
		}
		if kept, seen := first[key]; !seen {
			first[key], by[key] = part, name
		} else if kept != part {
			return nil, fmt.Errorf("key pools %s and %s use %s with different first values (%s, %s); a pool now names the key and tries its values in one list order: set both to the same \"key\" (for example %q) in %s, then start again", by[key], name, key, kept, part, key+"."+kept, "access.json")
		}
		svc.Key = key
		converted[name] = svc
	}
	maps.Copy(access.Services, converted)
	return first, nil
}

// SaveAccess validates access against rules, then replaces the access file
// atomically. An invalid access list is never written.
func SaveAccess(rules Rules, access AccessList) (*Config, error) {
	cfg := &Config{Rules: rules, AccessList: access}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(access, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := fileutil.WriteAtomic(rules.AccessFile, append(raw, '\n'), 0o600); err != nil {
		return nil, err
	}
	return cfg, nil
}

func decodeStrict(raw []byte, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data after the JSON object")
	}
	return nil
}

// Validate checks every field and prepares the parsed forms.
func (c *Config) Validate() error {
	listen, err := c.listenAddr("listen", c.Listen)
	if err != nil {
		return err
	}
	if c.sources, err = c.sourcesFor("allow_sources", c.AllowSources); err != nil {
		return err
	}
	if strings.TrimSpace(c.AuditLog) == "" {
		return errors.New("audit_log is empty")
	}
	if c.Notify != nil {
		if err := c.Notify.validate(); err != nil {
			return err
		}
	}
	if c.AdminListen != "" {
		admin, err := netip.ParseAddrPort(c.AdminListen)
		if err != nil || !admin.Addr().IsLoopback() || admin.Port() == 0 {
			return fmt.Errorf("admin_listen %q: must be a loopback IP:port", c.AdminListen)
		}
		if admin == listen {
			return errors.New("admin_listen must differ from listen")
		}
		if !filepath.IsAbs(c.AdminPasswordFile) {
			return errors.New("admin_listen needs an absolute admin_password_file")
		}
	}
	if h := c.AdminHTTPS; h != nil {
		if c.AdminListen == "" {
			return errors.New("admin_https needs admin_listen")
		}
		if !dnsName.MatchString(h.Host) {
			return fmt.Errorf("admin_https host %q: want a lowercase DNS name like keyring.example.com", h.Host)
		}
		if len(h.Devices) == 0 {
			return errors.New("admin_https needs at least one device IP")
		}
		for _, d := range h.Devices {
			if _, err := netip.ParseAddr(d); err != nil {
				return fmt.Errorf("admin_https device %q: want an IP address", d)
			}
		}
	}
	if c.Consent != nil {
		k := *c.Consent
		c.Consent = &k
		if err := k.validate(c, listen); err != nil {
			return err
		}
	}
	if c.Services == nil {
		c.Services = map[string]Service{}
	}
	if c.Roles == nil {
		c.Roles = map[string]Role{}
	}
	if err := c.validateGoogleAccounts(); err != nil {
		return err
	}
	for name := range c.Projects {
		if !serviceName.MatchString(name) {
			return fmt.Errorf("project %q: use lowercase letters, digits and -", name)
		}
	}
	for name, svc := range c.Services {
		if !serviceName.MatchString(name) {
			return fmt.Errorf("service %q: use lowercase letters, digits and -", name)
		}
		if svc.Project != "" && !serviceName.MatchString(svc.Project) {
			return fmt.Errorf("service %s: project %q: use lowercase letters, digits and -", name, svc.Project)
		}
		if svc.Auth == AuthAppleAdsSign && name != "apple-ads" {
			return errors.New("apple-ads-sign requires service name apple-ads")
		}
		if svc.Auth == AuthAppStoreConnectSign && name != "appstoreconnect" {
			return errors.New("app-store-connect-sign requires service name appstoreconnect")
		}
		if svc.Auth == AuthSignInWithAppleSign && (name == "apple-ads" || name == "appstoreconnect") {
			// Those names have their own fixed signing paths.
			return fmt.Errorf("sign-in-with-apple-sign cannot use the reserved service name %s", name)
		}
		if svc.Auth == AuthGcloudLogin && (!c.ContainerMode || name != "drive") {
			return errors.New("Google login is only the container drive consent service")
		}
		if err := svc.validate(); err != nil {
			return fmt.Errorf("service %s: %w", name, err)
		}
		if svc.Auth == AuthGcloud {
			if c.ContainerMode {
				if !containerGoogleService(name, svc) {
					return fmt.Errorf("service %s: container Google services require the fixed me API routes", name)
				}
				// A disconnected container keeps its routes, but has no credential
				// binding. Requests fail closed until consent finishes.
			} else if _, ok := c.GoogleAccounts[svc.GoogleAccount]; !ok {
				return fmt.Errorf("service %s: unknown google_account", name)
			}
		}
		c.Services[name] = svc
	}
	if c.GoogleClient != nil {
		if err := c.GoogleClient.validate("google_client", GoogleClientIDProblem, false); err != nil {
			return err
		}
	}
	if c.MicrosoftClient != nil {
		if err := c.MicrosoftClient.validate("microsoft_client", MicrosoftClientIDProblem, true); err != nil {
			return err
		}
	}
	if err := checkKeySharing(c.Services, c.NotifyTokenKey(), c.googleClientSecretKey(), c.microsoftClientSecretKey()); err != nil {
		return err
	}
	// Every mainnet signature notifies the owner (#187): a mainnet service
	// exists only with a channel to do it.
	if c.Notify == nil {
		mainnet := ""
		for name, svc := range c.Services {
			if svc.BitcoinMainnet() && (mainnet == "" || name < mainnet) {
				mainnet = name
			}
		}
		if mainnet != "" {
			return fmt.Errorf("service %s signs on mainnet, which needs notify in the rules file (a signature notice channel; supported channels: %s) so every signature notifies the owner", mainnet, strings.Join(NotifyChannels, ", "))
		}
	}
	seen := map[string]string{}
	for name, role := range c.Roles {
		if !roleName.MatchString(name) {
			return fmt.Errorf("role %q: invalid name", name)
		}
		if !tokenHash.MatchString(role.TokenSHA256) {
			return fmt.Errorf("role %s: token_sha256 must be 64 lowercase hex characters", name)
		}
		if other, dup := seen[role.TokenSHA256]; dup {
			return fmt.Errorf("roles %s and %s share a token", other, name)
		}
		if c.Consent != nil && role.TokenSHA256 == c.Consent.APITokenSHA256 {
			return fmt.Errorf("role %s shares its token with the consent API", name)
		}
		seen[role.TokenSHA256] = name
		for svcName, access := range role.Access {
			if _, ok := c.Services[svcName]; !ok {
				return fmt.Errorf("role %s: unknown service %q", name, svcName)
			}
			if err := access.Check(); err != nil {
				return fmt.Errorf("role %s, service %s: %w", name, svcName, err)
			}
			if access.DailyBytes != 0 && c.Services[svcName].Auth != AuthEgressProxy {
				return fmt.Errorf("role %s, service %s: daily_bytes applies only to egress-proxy services", name, svcName)
			}
			if (access.BitcoinMaxSatsPerTx != 0 || access.BitcoinMaxSatsPerDay != 0) && c.Services[svcName].Auth != AuthBitcoinPSBTSign {
				return fmt.Errorf("role %s, service %s: bitcoin_max_sats_per_tx and bitcoin_max_sats_per_day apply only to bitcoin-psbt-sign services", name, svcName)
			}
			if access.EVM != nil {
				if err := c.checkEVMGrant(svcName, access); err != nil {
					return fmt.Errorf("role %s, service %s: %w", name, svcName, err)
				}
			}
			if c.Services[svcName].BitcoinMainnet() {
				if err := CheckBitcoinMainnetGrant(access); err != nil {
					return fmt.Errorf("role %s, service %s: %w", name, svcName, err)
				}
			}
			if c.Services[svcName].Auth == AuthAESGCMSeal {
				if err := CheckSealGrant(access); err != nil {
					return fmt.Errorf("role %s, service %s: %w", name, svcName, err)
				}
			} else if access.hasSealFields() {
				return fmt.Errorf("role %s, service %s: seal fields apply only to a single aes-gcm-seal service", name, svcName)
			}
		}
		for project, access := range role.Projects {
			if !serviceName.MatchString(project) {
				return fmt.Errorf("role %s: project %q: use lowercase letters, digits and -", name, project)
			}
			if err := access.Check(); err != nil {
				return fmt.Errorf("role %s, project %s: %w", name, project, err)
			}
			if access.DailyBytes != 0 {
				return fmt.Errorf("role %s, project %s: daily_bytes applies only to a single egress-proxy service", name, project)
			}
			if access.EVM != nil {
				return fmt.Errorf("role %s, project %s: EVM operations require a single service grant", name, project)
			}
			if access.BitcoinMaxSatsPerTx != 0 || access.BitcoinMaxSatsPerDay != 0 {
				return fmt.Errorf("role %s, project %s: bitcoin limits apply only to a single bitcoin-psbt-sign service", name, project)
			}
			if access.hasSealFields() {
				return fmt.Errorf("role %s, project %s: seal fields apply only to a single aes-gcm-seal service", name, project)
			}
		}
	}
	return nil
}

// parseSources reads addresses and CIDR ranges, refusing one that allows
// every address.
func parseSources(field string, list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			addr, addrErr := netip.ParseAddr(s)
			if addrErr != nil {
				return nil, fmt.Errorf("%s %q: want an address or CIDR", field, s)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%s %q allows every address", field, s)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

// dashboardRoutePrefixes are the top-level path segments served by the
// dashboard (internal/admin and internal/dashboard). Consent public_url
// sharing admin_https.host may not use any of them.
var dashboardRoutePrefixes = map[string]bool{
	"access":       true,
	"activity":     true,
	"agents":       true,
	"api":          true,
	"google":       true,
	"keys":         true,
	"login":        true,
	"logout":       true,
	"microsoft":    true,
	"new":          true,
	"projects":     true,
	"requests":     true,
	"seal-reveals": true,
	"services":     true,
	"static":       true,
}

func (k *Consent) validate(c *Config, proxy netip.AddrPort) error {
	pages, err := c.listenAddr("consent listen", k.Listen)
	if err != nil {
		return err
	}
	api, err := c.listenAddr("consent api_listen", k.APIListen)
	if err != nil {
		return err
	}
	admin, _ := netip.ParseAddrPort(c.AdminListen)
	for _, other := range []netip.AddrPort{proxy, admin} {
		if other.IsValid() && (sameSocket(pages, other) || sameSocket(api, other)) {
			return errors.New("consent listen and api_listen must differ from listen and admin_listen")
		}
	}
	if sameSocket(pages, api) {
		return errors.New("consent listen and api_listen must differ")
	}
	if k.public, err = upstreamURL("consent public_url", k.PublicURL); err != nil {
		return err
	}
	// Browsers leave a default port out of Origin; so does the public base.
	if p := k.public.Port(); (k.public.Scheme == "https" && p == "443") || (k.public.Scheme == "http" && p == "80") {
		k.public.Host = k.public.Hostname()
		if strings.Contains(k.public.Host, ":") {
			k.public.Host = "[" + k.public.Host + "]"
		}
	}
	k.onAdminHTTPS = c.AdminHTTPS != nil && k.public.Host == c.AdminHTTPS.Host
	if k.onAdminHTTPS {
		seg, ok := strings.CutPrefix(k.public.Path, "/")
		if !ok || seg == "" || strings.Contains(seg, "/") || !serviceName.MatchString(seg) {
			return fmt.Errorf("consent public_url %q: when sharing admin_https.host, path must be one clean segment like /connect (lowercase letters, digits and -, no trailing slash)", k.PublicURL)
		}
		if dashboardRoutePrefixes[seg] {
			return fmt.Errorf("consent public_url %q: path /%s collides with a dashboard route", k.PublicURL, seg)
		}
	} else {
		k.public.Path = strings.TrimSuffix(k.public.Path, "/")
	}
	if k.apiSources, err = c.sourcesFor("consent api_allow_sources", k.APIAllowSources); err != nil {
		return err
	}
	k.anySource = c.ContainerMode
	if !tokenHash.MatchString(k.APITokenSHA256) {
		return errors.New("consent api_token_sha256 must be 64 lowercase hex characters")
	}
	for _, o := range k.ReturnOrigins {
		u, err := url.Parse(o)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Scheme+"://"+u.Host != o {
			return fmt.Errorf("consent return_origins: %q must be an https origin such as https://app.example.com", o)
		}
	}
	return nil
}

var tlsPin = regexp.MustCompile(`^[0-9a-f]{64}$`)

// webSocketKeyPath is a websocket_key_path: up to four JSON field names
// joined by dots.
var webSocketKeyPath = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}(\.[A-Za-z][A-Za-z0-9_]{0,63}){0,3}$`)

func (s *Service) validate() error {
	// An auth-scheme is an RFC 9110 token, like a header name.
	if s.Scheme != "" && (s.Auth != AuthBearer || len(s.Scheme) > 32 || !headerName.MatchString(s.Scheme)) {
		return errors.New("scheme needs auth bearer and must be one word of letters, digits or !#$%&'*+-.^_`|~, at most 32 characters, such as Key")
	}
	if s.KeyPool {
		if s.Auth != AuthBearer && s.Auth != AuthHeader && s.Auth != AuthQuery {
			return errors.New("key_pool needs bearer, header or query authentication")
		}
		if _, part := store.SplitPart(s.Key); part != "" {
			return errors.New("key_pool names the key itself (e.g. CLAUDE_KEYS), not one of its values: leave key_part out; the pool uses the key's values in list order")
		}
		if len(s.ExtraHeaders) != 0 {
			return errors.New("key_pool cannot be combined with extra_headers")
		}
	}
	if s.WebSocketKeyPath != "" || s.WebSocket {
		field := "websocket"
		if s.WebSocketKeyPath != "" {
			field = "websocket_key_path"
		}
		if s.Auth != AuthBearer && s.Auth != AuthHeader && s.Auth != AuthQuery {
			return errors.New(field + " needs bearer, header or query authentication")
		}
		if s.KeyPool {
			return errors.New(field + " cannot be combined with key_pool")
		}
		if s.WebSocketKeyPath != "" && !webSocketKeyPath.MatchString(s.WebSocketKeyPath) {
			return errors.New("websocket_key_path must be up to four JSON field names joined by dots, each a letter then letters, digits or _, such as data.auth.apiToken")
		}
	}
	if len(s.FixedHeaders) > 2 {
		return errors.New("at most two fixed nonsecret headers are allowed")
	}
	if len(s.FixedHeaders) != 0 {
		if s.Auth != AuthBearer && s.Auth != AuthHeader && s.Auth != AuthQuery {
			return errors.New("fixed_headers requires bearer, header or query authentication")
		}
		seen := make(map[string]bool, len(s.FixedHeaders))
		for header, value := range s.FixedHeaders {
			name := strings.ToLower(header)
			if !safeCredentialHeader(header, false) || name == "cookie" || name == "set-cookie" ||
				seen[name] || s.Auth == AuthHeader && strings.EqualFold(header, s.Header) {
				return errors.New("fixed_headers contains an unsafe, duplicate or credential header")
			}
			for credential := range s.ExtraHeaders {
				if strings.EqualFold(header, credential) {
					return errors.New("fixed_headers conflicts with an extra credential header")
				}
			}
			if value == "" || len(value) > 512 || strings.TrimSpace(value) != value ||
				strings.IndexFunc(value, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
				return errors.New("fixed_headers values must be 1-512 printable ASCII bytes without surrounding whitespace")
			}
			seen[name] = true
		}
	}
	if len(s.ExtraHeaders) > 2 {
		return errors.New("at most two extra credential headers are allowed")
	}
	if len(s.ExtraHeaders) != 0 {
		if s.Auth != AuthBearer && s.Auth != AuthHeader && s.Auth != AuthQuery {
			return errors.New("extra_headers requires bearer, header or query authentication")
		}
		seenHeaders, seenKeys := map[string]bool{}, map[string]bool{s.Key: true}
		for header, key := range s.ExtraHeaders {
			name := strings.ToLower(header)
			if !safeCredentialHeader(header, false) || seenHeaders[name] || s.Auth == AuthHeader && strings.EqualFold(header, s.Header) {
				return errors.New("extra_headers contains an unsafe or duplicate credential header")
			}
			if !store.ValidName(key) || seenKeys[key] {
				return errors.New("extra_headers requires distinct valid store key names")
			}
			seenHeaders[name], seenKeys[key] = true, true
		}
	}
	if s.ForwardRole && (s.SignOnly() || s.Auth == AuthGcloudLogin || s.Auth == AuthEgressProxy) {
		return errors.New("forward_role needs a service that forwards calls")
	}
	if s.Minisign != nil && s.Auth != AuthMinisignSign {
		return errors.New("minisign settings require auth minisign-sign")
	}
	if s.Bitcoin != nil && s.Auth != AuthBitcoinPSBTSign {
		return errors.New("bitcoin settings require auth bitcoin-psbt-sign")
	}
	if s.R2 != nil && s.Auth != AuthR2TempCredentials {
		return errors.New("r2 settings require auth r2-temp-credentials")
	}
	if s.ClientCredentials != nil && s.Auth != AuthOAuth2ClientCredentials {
		return errors.New("client_credentials settings require auth oauth2-client-credentials")
	}
	if s.Auth == AuthGcloudLogin {
		if s.GoogleAccount != "me" || s.Base != "" || s.Key != "" || s.Header != "" || s.Param != "" ||
			s.TestMethod != "" || s.TestPath != "" || s.TLSPinSHA256 != "" || s.OAuth2 != nil ||
			s.AppleAds != nil || s.AppStoreConnect != nil || s.EgressProxy != nil || s.APNs != nil || s.SignInWithApple != nil {
			return errors.New("Google login requires only the fixed me account and no proxy settings")
		}
		s.base = nil
		return nil
	}
	if s.GoogleAccount != "" && s.Auth != AuthGcloud {
		return errors.New("google_account requires auth gcloud")
	}
	if s.SignOnly() {
		if !store.ValidName(s.Key) {
			return errors.New("sign-only service needs a valid key name")
		}
		if s.Base != "" || s.Header != "" || s.Param != "" || s.TestMethod != "" || s.TestPath != "" || s.TLSPinSHA256 != "" || s.OAuth2 != nil {
			return errors.New("sign-only service cannot have proxy or test settings")
		}
		if s.SignInWithApple != nil && s.Auth != AuthSignInWithAppleSign {
			return errors.New("sign_in_with_apple settings require auth sign-in-with-apple-sign")
		}
		var identity []string
		switch s.Auth {
		case AuthSignInWithAppleSign:
			a := s.SignInWithApple
			if a == nil || s.AppleAds != nil || s.AppStoreConnect != nil || s.Minisign != nil {
				return errors.New("sign-in-with-apple-sign requires only sign_in_with_apple settings")
			}
			if !apnsID.MatchString(a.TeamID) || !apnsID.MatchString(a.KeyID) || !appleClientID.MatchString(a.ClientID) {
				return errors.New("sign_in_with_apple needs team_id and key_id of 10 upper-case letters or digits, and client_id a bundle or Services ID")
			}
		case AuthAppleAdsSign:
			if s.AppleAds == nil || s.AppStoreConnect != nil {
				return errors.New("apple-ads-sign requires only apple_ads identity")
			}
			identity = []string{s.AppleAds.ClientID, s.AppleAds.TeamID, s.AppleAds.KeyID}
		case AuthAppStoreConnectSign:
			if s.AppStoreConnect == nil || s.AppleAds != nil {
				return errors.New("app-store-connect-sign requires only app_store_connect identity")
			}
			identity = []string{s.AppStoreConnect.IssuerID, s.AppStoreConnect.KeyID}
		case AuthEd25519Sign:
			if s.AppleAds != nil || s.AppStoreConnect != nil {
				return errors.New("ed25519-sign takes no signing identity fields")
			}
		case AuthMinisignSign:
			if s.AppleAds != nil || s.AppStoreConnect != nil || s.Minisign == nil {
				return errors.New("minisign-sign requires only minisign settings")
			}
			if !minisign.ValidPrefix(s.Minisign.TrustedCommentPrefix) {
				return errors.New("minisign trusted_comment_prefix must be 1-64 bytes of printable ASCII, not starting with a space")
			}
		case AuthAESGCMSeal, AuthEVM:
			if s.AppleAds != nil || s.AppStoreConnect != nil || s.SignInWithApple != nil || s.Minisign != nil || s.Bitcoin != nil || s.APNs != nil || s.EgressProxy != nil || len(s.FixedHeaders) > 0 || len(s.ExtraHeaders) > 0 || s.KeyPool || s.Scheme != "" {
				return fmt.Errorf("%s takes no other settings", s.Auth)
			}
			if s.Auth == AuthEVM {
				if _, part := store.SplitPart(s.Key); part != "" {
					return errors.New("EVM requires a single unnumbered signing key")
				}
				break
			}
			if _, part := store.SplitPart(s.Key); part != "" {
				return errors.New("aes-gcm-seal names a key, not one of its values: its values are the seal keys")
			}
			if len(s.Key) > SealKeyNameMax {
				return fmt.Errorf("aes-gcm-seal key name must be at most %d characters, so its key_ids fit in %d", SealKeyNameMax, SealKeyIDMax)
			}
		case AuthBitcoinPSBTSign:
			if s.AppleAds != nil || s.AppStoreConnect != nil || s.SignInWithApple != nil || s.Bitcoin == nil {
				return errors.New("bitcoin-psbt-sign requires only bitcoin settings")
			}
			if _, err := s.Bitcoin.Rules(); err != nil {
				return fmt.Errorf("bitcoin: %w", err)
			}
		case AuthR2TempCredentials:
			if s.AppleAds != nil || s.AppStoreConnect != nil || s.SignInWithApple != nil || s.Minisign != nil || s.Bitcoin != nil || s.APNs != nil || s.EgressProxy != nil || s.R2 == nil {
				return errors.New("r2-temp-credentials requires only r2 settings")
			}
			if err := r2.ValidateConfig(*s.R2); err != nil {
				return fmt.Errorf("r2: %w", err)
			}
		}
		for _, value := range identity {
			if value == "" || len(value) > 256 || strings.IndexFunc(value, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
				return errors.New("signing identity fields must be nonempty printable ASCII without spaces, at most 256 bytes")
			}
		}
		s.base = nil
		return nil
	}
	if s.AppleAds != nil || s.AppStoreConnect != nil || s.SignInWithApple != nil {
		return errors.New("signing identity requires the corresponding sign-only auth")
	}
	if s.APNs != nil && s.Auth != AuthAPNs {
		return errors.New("apns settings require auth apns")
	}
	if s.Auth == AuthEgressProxy {
		return s.validateEgress()
	}
	if s.EgressProxy != nil {
		return errors.New("egress_proxy settings require auth egress-proxy")
	}
	u, err := upstreamURL("base", s.Base)
	if err != nil {
		return err
	}
	if s.TLSPinSHA256 != "" {
		if u.Scheme != "https" {
			return fmt.Errorf("tls_pin_sha256 needs an https base, got %q", s.Base)
		}
		if !tlsPin.MatchString(s.TLSPinSHA256) {
			return errors.New("tls_pin_sha256: want 64 lowercase hex characters (SHA-256 of the certificate DER)")
		}
	}
	switch s.TestMethod {
	case "", "GET", "HEAD", "POST":
	default:
		return fmt.Errorf("test_method %q: want GET, HEAD or POST", s.TestMethod)
	}
	if s.TestPath != "" {
		path, _, _ := strings.Cut(s.TestPath, "?")
		if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") || strings.ContainsAny(path, "%\\;") {
			return fmt.Errorf("test_path %q must start with / and contain no .., %%, ; or \\", s.TestPath)
		}
	}
	if s.Auth != AuthGcloud && !store.ValidName(s.Key) {
		return fmt.Errorf("key %q is not a valid key name", s.Key)
	}
	switch s.Auth {
	case AuthBearer:
	case AuthGcloud:
		if !serviceName.MatchString(s.GoogleAccount) || s.Key != "" || s.Header != "" || s.Param != "" || s.TLSPinSHA256 != "" {
			return errors.New("auth gcloud needs google_account and no key, header, param or TLS pin")
		}
		if u.Scheme != "https" || u.Port() != "" || (u.Host != "www.googleapis.com" && u.Host != "sheets.googleapis.com" && u.Host != "drive.googleapis.com") {
			return errors.New("auth gcloud requires a supported Google API HTTPS origin")
		}
	case AuthHeader:
		if !safeCredentialHeader(s.Header, true) {
			return fmt.Errorf("auth header needs a valid header name, got %q", s.Header)
		}
	case AuthQuery:
		if strings.TrimSpace(s.Param) == "" {
			return errors.New("auth query needs a param name")
		}
	case AuthOAuth2:
		if s.OAuth2 == nil {
			return errors.New("auth oauth2 needs oauth2 settings (token_url, client_id)")
		}
		if _, err := upstreamURL("oauth2 token_url", s.OAuth2.TokenURL); err != nil {
			return err
		}
		if !printableToken(s.OAuth2.ClientID, 512) {
			return errors.New("oauth2 client_id must be nonempty printable ASCII without spaces, at most 512 bytes")
		}
		if secret := s.OAuth2.ClientSecretKey; secret != "" && (!store.ValidName(secret) || secret == s.Key) {
			return fmt.Errorf("oauth2 client_secret_key %q must be a valid key name other than key", secret)
		}
		if err := s.OAuth2.validateSignIn(); err != nil {
			return err
		}
	case AuthOAuth2ClientCredentials:
		if s.Header != "" || s.Param != "" {
			return errors.New("auth oauth2-client-credentials takes no header or param")
		}
		if s.ClientCredentials == nil {
			return errors.New("auth oauth2-client-credentials needs client_credentials settings (token_url, client_id)")
		}
		cc := s.ClientCredentials
		tu, err := upstreamURL("client_credentials token_url", cc.TokenURL)
		if err != nil {
			return err
		}
		if tu.Hostname() == "" {
			return fmt.Errorf("client_credentials token_url %q has no host", cc.TokenURL)
		}
		if tu.ForceQuery || strings.Contains(cc.TokenURL, "#") {
			return fmt.Errorf("client_credentials token_url %q must not carry a query or a fragment", cc.TokenURL)
		}
		if !printableToken(cc.ClientID, 512) {
			return errors.New("client_credentials client_id must be nonempty printable ASCII without spaces, at most 512 bytes")
		}
		if cc.Scope != "" && !printableScope(cc.Scope, 1024) {
			return errors.New("client_credentials scope must be printable ASCII without surrounding whitespace, at most 1024 bytes")
		}
		switch cc.Body {
		case "", "form", "json":
		default:
			return fmt.Errorf("client_credentials body %q: want form or json", cc.Body)
		}
	case AuthAPNs:
		// The provider token is only sent to Apple's push API, production or
		// sandbox, and the service takes no other credential settings.
		if s.APNs == nil || !apnsID.MatchString(s.APNs.KeyID) || !apnsID.MatchString(s.APNs.TeamID) {
			return errors.New("auth apns needs apns settings: key_id and team_id, 10 upper-case letters or digits each")
		}
		if u.Scheme != "https" || u.Port() != "" || (u.Host != "api.push.apple.com" && u.Host != "api.sandbox.push.apple.com") || strings.TrimSuffix(u.Path, "/") != "" {
			return errors.New("auth apns requires base https://api.push.apple.com or https://api.sandbox.push.apple.com")
		}
		if s.Header != "" || s.Param != "" || s.TLSPinSHA256 != "" || s.TestPath != "" || s.TestMethod != "" {
			return errors.New("auth apns takes no header, param, TLS pin or test request")
		}
	case AuthBitfinex:
		// The signed headers only go to Bitfinex's authenticated API; the
		// service takes no other credential settings. Its test request is
		// always POST (TestRequestMethod).
		if s.Base != BitfinexBase {
			return errors.New("auth bitfinex-hmac requires base " + BitfinexBase + " (no path)")
		}
		if s.Header != "" || s.Param != "" || s.TLSPinSHA256 != "" {
			return errors.New("auth bitfinex-hmac takes no header, param or TLS pin")
		}
		if s.TestMethod != "" && s.TestMethod != "POST" {
			return errors.New("auth bitfinex-hmac tests with POST: leave test_method out or set POST")
		}
	default:
		return fmt.Errorf("auth %q: want bearer, header, query, oauth2, oauth2-client-credentials, gcloud, apns or bitfinex-hmac", s.Auth)
	}
	if s.OAuth2 != nil && s.Auth != AuthOAuth2 {
		return errors.New("oauth2 settings require auth oauth2")
	}
	s.base = u
	return nil
}

// AuthorizationScheme is what a bearer service puts before the key.
func (s Service) AuthorizationScheme() string {
	if s.Scheme == "" {
		return "Bearer"
	}
	return s.Scheme
}

// TestRequestMethod is the method of the service's test request:
// test_method, GET when it is left out, and always POST for bitfinex-hmac,
// whose authenticated endpoints take only POST.
func (s Service) TestRequestMethod() string {
	if s.Auth == AuthBitfinex {
		return "POST"
	}
	if s.TestMethod == "" {
		return "GET"
	}
	return s.TestMethod
}

// Authorization can only be the explicit primary auth=header credential.
func safeCredentialHeader(name string, primary bool) bool {
	if !headerName.MatchString(name) || strings.HasPrefix(strings.ToLower(name), "x-keyring-") {
		return false
	}
	switch strings.ToLower(name) {
	case "authorization":
		return primary
	case "host", "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
		"content-length", "content-encoding", "accept-encoding":
		return false
	}
	return true
}

// upstreamURL parses a URL the keyring sends a secret to: https, or plain
// http to a loopback test server only. field names it in errors.
func upstreamURL(field, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%s %q is not a URL", field, raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s %q must not carry credentials, a query or a fragment", field, raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		// Plain HTTP would send the secret in clear; only a loopback test
		// server may use it.
		if addr, err := netip.ParseAddr(u.Hostname()); err != nil || !addr.IsLoopback() {
			return nil, fmt.Errorf("%s %q: use https", field, raw)
		}
	default:
		return nil, fmt.Errorf("%s %q: use https", field, raw)
	}
	return u, nil
}

func (s *Service) validateEgress() error {
	e := s.EgressProxy
	if e == nil {
		return errors.New("auth egress-proxy needs egress_proxy settings (type, address)")
	}
	if s.Base != "" || s.Header != "" || s.Param != "" || s.TestMethod != "" || s.TestPath != "" || s.TLSPinSHA256 != "" || s.OAuth2 != nil {
		return errors.New("an egress-proxy service takes only key and egress_proxy")
	}
	if !store.ValidName(s.Key) {
		return fmt.Errorf("key %q is not a valid key name", s.Key)
	}
	// With no address the person chooses it, and may choose the type too.
	if e.Type != ProxyHTTPConnect && e.Type != ProxySOCKS5 && (e.Type != "" || e.Address != "") {
		return fmt.Errorf("egress_proxy type %q: want http-connect or socks5", e.Type)
	}
	if e.TLS && e.Type != ProxyHTTPConnect {
		return errors.New("egress_proxy tls is only for http-connect")
	}
	if e.Address != "" {
		if err := CheckProxyAddress(e.Address); err != nil {
			return fmt.Errorf("egress_proxy %w", err)
		}
	}
	for _, p := range e.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("egress_proxy port %d out of range", p)
		}
	}
	if e.IdleSeconds < 0 || e.IdleSeconds > 3600 || e.MaxSeconds < 0 || e.MaxSeconds > 24*3600 {
		return errors.New("egress_proxy idle_seconds must be 0-3600 and max_seconds 0-86400")
	}
	s.base = nil
	return nil
}

// Check validates the methods, paths and caps of a grant, saved or asked for.
func (a Access) Check() error {
	for _, m := range a.Methods {
		if !methods[m] {
			return fmt.Errorf("method %q not supported", m)
		}
	}
	if len(a.Paths) == 0 {
		return errors.New("paths is empty; use [\"/\"] to allow all")
	}
	for _, p := range a.Paths {
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.Contains(p, "%") {
			return fmt.Errorf("path %q must start with / and contain no .. or %%", p)
		}
	}
	// Negative seal caps are refused by CheckSealGrant, or as seal fields
	// on a service that is not a seal service.
	if a.DailyRequests < 0 || a.DailyBytes < 0 || a.BitcoinMaxSatsPerTx < 0 || a.BitcoinMaxSatsPerDay < 0 {
		return errors.New("daily_requests, daily_bytes or a bitcoin limit is negative")
	}
	if a.BitcoinMaxSatsPerTx > bitcoin.MaxSats || a.BitcoinMaxSatsPerDay > bitcoin.MaxSats {
		return errors.New("a bitcoin limit is above 21 million bitcoin")
	}
	return nil
}

// BaseURL returns the parsed base of a validated service.
func (s Service) BaseURL() *url.URL {
	u := *s.base
	return &u
}

// SourceAllowed reports whether a connection from addr is accepted.
func (c *Config) SourceAllowed(addr netip.Addr) bool {
	if c.ContainerMode {
		return true
	}
	addr = addr.Unmap()
	for _, p := range c.sources {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// RoleForToken finds the role whose token hash matches token. Every role is
// compared in constant time, so timing does not reveal a partial match.
func (c *Config) RoleForToken(token string) (string, Role, bool) {
	if token == "" {
		return "", Role{}, false
	}
	sum := sha256.Sum256([]byte(token))
	got := []byte(hex.EncodeToString(sum[:]))
	var (
		found string
		role  Role
		ok    bool
	)
	for name, r := range c.Roles {
		if subtle.ConstantTimeCompare(got, []byte(r.TokenSHA256)) == 1 {
			found, role, ok = name, r, true
		}
	}
	return found, role, ok
}

// Expired reports whether the role's expiry has passed.
func (r Role) Expired(now time.Time) bool {
	return r.Expires != nil && !now.Before(*r.Expires)
}

// Expired reports whether this access has ended.
func (a Access) Expired(now time.Time) bool {
	return a.Expires != nil && !now.Before(*a.Expires)
}

// NewToken makes a role token and the hex SHA-256 that goes in the access
// file. Only the caller's machine keeps the token.
func NewToken() (token, sha string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

// ValidRoleName reports whether name may name a role (an agent).
func ValidRoleName(name string) bool { return roleName.MatchString(name) }

// CheckProposedService checks a service an agent proposes (#216): a valid
// name and either a proxy service sending one key as bearer, header or query,
// a test-network Bitcoin PSBT signing service (regtest, testnet or signet;
// mainnet keys must be imported by the owner), or a Cloudflare R2 temporary-
// credentials service (#287). The key is chosen, entered or generated at
// approval, so a placeholder name stands in.
func CheckProposedService(name string, svc Service) error {
	if !serviceName.MatchString(name) || len(name) > 64 {
		return fmt.Errorf("service %q: use lowercase letters, digits and -, at most 64 characters", name)
	}
	switch svc.Auth {
	case AuthBearer, AuthHeader, AuthQuery:
	case AuthBitcoinPSBTSign:
		if svc.Base != "" || svc.Header != "" || svc.Param != "" || svc.Scheme != "" {
			return fmt.Errorf("service %s: bitcoin-psbt-sign does not take base, header, param or scheme", name)
		}
		switch {
		case svc.Bitcoin == nil || svc.Bitcoin.Network == "":
			return fmt.Errorf("service %s: bitcoin-psbt-sign requires network (regtest, testnet or signet)", name)
		case svc.Bitcoin.Network == bitcoin.Mainnet:
			return fmt.Errorf("service %s: mainnet Bitcoin signing services cannot be proposed; mainnet keys must be imported by the owner", name)
		case !bitcoin.IsTestNetwork(svc.Bitcoin.Network):
			return fmt.Errorf("service %s: bitcoin-psbt-sign network must be regtest, testnet or signet", name)
		}
	case AuthR2TempCredentials:
		if svc.Base != "" || svc.Header != "" || svc.Param != "" || svc.Scheme != "" {
			return fmt.Errorf("service %s: r2-temp-credentials does not take base, header, param or scheme", name)
		}
		if svc.R2 == nil {
			return fmt.Errorf("service %s: r2-temp-credentials requires r2 settings", name)
		}
	case AuthOAuth2ClientCredentials:
		if svc.Header != "" || svc.Param != "" || svc.Scheme != "" {
			return fmt.Errorf("service %s: oauth2-client-credentials does not take header, param or scheme", name)
		}
		if svc.ClientCredentials == nil {
			return fmt.Errorf("service %s: oauth2-client-credentials requires client_credentials settings", name)
		}
	default:
		return fmt.Errorf("service %s: auth must be bearer, header, query, bitcoin-psbt-sign, r2-temp-credentials or oauth2-client-credentials", name)
	}
	svc.Key = "PROPOSED_KEY"
	if err := svc.validate(); err != nil {
		return fmt.Errorf("service %s: %w", name, err)
	}
	return nil
}

// CheckKeySharing is Validate's key-sharing check for services with svc
// added as name (#216): key pools, signing keys, Bitfinex keys, OAuth
// refresh tokens and client secrets, and the notice token notifyToken (""
// without notify). It only reads; unlike Validate it changes nothing, so it
// may run against the settings in force.
func (a AccessList) CheckKeySharing(name string, svc Service, notifyToken string) error {
	services := maps.Clone(a.Services)
	if services == nil {
		services = map[string]Service{}
	}
	services[name] = svc
	return checkKeySharing(services, notifyToken, a.googleClientSecretKey(), a.microsoftClientSecretKey())
}

// checkKeySharing refuses keys that services may not share; see
// CheckKeySharing.
func checkKeySharing(services map[string]Service, notifyToken, googleSecret, microsoftSecret string) error {
	for poolName, pool := range services {
		if !pool.KeyPool {
			continue
		}
		// Every value of a pool's key may be sent upstream: none may be
		// another service's key, unless that service pools the same key.
		base := pool.Key
		for name, svc := range services {
			if name == poolName || svc.KeyPool && svc.Key == base {
				continue
			}
			for _, k := range svc.KeyNames() {
				if k == base || strings.HasPrefix(k, base+".") {
					return fmt.Errorf("service %s: the values of %s form a key pool and cannot also be used by %s", poolName, base, name)
				}
			}
		}
	}
	for signerName, signer := range services {
		if !signer.SignOnly() {
			continue
		}
		isSeal := signer.Auth == AuthAESGCMSeal
		for name, svc := range services {
			if name == signerName {
				continue
			}
			for _, key := range svc.KeyNames() {
				// A seal service's key is all its values.
				if base, _ := store.SplitPart(key); key == signer.Key || (isSeal || signer.Auth == AuthEVM) && base == signer.Key {
					if isSeal {
						return errors.New("a seal key cannot be shared with another service")
					}
					return errors.New("a signing key cannot be shared with another service")
				}
			}
		}
	}
	for bitfinexName, bitfinex := range services {
		if bitfinex.Auth != AuthBitfinex {
			continue
		}
		// The APIKEY:SECRET only signs (a bitfinex-hmac service takes no
		// other key): a service of another kind naming it (its key, an
		// extra header, or a client secret; pools are already rejected by
		// the pool pass above) would send the secret as it is (#235). The
		// same value stored under another name is StoredKeyUses' to find.
		for name, svc := range services {
			if svc.Auth == AuthBitfinex {
				continue
			}
			if slices.Contains(svc.KeyNames(), bitfinex.Key) {
				return fmt.Errorf("service %s: %s is the key of bitfinex-hmac service %s; only bitfinex-hmac services may use it", name, bitfinex.Key, bitfinexName)
			}
		}
	}
	for oauthName, oauth := range services {
		if oauth.Auth != AuthOAuth2 {
			continue
		}
		for name, svc := range services {
			// A refresh token goes only to the token endpoint: a service
			// that sends its key upstream must not hold it, and services
			// sharing it share one access token, so one OAuth client.
			if name != oauthName && slices.Contains(svc.KeyNames(), oauth.Key) && (svc.Auth != AuthOAuth2 || !svc.OAuth2.Equal(oauth.OAuth2)) {
				return errors.New("an oauth2 refresh token can be shared only by oauth2 services with the same oauth2 settings")
			}
			// A client secret is the key of no service (so no refresh
			// token either, as svc ranges over every oauth2 service) and
			// goes to one token endpoint only.
			secret := oauth.OAuth2.ClientSecretKey
			if secret != "" && (svc.Key == secret || svc.OAuth2 == nil && slices.Contains(svc.KeyNames(), secret)) {
				return errors.New("an oauth2 client secret cannot be a service's key")
			}
			if secret != "" && svc.OAuth2 != nil && svc.OAuth2.ClientSecretKey == secret && svc.OAuth2.TokenURL != oauth.OAuth2.TokenURL && !(IsMicrosoftTokenURL(svc.OAuth2.TokenURL) && IsMicrosoftTokenURL(oauth.OAuth2.TokenURL)) {
				return errors.New("an oauth2 client secret can be shared only by services with the same token_url")
			}
		}
	}
	for ccName, cc := range services {
		if cc.Auth != AuthOAuth2ClientCredentials {
			continue
		}
		for name, svc := range services {
			if name == ccName {
				continue
			}
			// A client-credentials secret goes only to its token endpoint:
			// another service may share it only with the same auth kind and
			// equal client_credentials settings (#306).
			if slices.Contains(svc.KeyNames(), cc.Key) && (svc.Auth != AuthOAuth2ClientCredentials || !svc.ClientCredentials.Equal(cc.ClientCredentials)) {
				return errors.New("an oauth2-client-credentials secret can be shared only by oauth2-client-credentials services with the same client_credentials settings")
			}
		}
	}
	providerClients := []struct {
		field      string
		secret     string
		tokenURLOK func(string) bool
		tokenDesc  string
	}{
		{field: "google_client", secret: googleSecret, tokenURLOK: func(u string) bool { return u == GoogleTokenURL }, tokenDesc: "Google's token_url"},
		{field: "microsoft_client", secret: microsoftSecret, tokenURLOK: IsMicrosoftTokenURL, tokenDesc: "Microsoft's token_url"},
	}
	for i := range providerClients {
		if providerClients[i].secret == "" {
			continue
		}
		for j := i + 1; j < len(providerClients); j++ {
			if providerClients[j].secret == providerClients[i].secret {
				return fmt.Errorf("%s and %s cannot share client_secret_key %s", providerClients[i].field, providerClients[j].field, providerClients[i].secret)
			}
		}
	}
	for _, pc := range providerClients {
		if pc.secret == "" {
			continue
		}
		// A default OAuth client secret must never be sent upstream as a
		// service's key or extra header, nor to another provider's token URL.
		for _, name := range slices.Sorted(maps.Keys(services)) {
			svc := services[name]
			if base, _ := store.SplitPart(svc.Key); svc.Key == pc.secret || base == pc.secret {
				return fmt.Errorf("service %s: %s client_secret_key %s cannot be a service's key", name, pc.field, pc.secret)
			}
			for _, k := range svc.ExtraHeaders {
				if base, _ := store.SplitPart(k); k == pc.secret || base == pc.secret {
					return fmt.Errorf("service %s: %s client_secret_key %s cannot be sent upstream", name, pc.field, pc.secret)
				}
			}
			if svc.OAuth2 != nil && svc.OAuth2.ClientSecretKey == pc.secret && !pc.tokenURLOK(svc.OAuth2.TokenURL) {
				return fmt.Errorf("service %s: %s client_secret_key %s can be shared only by services with %s", name, pc.field, pc.secret, pc.tokenDesc)
			}
		}
	}
	if notifyToken != "" {
		// The notice token goes to the notice channel only.
		for _, name := range slices.Sorted(maps.Keys(services)) {
			for _, k := range services[name].KeyNames() {
				if base, _ := store.SplitPart(k); base == notifyToken {
					return fmt.Errorf("service %s: %s is the notify token and cannot be a service's key", name, notifyToken)
				}
			}
		}
		for _, pc := range providerClients {
			if pc.secret == notifyToken {
				return fmt.Errorf("%s: %s is the notify token and cannot be a client_secret_key", pc.field, notifyToken)
			}
		}
	}
	return nil
}

// defaultMethods are the methods a grant without "methods" allows.
var defaultMethods = []string{"GET", "HEAD", "POST"}

// methods is the grant's effective method list, not to be modified: its
// own, or defaultMethods when it names none.
func (a Access) methods() []string {
	if len(a.Methods) == 0 {
		return defaultMethods
	}
	return a.Methods
}

// EffectiveMethods lists the methods the grant allows.
func (a Access) EffectiveMethods() []string { return slices.Clone(a.methods()) }

// AllowsMethod reports whether method is allowed.
func (a Access) AllowsMethod(method string) bool { return slices.Contains(a.methods(), method) }

// AllowsPath reports whether p (a decoded path below the service base) falls
// under an allowed prefix. A prefix matches whole path segments only, so
// "/v1" allows "/v1" and "/v1/x" but not "/v10".
func (a Access) AllowsPath(p string) bool {
	for _, prefix := range a.Paths {
		trimmed := strings.TrimSuffix(prefix, "/")
		if trimmed == "" || p == trimmed || strings.HasPrefix(p, trimmed+"/") {
			return true
		}
	}
	return false
}
