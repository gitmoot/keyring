package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/store"
)

// GoogleTokenURL is Google's OAuth 2.0 token endpoint.
const GoogleTokenURL = "https://oauth2.googleapis.com/token"

// OAuthClient holds a default OAuth client used by the dashboard's provider
// connect pages (Google, Microsoft 365). Services made by those pages copy the
// full oauth2 block, so nothing at runtime reads these fields.
type OAuthClient struct {
	ClientID        string `json:"client_id"`
	ClientSecretKey string `json:"client_secret_key,omitempty"`
}

// placeholderClientID matches a complete template value for a client ID field,
// such as PASTE_YOUR_CLIENT_ID_HERE, YOUR_CLIENT_ID or client_id, or explicit
// placeholder syntax: <...>, {{...}} or ${...}. Nothing else, so an opaque ID
// (REPORTING_CLIENT_ID, enter_47f9e2) is never refused.
var placeholderClientID = regexp.MustCompile(`(?i)^((paste|enter|insert|put|replace)[_-])?(your[_-])?((oauth2?|google|microsoft)[_-])?client[_-]?id([_-]here)?$|<[^<>]+>|\{\{|\$\{`)

var guidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsGUID reports whether s is a standard 8-4-4-4-12 hexadecimal GUID (case-insensitive).
func IsGUID(s string) bool {
	return guidRe.MatchString(s)
}

// PlaceholderClientID reports whether id looks like an unfilled template
// placeholder rather than a real OAuth client ID.
func PlaceholderClientID(id string) bool {
	return placeholderClientID.MatchString(id)
}

// GoogleClientIDProblem returns the message to show if id is not a usable
// Google OAuth client ID, or "" if it looks valid.
func GoogleClientIDProblem(id string) string {
	if id == "" || PlaceholderClientID(id) {
		return "The OAuth client ID looks like a placeholder. Copy the real one from the provider (Google: Clients > your client > Client ID)."
	}
	if strings.TrimSpace(id) != id || strings.ContainsAny(id, " \t\r\n") || !strings.HasSuffix(id, ".apps.googleusercontent.com") || len(id) <= len(".apps.googleusercontent.com") {
		return "A Google OAuth client ID ends in .apps.googleusercontent.com. Copy it from Google Cloud: Clients > your client > Client ID."
	}
	return ""
}

// MicrosoftClientIDProblem returns the message to show if id is not a usable
// Microsoft Entra application (client) ID, or "" if it looks valid.
func MicrosoftClientIDProblem(id string) string {
	if id == "" || PlaceholderClientID(id) {
		return "The OAuth client ID looks like a placeholder. Copy the Application (client) ID from the Microsoft Entra admin center."
	}
	if !IsGUID(id) {
		return "A Microsoft Entra client ID is a GUID (8-4-4-4-12 hex digits). Copy the Application (client) ID from App registrations."
	}
	return ""
}

// ValidMicrosoftTenant reports whether s is a valid Microsoft Entra tenant
// segment: a lowercase DNS domain (at least one dot, at most 253 chars), a
// GUID (8-4-4-4-12 hex, case-insensitive), or "organizations" or "common".
// Everything else is refused so no path, query or fragment can be smuggled
// into the authorization or token URL.
func ValidMicrosoftTenant(s string) bool {
	if s == "organizations" || s == "common" || IsGUID(s) {
		return true
	}
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func parseMicrosoftURL(rawURL string) (tenant, endpoint string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host != "login.microsoftonline.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 4 || parts[1] != "oauth2" || parts[2] != "v2.0" || !ValidMicrosoftTenant(parts[0]) {
		return "", "", false
	}
	return parts[0], parts[3], true
}

// MicrosoftTenantFromURL extracts the tenant segment from a Microsoft Entra
// v2.0 authorize, token or devicecode URL.
func MicrosoftTenantFromURL(rawURL string) (string, bool) {
	tenant, endpoint, ok := parseMicrosoftURL(rawURL)
	if !ok || (endpoint != "authorize" && endpoint != "token" && endpoint != "devicecode") {
		return "", false
	}
	return tenant, true
}

// IsMicrosoftTokenURL reports whether rawURL is a Microsoft Entra v2.0 token endpoint.
func IsMicrosoftTokenURL(rawURL string) bool {
	_, endpoint, ok := parseMicrosoftURL(rawURL)
	return ok && endpoint == "token"
}

func (c *OAuthClient) validate(field string, idProblem func(string) string, allowEmptySecret bool) error {
	if msg := idProblem(c.ClientID); msg != "" {
		return fmt.Errorf("%s client_id: %s", field, msg)
	}
	if c.ClientSecretKey == "" {
		if allowEmptySecret {
			return nil
		}
		return fmt.Errorf("%s client_secret_key %q must be a valid key name without a .part", field, c.ClientSecretKey)
	}
	base, part := store.SplitPart(c.ClientSecretKey)
	if part != "" || !store.ValidName(base) {
		return fmt.Errorf("%s client_secret_key %q must be a valid key name without a .part", field, c.ClientSecretKey)
	}
	return nil
}

// GrantedScopesCover reports whether a token response's granted scope string
// covers every required resource scope. A nil granted pointer means the
// provider omitted the scope field (RFC 6749 §5.1: granted equals requested).
// OpenID Connect meta-scopes (openid, profile, email, offline_access) are
// optional because providers such as Microsoft Entra may omit them even when
// granted; callers still check for a usable refresh token separately.
func GrantedScopesCover(required []string, granted *string) bool {
	if granted == nil {
		return true
	}
	got := strings.Fields(*granted)
	for _, req := range required {
		if oidcOptionalScope(req) {
			continue
		}
		if !slices.Contains(got, req) {
			return false
		}
	}
	return true
}

func oidcOptionalScope(scope string) bool {
	switch scope {
	case "openid", "profile", "email", "offline_access":
		return true
	default:
		return false
	}
}

// UsableOAuthToken reports whether token is a non-empty printable ASCII string
// without spaces (at most 8192 bytes), suitable for an OAuth2 access, refresh
// or device token.
func UsableOAuthToken(token string) bool {
	if token == "" || len(token) > 8192 {
		return false
	}
	for i := range len(token) {
		if token[i] < 0x21 || token[i] > 0x7e {
			return false
		}
	}
	return true
}

// maxRefreshTokenExpirySeconds is the upper bound accepted for
// refresh_token_expires_in (10 years).
const maxRefreshTokenExpirySeconds = 10 * 365 * 24 * 3600

// ParseRefreshTokenExpiresIn parses an OAuth2 refresh_token_expires_in JSON
// value (integer seconds, as a JSON number or numeric string). Missing,
// non-positive, non-numeric, or > 10-year values return (0, false) and never
// fail a token exchange or refresh.
func ParseRefreshTokenExpiresIn(raw json.RawMessage) (time.Duration, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, false
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return 0, false
		}
		s = strings.TrimSpace(str)
	}
	secs, err := strconv.ParseInt(s, 10, 64)
	if err != nil || secs <= 0 || secs > maxRefreshTokenExpirySeconds {
		return 0, false
	}
	return time.Duration(secs) * time.Second, true
}

// GoogleAccountNameLimit bounds labels stored in protected renewal history.
const GoogleAccountNameLimit = 128

// Container Google paths are image-owned, never chosen by the admin API.
const (
	ContainerGoogleExecutable = "/opt/google-cloud-sdk/bin/gcloud"
	ContainerGoogleRoot       = "/var/lib/keyring/google"
)

func containerGoogleDir(dir string) bool {
	generation, ok := strings.CutPrefix(dir, ContainerGoogleRoot+"/")
	if !ok || len(generation) != 32 {
		return false
	}
	for _, c := range generation {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func containerGoogleService(name string, svc Service) bool {
	if svc.GoogleAccount != "me" {
		return false
	}
	switch name {
	case "google-me-drive":
		return svc.Base == "https://www.googleapis.com/drive/v3"
	case "google-me-upload":
		return svc.Base == "https://www.googleapis.com/upload/drive/v3"
	case "google-me-sheets":
		return svc.Base == "https://sheets.googleapis.com/v4"
	default:
		return false
	}
}

// GoogleAccount binds one gcloud login. All fields participate in the cache
// identity. Hosts use root-owned rules; containers derive only fixed bindings.
type GoogleAccount struct {
	Executable   string `json:"executable"`
	ConfigDir    string `json:"config_dir"`
	Account      string `json:"account"`
	QuotaProject string `json:"quota_project,omitempty"`
}

func (c *Config) validateGoogleAccounts() error {
	dirs := map[string]bool{}
	for name, a := range c.GoogleAccounts {
		if c.ContainerMode && (name != "me" || a.Executable != ContainerGoogleExecutable || !containerGoogleDir(a.ConfigDir)) {
			return errors.New("container Google accounts require the fixed me runtime")
		}
		if len(name) > GoogleAccountNameLimit || !serviceName.MatchString(name) {
			return fmt.Errorf("google_accounts names must use lowercase letters, digits and - and be at most %d characters", GoogleAccountNameLimit)
		}
		for _, p := range []string{a.Executable, a.ConfigDir} {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
				return fmt.Errorf("google_account %s: executable and config_dir must be clean absolute paths", name)
			}
		}
		if a.ConfigDir == "/" || dirs[a.ConfigDir] {
			return errors.New("each google_account requires its own private config_dir")
		}
		dirs[a.ConfigDir] = true
		addr, err := mail.ParseAddress(a.Account)
		if err != nil || addr.Address != a.Account || len(a.Account) > 254 || strings.HasPrefix(a.Account, "-") || strings.ContainsAny(a.Account, " \t\r\n\x00") {
			return fmt.Errorf("google_account %s: account must be an explicit email address", name)
		}
		if a.QuotaProject != "" && (!serviceName.MatchString(a.QuotaProject) || len(a.QuotaProject) > 63) {
			return fmt.Errorf("google_account %s: invalid quota_project", name)
		}
	}
	return nil
}
