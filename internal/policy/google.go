package policy

import (
	"errors"
	"fmt"
	"net/mail"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gitmoot/keyring/internal/store"
)

// GoogleClient holds the default Google OAuth client used by the dashboard's
// "Connect a Google account" page. Services made by that page copy the full
// oauth2 block, so nothing at runtime reads google_client.
type GoogleClient struct {
	ClientID        string `json:"client_id"`
	ClientSecretKey string `json:"client_secret_key"`
}

// placeholderClientID matches a complete template value for a client ID field,
// such as PASTE_YOUR_CLIENT_ID_HERE, YOUR_CLIENT_ID or client_id, or explicit
// placeholder syntax: <...>, {{...}} or ${...}. Nothing else, so an opaque ID
// (REPORTING_CLIENT_ID, enter_47f9e2) is never refused.
var placeholderClientID = regexp.MustCompile(`(?i)^((paste|enter|insert|put|replace)[_-])?(your[_-])?((oauth2?|google)[_-])?client[_-]?id([_-]here)?$|<[^<>]+>|\{\{|\$\{`)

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

func (g *GoogleClient) validate() error {
	if msg := GoogleClientIDProblem(g.ClientID); msg != "" {
		return fmt.Errorf("google_client client_id: %s", msg)
	}
	base, part := store.SplitPart(g.ClientSecretKey)
	if part != "" || !store.ValidName(base) {
		return fmt.Errorf("google_client client_secret_key %q must be a valid key name without a .part", g.ClientSecretKey)
	}
	return nil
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
