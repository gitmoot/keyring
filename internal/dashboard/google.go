package dashboard

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/consent"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	googleConnectSecretKey    = "GOOGLE_CONNECT_CLIENT_SECRET"
	microsoftConnectSecretKey = "MICROSOFT_CONNECT_CLIENT_SECRET"
	microsoftPublicClientID   = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
	googleAuthURL             = "https://accounts.google.com/o/oauth2/v2/auth"
	googleRevokeURL           = "https://oauth2.googleapis.com/revoke"
	connectLinkTTL            = time.Hour
)

type oauthTemplate struct {
	ID       string
	Label    string
	Base     string
	Scopes   []string
	TestPath string
}

type oauthProvider struct {
	ID                      string
	DisplayName             string
	ClientField             string
	DefaultSecretKey        string
	AuthHost                string
	TokenHost               string
	RevokeURL               string
	AuthParams              map[string]string
	Templates               []oauthTemplate
	NeedsTenant             bool
	PublicClientID          string
	VerificationHosts       []string
	ClientIDPlaceholder     string
	ClientSecretPlaceholder string
	ServicePlaceholder      string
	GetClient               func(policy.AccessList) *policy.OAuthClient
	SetClient               func(*policy.AccessList, *policy.OAuthClient)
	ClientIDProblem         func(string) string
	AuthURL                 func(tenant string) string
	DeviceAuthURL           func(tenant string) string
	TokenURL                func(tenant string) string
	AdminConsentURL         func(tenant, clientID string) string
}

var googleProvider = &oauthProvider{
	ID:               "google",
	DisplayName:      "Google",
	ClientField:      "google_client",
	DefaultSecretKey: googleConnectSecretKey,
	AuthHost:         "accounts.google.com",
	TokenHost:        "oauth2.googleapis.com",
	RevokeURL:        googleRevokeURL,
	AuthParams: map[string]string{
		"access_type": "offline",
		"prompt":      "consent",
	},
	Templates: []oauthTemplate{
		{
			ID:       "gmail-send",
			Label:    "Gmail: send only",
			Base:     "https://gmail.googleapis.com",
			Scopes:   []string{"https://www.googleapis.com/auth/gmail.send"},
			TestPath: "",
		},
		{
			ID:       "gmail-readonly",
			Label:    "Gmail: read only",
			Base:     "https://gmail.googleapis.com",
			Scopes:   []string{"https://www.googleapis.com/auth/gmail.readonly"},
			TestPath: "/gmail/v1/users/me/profile",
		},
		{
			// One sign-in for both: each agent's grant still picks the paths
			// it may call (sending only, reading only, or both).
			ID:       "gmail-read-send",
			Label:    "Gmail: read and send",
			Base:     "https://gmail.googleapis.com",
			Scopes:   []string{"https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/gmail.send"},
			TestPath: "/gmail/v1/users/me/profile",
		},
		{
			ID:       "calendar",
			Label:    "Calendar",
			Base:     "https://www.googleapis.com",
			Scopes:   []string{"https://www.googleapis.com/auth/calendar"},
			TestPath: "/calendar/v3/users/me/calendarList",
		},
		{
			ID:       "drive-file",
			Label:    "Drive: files it creates or opens",
			Base:     "https://www.googleapis.com",
			Scopes:   []string{"https://www.googleapis.com/auth/drive.file"},
			TestPath: "/drive/v3/about?fields=user",
		},
		{
			// The Analytics API is served only on its own host; youtube.readonly
			// lets reports name the channel's own videos (ids=channel==MINE).
			ID:       "youtube-analytics-read",
			Label:    "YouTube Analytics: read only",
			Base:     "https://youtubeanalytics.googleapis.com",
			Scopes:   []string{"https://www.googleapis.com/auth/yt-analytics.readonly", "https://www.googleapis.com/auth/youtube.readonly"},
			TestPath: "/v2/reports?ids=channel%3D%3DMINE&startDate=2026-01-01&endDate=2026-01-02&metrics=views",
		},
		{
			ID:       "youtube-read",
			Label:    "YouTube: channel and videos, read only",
			Base:     "https://www.googleapis.com",
			Scopes:   []string{"https://www.googleapis.com/auth/youtube.readonly"},
			TestPath: "/youtube/v3/channels?part=id&mine=true",
		},
	},
	ClientIDPlaceholder:     "1234567890-abc.apps.googleusercontent.com",
	ClientSecretPlaceholder: "GOCSPX-…",
	ServicePlaceholder:      "gmail-adriana-send",
	GetClient:               func(a policy.AccessList) *policy.OAuthClient { return a.GoogleClient },
	SetClient:               func(a *policy.AccessList, c *policy.OAuthClient) { a.GoogleClient = c },
	ClientIDProblem:         policy.GoogleClientIDProblem,
	AuthURL:                 func(string) string { return googleAuthURL },
	TokenURL:                func(string) string { return policy.GoogleTokenURL },
}

var microsoftProvider = &oauthProvider{
	ID:               "microsoft",
	DisplayName:      "Microsoft 365",
	ClientField:      "microsoft_client",
	DefaultSecretKey: microsoftConnectSecretKey,
	AuthHost:         "login.microsoftonline.com",
	TokenHost:        "login.microsoftonline.com",
	AuthParams: map[string]string{
		"prompt": "select_account",
	},
	Templates: []oauthTemplate{
		{
			ID:    "graph-files-read",
			Label: "Files and sites, read only",
			Base:  "https://graph.microsoft.com",
			Scopes: []string{
				"https://graph.microsoft.com/Files.Read.All",
				"https://graph.microsoft.com/Sites.Read.All",
				"https://graph.microsoft.com/User.Read",
				"offline_access",
			},
			TestPath: "/v1.0/me",
		},
		{
			ID:    "graph-files-readwrite",
			Label: "Files and sites, read and write",
			Base:  "https://graph.microsoft.com",
			Scopes: []string{
				"https://graph.microsoft.com/Files.ReadWrite.All",
				"https://graph.microsoft.com/Sites.ReadWrite.All",
				"https://graph.microsoft.com/User.Read",
				"offline_access",
			},
			TestPath: "/v1.0/me",
		},
		{
			ID:    "graph-mail-read",
			Label: "Mail, read only",
			Base:  "https://graph.microsoft.com",
			Scopes: []string{
				"https://graph.microsoft.com/Mail.Read",
				"https://graph.microsoft.com/User.Read",
				"offline_access",
			},
			TestPath: "/v1.0/me",
		},
		{
			ID:    "graph-mail-send",
			Label: "Mail, read and send",
			Base:  "https://graph.microsoft.com",
			Scopes: []string{
				"https://graph.microsoft.com/Mail.Read",
				"https://graph.microsoft.com/Mail.Send",
				"https://graph.microsoft.com/User.Read",
				"offline_access",
			},
			TestPath: "/v1.0/me",
		},
		{
			ID:    "graph-files-mail",
			Label: "Files, sites and mail (read and send)",
			Base:  "https://graph.microsoft.com",
			Scopes: []string{
				"https://graph.microsoft.com/Files.ReadWrite.All",
				"https://graph.microsoft.com/Sites.ReadWrite.All",
				"https://graph.microsoft.com/Mail.Read",
				"https://graph.microsoft.com/Mail.Send",
				"https://graph.microsoft.com/User.Read",
				"offline_access",
			},
			TestPath: "/v1.0/me",
		},
	},
	NeedsTenant:             true,
	PublicClientID:          microsoftPublicClientID,
	VerificationHosts:       []string{"microsoft.com", "www.microsoft.com", "login.microsoft.com", "login.microsoftonline.com"},
	ClientIDPlaceholder:     "00000000-0000-0000-0000-000000000000",
	ClientSecretPlaceholder: "secret value (not Secret ID)",
	ServicePlaceholder:      "msgraph-arcana",
	GetClient:               func(a policy.AccessList) *policy.OAuthClient { return a.MicrosoftClient },
	SetClient:               func(a *policy.AccessList, c *policy.OAuthClient) { a.MicrosoftClient = c },
	ClientIDProblem:         policy.MicrosoftClientIDProblem,
	AuthURL: func(tenant string) string {
		return "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/authorize"
	},
	DeviceAuthURL: func(tenant string) string {
		return "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/devicecode"
	},
	TokenURL: func(tenant string) string {
		return "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token"
	},
	AdminConsentURL: microsoftAdminConsentURL,
}

var oauthProviders = []*oauthProvider{googleProvider, microsoftProvider}

func (p *oauthProvider) templateByID(id string) (oauthTemplate, bool) {
	for _, t := range p.Templates {
		if t.ID == id {
			return t, true
		}
	}
	return oauthTemplate{}, false
}

// templatesForBase returns the provider templates whose API base is base.
func (p *oauthProvider) templatesForBase(base string) []oauthTemplate {
	var out []oauthTemplate
	for _, t := range p.Templates {
		if t.Base == base {
			out = append(out, t)
		}
	}
	return out
}

func (p *oauthProvider) matchingTemplateID(base string, scopes []string) string {
	for _, t := range p.templatesForBase(base) {
		if slices.Equal(t.Scopes, scopes) {
			return t.ID
		}
	}
	return ""
}

func (p *oauthProvider) adminConsentURL(tenant, clientID string) string {
	if p.AdminConsentURL == nil {
		return ""
	}
	return p.AdminConsentURL(tenant, clientID)
}

func (p *oauthProvider) isManagedSecretKey(name string) bool {
	if name == p.DefaultSecretKey {
		return true
	}
	suffix, ok := strings.CutPrefix(name, p.DefaultSecretKey+"_")
	if !ok || suffix == "" {
		return false
	}
	n, err := strconv.Atoi(suffix)
	return err == nil && n >= 2
}

func registerOAuthProviders(b *Backend) {
	for _, p := range oauthProviders {
		b.Admin.Handle("GET /"+p.ID, func(w http.ResponseWriter, r *http.Request, sid string) {
			b.oauthConnectPage(w, r, sid, p)
		})
		b.Admin.Handle("POST /"+p.ID+"/client", func(w http.ResponseWriter, r *http.Request, sid string) {
			b.saveOAuthClient(w, r, sid, p)
		})
		b.Admin.Handle("POST /"+p.ID+"/create", func(w http.ResponseWriter, r *http.Request, sid string) {
			b.createOAuthService(w, r, sid, p)
		})
		b.Admin.Handle("POST /"+p.ID+"/link", func(w http.ResponseWriter, r *http.Request, sid string) {
			b.newOAuthLink(w, r, sid, p)
		})
		b.Admin.Handle("POST /"+p.ID+"/scopes", func(w http.ResponseWriter, r *http.Request, sid string) {
			b.changeOAuthScopes(w, r, sid, p)
		})
		if p.DeviceAuthURL != nil {
			b.Admin.Handle("POST /"+p.ID+"/device", func(w http.ResponseWriter, r *http.Request, sid string) {
				b.startDeviceSignIn(w, r, sid, p)
			})
		}
		if p.PublicClientID != "" {
			b.Admin.Handle("POST /"+p.ID+"/link-start", func(w http.ResponseWriter, r *http.Request, sid string) {
				b.startLinkSignIn(w, r, sid, p)
			})
			b.Admin.Handle("POST /"+p.ID+"/link-finish", func(w http.ResponseWriter, r *http.Request, sid string) {
				b.finishLinkSignIn(w, r, sid, p)
			})
		}
	}
}

type oauthServiceRow struct {
	Name            string
	Key             string
	Tenant          string
	AdminConsentURL string
	Scopes          []string
	TemplateID      string
	Templates       []oauthTemplate // templates on the service's base: the ones Change permissions accepts
	HasValue        bool
	CanPKCELink     bool
	CanLink         bool
	CanDevice       bool
	StatusText      string
	StatusMuted     bool
	ExpiresText     string
}

type oauthConnectForm struct {
	ClientID string
	Label    string
	Tenant   string
	Service  string
	Template string
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// secretKeyFor is the store key for clientID's secret. Saving the current
// client again replaces its secret (rotation) under the same key. A different
// client gets the first of <DefaultSecretKey>, <DefaultSecretKey>_2, ... that
// holds no value and no service names, so services made with an earlier client
// keep that client's secret.
func (p *oauthProvider) secretKeyFor(access policy.AccessList, keys map[string]string, clientID string) string {
	if c := p.GetClient(access); c != nil && c.ClientID == clientID && c.ClientSecretKey != "" {
		return c.ClientSecretKey
	}
	used := map[string]bool{}
	for _, op := range oauthProviders {
		if c := op.GetClient(access); c != nil && c.ClientSecretKey != "" {
			used[c.ClientSecretKey] = true
		}
	}
	for _, svc := range access.Services {
		for _, k := range svc.KeyNames() {
			base, _ := store.SplitPart(k)
			used[base] = true
		}
	}
	for n := 1; ; n++ {
		name := p.DefaultSecretKey
		if n > 1 {
			name += "_" + strconv.Itoa(n)
		}
		if !used[name] && !keyStored(keys, name) {
			return name
		}
	}
}

func oauthRefreshKeyName(service string) string {
	return strings.ToUpper(strings.ReplaceAll(service, "-", "_")) + "_REFRESH_TOKEN"
}

func oauthURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// matchesService reports whether svc was made for this provider, matched by
// auth/device host and token host with any client ID so changing the default
// client never hides earlier services.
func (p *oauthProvider) matchesService(svc policy.Service) bool {
	if svc.Auth != policy.AuthOAuth2 || svc.OAuth2 == nil {
		return false
	}
	if oauthURLHost(svc.OAuth2.TokenURL) != p.TokenHost {
		return false
	}
	if oauthURLHost(svc.OAuth2.AuthURL) == p.AuthHost {
		return true
	}
	return p.DeviceAuthURL != nil && oauthURLHost(svc.OAuth2.DeviceAuthURL) == p.AuthHost
}

func microsoftAdminConsentURL(tenant, clientID string) string {
	if tenant == "" || clientID == "" {
		return ""
	}
	return "https://login.microsoftonline.com/" + tenant + "/adminconsent?client_id=" + url.QueryEscape(clientID)
}

func (b *Backend) consentOn(cfg *policy.Config) bool {
	return b.Links != nil && cfg.Consent != nil
}

func (b *Backend) renderOAuthConnect(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider, status int, f oauthConnectForm, errMsg, clientErr string) {
	cfg := b.Proxy.Config()
	if f.Template == "" {
		f.Template = p.Templates[0].ID
	}
	consentOn := b.consentOn(cfg)
	pageUsable := consentOn || p.DeviceAuthURL != nil
	data := map[string]any{
		"Provider":    p,
		"ConsentOn":   consentOn,
		"PageUsable":  pageUsable,
		"Templates":   p.Templates,
		"Form":        f,
		"Error":       errMsg,
		"ClientError": clientErr,
		"ClientOpen":  clientErr != "",
	}
	var notice, noticeService string
	if r != nil {
		notice = r.URL.Query().Get("done")
		data["Notice"] = notice
		if notice == "scopes" {
			noticeService = r.URL.Query().Get("service")
		}
	}
	if consentOn {
		data["RedirectURI"] = consent.CallbackURL(cfg.Consent.PublicBase())
	}
	if pageUsable {
		client := p.GetClient(cfg.AccessList)
		if client != nil {
			data["Client"] = client
			data["ClientIsPublic"] = client.ClientSecretKey == ""
			if f.ClientID == "" {
				f.ClientID = client.ClientID
				data["Form"] = f
			}
			keys, err := store.Load(b.StorePath)
			if err != nil {
				b.fail(w, sid, err)
				return
			}
			var rows []oauthServiceRow
			for _, name := range slices.Sorted(maps.Keys(cfg.Services)) {
				svc := cfg.Services[name]
				if !p.matchesService(svc) {
					continue
				}
				hasVal := keyStored(keys, svc.Key)
				_, canPKCELink := microsoftPublicLinkTenant(svc)
				row := oauthServiceRow{
					Name:        name,
					Key:         svc.Key,
					Scopes:      slices.Clone(svc.OAuth2.Scopes),
					TemplateID:  p.matchingTemplateID(svc.Base, svc.OAuth2.Scopes),
					Templates:   p.templatesForBase(svc.Base),
					HasValue:    hasVal,
					CanPKCELink: p.PublicClientID != "" && canPKCELink,
					CanLink:     consentOn && svc.OAuth2.CanSignIn(),
					CanDevice:   p.DeviceAuthURL != nil && svc.OAuth2.CanDeviceSignIn(),
				}
				if p.PublicClientID != "" {
					if exp, ok := b.linkFlowSnapshot(name, svc); ok {
						row.StatusText = "Waiting for sign-in (link, until " + exp.UTC().Format("15:04 UTC") + ")"
					}
				}
				if row.StatusText == "" && p.DeviceAuthURL != nil {
					if fv, ok := b.deviceFlowSnapshot(name, svc, hasVal); ok {
						switch fv.state {
						case deviceFlowPending:
							if !b.Now().Before(fv.expiresAt) {
								row.StatusText = "Sign-in failed: expired_token"
							} else {
								row.StatusText = "Waiting for sign-in (code " + fv.userCode + ", until " + fv.expiresAt.UTC().Format("15:04 UTC") + ")"
							}
						case deviceFlowFailed:
							row.StatusText = "Sign-in failed: " + fv.reason
						}
					}
				}
				if row.StatusText == "" {
					if hasVal {
						if failure, reconnect := b.Proxy.OAuthFailure(svc.Key); reconnect {
							row.StatusText = "Reconnect required: " + failure
						} else {
							row.StatusText = "Connected"
						}
					} else {
						row.StatusText = "Waiting for sign-in"
						row.StatusMuted = true
					}
				}
				if hasVal {
					if exp, ok := b.Proxy.OAuthRefreshExpiry(svc.Key); ok {
						row.ExpiresText = "Ends on " + exp.UTC().Format("2 Jan 2006 15:04 UTC")
					}
				}
				if p.NeedsTenant {
					tenant, ok := policy.MicrosoftTenantFromURL(svc.OAuth2.AuthURL)
					if !ok {
						tenant, ok = policy.MicrosoftTenantFromURL(svc.OAuth2.DeviceAuthURL)
					}
					if !ok {
						tenant, ok = policy.MicrosoftTenantFromURL(svc.OAuth2.TokenURL)
					}
					if ok {
						row.Tenant = tenant
						row.AdminConsentURL = p.adminConsentURL(tenant, svc.OAuth2.ClientID)
					}
				}
				if notice == "scopes" && name == noticeService {
					row.StatusText = "Sign in again to use the new permissions"
					row.StatusMuted = false
					data["NoticeService"] = name
					if row.AdminConsentURL != "" {
						data["NoticeAdminConsentURL"] = row.AdminConsentURL
					}
				}
				rows = append(rows, row)
			}
			data["Services"] = rows
		}
	}
	b.render(w, status, p.ID, sid, data)
}

func (b *Backend) renderOAuthLink(w http.ResponseWriter, sid string, p *oauthProvider, service, label, linkURL, adminConsentURL string, expires time.Time) {
	w.Header().Set("Cache-Control", "no-store")
	b.render(w, http.StatusOK, p.ID+"link", sid, map[string]any{
		"Provider":        p,
		"Service":         service,
		"Label":           label,
		"Link":            linkURL,
		"AdminConsentURL": adminConsentURL,
		"Expires":         expires.UTC().Format("2006-01-02 15:04 UTC"),
	})
}

func (b *Backend) oauthConnectPage(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	b.renderOAuthConnect(w, r, sid, p, http.StatusOK, oauthConnectForm{}, "", "")
}

func (b *Backend) saveOAuthClient(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	if !b.consentOn(b.Proxy.Config()) && p.DeviceAuthURL == nil {
		b.renderOAuthConnect(w, r, sid, p, http.StatusServiceUnavailable, oauthConnectForm{}, "", "")
		return
	}
	usePublic := p.PublicClientID != "" && r.PostFormValue("public") == "1"
	clientID := strings.TrimSpace(r.PostFormValue("client_id"))
	clientSecret := strings.TrimSpace(r.PostFormValue("client_secret"))
	f := oauthConnectForm{ClientID: clientID}
	again := func(status int, msg string) {
		b.renderOAuthConnect(w, r, sid, p, status, f, "", msg)
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to save the "+p.DisplayName+" client.")
		return
	}
	if !usePublic {
		if !b.consentOn(b.Proxy.Config()) {
			again(http.StatusBadRequest, "Sign-in links are off. Use "+p.DisplayName+"'s public client, or add a consent block to rules.json to use your own app.")
			return
		}
		if msg := p.ClientIDProblem(clientID); msg != "" {
			again(http.StatusBadRequest, msg)
			return
		}
		if clientSecret == "" {
			again(http.StatusBadRequest, "Enter the "+p.DisplayName+" client secret.")
			return
		}
		if hasControlChar(clientSecret) {
			again(http.StatusBadRequest, "The client secret has a line break or control character inside it, so it was not saved.")
			return
		}
	}

	b.Mu.Lock()
	defer b.Mu.Unlock()

	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	var prevSecretKey string
	if prev := p.GetClient(next); prev != nil {
		prevSecretKey = prev.ClientSecretKey
	}

	var (
		secretKey string
		status    int
		refusal   string
		cleaned   []string
	)
	err = b.Proxy.SealFence(func() error {
		var (
			keys      map[string]string
			oldSecret string
			hadOld    bool
		)
		if usePublic {
			var err error
			keys, err = store.Load(b.StorePath)
			if err != nil {
				return err
			}
			p.SetClient(&next, &policy.OAuthClient{
				ClientID: p.PublicClientID,
			})
			if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
				status, refusal = http.StatusBadRequest, err.Error()
				return errRefused
			}
			if err := b.Proxy.CheckStoredKeyChange(next, keys); err != nil {
				status, refusal = http.StatusBadRequest, err.Error()
				return errRefused
			}
		} else {
			var err error
			keys, err = store.Update(b.StorePath, func(keys map[string]string) error {
				secretKey = p.secretKeyFor(next, keys, clientID)
				p.SetClient(&next, &policy.OAuthClient{
					ClientID:        clientID,
					ClientSecretKey: secretKey,
				})
				if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
					status, refusal = http.StatusBadRequest, err.Error()
					return errRefused
				}
				oldSecret, hadOld = keys[secretKey]
				keys[secretKey] = clientSecret
				if err := b.Proxy.CheckStoredKeyChange(next, keys); err != nil {
					status, refusal = http.StatusBadRequest, err.Error()
					return errRefused
				}
				return nil
			})
			if err != nil {
				return err
			}
		}

		saved, err := policy.SaveAccess(b.rules(), next)
		if err != nil {
			if !usePublic {
				_, rbErr := store.Update(b.StorePath, func(keys map[string]string) error {
					if hadOld {
						keys[secretKey] = oldSecret
					} else {
						delete(keys, secretKey)
					}
					return nil
				})
				if rbErr != nil {
					err = errors.Join(err, fmt.Errorf("rolling back the client secret failed too: %w", rbErr))
				}
			}
			return err
		}

		// Remove secrets left by earlier clients of this provider once nothing
		// in access.json references them.
		referenced := map[string]bool{}
		for _, k := range next.KeyNames() {
			base, _ := store.SplitPart(k)
			referenced[k] = true
			referenced[base] = true
		}
		var stale []string
		for k := range keys {
			if k == secretKey || referenced[k] {
				continue
			}
			if k == prevSecretKey || p.isManagedSecretKey(k) {
				stale = append(stale, k)
			}
		}
		if len(stale) > 0 {
			if updated, cleanErr := store.Update(b.StorePath, func(keys map[string]string) error {
				for _, k := range stale {
					delete(keys, k)
				}
				return nil
			}); cleanErr == nil {
				keys = updated
				cleaned = stale
			}
		}

		b.Proxy.Swap(saved, keys)
		return nil
	})
	if errors.Is(err, errRefused) {
		again(status, refusal)
		return
	}
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	if !usePublic {
		_ = NoteKeyChange(b.MetaPath, secretKey, false, b.Now())
	}
	for _, k := range cleaned {
		_ = NoteKeyChange(b.MetaPath, k, true, b.Now())
	}
	if usePublic {
		b.Admin.Audit(p.ID+"_client_set", sid, map[string]any{"client_id": p.PublicClientID, "public": true})
	} else {
		b.Admin.Audit(p.ID+"_client_set", sid, map[string]any{"client_id": clientID})
	}
	http.Redirect(w, r, "/"+p.ID+"?done=client", http.StatusSeeOther)
}

func (b *Backend) createOAuthService(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	if !b.consentOn(b.Proxy.Config()) && p.DeviceAuthURL == nil {
		b.renderOAuthConnect(w, r, sid, p, http.StatusServiceUnavailable, oauthConnectForm{}, "", "")
		return
	}
	f := oauthConnectForm{
		Label:    strings.TrimSpace(r.PostFormValue("label")),
		Tenant:   strings.ToLower(strings.TrimSpace(r.PostFormValue("tenant"))),
		Service:  strings.TrimSpace(r.PostFormValue("service")),
		Template: strings.TrimSpace(r.PostFormValue("template")),
	}
	again := func(status int, msg string) {
		b.renderOAuthConnect(w, r, sid, p, status, f, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to create a "+p.DisplayName+" service.")
		return
	}
	if p.NeedsTenant && !policy.ValidMicrosoftTenant(f.Tenant) {
		again(http.StatusBadRequest, "Enter a tenant domain (for example arcana.ventures), a tenant GUID, organizations, or common.")
		return
	}
	if f.Service == "" {
		again(http.StatusBadRequest, "Enter a service name.")
		return
	}
	tmpl, ok := p.templateByID(f.Template)
	if !ok {
		again(http.StatusBadRequest, "Pick one of the "+p.DisplayName+" templates.")
		return
	}

	keyName := oauthRefreshKeyName(f.Service)

	b.Mu.Lock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.Mu.Unlock()
		b.fail(w, sid, err)
		return
	}
	client := p.GetClient(next)
	if client == nil {
		b.Mu.Unlock()
		again(http.StatusBadRequest, "Set up a "+p.DisplayName+" OAuth client first.")
		return
	}
	isPublic := client.ClientSecretKey == ""
	if !isPublic {
		if !b.consentOn(b.Proxy.Config()) {
			b.Mu.Unlock()
			again(http.StatusBadRequest, "Sign-in links are off. Switch to "+p.DisplayName+"'s public client, or add a consent block to rules.json.")
			return
		}
		if f.Label == "" {
			b.Mu.Unlock()
			again(http.StatusBadRequest, "Enter the person's name.")
			return
		}
		if !consent.ValidLabel(f.Label) {
			b.Mu.Unlock()
			again(http.StatusBadRequest, "Enter the person's name (at most 100 characters, no control characters).")
			return
		}
	}
	if _, taken := next.Services[f.Service]; taken {
		b.Mu.Unlock()
		again(http.StatusConflict, "A service named "+f.Service+" exists already. Pick another name.")
		return
	}
	keys, err := store.Load(b.StorePath)
	if err != nil {
		b.Mu.Unlock()
		b.fail(w, sid, err)
		return
	}
	if keyStored(keys, keyName) {
		b.Mu.Unlock()
		again(http.StatusConflict, "The key "+keyName+" already holds a value. Pick another service name.")
		return
	}
	for _, k := range next.KeyNames() {
		if base, _ := store.SplitPart(k); k == keyName || base == keyName {
			b.Mu.Unlock()
			again(http.StatusConflict, "The key "+keyName+" is already in use. Pick another service name.")
			return
		}
	}
	if !isPublic {
		stored := map[string]bool{}
		for k := range keys {
			stored[k] = true
		}
		if msg := storedKeyRef(stored, p.ClientField+".client_secret_key", client.ClientSecretKey); msg != "" {
			b.Mu.Unlock()
			again(http.StatusBadRequest, msg)
			return
		}
	}

	oauth := &policy.OAuth2{
		TokenURL:        p.TokenURL(f.Tenant),
		ClientID:        client.ClientID,
		ClientSecretKey: client.ClientSecretKey,
		RevokeURL:       p.RevokeURL,
		Scopes:          slices.Clone(tmpl.Scopes),
	}
	if !isPublic {
		oauth.AuthURL = p.AuthURL(f.Tenant)
		oauth.AuthParams = maps.Clone(p.AuthParams)
	}
	if p.DeviceAuthURL != nil {
		oauth.DeviceAuthURL = p.DeviceAuthURL(f.Tenant)
	}
	svc := policy.Service{
		Base:     tmpl.Base,
		Key:      keyName,
		Auth:     policy.AuthOAuth2,
		TestPath: tmpl.TestPath,
		OAuth2:   oauth,
	}
	if next.Services == nil {
		next.Services = map[string]policy.Service{}
	}
	next.Services[f.Service] = svc
	if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
		b.Mu.Unlock()
		again(http.StatusBadRequest, err.Error())
		return
	}
	msg, err := b.saveChecked(next, f.Service)
	b.Mu.Unlock()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	if msg != "" {
		again(http.StatusBadRequest, msg)
		return
	}
	b.Admin.Audit(p.ID+"_service_added", sid, map[string]any{
		"service": f.Service,
		"key":     keyName,
		"scopes":  slices.Clone(tmpl.Scopes),
	})

	if isPublic {
		http.Redirect(w, r, "/"+p.ID+"?done=service", http.StatusSeeOther)
		return
	}

	linkURL, expires, err := b.Links.NewLink(f.Service, f.Label, connectLinkTTL)
	if err != nil {
		if errors.Is(err, consent.ErrBadLabel) {
			b.renderOAuthConnect(w, r, sid, p, http.StatusBadRequest, oauthConnectForm{}, "Service "+f.Service+" was added and kept, but the person's name must be at most 100 characters without control characters. Use New link below to try again.", "")
			return
		}
		b.renderOAuthConnect(w, r, sid, p, http.StatusServiceUnavailable, oauthConnectForm{}, "Service "+f.Service+" was added and kept, but the sign-in link could not be made: "+err.Error()+". Use New link below to try again.", "")
		return
	}
	b.Admin.Audit(p.ID+"_link_made", sid, map[string]any{
		"service": f.Service,
		"label":   f.Label,
	})
	b.renderOAuthLink(w, sid, p, f.Service, f.Label, linkURL, p.adminConsentURL(f.Tenant, client.ClientID), expires)
}

func (b *Backend) newOAuthLink(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	cfg := b.Proxy.Config()
	if !b.consentOn(cfg) {
		b.renderOAuthConnect(w, r, sid, p, http.StatusServiceUnavailable, oauthConnectForm{}, "", "")
		return
	}
	service := strings.TrimSpace(r.PostFormValue("service"))
	label := strings.TrimSpace(r.PostFormValue("label"))
	again := func(status int, msg string) {
		b.renderOAuthConnect(w, r, sid, p, status, oauthConnectForm{}, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to make a new link.")
		return
	}
	if label == "" {
		again(http.StatusBadRequest, "Enter the person's name.")
		return
	}
	if !consent.ValidLabel(label) {
		again(http.StatusBadRequest, "Enter the person's name (at most 100 characters, no control characters).")
		return
	}
	svc, ok := cfg.Services[service]
	if !ok || !p.matchesService(svc) {
		again(http.StatusNotFound, "Unknown "+p.DisplayName+" service.")
		return
	}
	if !svc.OAuth2.CanSignIn() {
		again(http.StatusBadRequest, "This service cannot use a sign-in link. Use Sign in with a code instead.")
		return
	}
	linkURL, expires, err := b.Links.NewLink(service, label, connectLinkTTL)
	if err != nil {
		if errors.Is(err, consent.ErrBadLabel) {
			again(http.StatusBadRequest, "Enter the person's name (at most 100 characters, no control characters).")
			return
		}
		again(http.StatusServiceUnavailable, "The sign-in link could not be made: "+err.Error()+".")
		return
	}
	b.Admin.Audit(p.ID+"_link_made", sid, map[string]any{
		"service": service,
		"label":   label,
	})
	var adminConsentURL string
	if tenant, ok := policy.MicrosoftTenantFromURL(svc.OAuth2.AuthURL); ok {
		adminConsentURL = p.adminConsentURL(tenant, svc.OAuth2.ClientID)
	}
	b.renderOAuthLink(w, sid, p, service, label, linkURL, adminConsentURL, expires)
}

func (b *Backend) changeOAuthScopes(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	if !b.consentOn(b.Proxy.Config()) && p.DeviceAuthURL == nil {
		b.renderOAuthConnect(w, r, sid, p, http.StatusServiceUnavailable, oauthConnectForm{}, "", "")
		return
	}
	service := strings.TrimSpace(r.PostFormValue("service"))
	templateID := strings.TrimSpace(r.PostFormValue("template"))
	again := func(status int, msg string) {
		b.renderOAuthConnect(w, r, sid, p, status, oauthConnectForm{}, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to change "+p.DisplayName+" permissions.")
		return
	}
	tmpl, ok := p.templateByID(templateID)
	if !ok {
		again(http.StatusBadRequest, "Pick one of the "+p.DisplayName+" templates.")
		return
	}

	b.Mu.Lock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.Mu.Unlock()
		b.fail(w, sid, err)
		return
	}
	svc, ok := next.Services[service]
	if !ok || !p.matchesService(svc) {
		b.Mu.Unlock()
		again(http.StatusNotFound, "Unknown "+p.DisplayName+" service.")
		return
	}
	// Scopes only: a template for another API host would leave the service
	// calling the wrong base, and changing the base would change what every
	// agent grant on it reaches.
	if tmpl.Base != svc.Base {
		b.Mu.Unlock()
		again(http.StatusBadRequest, "That template is for another API ("+tmpl.Base+"). Create a new service for it instead.")
		return
	}
	oauth := cloneOAuth2(svc.OAuth2)
	oauth.Scopes = slices.Clone(tmpl.Scopes)
	svc.OAuth2 = &oauth
	// The same test path create gives this template: none when its scopes
	// cannot call a test path.
	svc.TestPath = tmpl.TestPath
	next.Services[service] = svc
	if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
		b.Mu.Unlock()
		again(http.StatusBadRequest, err.Error())
		return
	}
	msg, err := b.saveChecked(next, service)
	b.Mu.Unlock()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	if msg != "" {
		again(http.StatusBadRequest, msg)
		return
	}
	b.Admin.Audit("oauth_scopes_changed", sid, map[string]any{
		"service":  service,
		"template": tmpl.ID,
	})
	http.Redirect(w, r, "/"+p.ID+"?done=scopes&service="+url.QueryEscape(service), http.StatusSeeOther)
}
