package dashboard

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	googleConnectSecretKey    = "GOOGLE_CONNECT_CLIENT_SECRET"
	microsoftConnectSecretKey = "MICROSOFT_CONNECT_CLIENT_SECRET"
	microsoftPublicClientID   = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
	googleTokenURL            = "https://oauth2.googleapis.com/token"
	googleAuthURL             = "https://accounts.google.com/o/oauth2/v2/auth"
	googleRevokeURL           = "https://oauth2.googleapis.com/revoke"
	connectLinkTTL            = time.Hour
	maxConnectLabel           = 100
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
	ClientIDPlaceholder     string
	ClientSecretPlaceholder string
	ServicePlaceholder      string
	GetClient               func(policy.AccessList) *policy.OAuthClient
	SetClient               func(*policy.AccessList, *policy.OAuthClient)
	ClientIDProblem         func(string) string
	AuthURL                 func(tenant string) string
	DeviceAuthURL           func(tenant string) string
	TokenURL                func(tenant string) string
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
	},
	ClientIDPlaceholder:     "1234567890-abc.apps.googleusercontent.com",
	ClientSecretPlaceholder: "GOCSPX-…",
	ServicePlaceholder:      "gmail-adriana-send",
	GetClient:               func(a policy.AccessList) *policy.OAuthClient { return a.GoogleClient },
	SetClient:               func(a *policy.AccessList, c *policy.OAuthClient) { a.GoogleClient = c },
	ClientIDProblem:         policy.GoogleClientIDProblem,
	AuthURL:                 func(string) string { return googleAuthURL },
	TokenURL:                func(string) string { return googleTokenURL },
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
	},
	NeedsTenant:             true,
	PublicClientID:          microsoftPublicClientID,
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

func registerOAuthProviders(b *Backend) {
	for _, p := range oauthProviders {
		p := p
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
		if p.DeviceAuthURL != nil {
			b.Admin.Handle("POST /"+p.ID+"/device", func(w http.ResponseWriter, r *http.Request, sid string) {
				b.startDeviceSignIn(w, r, sid, p)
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
	HasValue        bool
	CanLink         bool
	CanDevice       bool
	StatusText      string
	StatusMuted     bool
}

type oauthConnectForm struct {
	ClientID string
	Label    string
	Tenant   string
	Service  string
	Template string
}

func validConnectLabel(s string) bool {
	if s == "" || len(s) > maxConnectLabel {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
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
	if access.GoogleClient != nil && access.GoogleClient.ClientSecretKey != "" {
		used[access.GoogleClient.ClientSecretKey] = true
	}
	if access.MicrosoftClient != nil && access.MicrosoftClient.ClientSecretKey != "" {
		used[access.MicrosoftClient.ClientSecretKey] = true
	}
	for _, svc := range access.Services {
		for _, k := range svc.KeyNames() {
			base, _ := store.SplitPart(k)
			used[base] = true
		}
		if svc.OAuth2 != nil && svc.OAuth2.ClientSecretKey != "" {
			used[svc.OAuth2.ClientSecretKey] = true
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
	if r != nil {
		data["Notice"] = r.URL.Query().Get("done")
	}
	if consentOn {
		u := cfg.Consent.PublicBase()
		u.Path += "/callback"
		data["RedirectURI"] = u.String()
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
				row := oauthServiceRow{
					Name:      name,
					Key:       svc.Key,
					Scopes:    slices.Clone(svc.OAuth2.Scopes),
					HasValue:  hasVal,
					CanLink:   consentOn && svc.OAuth2.CanSignIn() && !(p.PublicClientID != "" && svc.OAuth2.ClientSecretKey == ""),
					CanDevice: p.DeviceAuthURL != nil && svc.OAuth2.CanDeviceSignIn(),
				}
				if p.DeviceAuthURL != nil {
					if fv, ok := b.deviceFlowSnapshot(name); ok {
						switch fv.state {
						case deviceFlowPending:
							if !b.Now().Before(fv.expiresAt) {
								row.StatusText = "Sign-in failed: expired_token"
							} else {
								row.StatusText = "Waiting for sign-in (code " + fv.userCode + ", until " + fv.expiresAt.UTC().Format("15:04 UTC") + ")"
							}
						case deviceFlowConnected:
							row.StatusText = "Connected"
						case deviceFlowFailed:
							row.StatusText = "Sign-in failed: " + fv.reason
						}
					}
				}
				if row.StatusText == "" {
					if hasVal {
						row.StatusText = "Connected"
					} else {
						row.StatusText = "Waiting for sign-in"
						row.StatusMuted = true
					}
				}
				if p.NeedsTenant {
					tenant, ok := policy.MicrosoftTenantFromURL(svc.OAuth2.AuthURL)
					if !ok {
						tenant, ok = policy.MicrosoftTenantFromURL(svc.OAuth2.DeviceAuthURL)
					}
					if ok {
						row.Tenant = tenant
						row.AdminConsentURL = microsoftAdminConsentURL(tenant, svc.OAuth2.ClientID)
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
	if usePublic {
		b.Mu.Lock()
		defer b.Mu.Unlock()

		next, err := policy.LoadAccess(b.rules().AccessFile)
		if err != nil {
			b.fail(w, sid, err)
			return
		}
		p.SetClient(&next, &policy.OAuthClient{
			ClientID: p.PublicClientID,
		})
		if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
			again(http.StatusBadRequest, err.Error())
			return
		}
		if err := b.saveAndApply(next); err != nil {
			b.fail(w, sid, err)
			return
		}
		b.Admin.Audit(p.ID+"_client_set", sid, map[string]any{"client_id": p.PublicClientID, "public": true})
		http.Redirect(w, r, "/"+p.ID+"?done=client", http.StatusSeeOther)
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

	b.Mu.Lock()
	defer b.Mu.Unlock()

	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	keys, err := store.Load(b.StorePath)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	secretKey := p.secretKeyFor(next, keys, clientID)
	p.SetClient(&next, &policy.OAuthClient{
		ClientID:        clientID,
		ClientSecretKey: secretKey,
	})
	if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
		again(http.StatusBadRequest, err.Error())
		return
	}

	var status int
	var refusal string
	err = CommitStore(b.Proxy, b.StorePath, StoreChange{
		Edit: func(cfg *policy.Config, keys map[string]string) error {
			// Held under Mu since the key was picked: only the dashboard
			// and consent links write the store, and both take Mu.
			keys[secretKey] = clientSecret
			if err := b.Proxy.CheckStoredKeyChange(cfg.AccessList, keys); err != nil {
				status, refusal = http.StatusBadRequest, err.Error()
				return errRefused
			}
			return nil
		},
	})
	if errors.Is(err, errRefused) {
		again(status, refusal)
		return
	}
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	_ = NoteKeyChange(b.MetaPath, secretKey, false, b.Now())

	if err := b.saveAndApply(next); err != nil {
		b.fail(w, sid, err)
		return
	}
	b.Admin.Audit(p.ID+"_client_set", sid, map[string]any{"client_id": clientID})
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
			b.renderOAuthConnect(w, r, sid, p, http.StatusServiceUnavailable, oauthConnectForm{}, "", "")
			return
		}
		if !validConnectLabel(f.Label) {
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
	for otherName, other := range next.Services {
		for _, k := range other.KeyNames() {
			if base, _ := store.SplitPart(k); k == keyName || base == keyName {
				b.Mu.Unlock()
				again(http.StatusConflict, "The key "+keyName+" is already used by service "+otherName+". Pick another service name.")
				return
			}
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
		AuthURL:         p.AuthURL(f.Tenant),
		RevokeURL:       p.RevokeURL,
		Scopes:          slices.Clone(tmpl.Scopes),
		AuthParams:      maps.Clone(p.AuthParams),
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
		b.renderOAuthConnect(w, r, sid, p, http.StatusServiceUnavailable, oauthConnectForm{}, "Service "+f.Service+" was added and kept, but the sign-in link could not be made: "+err.Error()+". Use New link below to try again.", "")
		return
	}
	b.Admin.Audit(p.ID+"_link_made", sid, map[string]any{
		"service": f.Service,
		"label":   f.Label,
	})
	var adminConsentURL string
	if p.NeedsTenant {
		adminConsentURL = microsoftAdminConsentURL(f.Tenant, client.ClientID)
	}
	b.renderOAuthLink(w, sid, p, f.Service, f.Label, linkURL, adminConsentURL, expires)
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
	if !validConnectLabel(label) {
		again(http.StatusBadRequest, "Enter the person's name (at most 100 characters, no control characters).")
		return
	}
	svc, ok := cfg.Services[service]
	if !ok || !p.matchesService(svc) {
		again(http.StatusNotFound, "Unknown "+p.DisplayName+" service.")
		return
	}
	if p.PublicClientID != "" && svc.OAuth2.ClientSecretKey == "" {
		again(http.StatusBadRequest, "This service uses Microsoft's public client and cannot use a sign-in link. Use Sign in with a code instead.")
		return
	}
	linkURL, expires, err := b.Links.NewLink(service, label, connectLinkTTL)
	if err != nil {
		again(http.StatusServiceUnavailable, "The sign-in link could not be made: "+err.Error()+".")
		return
	}
	b.Admin.Audit(p.ID+"_link_made", sid, map[string]any{
		"service": service,
		"label":   label,
	})
	var adminConsentURL string
	if p.NeedsTenant {
		if tenant, ok := policy.MicrosoftTenantFromURL(svc.OAuth2.AuthURL); ok {
			adminConsentURL = microsoftAdminConsentURL(tenant, svc.OAuth2.ClientID)
		}
	}
	b.renderOAuthLink(w, sid, p, service, label, linkURL, adminConsentURL, expires)
}
