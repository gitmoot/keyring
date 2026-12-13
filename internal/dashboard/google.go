package dashboard

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	googleConnectSecretKey = "GOOGLE_CONNECT_CLIENT_SECRET"
	googleTokenURL         = "https://oauth2.googleapis.com/token"
	googleAuthURL          = "https://accounts.google.com/o/oauth2/v2/auth"
	googleRevokeURL        = "https://oauth2.googleapis.com/revoke"
	googleLinkTTL          = time.Hour
	maxGoogleLabel         = 100
)

type googleTemplate struct {
	ID       string
	Label    string
	Base     string
	Scopes   []string
	TestPath string
}

var googleTemplates = []googleTemplate{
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
}

func googleTemplateByID(id string) (googleTemplate, bool) {
	for _, t := range googleTemplates {
		if t.ID == id {
			return t, true
		}
	}
	return googleTemplate{}, false
}

func registerGoogle(b *Backend) {
	b.Admin.Handle("GET /google", b.googlePage)
	b.Admin.Handle("POST /google/client", b.saveGoogleClient)
	b.Admin.Handle("POST /google/create", b.createGoogleService)
	b.Admin.Handle("POST /google/link", b.newGoogleLink)
}

type googleServiceRow struct {
	Name     string
	Key      string
	Scopes   []string
	HasValue bool
}

type googleForm struct {
	ClientID string
	Label    string
	Service  string
	Template string
}

func validGoogleLabel(s string) bool {
	if s == "" || len(s) > maxGoogleLabel {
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

// googleSecretKeyFor is the store key for clientID's secret. Saving the
// current client again replaces its secret (rotation) under the same key.
// A different client gets the first of GOOGLE_CONNECT_CLIENT_SECRET,
// GOOGLE_CONNECT_CLIENT_SECRET_2, ... that holds no value and no service
// names, so services made with an earlier client keep that client's
// secret.
func googleSecretKeyFor(access policy.AccessList, keys map[string]string, clientID string) string {
	if g := access.GoogleClient; g != nil && g.ClientID == clientID {
		return g.ClientSecretKey
	}
	used := map[string]bool{}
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
		name := googleConnectSecretKey
		if n > 1 {
			name += "_" + strconv.Itoa(n)
		}
		if !used[name] && !keyStored(keys, name) {
			return name
		}
	}
}

func googleKeyName(service string) string {
	return strings.ToUpper(strings.ReplaceAll(service, "-", "_")) + "_REFRESH_TOKEN"
}

func isGoogleConnectService(svc policy.Service, client *policy.GoogleClient) bool {
	return client != nil &&
		svc.Auth == policy.AuthOAuth2 &&
		svc.OAuth2 != nil &&
		svc.OAuth2.AuthURL == googleAuthURL &&
		svc.OAuth2.ClientID == client.ClientID
}

func (b *Backend) googleConsentOn(cfg *policy.Config) bool {
	return b.Links != nil && cfg.Consent != nil
}

func (b *Backend) renderGoogle(w http.ResponseWriter, r *http.Request, sid string, status int, f googleForm, errMsg, clientErr string) {
	cfg := b.Proxy.Config()
	if f.Template == "" {
		f.Template = googleTemplates[0].ID
	}
	data := map[string]any{
		"ConsentOn":   b.googleConsentOn(cfg),
		"Templates":   googleTemplates,
		"Form":        f,
		"Error":       errMsg,
		"ClientError": clientErr,
		"ClientOpen":  clientErr != "",
	}
	if r != nil {
		data["Notice"] = r.URL.Query().Get("done")
	}
	if b.googleConsentOn(cfg) {
		u := cfg.Consent.PublicBase()
		u.Path += "/callback"
		data["RedirectURI"] = u.String()
		if cfg.GoogleClient != nil {
			data["GoogleClient"] = cfg.GoogleClient
			if f.ClientID == "" {
				f.ClientID = cfg.GoogleClient.ClientID
				data["Form"] = f
			}
			keys, err := store.Load(b.StorePath)
			if err != nil {
				b.fail(w, sid, err)
				return
			}
			var rows []googleServiceRow
			for _, name := range slices.Sorted(maps.Keys(cfg.Services)) {
				svc := cfg.Services[name]
				if !isGoogleConnectService(svc, cfg.GoogleClient) {
					continue
				}
				rows = append(rows, googleServiceRow{
					Name:     name,
					Key:      svc.Key,
					Scopes:   slices.Clone(svc.OAuth2.Scopes),
					HasValue: keyStored(keys, svc.Key),
				})
			}
			data["Services"] = rows
		}
	}
	b.render(w, status, "google", sid, data)
}

func (b *Backend) renderGoogleLink(w http.ResponseWriter, sid, service, label, linkURL string, expires time.Time) {
	w.Header().Set("Cache-Control", "no-store")
	b.render(w, http.StatusOK, "googlelink", sid, map[string]any{
		"Service": service,
		"Label":   label,
		"Link":    linkURL,
		"Expires": expires.UTC().Format("2006-01-02 15:04 UTC"),
	})
}

func (b *Backend) googlePage(w http.ResponseWriter, r *http.Request, sid string) {
	b.renderGoogle(w, r, sid, http.StatusOK, googleForm{}, "", "")
}

func (b *Backend) saveGoogleClient(w http.ResponseWriter, r *http.Request, sid string) {
	if !b.googleConsentOn(b.Proxy.Config()) {
		b.renderGoogle(w, r, sid, http.StatusServiceUnavailable, googleForm{}, "", "")
		return
	}
	clientID := strings.TrimSpace(r.PostFormValue("client_id"))
	clientSecret := strings.TrimSpace(r.PostFormValue("client_secret"))
	f := googleForm{ClientID: clientID}
	again := func(status int, msg string) {
		b.renderGoogle(w, r, sid, status, f, "", msg)
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to save the Google client.")
		return
	}
	if msg := clientIDProblem(&policy.OAuth2{TokenURL: googleTokenURL, ClientID: clientID}); msg != "" {
		again(http.StatusBadRequest, msg)
		return
	}
	if clientSecret == "" {
		again(http.StatusBadRequest, "Enter the Google client secret.")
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
	secretKey := googleSecretKeyFor(next, keys, clientID)
	next.GoogleClient = &policy.GoogleClient{
		ClientID:        clientID,
		ClientSecretKey: secretKey,
	}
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
	b.Admin.Audit("google_client_set", sid, map[string]any{"client_id": clientID})
	http.Redirect(w, r, "/google?done=client", http.StatusSeeOther)
}

func (b *Backend) createGoogleService(w http.ResponseWriter, r *http.Request, sid string) {
	if !b.googleConsentOn(b.Proxy.Config()) {
		b.renderGoogle(w, r, sid, http.StatusServiceUnavailable, googleForm{}, "", "")
		return
	}
	f := googleForm{
		Label:    strings.TrimSpace(r.PostFormValue("label")),
		Service:  strings.TrimSpace(r.PostFormValue("service")),
		Template: strings.TrimSpace(r.PostFormValue("template")),
	}
	again := func(status int, msg string) {
		b.renderGoogle(w, r, sid, status, f, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to create a Google sign-in link.")
		return
	}
	if !validGoogleLabel(f.Label) {
		again(http.StatusBadRequest, "Enter the person's name (at most 100 characters, no control characters).")
		return
	}
	if f.Service == "" {
		again(http.StatusBadRequest, "Enter a service name.")
		return
	}
	tmpl, ok := googleTemplateByID(f.Template)
	if !ok {
		again(http.StatusBadRequest, "Pick one of the Google templates.")
		return
	}

	keyName := googleKeyName(f.Service)

	b.Mu.Lock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.Mu.Unlock()
		b.fail(w, sid, err)
		return
	}
	if next.GoogleClient == nil {
		b.Mu.Unlock()
		again(http.StatusBadRequest, "Set up a Google OAuth client first.")
		return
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
	stored := map[string]bool{}
	for k := range keys {
		stored[k] = true
	}
	if msg := storedKeyRef(stored, "google_client.client_secret_key", next.GoogleClient.ClientSecretKey); msg != "" {
		b.Mu.Unlock()
		again(http.StatusBadRequest, msg)
		return
	}

	svc := policy.Service{
		Base:     tmpl.Base,
		Key:      keyName,
		Auth:     policy.AuthOAuth2,
		TestPath: tmpl.TestPath,
		OAuth2: &policy.OAuth2{
			TokenURL:        googleTokenURL,
			ClientID:        next.GoogleClient.ClientID,
			ClientSecretKey: next.GoogleClient.ClientSecretKey,
			AuthURL:         googleAuthURL,
			RevokeURL:       googleRevokeURL,
			Scopes:          slices.Clone(tmpl.Scopes),
			AuthParams: map[string]string{
				"access_type": "offline",
				"prompt":      "consent",
			},
		},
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
	b.Admin.Audit("google_service_added", sid, map[string]any{
		"service": f.Service,
		"key":     keyName,
		"scopes":  slices.Clone(tmpl.Scopes),
	})

	linkURL, expires, err := b.Links.NewLink(f.Service, f.Label, googleLinkTTL)
	if err != nil {
		b.renderGoogle(w, r, sid, http.StatusServiceUnavailable, googleForm{}, "Service "+f.Service+" was added and kept, but the sign-in link could not be made: "+err.Error()+". Use New link below to try again.", "")
		return
	}
	b.Admin.Audit("google_link_made", sid, map[string]any{
		"service": f.Service,
		"label":   f.Label,
	})
	b.renderGoogleLink(w, sid, f.Service, f.Label, linkURL, expires)
}

func (b *Backend) newGoogleLink(w http.ResponseWriter, r *http.Request, sid string) {
	cfg := b.Proxy.Config()
	if !b.googleConsentOn(cfg) {
		b.renderGoogle(w, r, sid, http.StatusServiceUnavailable, googleForm{}, "", "")
		return
	}
	service := strings.TrimSpace(r.PostFormValue("service"))
	label := strings.TrimSpace(r.PostFormValue("label"))
	again := func(status int, msg string) {
		b.renderGoogle(w, r, sid, status, googleForm{}, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to make a new link.")
		return
	}
	if !validGoogleLabel(label) {
		again(http.StatusBadRequest, "Enter the person's name (at most 100 characters, no control characters).")
		return
	}
	svc, ok := cfg.Services[service]
	if !ok || !isGoogleConnectService(svc, cfg.GoogleClient) {
		again(http.StatusNotFound, "Unknown Google service.")
		return
	}
	linkURL, expires, err := b.Links.NewLink(service, label, googleLinkTTL)
	if err != nil {
		again(http.StatusServiceUnavailable, "The sign-in link could not be made: "+err.Error()+".")
		return
	}
	b.Admin.Audit("google_link_made", sid, map[string]any{
		"service": service,
		"label":   label,
	})
	b.renderGoogleLink(w, sid, service, label, linkURL, expires)
}
