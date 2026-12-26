package dashboard

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/consent"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	testGoogleClientID     = "1234567890-test.apps.googleusercontent.com"
	testGoogleClientSecret = "GOCSPX-test-google-connect-secret"
	testConsentPublicURL   = "http://127.0.0.1:9443/p/owner"
)

type noopConsentKeys struct{}

func (noopConsentKeys) Load() (map[string]string, error) { return map[string]string{}, nil }
func (noopConsentKeys) Set(string, string) error         { return nil }
func (noopConsentKeys) SetAll(map[string]string) error   { return nil }
func (noopConsentKeys) Delete(string) error              { return nil }
func (noopConsentKeys) DeleteAll([]string) error         { return nil }

func enableConsent(t *testing.T, e *env) *consent.Server {
	t.Helper()
	sum := sha256.Sum256([]byte("consent-api-token-test-0123456789"))
	cfg := e.proxy.Config()
	rules := cfg.Rules
	rules.Consent = &policy.Consent{
		Listen:          "127.0.0.1:7710",
		PublicURL:       testConsentPublicURL,
		APIListen:       "127.0.0.1:7711",
		APIAllowSources: []string{"127.0.0.1"},
		APITokenSHA256:  hex.EncodeToString(sum[:]),
	}
	next, err := policy.SaveAccess(rules, cfg.AccessList)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(next, mustKeys(t, e))
	c := consent.New(e.proxy.Config, noopConsentKeys{}, e.audit)
	e.backend.Links = c
	return c
}

var linkInputRe = regexp.MustCompile(`<input[^>]+readonly[^>]+value="([^"]+)"`)

func extractLink(t *testing.T, body string) string {
	t.Helper()
	m := linkInputRe.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("no readonly link input found in:\n%s", body)
	}
	return m[1]
}

func TestGoogleConsentOff(t *testing.T) {
	e := newEnv(t)
	w := e.request("GET", "/google", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /google: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "Sign-in links are off") || !strings.Contains(body, "rules.json") {
		t.Fatalf("expected consent-off message, got:\n%s", body)
	}
	if strings.Contains(body, `action="/google/client"`) || strings.Contains(body, `action="/google/create"`) {
		t.Fatalf("expected no forms when consent is off, got:\n%s", body)
	}
}

func TestGoogleSetupStoresSecretAndClient(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)

	// Setup page shows the exact redirect URI.
	getW := e.request("GET", "/google", nil)
	if getW.Code != http.StatusOK || !strings.Contains(getW.Body.String(), testConsentPublicURL+"/callback") {
		t.Fatalf("GET /google setup: %d %s", getW.Code, getW.Body.String())
	}

	// Bad client ID is refused and nothing is written.
	badW := e.request("POST", "/google/client", url.Values{
		"client_id":     {"not-a-google-id.example.com"},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	})
	if badW.Code != http.StatusBadRequest {
		t.Fatalf("bad client_id: %d %s", badW.Code, badW.Body.String())
	}

	// Good setup stores the secret and writes google_client to access.json.
	w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/google?done=client" {
		t.Fatalf("POST /google/client: %d loc=%q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys[googleConnectSecretKey] != testGoogleClientSecret {
		t.Fatalf("stored secret = %q, want %q", keys[googleConnectSecretKey], testGoogleClientSecret)
	}
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if access.GoogleClient == nil || access.GoogleClient.ClientID != testGoogleClientID || access.GoogleClient.ClientSecretKey != googleConnectSecretKey {
		t.Fatalf("google_client = %+v", access.GoogleClient)
	}
	auditText := e.audit.String()
	if !strings.Contains(auditText, `"admin":"google_client_set"`) || !strings.Contains(auditText, testGoogleClientID) {
		t.Fatalf("audit missing google_client_set: %s", auditText)
	}
	if strings.Contains(auditText, testGoogleClientSecret) {
		t.Fatalf("audit leaked client secret: %s", auditText)
	}
}

func TestGoogleCreateServiceAndLink(t *testing.T) {
	e := newEnv(t)
	c := enableConsent(t, e)
	w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", w.Code, w.Body.String())
	}

	createW := e.request("POST", "/google/create", url.Values{
		"label":    {"Adriana"},
		"service":  {"gmail-adriana-send"},
		"template": {"gmail-send"},
		"password": {password},
	})
	if createW.Code != http.StatusOK {
		t.Fatalf("create: %d %s", createW.Code, createW.Body.String())
	}
	if got := createW.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	body := createW.Body.String()
	if !strings.Contains(body, "Send it only to Adriana") || !strings.Contains(body, "Agents") {
		t.Fatalf("result page missing guidance:\n%s", body)
	}

	// Verify exact service & oauth2 block in access.json.
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	svc, ok := access.Services["gmail-adriana-send"]
	if !ok {
		t.Fatalf("service gmail-adriana-send not saved")
	}
	if svc.Base != "https://gmail.googleapis.com" || svc.Key != "GMAIL_ADRIANA_SEND_REFRESH_TOKEN" || svc.Auth != policy.AuthOAuth2 || svc.TestPath != "" {
		t.Fatalf("service = %+v", svc)
	}
	if svc.OAuth2 == nil ||
		svc.OAuth2.TokenURL != policy.GoogleTokenURL ||
		svc.OAuth2.AuthURL != googleAuthURL ||
		svc.OAuth2.RevokeURL != googleRevokeURL ||
		svc.OAuth2.ClientID != testGoogleClientID ||
		svc.OAuth2.ClientSecretKey != googleConnectSecretKey ||
		len(svc.OAuth2.Scopes) != 1 || svc.OAuth2.Scopes[0] != "https://www.googleapis.com/auth/gmail.send" ||
		svc.OAuth2.AuthParams["access_type"] != "offline" || svc.OAuth2.AuthParams["prompt"] != "consent" {
		t.Fatalf("oauth2 = %+v", svc.OAuth2)
	}

	// The shown link opens on the consent PagesHandler.
	linkURL := extractLink(t, body)
	parsed, err := url.Parse(linkURL)
	if err != nil {
		t.Fatalf("parse link %q: %v", linkURL, err)
	}
	pageW := httptest.NewRecorder()
	c.PagesHandler().ServeHTTP(pageW, httptest.NewRequest("GET", parsed.Path, nil))
	if pageW.Code != http.StatusOK || !strings.Contains(pageW.Body.String(), "Adriana") {
		t.Fatalf("consent PagesHandler GET %s: %d %s", parsed.Path, pageW.Code, pageW.Body.String())
	}

	// Audit never leaks the link URL.
	auditText := e.audit.String()
	if !strings.Contains(auditText, `"admin":"google_service_added"`) || !strings.Contains(auditText, `"admin":"google_link_made"`) {
		t.Fatalf("audit missing google events: %s", auditText)
	}
	if strings.Contains(auditText, linkURL) {
		t.Fatalf("audit leaked link URL: %s", auditText)
	}
}

func TestGoogleCreateRefusesExistingService(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	})
	before, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	// "api" already exists in newEnv.
	w := e.request("POST", "/google/create", url.Values{
		"label":    {"Adriana"},
		"service":  {"api"},
		"template": {"gmail-send"},
		"password": {password},
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("existing service: %d %s", w.Code, w.Body.String())
	}
	after, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Services) != len(before.Services) || after.Services["api"].Auth != before.Services["api"].Auth {
		t.Fatalf("existing service was modified: before=%+v after=%+v", before.Services["api"], after.Services["api"])
	}
}

func TestGoogleRefusesWrongPassword(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)

	// Wrong password on setup.
	w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {"wrong password"},
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("setup wrong password: %d %s", w.Code, w.Body.String())
	}
	access, _ := policy.LoadAccess(e.proxy.Config().AccessFile)
	if access.GoogleClient != nil {
		t.Fatalf("google_client written despite wrong password")
	}

	// Set up properly, then test wrong password on create.
	e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	})
	w = e.request("POST", "/google/create", url.Values{
		"label":    {"Adriana"},
		"service":  {"gmail-adriana-send"},
		"template": {"gmail-send"},
		"password": {"wrong password"},
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("create wrong password: %d %s", w.Code, w.Body.String())
	}
	access, _ = policy.LoadAccess(e.proxy.Config().AccessFile)
	if _, ok := access.Services["gmail-adriana-send"]; ok {
		t.Fatalf("service written despite wrong password")
	}
}

func TestGoogleCreateBadLabelCreatesNoService(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	})

	cases := []struct {
		name    string
		service string
		label   string
	}{
		{"too long", "gmail-long-label", strings.Repeat("a", 101)},
		{"control char", "gmail-ctrl-label", "Adriana\x00Evil"},
	}
	for _, tc := range cases {
		w := e.request("POST", "/google/create", url.Values{
			"label":    {tc.label},
			"service":  {tc.service},
			"template": {"gmail-send"},
			"password": {password},
		})
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: POST /google/create = %d, want 400:\n%s", tc.name, w.Code, w.Body.String())
		}
		access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := access.Services[tc.service]; ok {
			t.Fatalf("%s: service %s was created despite invalid label", tc.name, tc.service)
		}
	}
}

func TestGoogleNewLinkForListedService(t *testing.T) {
	e := newEnv(t)
	c := enableConsent(t, e)
	e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	})
	firstW := e.request("POST", "/google/create", url.Values{
		"label":    {"Adriana"},
		"service":  {"gmail-adriana-send"},
		"template": {"gmail-send"},
		"password": {password},
	})
	if firstW.Code != http.StatusOK {
		t.Fatalf("create: %d %s", firstW.Code, firstW.Body.String())
	}
	firstLink := extractLink(t, firstW.Body.String())

	// Listed on /google.
	listW := e.request("GET", "/google", nil)
	if listW.Code != http.StatusOK || !strings.Contains(listW.Body.String(), "gmail-adriana-send") || !strings.Contains(listW.Body.String(), "https://www.googleapis.com/auth/gmail.send") {
		t.Fatalf("GET /google list: %d %s", listW.Code, listW.Body.String())
	}

	// Wrong password on New link is refused.
	badW := e.request("POST", "/google/link", url.Values{
		"service":  {"gmail-adriana-send"},
		"label":    {"Adriana"},
		"password": {"wrong password"},
	})
	if badW.Code != http.StatusForbidden {
		t.Fatalf("new link wrong password: %d %s", badW.Code, badW.Body.String())
	}

	// New link succeeds with Cache-Control: no-store and produces a fresh link accepted by PagesHandler.
	newW := e.request("POST", "/google/link", url.Values{
		"service":  {"gmail-adriana-send"},
		"label":    {"Adriana"},
		"password": {password},
	})
	if newW.Code != http.StatusOK {
		t.Fatalf("POST /google/link: %d %s", newW.Code, newW.Body.String())
	}
	if got := newW.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	secondLink := extractLink(t, newW.Body.String())
	if secondLink == firstLink {
		t.Fatalf("new link repeated previous link %q", secondLink)
	}
	parsed, err := url.Parse(secondLink)
	if err != nil {
		t.Fatalf("parse link: %v", err)
	}
	pageW := httptest.NewRecorder()
	c.PagesHandler().ServeHTTP(pageW, httptest.NewRequest("GET", parsed.Path, nil))
	if pageW.Code != http.StatusOK || !strings.Contains(pageW.Body.String(), "Adriana") {
		t.Fatalf("consent PagesHandler GET %s: %d %s", parsed.Path, pageW.Code, pageW.Body.String())
	}
}

// Changing to another Google client must not replace the secret that
// services made with the earlier client still send with its client ID;
// saving the same client again rotates its secret in place.
func TestGoogleClientChangeKeepsEarlierSecret(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	setClient := func(id, secret string) {
		t.Helper()
		w := e.request("POST", "/google/client", url.Values{"client_id": {id}, "client_secret": {secret}, "password": {password}})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("set client %s: %d %s", id, w.Code, w.Body.String())
		}
	}
	setClient(testGoogleClientID, testGoogleClientSecret)
	if w := e.request("POST", "/google/create", url.Values{"label": {"Ada"}, "service": {"gmail-ada"}, "template": {"gmail-send"}, "password": {password}}); w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	const otherID, otherSecret = "999-other.apps.googleusercontent.com", "GOCSPX-other-client-secret"
	setClient(otherID, otherSecret)
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	second := googleConnectSecretKey + "_2"
	if keys[googleConnectSecretKey] != testGoogleClientSecret || keys[second] != otherSecret {
		t.Fatalf("secrets after change: first kept=%v second stored=%v", keys[googleConnectSecretKey] == testGoogleClientSecret, keys[second] == otherSecret)
	}
	if g := access.GoogleClient; g == nil || g.ClientID != otherID || g.ClientSecretKey != second {
		t.Fatalf("google_client = %+v", access.GoogleClient)
	}
	if o := access.Services["gmail-ada"].OAuth2; o.ClientID != testGoogleClientID || o.ClientSecretKey != googleConnectSecretKey {
		t.Fatalf("earlier service oauth2 = %+v", o)
	}
	setClient(otherID, "GOCSPX-rotated")
	keys, err = store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys[second] != "GOCSPX-rotated" || keys[googleConnectSecretKey+"_3"] != "" {
		t.Fatalf("rotation: second rotated=%v third created=%v", keys[second] == "GOCSPX-rotated", keys[googleConnectSecretKey+"_3"] != "")
	}
}

// The read-and-send template asks Google for both scopes in one sign-in,
// so one stored token serves agents granted either path.
func TestGoogleReadSendTemplateAsksBothScopes(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/google/client", url.Values{"client_id": {testGoogleClientID}, "client_secret": {testGoogleClientSecret}, "password": {password}}); w.Code != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", w.Code, w.Body.String())
	}
	if w := e.request("POST", "/google/create", url.Values{"label": {"Ada"}, "service": {"gmail-ada"}, "template": {"gmail-read-send"}, "password": {password}}); w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	svc := access.Services["gmail-ada"]
	want := []string{"https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/gmail.send"}
	if svc.Base != "https://gmail.googleapis.com" || svc.TestPath != "/gmail/v1/users/me/profile" || svc.OAuth2 == nil || !slices.Equal(svc.OAuth2.Scopes, want) {
		t.Fatalf("service = %+v oauth2 = %+v", svc, svc.OAuth2)
	}
}

// The YouTube Analytics API answers only on its own host, and the YouTube
// Data API on www.googleapis.com: each template must make a service whose
// base serves its API, with read-only scopes only.
func TestGoogleYouTubeTemplates(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/google/client", url.Values{"client_id": {testGoogleClientID}, "client_secret": {testGoogleClientSecret}, "password": {password}}); w.Code != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct {
		template, service, base, testPath string
		scopes                            []string
	}{
		{"youtube-analytics-read", "yt-analytics", "https://youtubeanalytics.googleapis.com", "/v2/reports?ids=channel%3D%3DMINE&startDate=2026-01-01&endDate=2026-01-02&metrics=views",
			[]string{"https://www.googleapis.com/auth/yt-analytics.readonly", "https://www.googleapis.com/auth/youtube.readonly"}},
		{"youtube-read", "yt-data", "https://www.googleapis.com", "/youtube/v3/channels?part=id&mine=true",
			[]string{"https://www.googleapis.com/auth/youtube.readonly"}},
	} {
		if w := e.request("POST", "/google/create", url.Values{"label": {"Jerry"}, "service": {c.service}, "template": {c.template}, "password": {password}}); w.Code != http.StatusOK {
			t.Fatalf("create %s: %d %s", c.template, w.Code, w.Body.String())
		}
		access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
		if err != nil {
			t.Fatal(err)
		}
		svc := access.Services[c.service]
		if svc.Base != c.base || svc.TestPath != c.testPath || svc.OAuth2 == nil || !slices.Equal(svc.OAuth2.Scopes, c.scopes) {
			t.Fatalf("%s: service = %+v oauth2 = %+v", c.template, svc, svc.OAuth2)
		}
	}
}

func TestOAuthClientSecretRenameAndDeleteRefusal(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("set google client: %d %s", w.Code, w.Body.String())
	}
	if w := e.request("POST", "/microsoft/client", url.Values{
		"client_id":     {testMicrosoftClientID},
		"client_secret": {testMicrosoftClientSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("set microsoft client: %d %s", w.Code, w.Body.String())
	}

	// Deleting either secret while referenced by google_client / microsoft_client is refused.
	for _, key := range []string{googleConnectSecretKey, microsoftConnectSecretKey} {
		w := e.request("POST", "/keys/"+key+"/delete", url.Values{"password": {password}})
		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=oauth-client") {
			t.Fatalf("delete %s while referenced = %d loc=%q, want redirect with error=oauth-client", key, w.Code, w.Header().Get("Location"))
		}
		keys, err := store.Load(e.backend.StorePath)
		if err != nil {
			t.Fatal(err)
		}
		if keys[key] == "" {
			t.Fatalf("key %s was deleted despite being referenced by OAuth client", key)
		}
	}

	// Renaming Google client's secret key updates google_client.client_secret_key.
	if w := e.request("POST", "/keys/"+googleConnectSecretKey+"/rename", url.Values{
		"new_name": {"RENAMED_GOOGLE_SECRET"},
		"password": {password},
	}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "/keys/RENAMED_GOOGLE_SECRET?done=renamed") {
		t.Fatalf("rename google secret: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	// Renaming Microsoft client's secret key updates microsoft_client.client_secret_key.
	if w := e.request("POST", "/keys/"+microsoftConnectSecretKey+"/rename", url.Values{
		"new_name": {"RENAMED_MS_SECRET"},
		"password": {password},
	}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "/keys/RENAMED_MS_SECRET?done=renamed") {
		t.Fatalf("rename microsoft secret: %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if access.GoogleClient == nil || access.GoogleClient.ClientSecretKey != "RENAMED_GOOGLE_SECRET" {
		t.Fatalf("google_client after rename = %+v", access.GoogleClient)
	}
	if access.MicrosoftClient == nil || access.MicrosoftClient.ClientSecretKey != "RENAMED_MS_SECRET" {
		t.Fatalf("microsoft_client after rename = %+v", access.MicrosoftClient)
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys["RENAMED_GOOGLE_SECRET"] != testGoogleClientSecret || keys[googleConnectSecretKey] != "" {
		t.Fatalf("google secret store after rename: new=%q old=%q", keys["RENAMED_GOOGLE_SECRET"], keys[googleConnectSecretKey])
	}
	if keys["RENAMED_MS_SECRET"] != testMicrosoftClientSecret || keys[microsoftConnectSecretKey] != "" {
		t.Fatalf("microsoft secret store after rename: new=%q old=%q", keys["RENAMED_MS_SECRET"], keys[microsoftConnectSecretKey])
	}
}

func TestSaveOAuthClientCleansUpEarlierUnreferencedSecret(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("set first client: %d %s", w.Code, w.Body.String())
	}
	// Replace with a different client while no service references the first secret.
	const otherID, otherSecret = "999-other.apps.googleusercontent.com", "GOCSPX-other-client-secret"
	if w := e.request("POST", "/google/client", url.Values{
		"client_id":     {otherID},
		"client_secret": {otherSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("set second client: %d %s", w.Code, w.Body.String())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys[googleConnectSecretKey] != "" {
		t.Fatalf("unreferenced earlier secret %s was not cleaned up", googleConnectSecretKey)
	}
	if keys[googleConnectSecretKey+"_2"] != otherSecret {
		t.Fatalf("new secret not stored under %s_2", googleConnectSecretKey)
	}
}

func TestMatchingTemplateIDScopedToServiceBase(t *testing.T) {
	tmpl, ok := googleProvider.templateByID("youtube-analytics-read")
	if !ok {
		t.Fatal("youtube-analytics-read template not found")
	}
	if got := googleProvider.matchingTemplateID(tmpl.Base, tmpl.Scopes); got != "youtube-analytics-read" {
		t.Fatalf("matchingTemplateID(same base) = %q, want youtube-analytics-read", got)
	}
	if got := googleProvider.matchingTemplateID("https://www.googleapis.com", tmpl.Scopes); got != "" {
		t.Fatalf("matchingTemplateID(cross base) = %q, want empty", got)
	}

	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("set client: %d %s", w.Code, w.Body.String())
	}
	// Hand-edited service: googleapis.com base with YouTube Analytics scopes.
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	access.Services["cross-base"] = policy.Service{
		Base: "https://www.googleapis.com",
		Key:  "CROSS_BASE_REFRESH_TOKEN",
		Auth: policy.AuthOAuth2,
		OAuth2: &policy.OAuth2{
			TokenURL:        googleProvider.TokenURL(""),
			ClientID:        testGoogleClientID,
			ClientSecretKey: googleConnectSecretKey,
			AuthURL:         googleProvider.AuthURL(""),
			Scopes:          tmpl.Scopes,
		},
	}
	saved, err := policy.SaveAccess(e.proxy.Config().Rules, access)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(saved, map[string]string{googleConnectSecretKey: testGoogleClientSecret})

	page := e.request("GET", "/google", nil).Body.String()
	if !strings.Contains(page, "Current: custom scopes (pick one)") {
		t.Fatalf("cross-base service should fall to custom scopes placeholder:\n%s", page)
	}
}

func TestGooglePageShowsRefreshTokenExpiry(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("set client: %d %s", w.Code, w.Body.String())
	}
	if w := e.request("POST", "/google/create", url.Values{
		"label":    {"Adriana"},
		"service":  {"gmail-adriana"},
		"template": {"gmail-readonly"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("create service: %d %s", w.Code, w.Body.String())
	}

	const refreshToken = "1//adriana-refresh-token"
	if _, err := store.Update(e.backend.StorePath, func(keys map[string]string) error {
		keys["GMAIL_ADRIANA_REFRESH_TOKEN"] = refreshToken
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(e.proxy.Config(), keys)

	exp := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	e.proxy.RecordOAuthRefreshExpiry(refreshToken, exp)

	page := e.request("GET", "/google", nil).Body.String()
	if !strings.Contains(page, "Ends on 26 Dec 2026 06:00 UTC") {
		t.Fatalf("expected 'Ends on 26 Dec 2026 06:00 UTC' on /google page:\n%s", page)
	}
}

func TestGoogleConnectPageShowsReconnectRequiredOnMissingSecret(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/google/client", url.Values{
		"client_id":     {testGoogleClientID},
		"client_secret": {testGoogleClientSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("save client: %d %s", w.Code, w.Body.String())
	}
	if w := e.request("POST", "/google/create", url.Values{
		"label":    {"Status"},
		"service":  {"gmail-status"},
		"template": {"gmail-readonly"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("create service: %d %s", w.Code, w.Body.String())
	}
	// Store refresh token, then remove the client secret: /google must not claim Connected.
	if _, err := store.Update(e.backend.StorePath, func(keys map[string]string) error {
		keys["GMAIL_STATUS_REFRESH_TOKEN"] = "1//status-refresh-token"
		delete(keys, googleConnectSecretKey)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(e.proxy.Config(), mustKeys(t, e))

	w := e.request("GET", "/google", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /google: %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "Reconnect required:") || !strings.Contains(body, "no client secret stored") {
		t.Fatalf("GET /google missing reconnect-required status:\n%s", body)
	}
	if strings.Contains(body, ">Connected<") {
		t.Fatalf("GET /google claimed Connected despite missing client secret:\n%s", body)
	}

	// Restoring client secret restores Connected.
	if _, err := store.Update(e.backend.StorePath, func(keys map[string]string) error {
		keys[googleConnectSecretKey] = testGoogleClientSecret
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(e.proxy.Config(), mustKeys(t, e))
	w = e.request("GET", "/google", nil)
	if !strings.Contains(w.Body.String(), "Connected") || strings.Contains(w.Body.String(), "Reconnect required:") {
		t.Fatalf("GET /google after restoring secret:\n%s", w.Body.String())
	}
}
