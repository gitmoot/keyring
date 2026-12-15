package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/consent"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	testMicrosoftClientID     = "12345678-90ab-cdef-1234-567890abcdef"
	testMicrosoftClientSecret = "ms-test-client-secret-value"
)

func TestMicrosoftSetupStoresSecretAndClient(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)

	// Setup page shows the exact redirect URI and Entra setup guidance.
	getW := e.request("GET", "/microsoft", nil)
	if getW.Code != http.StatusOK {
		t.Fatalf("GET /microsoft: %d %s", getW.Code, getW.Body.String())
	}
	body := getW.Body.String()
	for _, want := range []string{
		testConsentPublicURL + "/callback",
		"multitenant",
		"redirectUris",
		"Value",
		"adminconsent",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET /microsoft setup missing %q:\n%s", want, body)
		}
	}

	// Non-GUID client ID is refused and nothing is written.
	badW := e.request("POST", "/microsoft/client", url.Values{
		"client_id":     {"not-a-guid.apps.googleusercontent.com"},
		"client_secret": {testMicrosoftClientSecret},
		"password":      {password},
	})
	if badW.Code != http.StatusBadRequest {
		t.Fatalf("bad client_id: %d %s", badW.Code, badW.Body.String())
	}
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if access.MicrosoftClient != nil {
		t.Fatalf("microsoft_client written despite bad client_id: %+v", access.MicrosoftClient)
	}

	// Good setup stores the secret and writes microsoft_client to access.json.
	w := e.request("POST", "/microsoft/client", url.Values{
		"client_id":     {testMicrosoftClientID},
		"client_secret": {testMicrosoftClientSecret},
		"password":      {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/microsoft?done=client" {
		t.Fatalf("POST /microsoft/client: %d loc=%q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys[microsoftConnectSecretKey] != testMicrosoftClientSecret {
		t.Fatalf("stored secret = %q, want %q", keys[microsoftConnectSecretKey], testMicrosoftClientSecret)
	}
	access, err = policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if access.MicrosoftClient == nil || access.MicrosoftClient.ClientID != testMicrosoftClientID || access.MicrosoftClient.ClientSecretKey != microsoftConnectSecretKey {
		t.Fatalf("microsoft_client = %+v", access.MicrosoftClient)
	}
	auditText := e.audit.String()
	if !strings.Contains(auditText, `"admin":"microsoft_client_set"`) || !strings.Contains(auditText, testMicrosoftClientID) {
		t.Fatalf("audit missing microsoft_client_set: %s", auditText)
	}
	if strings.Contains(auditText, testMicrosoftClientSecret) {
		t.Fatalf("audit leaked client secret: %s", auditText)
	}
}

func TestMicrosoftCreateServiceAndLink(t *testing.T) {
	e := newEnv(t)
	c := enableConsent(t, e)
	w := e.request("POST", "/microsoft/client", url.Values{
		"client_id":     {testMicrosoftClientID},
		"client_secret": {testMicrosoftClientSecret},
		"password":      {password},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", w.Code, w.Body.String())
	}

	createW := e.request("POST", "/microsoft/create", url.Values{
		"label":    {"Sam"},
		"tenant":   {"upandrunningdubai.com"},
		"service":  {"msgraph-upandrunning"},
		"template": {"graph-files-read"},
		"password": {password},
	})
	if createW.Code != http.StatusOK {
		t.Fatalf("create: %d %s", createW.Code, createW.Body.String())
	}
	if got := createW.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	body := createW.Body.String()
	wantAdminConsent := "https://login.microsoftonline.com/upandrunningdubai.com/adminconsent?client_id=" + testMicrosoftClientID
	if !strings.Contains(body, "Send it only to Sam") || !strings.Contains(body, wantAdminConsent) {
		t.Fatalf("result page missing guidance or admin consent URL:\n%s", body)
	}

	// Verify exact service & oauth2 block in access.json.
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	svc, ok := access.Services["msgraph-upandrunning"]
	if !ok {
		t.Fatalf("service msgraph-upandrunning not saved")
	}
	wantScopes := []string{
		"https://graph.microsoft.com/Files.Read.All",
		"https://graph.microsoft.com/Sites.Read.All",
		"https://graph.microsoft.com/User.Read",
		"offline_access",
	}
	if svc.Base != "https://graph.microsoft.com" || svc.Key != "MSGRAPH_UPANDRUNNING_REFRESH_TOKEN" || svc.Auth != policy.AuthOAuth2 || svc.TestPath != "/v1.0/me" {
		t.Fatalf("service = %+v", svc)
	}
	if svc.OAuth2 == nil ||
		svc.OAuth2.AuthURL != "https://login.microsoftonline.com/upandrunningdubai.com/oauth2/v2.0/authorize" ||
		svc.OAuth2.TokenURL != "https://login.microsoftonline.com/upandrunningdubai.com/oauth2/v2.0/token" ||
		svc.OAuth2.RevokeURL != "" ||
		svc.OAuth2.ClientID != testMicrosoftClientID ||
		svc.OAuth2.ClientSecretKey != microsoftConnectSecretKey ||
		!slices.Equal(svc.OAuth2.Scopes, wantScopes) ||
		len(svc.OAuth2.AuthParams) != 1 || svc.OAuth2.AuthParams["prompt"] != "select_account" {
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
	if pageW.Code != http.StatusOK || !strings.Contains(pageW.Body.String(), "Sam") {
		t.Fatalf("consent PagesHandler GET %s: %d %s", parsed.Path, pageW.Code, pageW.Body.String())
	}

	// Listing on /microsoft shows the service, tenant, and real admin consent URL.
	listW := e.request("GET", "/microsoft", nil)
	if listW.Code != http.StatusOK ||
		!strings.Contains(listW.Body.String(), "msgraph-upandrunning") ||
		!strings.Contains(listW.Body.String(), "upandrunningdubai.com") ||
		!strings.Contains(listW.Body.String(), wantAdminConsent) {
		t.Fatalf("GET /microsoft list: %d %s", listW.Code, listW.Body.String())
	}

	// A second tenant sharing the same multi-tenant client secret succeeds too.
	secondW := e.request("POST", "/microsoft/create", url.Values{
		"label":    {"Alex"},
		"tenant":   {"arcana.ventures"},
		"service":  {"msgraph-arcana"},
		"template": {"graph-mail-read"},
		"password": {password},
	})
	if secondW.Code != http.StatusOK {
		t.Fatalf("second tenant create: %d %s", secondW.Code, secondW.Body.String())
	}
	access, err = policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	mailSvc := access.Services["msgraph-arcana"]
	wantMailScopes := []string{
		"https://graph.microsoft.com/Mail.Read",
		"https://graph.microsoft.com/User.Read",
		"offline_access",
	}
	if mailSvc.OAuth2 == nil || !slices.Equal(mailSvc.OAuth2.Scopes, wantMailScopes) || mailSvc.TestPath != "/v1.0/me" {
		t.Fatalf("mail service = %+v oauth2 = %+v", mailSvc, mailSvc.OAuth2)
	}
}

func TestMicrosoftBadTenantRefused(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	if w := e.request("POST", "/microsoft/client", url.Values{
		"client_id":     {testMicrosoftClientID},
		"client_secret": {testMicrosoftClientSecret},
		"password":      {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", w.Code, w.Body.String())
	}
	before, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, tenant := range map[string]string{
		"path smuggling":  "evil.com/x",
		"query smuggling": "a?b",
		"empty":           "",
		"no dot":          "localhost",
	} {
		t.Run(name, func(t *testing.T) {
			w := e.request("POST", "/microsoft/create", url.Values{
				"label":    {"Sam"},
				"tenant":   {tenant},
				"service":  {"msgraph-bad"},
				"template": {"graph-files-read"},
				"password": {password},
			})
			if w.Code != http.StatusBadRequest {
				t.Fatalf("tenant %q: status %d, want 400: %s", tenant, w.Code, w.Body.String())
			}
			after, err := policy.LoadAccess(e.proxy.Config().AccessFile)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := after.Services["msgraph-bad"]; ok || len(after.Services) != len(before.Services) {
				t.Fatalf("tenant %q wrote a service: %+v", tenant, after.Services)
			}
		})
	}
}

func TestProviderClientChangeKeepsEarlierServiceListedAndLinkable(t *testing.T) {
	for _, tc := range []struct {
		name      string
		prefix    string
		firstID   string
		secondID  string
		secret1   string
		secret2   string
		tenant    string
		service   string
		template  string
		secretKey string
	}{
		{
			name:      "microsoft",
			prefix:    "/microsoft",
			firstID:   testMicrosoftClientID,
			secondID:  "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			secret1:   testMicrosoftClientSecret,
			secret2:   "ms-other-secret",
			tenant:    "upandrunningdubai.com",
			service:   "msgraph-upandrunning",
			template:  "graph-files-read",
			secretKey: microsoftConnectSecretKey,
		},
		{
			name:      "google",
			prefix:    "/google",
			firstID:   testGoogleClientID,
			secondID:  "999-other.apps.googleusercontent.com",
			secret1:   testGoogleClientSecret,
			secret2:   "GOCSPX-other-secret",
			service:   "gmail-ada",
			template:  "gmail-send",
			secretKey: googleConnectSecretKey,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			c := enableConsent(t, e)
			if w := e.request("POST", tc.prefix+"/client", url.Values{
				"client_id":     {tc.firstID},
				"client_secret": {tc.secret1},
				"password":      {password},
			}); w.Code != http.StatusSeeOther {
				t.Fatalf("setup 1: %d %s", w.Code, w.Body.String())
			}
			form := url.Values{
				"label":    {"Ada"},
				"service":  {tc.service},
				"template": {tc.template},
				"password": {password},
			}
			if tc.tenant != "" {
				form.Set("tenant", tc.tenant)
			}
			if w := e.request("POST", tc.prefix+"/create", form); w.Code != http.StatusOK {
				t.Fatalf("create: %d %s", w.Code, w.Body.String())
			}

			// Change to a different client.
			if w := e.request("POST", tc.prefix+"/client", url.Values{
				"client_id":     {tc.secondID},
				"client_secret": {tc.secret2},
				"password":      {password},
			}); w.Code != http.StatusSeeOther {
				t.Fatalf("setup 2: %d %s", w.Code, w.Body.String())
			}
			keys, err := store.Load(e.backend.StorePath)
			if err != nil {
				t.Fatal(err)
			}
			if keys[tc.secretKey] != tc.secret1 || keys[tc.secretKey+"_2"] != tc.secret2 {
				t.Fatalf("secrets after client change: first=%v second=%v", keys[tc.secretKey] == tc.secret1, keys[tc.secretKey+"_2"] == tc.secret2)
			}

			// Earlier service is still listed on the provider page.
			listW := e.request("GET", tc.prefix, nil)
			if listW.Code != http.StatusOK || !strings.Contains(listW.Body.String(), tc.service) {
				t.Fatalf("GET %s after client change hid earlier service %s:\n%s", tc.prefix, tc.service, listW.Body.String())
			}

			// New link works for the earlier service.
			linkW := e.request("POST", tc.prefix+"/link", url.Values{
				"service":  {tc.service},
				"label":    {"Ada"},
				"password": {password},
			})
			if linkW.Code != http.StatusOK {
				t.Fatalf("POST %s/link for earlier service: %d %s", tc.prefix, linkW.Code, linkW.Body.String())
			}
			linkURL := extractLink(t, linkW.Body.String())
			parsed, err := url.Parse(linkURL)
			if err != nil {
				t.Fatalf("parse link: %v", err)
			}
			pageW := httptest.NewRecorder()
			c.PagesHandler().ServeHTTP(pageW, httptest.NewRequest("GET", parsed.Path, nil))
			if pageW.Code != http.StatusOK || !strings.Contains(pageW.Body.String(), "Ada") {
				t.Fatalf("consent PagesHandler GET %s: %d %s", parsed.Path, pageW.Code, pageW.Body.String())
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// setupPublicMicrosoftService configures Microsoft's public client and creates
// a read-write service for arcana.ventures.
func setupPublicMicrosoftService(t *testing.T, e *env) {
	t.Helper()
	t.Cleanup(e.backend.StopDeviceFlows)
	if w := e.request("POST", "/microsoft/client", url.Values{
		"public":   {"1"},
		"password": {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("public client setup: %d %s", w.Code, w.Body.String())
	}
	if w := e.request("POST", "/microsoft/create", url.Values{
		"tenant":   {"Arcana.Ventures"},
		"service":  {"msgraph-arcana"},
		"template": {"graph-files-readwrite"},
		"password": {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("create public service: %d %s", w.Code, w.Body.String())
	}
}

// attachFakeEntra routes outbound device-flow requests for login.microsoftonline.com
// to an httptest.Server running on 127.0.0.1.
func attachFakeEntra(t *testing.T, e *env, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	base := srv.Client().Transport
	e.backend.deviceClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			clone.URL.Scheme = target.Scheme
			clone.URL.Host = target.Host
			return base.RoundTrip(clone)
		}),
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return srv
}

func waitDeviceFlowDone(t *testing.T, b *Backend, service string) {
	t.Helper()
	b.deviceMu.Lock()
	f := b.deviceFlows[service]
	b.deviceMu.Unlock()
	if f == nil {
		t.Fatalf("no device flow registered for %s", service)
	}
	select {
	case <-f.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for device flow %s to finish", service)
	}
}

func TestMicrosoftPublicClientSetup(t *testing.T) {
	e := newEnv(t)
	keysBefore, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}

	w := e.request("POST", "/microsoft/client", url.Values{
		"public":   {"1"},
		"password": {password},
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/microsoft?done=client" {
		t.Fatalf("POST /microsoft/client public=1: %d loc=%q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}

	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if access.MicrosoftClient == nil ||
		access.MicrosoftClient.ClientID != microsoftPublicClientID ||
		access.MicrosoftClient.ClientSecretKey != "" {
		t.Fatalf("microsoft_client = %+v, want ClientID=%s ClientSecretKey=\"\"", access.MicrosoftClient, microsoftPublicClientID)
	}

	keysAfter, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(keysBefore, keysAfter) {
		t.Fatalf("public client setup modified store keys: before=%v after=%v", keysBefore, keysAfter)
	}
}

func TestMicrosoftCreateReadWritePublicService(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	setupPublicMicrosoftService(t, e)

	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	svc, ok := access.Services["msgraph-arcana"]
	if !ok {
		t.Fatalf("service msgraph-arcana not saved")
	}
	wantScopes := []string{
		"https://graph.microsoft.com/Files.ReadWrite.All",
		"https://graph.microsoft.com/Sites.ReadWrite.All",
		"https://graph.microsoft.com/User.Read",
		"offline_access",
	}
	if svc.Base != "https://graph.microsoft.com" || svc.Key != "MSGRAPH_ARCANA_REFRESH_TOKEN" || svc.Auth != policy.AuthOAuth2 || svc.TestPath != "/v1.0/me" {
		t.Fatalf("service = %+v", svc)
	}
	if svc.OAuth2 == nil ||
		svc.OAuth2.DeviceAuthURL != "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/devicecode" ||
		svc.OAuth2.AuthURL != "" ||
		len(svc.OAuth2.AuthParams) != 0 ||
		svc.OAuth2.TokenURL != "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/token" ||
		svc.OAuth2.ClientID != microsoftPublicClientID ||
		svc.OAuth2.ClientSecretKey != "" ||
		!slices.Equal(svc.OAuth2.Scopes, wantScopes) {
		t.Fatalf("oauth2 = %+v", svc.OAuth2)
	}

	// Public client page offers "Sign in with a code" and not "New link".
	listW := e.request("GET", "/microsoft", nil)
	if listW.Code != http.StatusOK {
		t.Fatalf("GET /microsoft: %d %s", listW.Code, listW.Body.String())
	}
	body := listW.Body.String()
	if !strings.Contains(body, "Sign in with a code") {
		t.Fatalf("GET /microsoft missing Sign in with a code:\n%s", body)
	}
	if strings.Contains(body, "New link") {
		t.Fatalf("GET /microsoft for public client should not offer New link:\n%s", body)
	}
}

func TestMicrosoftLegacyPublicClientWithAuthURLNotLinkable(t *testing.T) {
	e := newEnv(t)
	c := enableConsent(t, e)
	setupPublicMicrosoftService(t, e)

	// Simulate an existing v0.17.13 public-client service that still carries
	// auth_url and auth_params alongside device_auth_url with no client_secret_key.
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	svc := access.Services["msgraph-arcana"]
	svc.OAuth2.AuthURL = "https://login.microsoftonline.com/arcana.ventures/oauth2/v2.0/authorize"
	svc.OAuth2.AuthParams = map[string]string{"prompt": "select_account"}
	access.Services["msgraph-arcana"] = svc
	cfg, err := policy.SaveAccess(e.proxy.Config().Rules, access)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(cfg, mustKeys(t, e))

	// Dashboard must not offer New link, and must still offer Sign in with a code.
	listW := e.request("GET", "/microsoft", nil)
	if listW.Code != http.StatusOK {
		t.Fatalf("GET /microsoft: %d %s", listW.Code, listW.Body.String())
	}
	body := listW.Body.String()
	if strings.Contains(body, "New link") {
		t.Fatalf("GET /microsoft offered New link for secretless service with auth_url:\n%s", body)
	}
	if !strings.Contains(body, "Sign in with a code") {
		t.Fatalf("GET /microsoft missing Sign in with a code:\n%s", body)
	}

	// Direct POST /microsoft/link must be refused.
	linkW := e.request("POST", "/microsoft/link", url.Values{
		"service":  {"msgraph-arcana"},
		"label":    {"Jerry"},
		"password": {password},
	})
	if linkW.Code != http.StatusBadRequest {
		t.Fatalf("POST /microsoft/link for secretless service = %d, want 400:\n%s", linkW.Code, linkW.Body.String())
	}

	// Consent server must refuse to make a link for it.
	if _, _, err := c.NewLink("msgraph-arcana", "Jerry", time.Hour); err != consent.ErrNotLinkable {
		t.Fatalf("consent.NewLink for secretless service err = %v, want %v", err, consent.ErrNotLinkable)
	}
}

func TestMicrosoftDeviceFlowSuccessWithPendingAndSlowDown(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 14, 12, 19, 0, 0, time.UTC)
	e.backend.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	var sleepsMu sync.Mutex
	var sleeps []time.Duration
	firstSleepReached := make(chan struct{})
	releaseFirstSleep := make(chan struct{})
	var sleepCalls atomic.Int32
	e.backend.deviceSleep = func(ctx context.Context, d time.Duration) error {
		sleepsMu.Lock()
		sleeps = append(sleeps, d)
		sleepsMu.Unlock()
		if sleepCalls.Add(1) == 1 {
			close(firstSleepReached)
			select {
			case <-releaseFirstSleep:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
		return nil
	}

	const (
		fakeDeviceCode   = "fake-device-code-secret-123"
		fakeUserCode     = "ABCD-EFGH"
		fakeRefreshToken = "ms-device-refresh-token-secret-xyz"
	)
	var tokenCalls atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/arcana.ventures/oauth2/v2.0/devicecode":
			if r.PostForm.Get("client_id") != microsoftPublicClientID {
				t.Errorf("devicecode client_id = %q", r.PostForm.Get("client_id"))
			}
			if !strings.Contains(r.PostForm.Get("scope"), "https://graph.microsoft.com/Files.ReadWrite.All") {
				t.Errorf("devicecode scope = %q", r.PostForm.Get("scope"))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      fakeDeviceCode,
				"user_code":        fakeUserCode,
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in":       900,
				"interval":         5,
			})
		case "/arcana.ventures/oauth2/v2.0/token":
			if r.PostForm.Get("grant_type") != deviceGrantType {
				t.Errorf("grant_type = %q", r.PostForm.Get("grant_type"))
			}
			if r.PostForm.Get("client_id") != microsoftPublicClientID {
				t.Errorf("token client_id = %q", r.PostForm.Get("client_id"))
			}
			if r.PostForm.Get("device_code") != fakeDeviceCode {
				t.Errorf("token device_code = %q", r.PostForm.Get("device_code"))
			}
			if r.PostForm.Get("client_secret") != "" {
				t.Errorf("public client sent client_secret")
			}
			w.Header().Set("Content-Type", "application/json")
			switch tokenCalls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "slow_down"})
			default:
				// Entra omits offline_access even when granted; resource scopes are all present.
				_ = json.NewEncoder(w).Encode(map[string]string{
					"refresh_token": fakeRefreshToken,
					"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read",
				})
			}
		default:
			http.NotFound(w, r)
		}
	}))

	startW := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	})
	if startW.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/device: %d %s", startW.Code, startW.Body.String())
	}
	if got := startW.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	startBody := startW.Body.String()
	for _, want := range []string{
		fakeUserCode,
		"https://microsoft.com/devicelogin",
		"Open the link on any device, enter the code, sign in, accept",
	} {
		if !strings.Contains(startBody, want) {
			t.Fatalf("device page missing %q:\n%s", want, startBody)
		}
	}

	// While pending, GET /microsoft shows the pending code and expiry time.
	<-firstSleepReached
	pendingW := e.request("GET", "/microsoft", nil)
	if !strings.Contains(pendingW.Body.String(), "Waiting for sign-in (code ABCD-EFGH, until 12:34 UTC)") {
		t.Fatalf("GET /microsoft while pending missing expected status:\n%s", pendingW.Body.String())
	}
	close(releaseFirstSleep)

	waitDeviceFlowDone(t, e.backend, "msgraph-arcana")

	// Verify slow_down increased the poll interval by 5 seconds (5s, 5s, 10s).
	sleepsMu.Lock()
	gotSleeps := slices.Clone(sleeps)
	sleepsMu.Unlock()
	wantSleeps := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second}
	if !slices.Equal(gotSleeps, wantSleeps) {
		t.Fatalf("poll sleeps = %v, want %v", gotSleeps, wantSleeps)
	}

	// Refresh token is stored under the service key.
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys["MSGRAPH_ARCANA_REFRESH_TOKEN"] != fakeRefreshToken {
		t.Fatalf("stored refresh token = %q, want %q", keys["MSGRAPH_ARCANA_REFRESH_TOKEN"], fakeRefreshToken)
	}

	// GET /microsoft now shows Connected.
	doneW := e.request("GET", "/microsoft", nil)
	if !strings.Contains(doneW.Body.String(), "<td>Connected</td>") {
		t.Fatalf("GET /microsoft after connect missing Connected:\n%s", doneW.Body.String())
	}

	// Audit records device_sign_in_started and device_connected without leaking codes or tokens.
	auditText := e.audit.String()
	if !strings.Contains(auditText, `"admin":"device_sign_in_started"`) || !strings.Contains(auditText, `"admin":"device_connected"`) {
		t.Fatalf("audit missing device events:\n%s", auditText)
	}
	for _, secret := range []string{fakeRefreshToken, fakeDeviceCode, fakeUserCode} {
		if strings.Contains(auditText, secret) {
			t.Fatalf("audit leaked %q:\n%s", secret, auditText)
		}
	}
}

func TestMicrosoftDeviceFlowAccessDenied(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)
	e.backend.deviceSleep = func(context.Context, time.Duration) error { return nil }

	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/arcana.ventures/oauth2/v2.0/devicecode":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-denied",
				"user_code":        "DENY-1234",
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in":       900,
				"interval":         5,
			})
		case "/arcana.ventures/oauth2/v2.0/token":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "access_denied"})
		}
	}))

	if w := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/device: %d %s", w.Code, w.Body.String())
	}
	waitDeviceFlowDone(t, e.backend, "msgraph-arcana")

	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("refresh token stored despite access_denied")
	}
	listW := e.request("GET", "/microsoft", nil)
	if !strings.Contains(listW.Body.String(), "Sign-in failed: access_denied") {
		t.Fatalf("GET /microsoft missing failed status:\n%s", listW.Body.String())
	}
	if !strings.Contains(e.audit.String(), `"admin":"device_failed"`) || !strings.Contains(e.audit.String(), `"reason":"access_denied"`) {
		t.Fatalf("audit missing device_failed access_denied:\n%s", e.audit.String())
	}
}

func TestMicrosoftDeviceFlowMissingResourceScope(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)
	e.backend.deviceSleep = func(context.Context, time.Duration) error { return nil }

	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/arcana.ventures/oauth2/v2.0/devicecode":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-scope",
				"user_code":        "SCOP-1234",
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in":       900,
				"interval":         5,
			})
		case "/arcana.ventures/oauth2/v2.0/token":
			// Missing https://graph.microsoft.com/Sites.ReadWrite.All.
			_ = json.NewEncoder(w).Encode(map[string]string{
				"refresh_token": "should-not-be-stored-refresh",
				"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/User.Read",
			})
		}
	}))

	if w := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/device: %d %s", w.Code, w.Body.String())
	}
	waitDeviceFlowDone(t, e.backend, "msgraph-arcana")

	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("refresh token stored despite missing resource scope")
	}
	listW := e.request("GET", "/microsoft", nil)
	if !strings.Contains(listW.Body.String(), "Sign-in failed: scope_missing") {
		t.Fatalf("GET /microsoft missing scope_missing status:\n%s", listW.Body.String())
	}
}

func TestMicrosoftDeviceFlowServiceChangedDuringPolling(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	var mutated atomic.Bool
	e.backend.deviceSleep = func(context.Context, time.Duration) error {
		if mutated.CompareAndSwap(false, true) {
			e.backend.Mu.Lock()
			access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
			if err != nil {
				e.backend.Mu.Unlock()
				return err
			}
			svc := access.Services["msgraph-arcana"]
			svc.OAuth2.Scopes = []string{"https://graph.microsoft.com/User.Read", "offline_access"}
			access.Services["msgraph-arcana"] = svc
			if err := e.backend.saveAndApply(access); err != nil {
				e.backend.Mu.Unlock()
				return err
			}
			e.backend.Mu.Unlock()
		}
		return nil
	}

	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/arcana.ventures/oauth2/v2.0/devicecode":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-changed",
				"user_code":        "CHNG-1234",
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in":       900,
				"interval":         5,
			})
		case "/arcana.ventures/oauth2/v2.0/token":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"refresh_token": "should-not-be-stored-changed",
				"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read",
			})
		}
	}))

	if w := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/device: %d %s", w.Code, w.Body.String())
	}
	waitDeviceFlowDone(t, e.backend, "msgraph-arcana")

	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("refresh token stored despite service oauth2 changing during polling")
	}
	listW := e.request("GET", "/microsoft", nil)
	if strings.Contains(listW.Body.String(), "Sign-in failed: service_changed") || !strings.Contains(listW.Body.String(), "Waiting for sign-in") {
		t.Fatalf("GET /microsoft should drop stale service_changed entry and show Waiting for sign-in:\n%s", listW.Body.String())
	}
	if !strings.Contains(e.audit.String(), `"reason":"service_changed"`) {
		t.Fatalf("audit missing service_changed reason: %s", e.audit.String())
	}
}

func TestMicrosoftDeviceFlowEvilVerificationURI(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":      "dev-code-evil",
			"user_code":        "EVIL-1234",
			"verification_uri": "https://evil.example/devicelogin",
			"expires_in":       900,
			"interval":         5,
		})
	}))

	w := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	})
	if w.Code != http.StatusBadGateway {
		t.Fatalf("POST /microsoft/device evil host: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, "evil.example") || strings.Contains(body, "EVIL-1234") {
		t.Fatalf("evil verification_uri or user_code shown in response:\n%s", body)
	}
	if _, ok := e.backend.deviceFlowSnapshot("msgraph-arcana", e.proxy.Config().Services["msgraph-arcana"], false); ok {
		t.Fatalf("device flow registered despite evil verification_uri")
	}
}

func TestMicrosoftDeviceFlowWrongPassword(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	var hits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))

	w := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {"wrong-password"},
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("POST /microsoft/device wrong password: %d %s", w.Code, w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("outbound devicecode request made despite wrong password (%d hits)", hits.Load())
	}
	if _, ok := e.backend.deviceFlowSnapshot("msgraph-arcana", e.proxy.Config().Services["msgraph-arcana"], false); ok {
		t.Fatalf("device flow registered despite wrong password")
	}
}

func TestMicrosoftStatusClearsConnectedAfterKeyDeleted(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)
	e.backend.deviceSleep = func(context.Context, time.Duration) error { return nil }

	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/arcana.ventures/oauth2/v2.0/devicecode":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-clear",
				"user_code":        "CLR-1234",
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in":       900,
				"interval":         5,
			})
		case "/arcana.ventures/oauth2/v2.0/token":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"refresh_token": "ms-refresh-clear-1",
				"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read",
			})
		}
	}))

	if w := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/device: %d %s", w.Code, w.Body.String())
	}
	waitDeviceFlowDone(t, e.backend, "msgraph-arcana")

	if body := e.request("GET", "/microsoft", nil).Body.String(); !strings.Contains(body, "Connected") {
		t.Fatalf("GET /microsoft before delete should show Connected:\n%s", body)
	}

	// Delete the stored refresh token key.
	if err := store.Delete(e.backend.StorePath, "MSGRAPH_ARCANA_REFRESH_TOKEN"); err != nil {
		t.Fatal(err)
	}

	body := e.request("GET", "/microsoft", nil).Body.String()
	if strings.Contains(body, "<td>Connected</td>") {
		t.Fatalf("GET /microsoft still shows Connected after key was deleted:\n%s", body)
	}
	if !strings.Contains(body, "Waiting for sign-in") {
		t.Fatalf("GET /microsoft missing Waiting for sign-in after key delete:\n%s", body)
	}
}

func TestMicrosoftConsentOffPublicOnlyAndRefusesOwnSecret(t *testing.T) {
	e := newEnv(t)
	// Consent is off by default in newEnv.
	getW := e.request("GET", "/microsoft", nil)
	if getW.Code != http.StatusOK {
		t.Fatalf("GET /microsoft with consent off: %d %s", getW.Code, getW.Body.String())
	}
	body := getW.Body.String()
	if !strings.Contains(body, "Use Microsoft's public client") {
		t.Fatalf("GET /microsoft with consent off missing public client button:\n%s", body)
	}
	if strings.Contains(body, `name="client_secret"`) {
		t.Fatalf("GET /microsoft with consent off still shows own-app client_secret form:\n%s", body)
	}

	// Attempting to save an own Entra app with consent off is refused with a clear 400 (not blank 503).
	postW := e.request("POST", "/microsoft/client", url.Values{
		"client_id":     {testMicrosoftClientID},
		"client_secret": {testMicrosoftClientSecret},
		"password":      {password},
	})
	if postW.Code != http.StatusBadRequest {
		t.Fatalf("POST /microsoft/client own secret with consent off = %d, want 400", postW.Code)
	}
	if !strings.Contains(postW.Body.String(), "Sign-in links are off") {
		t.Fatalf("POST /microsoft/client missing clear refusal message:\n%s", postW.Body.String())
	}
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if access.MicrosoftClient != nil {
		t.Fatalf("microsoft_client saved despite consent off: %+v", access.MicrosoftClient)
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys[microsoftConnectSecretKey] != "" {
		t.Fatalf("secret stored despite consent off")
	}

	// Public client still works with consent off, and change-client card also omits own-app form.
	pubW := e.request("POST", "/microsoft/client", url.Values{
		"public":   {"1"},
		"password": {password},
	})
	if pubW.Code != http.StatusSeeOther {
		t.Fatalf("POST /microsoft/client public with consent off = %d %s", pubW.Code, pubW.Body.String())
	}
	afterBody := e.request("GET", "/microsoft", nil).Body.String()
	if strings.Contains(afterBody, `name="client_secret"`) {
		t.Fatalf("change-client card still shows client_secret form with consent off:\n%s", afterBody)
	}
}

func extractAuthURLFromInput(t *testing.T, body string) string {
	t.Helper()
	const prefix = `value="https://login.microsoftonline.com/`
	i := strings.Index(body, prefix)
	if i < 0 {
		t.Fatalf("authorize URL not found in response:\n%s", body)
	}
	rest := body[i+len(`value="`):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatalf("unterminated authorize URL attribute:\n%s", body)
	}
	return html.UnescapeString(rest[:j])
}

func TestMicrosoftLinkStartBuildsAuthorizeURL(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	// /microsoft offers "Sign in with a link" before "Sign in with a code" and mentions security defaults.
	listW := e.request("GET", "/microsoft", nil)
	if listW.Code != http.StatusOK {
		t.Fatalf("GET /microsoft: %d %s", listW.Code, listW.Body.String())
	}
	listBody := listW.Body.String()
	idxLink := strings.Index(listBody, "Sign in with a link")
	idxCode := strings.Index(listBody, "Sign in with a code")
	if idxLink < 0 || idxCode < 0 || idxLink > idxCode {
		t.Fatalf("expected Sign in with a link before Sign in with a code:\n%s", listBody)
	}
	if !strings.Contains(listBody, "If your organisation uses security defaults, use Sign in with a link.") {
		t.Fatalf("GET /microsoft missing security defaults guidance:\n%s", listBody)
	}

	w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/link-start: %d %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	body := w.Body.String()
	for _, want := range []string{
		`action="/microsoft/link-finish"`,
		"Paste the address from the page that would not load",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("link-start page missing %q:\n%s", want, body)
		}
	}

	rawAuth := extractAuthURLFromInput(t, body)
	u, err := url.Parse(rawAuth)
	if err != nil {
		t.Fatalf("parse authorize URL %q: %v", rawAuth, err)
	}
	if u.Scheme != "https" || u.Host != "login.microsoftonline.com" || u.Path != "/arcana.ventures/oauth2/v2.0/authorize" {
		t.Fatalf("authorize URL base = %s://%s%s", u.Scheme, u.Host, u.Path)
	}

	e.backend.deviceMu.Lock()
	flow := e.backend.linkFlows["msgraph-arcana"]
	e.backend.deviceMu.Unlock()
	if flow == nil {
		t.Fatalf("no pending link flow stored")
	}
	sum := sha256.Sum256([]byte(flow.verifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := u.Query()
	wantScopes := "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read offline_access"
	if q.Get("client_id") != microsoftPublicClientID ||
		q.Get("response_type") != "code" ||
		q.Get("redirect_uri") != "http://localhost" ||
		q.Get("response_mode") != "query" ||
		q.Get("scope") != wantScopes ||
		q.Get("state") != flow.state ||
		q.Get("code_challenge") != wantChallenge ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("prompt") != "select_account" {
		t.Fatalf("unexpected authorize query: %v", q)
	}
	if len(flow.state) < 22 {
		t.Fatalf("state too short: %d chars", len(flow.state))
	}
}

func TestMicrosoftLinkSignInHappyPath(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	now := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
	e.backend.Now = func() time.Time { return now }

	startW := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	})
	if startW.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/link-start: %d %s", startW.Code, startW.Body.String())
	}
	e.backend.deviceMu.Lock()
	flow := e.backend.linkFlows["msgraph-arcana"]
	e.backend.deviceMu.Unlock()
	if flow == nil {
		t.Fatal("missing pending link flow")
	}
	savedState := flow.state
	savedVerifier := flow.verifier

	// While pending, /microsoft shows pending status with expiry time.
	if pendingBody := e.request("GET", "/microsoft", nil).Body.String(); !strings.Contains(pendingBody, "Waiting for sign-in (link, until 14:10 UTC)") {
		t.Fatalf("GET /microsoft while pending missing link status:\n%s", pendingBody)
	}

	const (
		fakeAuthCode     = "ms-auth-code-secret-999"
		fakeRefreshToken = "ms-pkce-refresh-token-secret-xyz"
	)
	var tokenHits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		if r.URL.Path != "/arcana.ventures/oauth2/v2.0/token" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("grant_type") != "authorization_code" ||
			r.PostForm.Get("client_id") != microsoftPublicClientID ||
			r.PostForm.Get("code") != fakeAuthCode ||
			r.PostForm.Get("redirect_uri") != "http://localhost" ||
			r.PostForm.Get("code_verifier") != savedVerifier ||
			r.PostForm.Get("client_secret") != "" ||
			!strings.Contains(r.PostForm.Get("scope"), "https://graph.microsoft.com/Files.ReadWrite.All") {
			t.Errorf("unexpected token POST form: %v", r.PostForm)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"refresh_token": fakeRefreshToken,
			"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read",
		})
	}))

	pasted := "http://localhost:53682/?code=" + fakeAuthCode + "&state=" + savedState + "#ignored"
	finishW := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {pasted},
		"password":     {password},
	})
	if finishW.Code != http.StatusOK {
		t.Fatalf("POST /microsoft/link-finish: %d %s", finishW.Code, finishW.Body.String())
	}
	if got := finishW.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if !strings.Contains(finishW.Body.String(), "Connected") {
		t.Fatalf("finish page missing Connected:\n%s", finishW.Body.String())
	}
	if tokenHits.Load() != 1 {
		t.Fatalf("token endpoint hits = %d, want 1", tokenHits.Load())
	}

	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys["MSGRAPH_ARCANA_REFRESH_TOKEN"] != fakeRefreshToken {
		t.Fatalf("stored refresh token = %q, want %q", keys["MSGRAPH_ARCANA_REFRESH_TOKEN"], fakeRefreshToken)
	}

	listBody := e.request("GET", "/microsoft", nil).Body.String()
	if !strings.Contains(listBody, "<td>Connected</td>") {
		t.Fatalf("GET /microsoft after link connect missing Connected:\n%s", listBody)
	}

	auditText := e.audit.String()
	if !strings.Contains(auditText, `"admin":"link_sign_in_started"`) || !strings.Contains(auditText, `"admin":"link_connected"`) {
		t.Fatalf("audit missing link events: %s", auditText)
	}
	for _, secret := range []string{fakeAuthCode, savedState, savedVerifier, fakeRefreshToken, pasted} {
		if strings.Contains(auditText, secret) {
			t.Fatalf("audit leaked secret %q: %s", secret, auditText)
		}
	}
}

func TestMicrosoftLinkSignInWrongState(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}

	var hits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))

	w := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {"http://localhost/?code=some-code&state=wrong-state-value"},
		"password":     {password},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("wrong state status = %d, want 400: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Sign-in failed: state_mismatch") {
		t.Fatalf("wrong state body:\n%s", w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("token endpoint called despite wrong state (%d hits)", hits.Load())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("key stored despite wrong state")
	}
}

func TestMicrosoftLinkSignInExpired(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	now := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
	e.backend.Now = func() time.Time { return now }

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	// Advance past the 10-minute window.
	now = now.Add(10*time.Minute + time.Second)

	var hits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))

	w := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {"http://localhost/?code=late-code&state=" + savedState},
		"password":     {password},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expired status = %d, want 400: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Sign-in failed: expired") {
		t.Fatalf("expired body:\n%s", w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("token endpoint called despite expired attempt (%d hits)", hits.Load())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("key stored despite expired attempt")
	}
}

func TestMicrosoftLinkSignInReuse(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	var hits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"refresh_token": "ms-refresh-once",
			"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read",
		})
	}))

	pasted := "http://localhost/?code=one-time-code&state=" + savedState
	first := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {pasted},
		"password":     {password},
	})
	if first.Code != http.StatusOK {
		t.Fatalf("first finish: %d %s", first.Code, first.Body.String())
	}

	second := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {pasted},
		"password":     {password},
	})
	if second.Code != http.StatusBadRequest {
		t.Fatalf("second finish status = %d, want 400: %s", second.Code, second.Body.String())
	}
	if !strings.Contains(second.Body.String(), "Sign-in failed:") {
		t.Fatalf("second finish missing failure message:\n%s", second.Body.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("token endpoint hits = %d, want 1", hits.Load())
	}
}

func TestMicrosoftLinkSignInNonLocalhostPaste(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	var hits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))

	for _, bad := range []string{
		"http://evil.example/?code=abc&state=" + savedState,
		"https://localhost/?code=abc&state=" + savedState,
		"http://localhost/other?code=abc&state=" + savedState,
	} {
		w := e.request("POST", "/microsoft/link-finish", url.Values{
			"service":      {"msgraph-arcana"},
			"redirect_url": {bad},
			"password":     {password},
		})
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad paste %q status = %d, want 400", bad, w.Code)
		}
		if !strings.Contains(w.Body.String(), "Sign-in failed: invalid_redirect_url") {
			t.Fatalf("bad paste %q body:\n%s", bad, w.Body.String())
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("token endpoint called despite non-localhost paste (%d hits)", hits.Load())
	}
	if strings.Contains(e.audit.String(), "evil.example") {
		t.Fatalf("audit leaked pasted URL: %s", e.audit.String())
	}
}

func TestMicrosoftLinkSignInErrorPasteWithAADSTS(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	var hits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))

	pasted := "http://localhost/?error=access_denied&error_description=" +
		url.QueryEscape("AADSTS530035: private tenant detail do-not-show") +
		"&state=" + savedState
	w := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {pasted},
		"password":     {password},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("error paste status = %d, want 400: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "Sign-in failed: access_denied (AADSTS530035)") {
		t.Fatalf("error paste body missing sanitized error + AADSTS:\n%s", body)
	}
	if strings.Contains(body, "private tenant detail") || strings.Contains(e.audit.String(), "private tenant detail") {
		t.Fatalf("error_description free text leaked")
	}
	if hits.Load() != 0 {
		t.Fatalf("token endpoint called despite error paste (%d hits)", hits.Load())
	}
}

func TestMicrosoftLinkSignInMissingScope(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"refresh_token": "should-not-store-missing-scope",
			"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/User.Read",
		})
	}))

	w := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {"http://localhost/?code=scope-code&state=" + savedState},
		"password":     {password},
	})
	if w.Code != http.StatusBadGateway {
		t.Fatalf("missing scope status = %d, want 502: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Sign-in failed: scope_missing") {
		t.Fatalf("missing scope body:\n%s", w.Body.String())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("refresh token stored despite missing resource scope")
	}
}

func TestMicrosoftLinkSignInServiceChanged(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	// Change the service's scopes between start and finish.
	e.backend.Mu.Lock()
	access, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		e.backend.Mu.Unlock()
		t.Fatal(err)
	}
	svc := access.Services["msgraph-arcana"]
	svc.OAuth2.Scopes = []string{"https://graph.microsoft.com/User.Read", "offline_access"}
	access.Services["msgraph-arcana"] = svc
	if err := e.backend.saveAndApply(access); err != nil {
		e.backend.Mu.Unlock()
		t.Fatal(err)
	}
	e.backend.Mu.Unlock()

	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"refresh_token": "should-not-store-changed",
			"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read",
		})
	}))

	w := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {"http://localhost/?code=changed-code&state=" + savedState},
		"password":     {password},
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("service changed status = %d, want 409: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Sign-in failed: service_changed") {
		t.Fatalf("service changed body:\n%s", w.Body.String())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("refresh token stored despite service changing between start and finish")
	}
}

func TestMicrosoftLinkSignInWrongPassword(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	var hits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))

	w := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {"http://localhost/?code=pw-code&state=" + savedState},
		"password":     {"wrong-password"},
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("wrong password status = %d, want 403: %s", w.Code, w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("token endpoint called despite wrong password (%d hits)", hits.Load())
	}
	// Pending attempt must remain intact after wrong password.
	e.backend.deviceMu.Lock()
	stillPending := e.backend.linkFlows["msgraph-arcana"] != nil
	e.backend.deviceMu.Unlock()
	if !stillPending {
		t.Fatalf("pending link flow consumed despite wrong password")
	}
}

func TestOAuthChangeScopesKeepsKeyTokenAndGrants(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	setupPublicMicrosoftService(t, e)

	// Store a refresh token and add an agent grant for msgraph-arcana.
	if _, err := store.Update(e.backend.StorePath, func(keys map[string]string) error {
		keys["MSGRAPH_ARCANA_REFRESH_TOKEN"] = "existing-refresh-token"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.backend.Mu.Lock()
	accessBefore, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		e.backend.Mu.Unlock()
		t.Fatal(err)
	}
	if accessBefore.Roles == nil {
		accessBefore.Roles = map[string]policy.Role{}
	}
	wantGrant := policy.Access{
		Methods: []string{"GET"},
		Paths:   []string{"/v1.0/me/messages"},
	}
	accessBefore.Roles["alice"] = policy.Role{
		TokenSHA256: strings.Repeat("a", 64),
		Access: map[string]policy.Access{
			"msgraph-arcana": wantGrant,
		},
	}
	if err := e.backend.saveAndApply(accessBefore); err != nil {
		e.backend.Mu.Unlock()
		t.Fatal(err)
	}
	e.backend.Mu.Unlock()

	origSvc := accessBefore.Services["msgraph-arcana"]

	// Change permissions to graph-files-mail.
	w := e.request("POST", "/microsoft/scopes", url.Values{
		"service":  {"msgraph-arcana"},
		"template": {"graph-files-mail"},
		"password": {password},
	})
	wantLoc := "/microsoft?done=scopes&service=msgraph-arcana"
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != wantLoc {
		t.Fatalf("POST /microsoft/scopes: %d loc=%q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}

	// Follow redirect and verify re-sign-in prompt, admin consent hint, and new templates.
	pageW := e.request("GET", wantLoc, nil)
	if pageW.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", wantLoc, pageW.Code, pageW.Body.String())
	}
	body := pageW.Body.String()
	wantAdminConsent := "https://login.microsoftonline.com/arcana.ventures/adminconsent?client_id=" + microsoftPublicClientID
	for _, want := range []string{
		"Sign in again to use the new permissions",
		wantAdminConsent,
		"admin must approve again",
		"Files, sites and mail (read and send)",
		"Mail, read and send",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET %s missing %q:\n%s", wantLoc, want, body)
		}
	}

	// Verify scopes updated and all other service fields, stored token, and grants kept.
	accessAfter, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	svc := accessAfter.Services["msgraph-arcana"]
	wantScopes := []string{
		"https://graph.microsoft.com/Files.ReadWrite.All",
		"https://graph.microsoft.com/Sites.ReadWrite.All",
		"https://graph.microsoft.com/Mail.Read",
		"https://graph.microsoft.com/Mail.Send",
		"https://graph.microsoft.com/User.Read",
		"offline_access",
	}
	if !slices.Equal(svc.OAuth2.Scopes, wantScopes) {
		t.Fatalf("scopes = %v, want %v", svc.OAuth2.Scopes, wantScopes)
	}
	if svc.Base != origSvc.Base ||
		svc.Key != origSvc.Key ||
		svc.TestPath != "/v1.0/me" ||
		svc.OAuth2.TokenURL != origSvc.OAuth2.TokenURL ||
		svc.OAuth2.DeviceAuthURL != origSvc.OAuth2.DeviceAuthURL ||
		svc.OAuth2.AuthURL != origSvc.OAuth2.AuthURL ||
		svc.OAuth2.ClientID != origSvc.OAuth2.ClientID ||
		svc.OAuth2.ClientSecretKey != origSvc.OAuth2.ClientSecretKey {
		t.Fatalf("service fields changed unexpectedly: got %+v (oauth %+v), orig %+v (oauth %+v)", svc, svc.OAuth2, origSvc, origSvc.OAuth2)
	}
	gotGrant, ok := accessAfter.Roles["alice"].Access["msgraph-arcana"]
	if !ok || !slices.Equal(gotGrant.Methods, wantGrant.Methods) || !slices.Equal(gotGrant.Paths, wantGrant.Paths) {
		t.Fatalf("agent grant modified: got %+v, want %+v", gotGrant, wantGrant)
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if keys["MSGRAPH_ARCANA_REFRESH_TOKEN"] != "existing-refresh-token" {
		t.Fatalf("stored refresh token = %q, want existing-refresh-token", keys["MSGRAPH_ARCANA_REFRESH_TOKEN"])
	}
	auditText := e.audit.String()
	if !strings.Contains(auditText, `"admin":"oauth_scopes_changed"`) ||
		!strings.Contains(auditText, `"service":"msgraph-arcana"`) ||
		!strings.Contains(auditText, `"template":"graph-files-mail"`) {
		t.Fatalf("audit missing oauth_scopes_changed: %s", auditText)
	}

	// Also verify graph-mail-send template works.
	w2 := e.request("POST", "/microsoft/scopes", url.Values{
		"service":  {"msgraph-arcana"},
		"template": {"graph-mail-send"},
		"password": {password},
	})
	if w2.Code != http.StatusSeeOther {
		t.Fatalf("POST /microsoft/scopes (graph-mail-send): %d %s", w2.Code, w2.Body.String())
	}
	accessMail, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	wantMailScopes := []string{
		"https://graph.microsoft.com/Mail.Read",
		"https://graph.microsoft.com/Mail.Send",
		"https://graph.microsoft.com/User.Read",
		"offline_access",
	}
	if !slices.Equal(accessMail.Services["msgraph-arcana"].OAuth2.Scopes, wantMailScopes) {
		t.Fatalf("graph-mail-send scopes = %v, want %v", accessMail.Services["msgraph-arcana"].OAuth2.Scopes, wantMailScopes)
	}

	// Also verify Google provider supports /google/scopes and sets test_path when template has one.
	if gw := e.request("POST", "/google/client", url.Values{
		"client_id":     {"1234567890-abc.apps.googleusercontent.com"},
		"client_secret": {"GOCSPX-test-secret"},
		"password":      {password},
	}); gw.Code != http.StatusSeeOther {
		t.Fatalf("google setup: %d %s", gw.Code, gw.Body.String())
	}
	if gw := e.request("POST", "/google/create", url.Values{
		"label":    {"Alex"},
		"service":  {"gmail-alex"},
		"template": {"gmail-send"},
		"password": {password},
	}); gw.Code != http.StatusOK {
		t.Fatalf("google create: %d %s", gw.Code, gw.Body.String())
	}
	gw := e.request("POST", "/google/scopes", url.Values{
		"service":  {"gmail-alex"},
		"template": {"gmail-read-send"},
		"password": {password},
	})
	if gw.Code != http.StatusSeeOther || gw.Header().Get("Location") != "/google?done=scopes&service=gmail-alex" {
		t.Fatalf("POST /google/scopes: %d loc=%q %s", gw.Code, gw.Header().Get("Location"), gw.Body.String())
	}
	accessGoogle, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	gsvc := accessGoogle.Services["gmail-alex"]
	wantGoogleScopes := []string{"https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/gmail.send"}
	if !slices.Equal(gsvc.OAuth2.Scopes, wantGoogleScopes) || gsvc.TestPath != "/gmail/v1/users/me/profile" {
		t.Fatalf("google service after scopes change: scopes=%v test_path=%q", gsvc.OAuth2.Scopes, gsvc.TestPath)
	}

	// Narrowing back to send-only drops the test path send-only scopes cannot call.
	if gw := e.request("POST", "/google/scopes", url.Values{
		"service":  {"gmail-alex"},
		"template": {"gmail-send"},
		"password": {password},
	}); gw.Code != http.StatusSeeOther {
		t.Fatalf("POST /google/scopes (gmail-send): %d %s", gw.Code, gw.Body.String())
	}
	accessNarrow, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := accessNarrow.Services["gmail-alex"].TestPath; got != "" {
		t.Fatalf("test_path after narrowing to gmail-send = %q, want none", got)
	}

	// A template for another API host (Calendar is on www.googleapis.com) is
	// refused: the service would keep calling gmail.googleapis.com.
	gw = e.request("POST", "/google/scopes", url.Values{
		"service":  {"gmail-alex"},
		"template": {"calendar"},
		"password": {password},
	})
	if gw.Code != http.StatusBadRequest {
		t.Fatalf("POST /google/scopes (calendar on a Gmail service) = %d, want 400: %s", gw.Code, gw.Body.String())
	}
	accessCal, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := accessCal.Services["gmail-alex"]; !slices.Equal(got.OAuth2.Scopes, []string{"https://www.googleapis.com/auth/gmail.send"}) || got.Base != "https://gmail.googleapis.com" {
		t.Fatalf("gmail-alex after refused calendar change: base=%q scopes=%v", got.Base, got.OAuth2.Scopes)
	}
}

func TestOAuthChangeScopesWrongPasswordRefused(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	accessBefore, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	origScopes := slices.Clone(accessBefore.Services["msgraph-arcana"].OAuth2.Scopes)

	w := e.request("POST", "/microsoft/scopes", url.Values{
		"service":  {"msgraph-arcana"},
		"template": {"graph-files-mail"},
		"password": {"wrong-password"},
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("wrong password status = %d, want 403: %s", w.Code, w.Body.String())
	}
	accessAfter, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(accessAfter.Services["msgraph-arcana"].OAuth2.Scopes, origScopes) {
		t.Fatalf("scopes changed despite wrong password: got %v, want %v", accessAfter.Services["msgraph-arcana"].OAuth2.Scopes, origScopes)
	}
	if strings.Contains(e.audit.String(), `"oauth_scopes_changed"`) {
		t.Fatalf("audit logged oauth_scopes_changed despite wrong password: %s", e.audit.String())
	}
}

func TestOAuthChangeScopesOtherProviderTemplateRefused(t *testing.T) {
	e := newEnv(t)
	enableConsent(t, e)
	setupPublicMicrosoftService(t, e)

	accessBefore, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	origScopes := slices.Clone(accessBefore.Services["msgraph-arcana"].OAuth2.Scopes)

	// Google template on Microsoft service is refused.
	w := e.request("POST", "/microsoft/scopes", url.Values{
		"service":  {"msgraph-arcana"},
		"template": {"gmail-readonly"},
		"password": {password},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("other provider template status = %d, want 400: %s", w.Code, w.Body.String())
	}
	accessAfter, err := policy.LoadAccess(e.proxy.Config().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(accessAfter.Services["msgraph-arcana"].OAuth2.Scopes, origScopes) {
		t.Fatalf("scopes changed despite other provider template: got %v, want %v", accessAfter.Services["msgraph-arcana"].OAuth2.Scopes, origScopes)
	}

	// Microsoft service on Google endpoint is refused.
	w2 := e.request("POST", "/google/scopes", url.Values{
		"service":  {"msgraph-arcana"},
		"template": {"gmail-readonly"},
		"password": {password},
	})
	if w2.Code != http.StatusNotFound {
		t.Fatalf("other provider service status = %d, want 404: %s", w2.Code, w2.Body.String())
	}
}

func TestOAuthChangeScopesInvalidatesInFlightSignIn(t *testing.T) {
	e := newEnv(t)
	setupPublicMicrosoftService(t, e)

	// 1. In-flight PKCE link flow started before /microsoft/scopes change.
	if w := e.request("POST", "/microsoft/link-start", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	}); w.Code != http.StatusOK {
		t.Fatalf("link-start: %d %s", w.Code, w.Body.String())
	}
	e.backend.deviceMu.Lock()
	savedState := e.backend.linkFlows["msgraph-arcana"].state
	e.backend.deviceMu.Unlock()

	if w := e.request("POST", "/microsoft/scopes", url.Values{
		"service":  {"msgraph-arcana"},
		"template": {"graph-files-mail"},
		"password": {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("scopes change: %d %s", w.Code, w.Body.String())
	}

	var linkTokenHits atomic.Int32
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		linkTokenHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"refresh_token": "stale-link-refresh-token",
			"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/User.Read",
		})
	}))

	finW := e.request("POST", "/microsoft/link-finish", url.Values{
		"service":      {"msgraph-arcana"},
		"redirect_url": {"http://localhost/?code=stale-code&state=" + savedState},
		"password":     {password},
	})
	if finW.Code != http.StatusConflict || !strings.Contains(finW.Body.String(), "Sign-in failed: service_changed") {
		t.Fatalf("link-finish after scopes change: %d %s", finW.Code, finW.Body.String())
	}
	if linkTokenHits.Load() != 0 {
		t.Fatalf("token endpoint called for stale link flow (%d hits)", linkTokenHits.Load())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("refresh token stored from stale link flow")
	}

	// 2. In-flight device flow started before /microsoft/scopes change.
	pollReady := make(chan struct{})
	e.backend.deviceSleep = func(ctx context.Context, _ time.Duration) error {
		select {
		case <-pollReady:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	attachFakeEntra(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/devicecode") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-stale",
				"user_code":        "STALE-123",
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in":       600,
				"interval":         5,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"refresh_token": "stale-device-refresh-token",
			"scope":         "https://graph.microsoft.com/Files.ReadWrite.All https://graph.microsoft.com/Sites.ReadWrite.All https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read",
		})
	}))

	devW := e.request("POST", "/microsoft/device", url.Values{
		"service":  {"msgraph-arcana"},
		"password": {password},
	})
	if devW.Code != http.StatusOK {
		t.Fatalf("device start: %d %s", devW.Code, devW.Body.String())
	}
	e.backend.deviceMu.Lock()
	devFlow := e.backend.deviceFlows["msgraph-arcana"]
	e.backend.deviceMu.Unlock()

	if w := e.request("POST", "/microsoft/scopes", url.Values{
		"service":  {"msgraph-arcana"},
		"template": {"graph-mail-send"},
		"password": {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("scopes change during device flow: %d %s", w.Code, w.Body.String())
	}
	close(pollReady)
	select {
	case <-devFlow.done:
	case <-time.After(5 * time.Second):
		t.Fatal("device poller did not finish")
	}
	e.backend.deviceMu.Lock()
	gotState, gotReason := devFlow.state, devFlow.reason
	e.backend.deviceMu.Unlock()
	if gotState != deviceFlowFailed || gotReason != "service_changed" {
		t.Fatalf("device flow after scopes change: state=%q reason=%q, want failed/service_changed", gotState, gotReason)
	}
	keys, err = store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["MSGRAPH_ARCANA_REFRESH_TOKEN"]; ok {
		t.Fatalf("refresh token stored from stale device flow")
	}
}
