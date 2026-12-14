package dashboard

import (
	"context"
	"encoding/json"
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
