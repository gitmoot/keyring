package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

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
