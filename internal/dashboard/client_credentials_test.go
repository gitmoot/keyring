package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// TestClientCredentialsSecretReuseSaysWhy: the same value as another key or
// as the notice token is refused, with the right reason.
func TestClientCredentialsSecretReuseSaysWhy(t *testing.T) {
	e := newEnv(t)
	addMainnet(e)
	const value = "cc-dash-secret-0123456789"
	for name, v := range map[string]string{"CC_KEY": value, noticeTokenKey: "notice-token-0123456789abcdef"} {
		if err := store.Set(e.backend.StorePath, name, v); err != nil {
			t.Fatal(err)
		}
	}
	e.withService("cloud", policy.Service{Base: "https://api.example.com", Key: "CC_KEY", Auth: policy.AuthOAuth2ClientCredentials,
		ClientCredentials: &policy.ClientCredentials{TokenURL: "https://api.example.com/token", ClientID: "id"}})
	e.reload(t)
	for key, want := range map[string][2]string{
		"API_KEY":      {"client-credentials", "Service api would use API_KEY, which holds the client secret"},
		noticeTokenKey: {"client-credentials-notice", "The signature notice token " + noticeTokenKey + " would hold the client secret"},
	} {
		w := e.request("POST", "/keys/"+key+"/replace", url.Values{"value": {value}, "password": {password}})
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusSeeOther || loc.Query().Get("error") != want[0] {
			t.Fatalf("replace %s: %d %s", key, w.Code, w.Header().Get("Location"))
		}
		if page := e.request("GET", loc.String(), nil).Body.String(); !strings.Contains(page, want[1]) {
			t.Fatalf("the page does not say why:\n%s", page)
		}
		if now, _ := store.Load(e.backend.StorePath); now[key] == value {
			t.Fatalf("%s saved", key)
		}
	}
}

func TestClientCredentialsRequestApproveStoreKeyCallEditAndKindChange(t *testing.T) {
	// Fake token + API server on loopback.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/oauth2/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"dash-minted-tok","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer dash-minted-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"locations":["eu-1"]}`))
	}))
	defer api.Close()

	e := newEnv(t)
	reqStore := requests.Open(t.TempDir() + "/requests.json")
	e.backend.Requests = reqStore
	e.proxy.SetRequests(reqStore)
	// Wire agent key saver so store-key works end-to-end.
	e.proxy.SetAgentKeySaver(func(token, service, value string, now time.Time) (server.AgentKeyCheck, error) {
		var res server.AgentKeyCheck
		err := CommitStore(e.proxy, e.backend.StorePath, StoreChange{
			Edit: func(cfg *policy.Config, keys map[string]string) error {
				chk, norm, err := server.ValidateAgentKeyStore(cfg, keys, token, service, value, now)
				if err != nil {
					return err
				}
				keys[chk.Key] = norm
				res = chk
				return nil
			},
		})
		return res, err
	})

	// 1. File a proposal for an oauth2-client-credentials service (different token host to test warning).
	agentToken, agentSHA, err := policy.NewToken()
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	diffTokenURL := "https://auth.example.com/oauth2/token"
	reqPayload := map[string]any{
		"role":        "cloud-agent",
		"fingerprint": agentSHA,
		"services":    []string{},
		"new_service": map[string]any{
			"name": "cloud-api",
			"base": api.URL,
			"auth": policy.AuthOAuth2ClientCredentials,
			"client_credentials": map[string]any{
				"token_url": diffTokenURL,
				"client_id": "verda-client",
				"scope":     "compute:read",
				"body":      "json",
			},
		},
		"note": "read-only availability",
	}
	raw, _ := json.Marshal(reqPayload)
	fileReq := httptest.NewRequest(http.MethodPost, server.RequestsPath, strings.NewReader(string(raw)))
	fileReq.RemoteAddr = "127.0.0.1:4444"
	fw := httptest.NewRecorder()
	e.proxy.ServeHTTP(fw, fileReq)
	if fw.Code != http.StatusAccepted {
		t.Fatalf("file request: %d %s", fw.Code, fw.Body.String())
	}
	var filed struct{ ID string }
	_ = json.Unmarshal(fw.Body.Bytes(), &filed)

	// 2. Request card shows token URL, client ID, scope, different-host warning, and client secret prompt.
	accessPage := e.request("GET", "/access", nil)
	if accessPage.Code != http.StatusOK {
		t.Fatalf("GET /access: %d", accessPage.Code)
	}
	card := accessPage.Body.String()
	for _, want := range []string{
		"cloud-api", diffTokenURL, "verda-client", "compute:read", "JSON",
		"token URL is on another host than the base URL",
		"You enter the client secret",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("request card missing %q", want)
		}
	}

	// 3. Approve with empty new key so agent can store it via store-key.
	if w := e.request("POST", "/requests/"+filed.ID, url.Values{
		"answer":   {"approve"},
		"key":      {newKeyChoice},
		"new_key":  {"CLOUD_API_SECRET"},
		"password": {password},
	}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "done=approved") {
		t.Fatalf("approve request: %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}

	// 4. Service page shows token URL, client ID, scope, body, and different-host note.
	svcPage := e.request("GET", "/services/cloud-api", nil)
	if svcPage.Code != http.StatusOK {
		t.Fatalf("GET /services/cloud-api: %d", svcPage.Code)
	}
	svcBody := svcPage.Body.String()
	for _, want := range []string{diffTokenURL, "verda-client", "compute:read", "different host from base URL"} {
		if !strings.Contains(svcBody, want) {
			t.Errorf("service page missing %q", want)
		}
	}

	// 5. Edit via pasted JSON to point token_url at our httptest server and add test_path.
	editedPasted := `{"base":"` + api.URL + `","auth":"oauth2-client-credentials","client_credentials":{"token_url":"` + api.URL + `/v1/oauth2/token","client_id":"verda-client-2","scope":"locations:read","body":"form"},"test_path":"/v1/locations"}`
	if w := e.request("POST", "/services/cloud-api", url.Values{
		"key":      {"CLOUD_API_SECRET"},
		"auth":     {policy.AuthOAuth2ClientCredentials},
		"pasted":   {editedPasted},
		"password": {password},
	}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "done=saved") {
		t.Fatalf("pasted edit: %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	svc := e.proxy.Config().Services["cloud-api"]
	if svc.ClientCredentials == nil || svc.ClientCredentials.ClientID != "verda-client-2" || svc.ClientCredentials.TokenURL != api.URL+"/v1/oauth2/token" {
		t.Fatalf("unexpected edited service: %+v", svc.ClientCredentials)
	}

	// 6. Agent stores the client secret via store-key, then calls the API end-to-end.
	storeReq := httptest.NewRequest(http.MethodPost, server.KeysPrefix+"cloud-api", strings.NewReader(`{"value":"my-real-secret"}`))
	storeReq.RemoteAddr = "127.0.0.1:4444"
	storeReq.Header.Set(server.TokenHeader, agentToken)
	storeReq.Header.Set("Content-Type", "application/json")
	sw := httptest.NewRecorder()
	e.proxy.ServeHTTP(sw, storeReq)
	if sw.Code != http.StatusCreated {
		t.Fatalf("store-key: %d %s", sw.Code, sw.Body.String())
	}

	callReq := httptest.NewRequest(http.MethodGet, "/cloud-api/v1/locations", nil)
	callReq.RemoteAddr = "127.0.0.1:4444"
	callReq.Header.Set(server.TokenHeader, agentToken)
	cw := httptest.NewRecorder()
	e.proxy.ServeHTTP(cw, callReq)
	if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), "eu-1") {
		t.Fatalf("end-to-end API call: %d %s", cw.Code, cw.Body.String())
	}

	// 7. Kind change refused in both directions.
	wKind1 := e.request("POST", "/services/cloud-api", url.Values{
		"key":      {"CLOUD_API_SECRET"},
		"auth":     {policy.AuthBearer},
		"base":     {api.URL},
		"pasted":   {`{"base":"` + api.URL + `","auth":"bearer"}`},
		"password": {password},
	})
	if wKind1.Code != http.StatusBadRequest {
		t.Fatalf("kind change cc->bearer: status = %d, want 400", wKind1.Code)
	}
	wKind2 := e.request("POST", "/services/api", url.Values{
		"key":      {"API_KEY"},
		"auth":     {policy.AuthOAuth2ClientCredentials},
		"pasted":   {editedPasted},
		"password": {password},
	})
	if wKind2.Code != http.StatusBadRequest {
		t.Fatalf("kind change bearer->cc: status = %d, want 400", wKind2.Code)
	}
}

var _ = requests.NewService{}
