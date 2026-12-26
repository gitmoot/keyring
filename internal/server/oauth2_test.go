package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/bitcoin/bitcointest"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/workspace"
)

const (
	testRefresh = "1//refresh-token-0123456789"
	testSecret  = "client-secret-abcdefghij"
)

// tokenEndpoint is a fake OAuth token endpoint. It hands out access-1,
// access-2, ... and records the forms it got. reply, when set, answers
// instead.
type tokenEndpoint struct {
	srv   *httptest.Server
	calls atomic.Int32
	mu    sync.Mutex
	forms []map[string]string
	// gate, when set, holds every refresh until it is closed.
	gate  chan struct{}
	reply func(w http.ResponseWriter)
}

func newTokenEndpoint(t *testing.T, expiresIn int) *tokenEndpoint {
	t.Helper()
	te := &tokenEndpoint{}
	te.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := te.calls.Add(1)
		if err := r.ParseForm(); err != nil || r.Method != http.MethodPost {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		form := map[string]string{}
		for k := range r.PostForm {
			form[k] = r.PostForm.Get(k)
		}
		te.mu.Lock()
		te.forms = append(te.forms, form)
		gate, reply := te.gate, te.reply
		te.mu.Unlock()
		if gate != nil {
			<-gate
		}
		if reply != nil {
			reply(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"ya29.access-%d","token_type":"Bearer","expires_in":%d}`, n, expiresIn)
	}))
	t.Cleanup(te.srv.Close)
	return te
}

// newOAuthHandler builds a handler with one oauth2 service "api" (refresh
// token API_KEY, client secret CLIENT_SECRET) and a clock the test moves.
func newOAuthHandler(t *testing.T, base, tokenURL string, access policy.Access) (*Handler, *bytes.Buffer, *time.Time) {
	t.Helper()
	svc := policy.Service{
		Auth:     policy.AuthOAuth2,
		TestPath: "/v1/test",
		OAuth2:   &policy.OAuth2{TokenURL: tokenURL, ClientID: "client-id.apps", ClientSecretKey: "CLIENT_SECRET"},
	}
	h, audit := newHandlerKey(t, base, svc, access, testRefresh)
	cfg := h.Config()
	h.Swap(cfg, map[string]string{"API_KEY": testRefresh, "CLIENT_SECRET": testSecret})
	clock := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return clock }
	return h, audit, &clock
}

func authOf(r *http.Request) string { return r.Header.Get("Authorization") }

func TestOAuthRefreshesBeforeExpiry(t *testing.T) {
	up, got := upstream(t)
	te := newTokenEndpoint(t, 3600)
	h, _, clock := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})

	if w := call(h, "GET", "/api/v1/x", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("first call: %d %s", w.Code, w.Body)
	}
	if a := authOf(got.last(t)); a != "Bearer ya29.access-1" {
		t.Fatalf("upstream Authorization = %q", a)
	}
	te.mu.Lock()
	form := te.forms[0]
	te.mu.Unlock()
	if form["grant_type"] != "refresh_token" || form["refresh_token"] != testRefresh || form["client_id"] != "client-id.apps" || form["client_secret"] != testSecret {
		t.Fatalf("token request form = %v", form)
	}

	// Still valid for more than a minute: reused.
	*clock = clock.Add(58 * time.Minute)
	call(h, "GET", "/api/v1/x", testToken, nil)
	if a := authOf(got.last(t)); a != "Bearer ya29.access-1" || te.calls.Load() != 1 {
		t.Fatalf("at 58m: Authorization %q after %d refreshes; want the cached token", a, te.calls.Load())
	}
	// Less than a minute left: replaced before it expires.
	*clock = clock.Add(90 * time.Second)
	call(h, "GET", "/api/v1/x", testToken, nil)
	if a := authOf(got.last(t)); a != "Bearer ya29.access-2" || te.calls.Load() != 2 {
		t.Fatalf("at 59m30s: Authorization %q after %d refreshes; want a new token", a, te.calls.Load())
	}

	// The refresh token and client secret never reach the API.
	got.mu.Lock()
	defer got.mu.Unlock()
	for i, r := range got.requests {
		blob := fmt.Sprint(r.URL, r.Header) + got.bodies[i]
		if strings.Contains(blob, testRefresh) || strings.Contains(blob, testSecret) {
			t.Fatalf("upstream request %d carried the refresh token or client secret: %s", i, blob)
		}
	}
}

func TestOAuthConcurrentCallsShareOneRefresh(t *testing.T) {
	up, got := upstream(t)
	te := newTokenEndpoint(t, 3600)
	te.gate = make(chan struct{})
	h, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})

	const n = 20
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- call(h, "GET", "/api/v1/x", testToken, nil).Code
		}()
	}
	// Let every caller reach the refresh before the endpoint answers.
	deadline := time.Now().Add(5 * time.Second)
	for te.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(te.gate)
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusOK {
			t.Fatalf("a concurrent call got %d", code)
		}
	}
	if c := te.calls.Load(); c != 1 {
		t.Fatalf("%d refreshes for %d concurrent calls; want 1", c, n)
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	for _, r := range got.requests {
		if a := authOf(r); a != "Bearer ya29.access-1" {
			t.Fatalf("upstream Authorization = %q", a)
		}
	}
}

func TestOAuthRevokedRefreshTokenFailsClosed(t *testing.T) {
	up, got := upstream(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		// The description is the provider's free text; it must not be passed on.
		io.WriteString(w, `{"error":"invalid_grant","error_description":"Token has been expired or revoked. `+testRefresh+`"}`)
	}
	h, audit, clock := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}, DailyRequests: 1})

	w := call(h, "GET", "/api/v1/x", testToken, nil)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "invalid_grant") || !strings.Contains(w.Body.String(), "connect the account again") {
		t.Fatalf("revoked: %d %q; want 503 naming invalid_grant", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "revoked. ") {
		t.Fatalf("provider description passed to the caller: %q", w.Body)
	}
	if got.count() != 0 {
		t.Fatal("the API was called without a valid access token")
	}
	// A failed refresh is not retried on every call...
	call(h, "GET", "/api/v1/x", testToken, nil)
	if c := te.calls.Load(); c != 1 {
		t.Fatalf("%d refreshes within the retry delay; want 1", c)
	}
	// ...and did not use up the daily limit, which allows only 1.
	te.mu.Lock()
	te.reply = nil
	te.mu.Unlock()
	*clock = clock.Add(oauthRetry)
	if w := call(h, "GET", "/api/v1/x", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("after the account is fixed: %d %s", w.Code, w.Body)
	}
	if strings.Contains(audit.String(), testRefresh) {
		t.Fatal("audit log holds the refresh token")
	}
}

func TestOAuthFailureMissingSecretAndPersistedRejection(t *testing.T) {
	up, _ := upstream(t)
	te := newTokenEndpoint(t, 3600)
	base := t.TempDir() + "/store"

	// 1. Missing client secret is reported before any proxy call.
	h1, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	h1.Swap(h1.Config(), map[string]string{"API_KEY": testRefresh})
	why, reconnect := h1.OAuthFailure("API_KEY")
	if !reconnect || !strings.Contains(why, "no client secret stored") {
		t.Fatalf("missing secret OAuthFailure = (%q, %v)", why, reconnect)
	}

	// 2. Provider rejection persisted in oauth-notices survives a restart and clears on renewal.
	h1.Swap(h1.Config(), map[string]string{"API_KEY": testRefresh, "CLIENT_SECRET": testSecret})
	te.reply = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"invalid_grant"}`)
	}
	if err := h1.OpenOAuthNotices(base); err != nil {
		t.Fatal(err)
	}
	if w := call(h1, "GET", "/api/v1/x", testToken, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("revoked call: %d %s", w.Code, w.Body)
	}
	h1.CloseOAuthNotices()

	// Fresh handler loads persisted oauth-notices without any in-memory oauthCache entry.
	h2, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	if err := h2.OpenOAuthNotices(base); err != nil {
		t.Fatal(err)
	}
	defer h2.CloseOAuthNotices()
	why, reconnect = h2.OAuthFailure("API_KEY")
	if !reconnect || why == "" {
		t.Fatalf("post-restart OAuthFailure = (%q, %v), want reconnect=true", why, reconnect)
	}

	// An outage does not hide the refusal; a replaced client secret clears it.
	te.mu.Lock()
	te.reply = func(w http.ResponseWriter) { http.Error(w, "down", http.StatusServiceUnavailable) }
	te.mu.Unlock()
	if w := call(h2, "GET", "/api/v1/x", testToken, nil); w.Code != http.StatusBadGateway {
		t.Fatalf("outage call: %d %s", w.Code, w.Body)
	}
	if why, reconnect = h2.OAuthFailure("API_KEY"); !reconnect || !strings.Contains(why, "connect the account again") {
		t.Fatalf("OAuthFailure during an outage = (%q, %v), want the refusal", why, reconnect)
	}
	h2.Swap(h2.Config(), map[string]string{"API_KEY": testRefresh, "CLIENT_SECRET": testSecret + "-new"})
	if why, reconnect = h2.OAuthFailure("API_KEY"); why != "" || reconnect {
		t.Fatalf("OAuthFailure after a new client secret = (%q, %v), want clean", why, reconnect)
	}
	h2.recordOAuthRejected(testRefresh)

	// Successful renewal clears the persisted failure.
	te.mu.Lock()
	te.reply = nil
	te.mu.Unlock()
	if w := call(h2, "GET", "/api/v1/x", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("recovered call: %d %s", w.Code, w.Body)
	}
	if why, reconnect = h2.OAuthFailure("API_KEY"); why != "" || reconnect {
		t.Fatalf("after recovery OAuthFailure = (%q, %v), want clean", why, reconnect)
	}
}

func TestOAuthTransientFailureIsBadGateway(t *testing.T) {
	up, got := upstream(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) { http.Error(w, "down", http.StatusInternalServerError) }
	h, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	w := call(h, "GET", "/api/v1/x", testToken, nil)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "answered 500") {
		t.Fatalf("token endpoint down: %d %q; want 502", w.Code, w.Body)
	}
	if got.count() != 0 {
		t.Fatal("the API was called without an access token")
	}
}

func TestOAuthTokensNeverLogged(t *testing.T) {
	up, _ := upstream(t)
	te := newTokenEndpoint(t, 3600)
	h, audit, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	// /v1/deflate is refused (502) after reaching the API; /v1/x succeeds.
	for _, p := range []string{"/api/v1/x", "/api/v1/deflate", "/api/v1/x?access_token=ya29.access-1"} {
		call(h, "GET", p, testToken, nil)
	}
	log := audit.String()
	if strings.Count(log, "\n") != 3 {
		t.Fatalf("want 3 audit lines, got:\n%s", log)
	}
	for _, secret := range []string{"ya29.access-1", testRefresh, testSecret} {
		if strings.Contains(log, secret) {
			t.Fatalf("audit log holds %q:\n%s", secret, log)
		}
	}
}

func TestOAuthEchoedSecretsRedacted(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		io.WriteString(w, r.Header.Get("Authorization")+" "+testRefresh+" "+testSecret)
	}))
	t.Cleanup(echo.Close)
	te := newTokenEndpoint(t, 3600)
	h, _, _ := newOAuthHandler(t, echo.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	w := call(h, "GET", "/api/v1/x", testToken, nil)
	out := fmt.Sprint(w.Header()) + w.Body.String()
	for _, secret := range []string{"ya29.access-1", testRefresh, testSecret} {
		if strings.Contains(out, secret) {
			t.Fatalf("reply to the caller holds %q: %s", secret, out)
		}
	}
}

func TestOAuthUpstream401MintsNewToken(t *testing.T) {
	var rejectFirst atomic.Bool
	rejectFirst.Store(true)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rejectFirst.Swap(false) {
			http.Error(w, "revoked", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "ok "+r.Header.Get("X-Seen"))
	}))
	t.Cleanup(api.Close)
	te := newTokenEndpoint(t, 3600)
	h, _, _ := newOAuthHandler(t, api.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	if w := call(h, "GET", "/api/v1/x", testToken, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("first call: %d", w.Code)
	}
	if w := call(h, "GET", "/api/v1/x", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("second call: %d", w.Code)
	}
	if c := te.calls.Load(); c != 2 {
		t.Fatalf("%d refreshes; want a new token after the API refused the first", c)
	}
}

func TestOAuthReplacedRefreshTokenNotReused(t *testing.T) {
	up, got := upstream(t)
	te := newTokenEndpoint(t, 3600)
	h, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	call(h, "GET", "/api/v1/x", testToken, nil)
	h.Swap(h.Config(), map[string]string{"API_KEY": "1//another-account", "CLIENT_SECRET": testSecret})
	call(h, "GET", "/api/v1/x", testToken, nil)
	if a := authOf(got.last(t)); a != "Bearer ya29.access-2" {
		t.Fatalf("after replacing the refresh token, Authorization = %q; want a token minted from the new one", a)
	}
	te.mu.Lock()
	defer te.mu.Unlock()
	if te.forms[1]["refresh_token"] != "1//another-account" {
		t.Fatalf("second refresh used %q", te.forms[1]["refresh_token"])
	}
}

func TestOAuthTestKeyMintsWithGivenRefreshToken(t *testing.T) {
	up, got := upstream(t)
	te := newTokenEndpoint(t, 3600)
	h, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	status, err := testKeyValue(t.Context(), h, "api", testRefresh)
	if err != nil || status != http.StatusOK {
		t.Fatalf("TestKey = %d, %v", status, err)
	}
	if r := got.last(t); r.URL.Path != "/v1/test" || authOf(r) != "Bearer ya29.access-1" {
		t.Fatalf("test request %s with %q", r.URL.Path, authOf(r))
	}
}

// #144: the owner's failure status carries the provider's description so
// cases sharing one code can be told apart (Google's invalid_client: client
// not found vs. wrong secret); agents' 503 bodies still do not.
func TestOAuthFailureDescriptionForTheOwnerOnly(t *testing.T) {
	up, _ := upstream(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"invalid_client","error_description":"Unauthorized"}`)
	}
	h, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	w := call(h, "GET", "/api/v1/x", testToken, nil)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "Unauthorized") {
		t.Fatalf("agent body: %d %q", w.Code, w.Body)
	}
	msg, rejected := h.OAuthFailure("API_KEY")
	if !rejected || !strings.Contains(msg, `invalid_client`) || !strings.Contains(msg, `provider said: "Unauthorized"`) {
		t.Fatalf("owner status = %q", msg)
	}
	// A description that echoes a secret, or is not plain text, is dropped.
	for _, d := range []string{"bad " + testRefresh, "line\nbreak", strings.Repeat("é", 3)} {
		if got := oauthDescription(d, testRefresh, "s", "c"); got != "" {
			t.Errorf("%q kept as %q", d, got)
		}
	}
}

// A Bitcoin key never goes to a token endpoint. Every refresh refuses one
// before the request is built, also for a Workspace account, whose refresh
// token no service names (review of #204).
func TestOAuthNeverSendsABitcoinKey(t *testing.T) {
	up, _ := upstream(t)
	te := newTokenEndpoint(t, 3600)
	h, _, _ := newOAuthHandler(t, up.URL, te.srv.URL, policy.Access{Paths: []string{"/"}})
	svc := h.Config().Services["api"]
	ctx := context.Background()
	if _, err := h.WorkspaceIdentity(ctx, workspace.Selection{Service: svc, Refresh: bitcointest.WIF, Secret: testSecret}); err == nil {
		t.Fatal("a Workspace account's Bitcoin refresh token was used")
	}
	if _, _, err := h.accessToken(ctx, "", svc, testRefresh, bitcointest.Master); !errors.Is(err, errOAuthRejected) || !strings.Contains(err.Error(), policy.ErrBitcoinKeyRefused.Error()) {
		t.Fatalf("a Bitcoin client secret: %v", err)
	}
	if n := te.calls.Load(); n != 0 {
		t.Fatalf("the token endpoint got %d requests carrying a Bitcoin key", n)
	}
	if _, _, err := h.accessToken(ctx, "", svc, testRefresh, testSecret); err != nil || te.calls.Load() != 1 {
		t.Fatalf("an ordinary refresh: %v after %d requests", err, te.calls.Load())
	}
}

// A drain that cuts the call which started a token refresh must not cancel the
// refresh: the provider may already have replaced the old refresh token, and
// losing the new one disconnects the account.
func TestOAuth2DrainCutKeepsRotatedRefreshToken(t *testing.T) {
	up, _ := upstream(t)
	asked, answer := make(chan struct{}), make(chan struct{})
	te := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(asked)
		<-answer
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"access-token-rotated","refresh_token":"rotated-refresh-token-2","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(te.Close)
	h, _, _ := newOAuthHandler(t, up.URL, te.URL, policy.Access{Paths: []string{"/"}})
	saved := make(chan string, 1)
	h.SetOAuthRefreshSaver(func(_, _ string, _ policy.OAuth2, _, newToken string) (bool, error) {
		saved <- newToken
		return true, nil
	})

	ctx, cut := context.WithCancelCause(context.Background())
	req := httptest.NewRequest("GET", "/api/v1/ok", nil).WithContext(ctx)
	req.RemoteAddr = caller + ":51000"
	req.Header.Set(TokenHeader, testToken)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = recover() }() // a cut call ends with http.ErrAbortHandler
		h.ServeHTTP(httptest.NewRecorder(), req)
	}()
	<-asked
	cut(ErrDrainCut)
	select {
	case <-done:
		close(answer)
		t.Fatal("the drain cancelled the refresh")
	case <-time.After(100 * time.Millisecond):
	}
	close(answer)
	<-done
	select {
	case got := <-saved:
		if got != "rotated-refresh-token-2" {
			t.Fatalf("saved refresh token %q", got)
		}
	default:
		t.Fatal("the rotated refresh token was not saved")
	}
}

func TestOAuth2RotatedRefreshTokenStoredAndServed(t *testing.T) {
	up, lastAuth := upstream(t)
	var tokenCalls atomic.Int32
	var nextRefresh atomic.Value
	nextRefresh.Store("rotated-refresh-token-2")
	te := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "access-token-rotated",
			"refresh_token": nextRefresh.Load().(string),
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	}))
	t.Cleanup(te.Close)

	h, audit, _ := newOAuthHandler(t, up.URL, te.URL, policy.Access{Paths: []string{"/"}})
	var savedOld, savedNew string
	h.SetOAuthRefreshSaver(func(service, keyName string, expected policy.OAuth2, oldToken, newToken string) (bool, error) {
		savedOld, savedNew = oldToken, newToken
		h.Swap(h.Config(), map[string]string{keyName: newToken, "CLIENT_SECRET": testSecret})
		return true, nil
	})

	if w := call(h, "GET", "/api/v1/ok", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("first call with rotated refresh token: %d %s", w.Code, w.Body)
	}
	if savedOld != testRefresh || savedNew != "rotated-refresh-token-2" {
		t.Fatalf("saver called with old=%q new=%q", savedOld, savedNew)
	}
	if got := authOf(lastAuth.last(t)); got != "Bearer access-token-rotated" {
		t.Fatalf("upstream auth = %q", got)
	}
	// Second call hits the cache seeded under the rotated refresh token (no second refresh).
	if w := call(h, "GET", "/api/v1/ok", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("second call after rotation: %d %s", w.Code, w.Body)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("token endpoint called %d times, want 1", tokenCalls.Load())
	}
	if strings.Contains(audit.String(), "rotated-refresh-token-2") || strings.Contains(audit.String(), "access-token-rotated") {
		t.Fatalf("audit log leaked token material: %s", audit.String())
	}

	// Failed save keeps serving with the new access token and logs an audit line without leaking tokens.
	h2, audit2, _ := newOAuthHandler(t, up.URL, te.URL, policy.Access{Paths: []string{"/"}})
	h2.SetOAuthRefreshSaver(func(service, keyName string, expected policy.OAuth2, oldToken, newToken string) (bool, error) {
		return false, errors.New("disk full")
	})
	if w2 := call(h2, "GET", "/api/v1/ok", testToken, nil); w2.Code != http.StatusOK {
		t.Fatalf("call when save fails = %d %s, want 200", w2.Code, w2.Body)
	}
	if !strings.Contains(audit2.String(), "oauth2 rotated refresh token save failed") {
		t.Fatalf("audit missing failed-save note: %s", audit2.String())
	}
	if strings.Contains(audit2.String(), "rotated-refresh-token-2") {
		t.Fatalf("audit leaked rotated token on save failure: %s", audit2.String())
	}

	// Refused key (Bitcoin key) returned by the saver keeps serving 200 and never leaks the token.
	nextRefresh.Store(bitcointest.WIF)
	h3, audit3, _ := newOAuthHandler(t, up.URL, te.URL, policy.Access{Paths: []string{"/"}})
	h3.SetOAuthRefreshSaver(func(service, keyName string, expected policy.OAuth2, oldToken, newToken string) (bool, error) {
		if err := policy.RefuseStoredKeys(newToken); err != nil {
			return false, err
		}
		return true, nil
	})
	if w3 := call(h3, "GET", "/api/v1/ok", testToken, nil); w3.Code != http.StatusOK {
		t.Fatalf("call when rotated token refused = %d %s, want 200", w3.Code, w3.Body)
	}
	if !strings.Contains(audit3.String(), "oauth2 rotated refresh token save failed") {
		t.Fatalf("audit missing failed-save note: %s", audit3.String())
	}
	if strings.Contains(audit3.String(), bitcointest.WIF) {
		t.Fatalf("audit leaked refused token: %s", audit3.String())
	}
}
