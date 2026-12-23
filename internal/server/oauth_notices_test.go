package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

const testNotifyToken = "notify-secret-token-0123456789"

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type noticeCapture struct {
	srv    *httptest.Server
	mu     sync.Mutex
	texts  []string
	status int
}

func newNoticeCapture(t *testing.T) *noticeCapture {
	t.Helper()
	nc := &noticeCapture{status: http.StatusOK}
	nc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		nc.mu.Lock()
		st := nc.status
		if st/100 == 2 {
			nc.texts = append(nc.texts, body.Text)
		}
		nc.mu.Unlock()
		w.WriteHeader(st)
	}))
	t.Cleanup(nc.srv.Close)
	return nc
}

func (nc *noticeCapture) setStatus(code int) {
	nc.mu.Lock()
	nc.status = code
	nc.mu.Unlock()
}

func (nc *noticeCapture) got() []string {
	nc.mu.Lock()
	defer nc.mu.Unlock()
	out := make([]string, len(nc.texts))
	copy(out, nc.texts)
	return out
}

func newOAuthNoticeHandler(t *testing.T, base, tokenURL, notifyURL, stateBase string, extraServices map[string]policy.Service) (*Handler, *bytes.Buffer, *time.Time) {
	t.Helper()
	services := map[string]policy.Service{
		"gmail-adriana": {
			Base:     base,
			Key:      "API_KEY",
			Auth:     policy.AuthOAuth2,
			TestPath: "/v1/test",
			OAuth2:   &policy.OAuth2{TokenURL: tokenURL, ClientID: "client-id.apps", ClientSecretKey: "CLIENT_SECRET"},
		},
	}
	for k, v := range extraServices {
		services[k] = v
	}
	roles := map[string]policy.Role{
		"agent": {
			TokenSHA256: sha256Hex(testToken),
			Access:      map[string]policy.Access{},
		},
	}
	for name := range services {
		roles["agent"].Access[name] = policy.Access{Paths: []string{"/"}}
	}
	dir := t.TempDir()
	rules := policy.Rules{
		Listen:            "127.0.0.1:7701",
		AllowSources:      []string{caller},
		AuditLog:          filepath.Join(dir, "audit.log"),
		AccessFile:        filepath.Join(dir, "access.json"),
		AdminListen:       "127.0.0.1:7702",
		AdminPasswordFile: filepath.Join(dir, "admin.pw"),
	}
	if notifyURL != "" {
		rules.Notify = &policy.Notify{
			Channel:  policy.NotifyGram,
			URL:      notifyURL,
			TokenKey: "NOTIFY_TOKEN",
		}
	}
	cfg, err := policy.SaveAccess(rules, policy.AccessList{Services: services, Roles: roles})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{
		"API_KEY":       testRefresh,
		"CLIENT_SECRET": testSecret,
		"NOTIFY_TOKEN":  testNotifyToken,
	}
	var audit bytes.Buffer
	h := New(cfg, keys, &audit)
	clock := time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return clock }
	if stateBase != "" {
		if err := h.OpenOAuthNotices(stateBase); err != nil {
			t.Fatalf("OpenOAuthNotices: %v", err)
		}
	}
	t.Cleanup(h.CloseOAuthNotices)
	return h, &audit, &clock
}

func waitNotices(h *Handler) {
	h.oauthNotices.wg.Wait()
}

func TestOAuthRejectedSendsOneNoticeAcrossCallsAndRestart(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant","error_description":"Token has been expired or revoked for alice@example.com"}`)
	}
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	h, audit, clock := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, stateBase, nil)

	// 5 calls (advancing past oauthRetry each time): only ONE notice sent.
	for i := range 5 {
		w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("call %d: status %d %s", i, w.Code, w.Body)
		}
		if !strings.Contains(w.Body.String(), "the owner must sign in again") {
			t.Fatalf("call %d: 503 missing owner sign-in guidance: %q", i, w.Body.String())
		}
		waitNotices(h)
		if i > 0 && !strings.Contains(w.Body.String(), "has been told") {
			t.Fatalf("call %d: expected 503 to say owner has been told after notice succeeded, got %q", i, w.Body.String())
		}
		*clock = clock.Add(oauthRetry + time.Second)
	}

	got := nc.got()
	if len(got) != 1 {
		t.Fatalf("notices sent = %d (%v), want 1", len(got), got)
	}
	wantPrefix := "Keyring: the sign-in for gmail-adriana has ended. Please sign in again: http://127.0.0.1:7702/keys/API_KEY"
	if got[0] != wantPrefix {
		t.Fatalf("notice = %q, want %q", got[0], wantPrefix)
	}

	// Verify state file exists with mode 0600 and contains no secrets.
	statePath := OAuthNoticesPath(stateBase)
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %o, want 0600", info.Mode().Perm())
	}
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	for _, secret := range []string{testRefresh, testSecret, testNotifyToken, "alice@example.com", "invalid_grant"} {
		if strings.Contains(string(rawState), secret) {
			t.Fatalf("state file leaked %q", secret)
		}
		if strings.Contains(got[0], secret) {
			t.Fatalf("notice leaked %q", secret)
		}
		if secret != "invalid_grant" && strings.Contains(audit.String(), secret) {
			t.Fatalf("audit log leaked %q", secret)
		}
	}

	// Restart with same state file and same token: still no second notice.
	h2, _, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, stateBase, nil)
	w := call(h2, "GET", "/gmail-adriana/v1/x", testToken, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("after restart: status %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "has been told") {
		t.Fatalf("after restart: expected 503 to say owner has been told, got %q", w.Body.String())
	}
	waitNotices(h2)
	if len(nc.got()) != 1 {
		t.Fatalf("after restart: notices sent = %d, want 1", len(nc.got()))
	}
}

func TestOAuthTemporaryErrorsAndMissingTokenSendNoNotice(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	h, _, clock := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, "", nil)

	// 500 error -> no notice.
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":"server_error"}`)
	}
	w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("500 call: status %d", w.Code)
	}
	waitNotices(h)
	if len(nc.got()) != 0 {
		t.Fatalf("500 sent notices: %v", nc.got())
	}

	// Closed connection -> no notice.
	*clock = clock.Add(oauthRetry + time.Second)
	te.reply = func(w http.ResponseWriter) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			conn.Close()
		}
	}
	w = call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("closed conn call: status %d", w.Code)
	}
	waitNotices(h)
	if len(nc.got()) != 0 {
		t.Fatalf("closed conn sent notices: %v", nc.got())
	}

	// Missing stored refresh token -> no notice.
	h.Swap(h.Config(), map[string]string{"CLIENT_SECRET": testSecret, "NOTIFY_TOKEN": testNotifyToken})
	w = call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing token call: status %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "has been told") {
		t.Fatalf("missing token should not claim owner was told: %q", w.Body.String())
	}
	waitNotices(h)
	if len(nc.got()) != 0 {
		t.Fatalf("missing token sent notices: %v", nc.got())
	}
}

func TestOAuthNewTokenAfterFailureStartsClean(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	h, _, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, stateBase, nil)

	call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	waitNotices(h)
	if len(nc.got()) != 1 {
		t.Fatalf("first failure: notices = %d, want 1", len(nc.got()))
	}

	// Store a new refresh token: old state is pruned, and if the new token
	// fails it gets a fresh notice.
	const newRefresh = "1//new-refresh-token-9876543210"
	h.Swap(h.Config(), map[string]string{
		"API_KEY":       newRefresh,
		"CLIENT_SECRET": testSecret,
		"NOTIFY_TOKEN":  testNotifyToken,
	})
	call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	waitNotices(h)
	if len(nc.got()) != 2 {
		t.Fatalf("second token failure: notices = %d, want 2", len(nc.got()))
	}
}

func TestOAuthSharedKeySendsOneNoticeNamingAllServices(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}
	extra := map[string]policy.Service{
		"calendar-adriana": {
			Base:   up.URL,
			Key:    "API_KEY",
			Auth:   policy.AuthOAuth2,
			OAuth2: &policy.OAuth2{TokenURL: te.srv.URL, ClientID: "client-id.apps", ClientSecretKey: "CLIENT_SECRET"},
		},
	}
	h, _, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, "", extra)

	call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	call(h, "GET", "/calendar-adriana/v1/x", testToken, nil)
	waitNotices(h)

	got := nc.got()
	if len(got) != 1 {
		t.Fatalf("notices = %d (%v), want 1", len(got), got)
	}
	if !strings.Contains(got[0], "calendar-adriana, gmail-adriana") {
		t.Fatalf("notice should name both services sorted, got %q", got[0])
	}
}

func TestOAuthExpiryWarnings49h47h11hAndAfterEnd(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	// Return refresh_token_expires_in = 49 hours (as a JSON number).
	te.reply = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"ya29.a","token_type":"Bearer","expires_in":3600,"refresh_token_expires_in":%d}`, int((49 * time.Hour).Seconds()))
	}
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	h, _, clock := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, stateBase, nil)

	if w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("call: %d %s", w.Code, w.Body)
	}
	waitNotices(h)

	// At 49h remaining: no notice.
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 0 {
		t.Fatalf("at 49h remaining: notices = %v, want 0", nc.got())
	}

	// Verify OAuthRefreshExpiry reports the end time.
	exp, ok := h.OAuthRefreshExpiry("API_KEY")
	if !ok || !exp.Equal(clock.Add(49*time.Hour)) {
		t.Fatalf("OAuthRefreshExpiry = (%v, %v), want %v", exp, ok, clock.Add(49*time.Hour))
	}

	// Advance 2h -> 47h remaining: one 48h notice.
	*clock = clock.Add(2 * time.Hour)
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 1 {
		t.Fatalf("at 47h remaining: notices = %d, want 1", len(nc.got()))
	}
	if !strings.Contains(nc.got()[0], "ends on 26 Dec 07:00 UTC") {
		t.Fatalf("47h notice = %q, want 'ends on 26 Dec 07:00 UTC'", nc.got()[0])
	}
	// Repeating check at 46h: still 1.
	*clock = clock.Add(time.Hour)
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 1 {
		t.Fatalf("at 46h remaining: notices = %d, want 1", len(nc.got()))
	}

	// Advance to 11h remaining: second notice (12h).
	*clock = clock.Add(35 * time.Hour)
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 2 {
		t.Fatalf("at 11h remaining: notices = %d, want 2", len(nc.got()))
	}
	// Repeating check at 10h: still 2.
	*clock = clock.Add(time.Hour)
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 2 {
		t.Fatalf("at 10h remaining: notices = %d, want 2", len(nc.got()))
	}

	// First seen under 12h: only ONE notice sent (not 48h + 12h).
	const shortRefresh = "1//short-lived-token-123456"
	h.Swap(h.Config(), map[string]string{
		"API_KEY":       shortRefresh,
		"CLIENT_SECRET": testSecret,
		"NOTIFY_TOKEN":  testNotifyToken,
	})
	h.RecordOAuthRefreshExpiry(shortRefresh, clock.Add(6*time.Hour))
	waitNotices(h)
	if len(nc.got()) != 3 {
		t.Fatalf("first seen under 12h: notices = %d, want 3", len(nc.got()))
	}
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 3 {
		t.Fatalf("re-check under 12h: notices = %d, want 3", len(nc.got()))
	}

	// After expiry: no more "will end" notices.
	const expiredRefresh = "1//already-expired-token-123456"
	h.Swap(h.Config(), map[string]string{
		"API_KEY":       expiredRefresh,
		"CLIENT_SECRET": testSecret,
		"NOTIFY_TOKEN":  testNotifyToken,
	})
	h.RecordOAuthRefreshExpiry(expiredRefresh, clock.Add(-time.Minute))
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 3 {
		t.Fatalf("after end: notices = %d, want 3", len(nc.got()))
	}
}

func TestOAuthRefreshTokenExpiresInFormatsAndBadValues(t *testing.T) {
	up, _ := upstream(t)
	te := newTokenEndpoint(t, 3600)
	h, _, clock := newOAuthNoticeHandler(t, up.URL, te.srv.URL, "", "", nil)

	// Numeric string value works.
	te.reply = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"ya29.s1","token_type":"Bearer","expires_in":3600,"refresh_token_expires_in":"86400"}`)
	}
	if w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("string value call: %d %s", w.Code, w.Body)
	}
	exp, ok := h.OAuthRefreshExpiry("API_KEY")
	if !ok || !exp.Equal(clock.Add(24*time.Hour)) {
		t.Fatalf("string value expiry = (%v, %v), want %v", exp, ok, clock.Add(24*time.Hour))
	}

	// Missing value on next refresh keeps known end for the SAME token.
	*clock = clock.Add(2 * time.Hour)
	te.reply = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"ya29.s2","token_type":"Bearer","expires_in":3600}`)
	}
	if w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil); w.Code != http.StatusOK {
		t.Fatalf("missing value call: %d %s", w.Code, w.Body)
	}
	exp2, ok := h.OAuthRefreshExpiry("API_KEY")
	if !ok || !exp2.Equal(exp) {
		t.Fatalf("missing value should keep known expiry %v, got (%v, %v)", exp, exp2, ok)
	}

	// Bad values (<=0, non-numeric, >10 years) are ignored and never fail the refresh.
	badPayloads := []string{
		`{"access_token":"ya29.b1","token_type":"Bearer","expires_in":3600,"refresh_token_expires_in":0}`,
		`{"access_token":"ya29.b2","token_type":"Bearer","expires_in":3600,"refresh_token_expires_in":-5}`,
		`{"access_token":"ya29.b3","token_type":"Bearer","expires_in":3600,"refresh_token_expires_in":"not-a-number"}`,
		`{"access_token":"ya29.b4","token_type":"Bearer","expires_in":3600,"refresh_token_expires_in":999999999999}`,
	}
	for i, payload := range badPayloads {
		*clock = clock.Add(2 * time.Hour)
		p := payload
		te.reply = func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, p)
		}
		if w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil); w.Code != http.StatusOK {
			t.Fatalf("bad payload %d failed refresh: %d %s", i, w.Code, w.Body)
		}
		gotExp, ok := h.OAuthRefreshExpiry("API_KEY")
		if !ok || !gotExp.Equal(exp) {
			t.Fatalf("bad payload %d overwrote expiry: got (%v, %v), want %v", i, gotExp, ok, exp)
		}
	}
}

func TestOAuthNoticeEndpointDownThenUpRetriesOnce(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	nc.setStatus(http.StatusBadGateway)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	h, audit, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, stateBase, nil)

	// Notice endpoint is down: failure is audited, NOT marked sent, and 503
	// must NOT claim the owner has been told.
	w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", w.Code)
	}
	waitNotices(h)
	if !strings.Contains(audit.String(), "sign-in notice not sent") {
		t.Fatalf("expected failed notice in audit log, got %q", audit.String())
	}
	w2 := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	if strings.Contains(w2.Body.String(), "has been told") {
		t.Fatalf("503 claimed owner was told when notice failed: %q", w2.Body.String())
	}

	// Bring notice endpoint back up and run periodic check: sent once.
	nc.setStatus(http.StatusOK)
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 1 {
		t.Fatalf("after recovery: notices = %d, want 1", len(nc.got()))
	}

	// Next check does not send again.
	h.CheckOAuthExpiries()
	waitNotices(h)
	if len(nc.got()) != 1 {
		t.Fatalf("second check after recovery: notices = %d, want 1", len(nc.got()))
	}
}

func TestOAuthNoticesDamagedStateFileStartsEmpty(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	statePath := OAuthNoticesPath(stateBase)
	if err := os.WriteFile(statePath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	h, _, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, "", nil)
	if err := h.OpenOAuthNotices(stateBase); err == nil {
		t.Fatal("expected error from damaged state file")
	}
	// Handler still works and sends notice cleanly, overwriting damaged state.
	w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", w.Code)
	}
	waitNotices(h)
	if len(nc.got()) != 1 {
		t.Fatalf("notices after damaged file = %d, want 1", len(nc.got()))
	}
}

func TestOAuthNoticesConcurrentCallsRace(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	h, _, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, stateBase, nil)

	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
			if w.Code != http.StatusServiceUnavailable {
				t.Errorf("concurrent status = %d", w.Code)
			}
		}()
	}
	wg.Wait()
	waitNotices(h)
	if len(nc.got()) != 1 {
		t.Fatalf("concurrent calls sent %d notices, want 1", len(nc.got()))
	}
}

func TestOAuthBackgroundCheckRefreshesStaleTokenWithoutCallingAPI(t *testing.T) {
	var apiHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(up.Close)

	// Provider returns a 7-day access token.
	te := newTokenEndpoint(t, 7*24*3600)
	h, _, clock := newOAuthNoticeHandler(t, up.URL, te.srv.URL, "", "", nil)

	// First check mints an access token without calling the service's API.
	h.checkOAuthConnections(context.Background())
	if te.calls.Load() != 1 {
		t.Fatalf("first check: token endpoint calls = %d, want 1", te.calls.Load())
	}
	if apiHits.Load() != 0 {
		t.Fatalf("background check called service API %d times, want 0", apiHits.Load())
	}

	// Within 24h: cached access token is reused.
	*clock = clock.Add(12 * time.Hour)
	h.checkOAuthConnections(context.Background())
	if te.calls.Load() != 1 {
		t.Fatalf("12h check: token endpoint calls = %d, want 1", te.calls.Load())
	}

	// After 24h: even though access token has 6 days left, background check
	// must actually ask the provider.
	*clock = clock.Add(13 * time.Hour)
	h.checkOAuthConnections(context.Background())
	if te.calls.Load() != 2 {
		t.Fatalf("25h check: token endpoint calls = %d, want 2", te.calls.Load())
	}
	if apiHits.Load() != 0 {
		t.Fatalf("background check called service API %d times, want 0", apiHits.Load())
	}
}

func TestOAuthNoticeLinksAndNoDashboardAddress(t *testing.T) {
	got := formatSignInNotice([]string{"gmail-adriana"}, "https://keyring.example.com", "/google", "failed", time.Time{})
	want := "Keyring: the sign-in for gmail-adriana has ended. Please sign in again: https://keyring.example.com/google"
	if got != want {
		t.Fatalf("google link: got %q, want %q", got, want)
	}

	exp := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	got = formatSignInNotice([]string{"mail-ms"}, "https://keyring.example.com", "/microsoft", "warn48", exp)
	want = "Keyring: the sign-in for mail-ms ends on 26 Dec 06:00 UTC. Please sign in again: https://keyring.example.com/microsoft"
	if got != want {
		t.Fatalf("microsoft link: got %q, want %q", got, want)
	}

	got = formatSignInNotice([]string{"dropbox"}, "", "/keys/DROPBOX_REFRESH_TOKEN", "failed", time.Time{})
	want = "Keyring: the sign-in for dropbox has ended. Please sign in again."
	if got != want {
		t.Fatalf("no dashboard address: got %q, want %q", got, want)
	}
}

func TestGcloudReauthNoticeOnceUntilHealthy(t *testing.T) {
	nc := newNoticeCapture(t)
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	acc := policy.GoogleAccount{
		Executable: "/usr/bin/gcloud",
		ConfigDir:  "/tmp/gcloud-test",
		Account:    "alice@example.com",
	}
	dir := t.TempDir()
	rules := policy.Rules{
		Listen:         "127.0.0.1:7701",
		AllowSources:   []string{"127.0.0.1"},
		AuditLog:       filepath.Join(dir, "audit.log"),
		AccessFile:     filepath.Join(dir, "access.json"),
		GoogleAccounts: map[string]policy.GoogleAccount{"work": acc},
		Notify: &policy.Notify{
			Channel:  policy.NotifyGram,
			URL:      nc.srv.URL,
			TokenKey: "NOTIFY_TOKEN",
		},
	}
	cfg, err := policy.SaveAccess(rules, policy.AccessList{
		Services: map[string]policy.Service{
			"drive-work": {
				Base:          "https://www.googleapis.com",
				Auth:          policy.AuthGcloud,
				GoogleAccount: "work",
			},
		},
		Roles: map[string]policy.Role{
			"agent": {
				TokenSHA256: sha256Hex(testToken),
				Access:      map[string]policy.Access{"drive-work": {Paths: []string{"/"}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	h := New(cfg, map[string]string{"NOTIFY_TOKEN": testNotifyToken}, &audit)
	if err := h.OpenOAuthNotices(stateBase); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.CloseOAuthNotices)

	// Reauth required sends one notice, naming the service (never the email).
	h.recordGcloudFailure("work", acc, googleFailure("reauth_required", "command", "reauthentication_required"))
	waitNotices(h)
	h.recordGcloudFailure("work", acc, googleFailure("reauth_required", "command", "reauthentication_required"))
	waitNotices(h)
	got := nc.got()
	if len(got) != 1 {
		t.Fatalf("gcloud notices = %d, want 1", len(got))
	}
	if !strings.Contains(got[0], "drive-work") || strings.Contains(got[0], "alice@example.com") {
		t.Fatalf("gcloud notice = %q", got[0])
	}

	// Works again -> clears state; next reauth sends a fresh notice.
	h.recordGcloudOK("work", acc)
	h.recordGcloudFailure("work", acc, googleFailure("reauth_required", "command", "reauthentication_required"))
	waitNotices(h)
	if len(nc.got()) != 2 {
		t.Fatalf("after recovery + second failure: notices = %d, want 2", len(nc.got()))
	}
}

func TestOAuthWorksAgainThenFailsSendsNewNotice(t *testing.T) {
	up, _ := upstream(t)
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	h, _, clock := newOAuthNoticeHandler(t, up.URL, te.srv.URL, nc.srv.URL, "", nil)
	good := te.reply
	bad := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid_client"}`)
	}
	refresh := func() {
		*clock = clock.Add(2 * time.Hour)
		h.checkOAuthConnections(context.Background())
		h.CheckOAuthExpiries()
		waitNotices(h)
	}
	for i, step := range []struct {
		reply func(http.ResponseWriter)
		want  int
	}{{bad, 1}, {bad, 1}, {good, 1}, {bad, 2}, {bad, 2}} {
		te.reply = step.reply
		refresh()
		if got := nc.got(); len(got) != step.want {
			t.Fatalf("step %d: %d notices, want %d: %q", i, len(got), step.want, got)
		}
	}

	// An unsent failure notice is dropped once the sign-in works.
	te.reply = good
	refresh()
	nc.setStatus(http.StatusBadGateway)
	te.reply = bad
	refresh()
	nc.setStatus(http.StatusOK)
	te.reply = good
	refresh()
	if got := nc.got(); len(got) != 2 {
		t.Fatalf("notice for a working sign-in: %q", got)
	}
}

func TestOAuthNoticeDeliveredDuringCloseIsSaved(t *testing.T) {
	up, _ := upstream(t)
	te := newTokenEndpoint(t, 3600)
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}
	stateBase := filepath.Join(t.TempDir(), "keys.json")
	h, _, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, "http://127.0.0.1:1", stateBase, nil)
	started := make(chan struct{})
	h.oauthNotices.send = func(ctx context.Context, _ TestView, _ string) error {
		close(started)
		<-ctx.Done() // Closing has begun; the notice still arrives.
		return nil
	}
	call(h, "GET", "/gmail-adriana/v1/x", testToken, nil)
	<-started
	h.CloseOAuthNotices()

	h2, _, _ := newOAuthNoticeHandler(t, up.URL, te.srv.URL, "http://127.0.0.1:1", stateBase, nil)
	if !h2.oauthNoticeSent(testRefresh) {
		t.Fatal("a notice delivered while closing was not saved as sent")
	}
}

func TestOAuthExtendedSignInWarnsAgain(t *testing.T) {
	nc := newNoticeCapture(t)
	h, _, clock := newOAuthNoticeHandler(t, "http://127.0.0.1:1", "http://127.0.0.1:1", nc.srv.URL, "", nil)
	for i := 1; i <= 2; i++ {
		h.RecordOAuthRefreshExpiry(testRefresh, clock.Add(72*time.Hour))
		*clock = clock.Add(30 * time.Hour)
		h.CheckOAuthExpiries()
		waitNotices(h)
		if got := nc.got(); len(got) != i {
			t.Fatalf("round %d: %d notices, want %d", i, len(got), i)
		}
	}
}

func TestOAuthPausedProjectIsNotCheckedOrReported(t *testing.T) {
	nc := newNoticeCapture(t)
	te := newTokenEndpoint(t, 3600)
	h, _, clock := newOAuthNoticeHandler(t, "http://127.0.0.1:1", te.srv.URL, nc.srv.URL, "", nil)
	keys := map[string]string{"API_KEY": testRefresh, "CLIENT_SECRET": testSecret, "NOTIFY_TOKEN": testNotifyToken}
	setPaused := func(paused bool) {
		cfg := *h.Config()
		cfg.Services = map[string]policy.Service{}
		for name, svc := range h.Config().Services {
			svc.Project = "acme"
			cfg.Services[name] = svc
		}
		cfg.Projects = map[string]policy.Project{"acme": {Paused: paused}}
		h.Swap(&cfg, keys)
	}
	h.RecordOAuthRefreshExpiry(testRefresh, clock.Add(72*time.Hour))
	setPaused(true)
	*clock = clock.Add(30 * time.Hour)
	h.checkOAuthConnections(context.Background())
	h.CheckOAuthExpiries()
	waitNotices(h)
	if te.calls.Load() != 0 || len(nc.got()) != 0 {
		t.Fatalf("paused: %d token requests, notices %q", te.calls.Load(), nc.got())
	}
	setPaused(false)
	h.checkOAuthConnections(context.Background())
	h.CheckOAuthExpiries()
	waitNotices(h)
	if te.calls.Load() != 1 || len(nc.got()) != 1 {
		t.Fatalf("resumed: %d token requests, notices %q", te.calls.Load(), nc.got())
	}
}

func TestOAuthCheckKeepsWorkingTokenOnTemporaryError(t *testing.T) {
	up, _ := upstream(t)
	te := newTokenEndpoint(t, 7*24*3600)
	h, _, clock := newOAuthNoticeHandler(t, up.URL, te.srv.URL, "", "", nil)
	get := func() int { return call(h, "GET", "/gmail-adriana/v1/x", testToken, nil).Code }
	if code := get(); code != 200 {
		t.Fatalf("first call: %d", code)
	}
	*clock = clock.Add(25 * time.Hour)
	te.reply = func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	h.checkOAuthConnections(context.Background())
	if te.calls.Load() != 2 {
		t.Fatalf("token requests = %d, want 2", te.calls.Load())
	}
	if code := get(); code != 200 || te.calls.Load() != 2 {
		t.Fatalf("call after a failed check: %d, %d token requests", code, te.calls.Load())
	}
	// A rejection is final: the cached token is not used any longer.
	te.reply = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}
	h.checkOAuthConnections(context.Background())
	if code := get(); code != http.StatusServiceUnavailable {
		t.Fatalf("call after a rejection: %d, want 503", code)
	}
}

// rotatingOAuthHandler's provider replaces the refresh token at every refresh;
// lifetime is the new one's refresh_token_expires_in.
func rotatingOAuthHandler(t *testing.T, notifyURL string, lifetime func(now time.Time) time.Duration) (*Handler, *tokenEndpoint, *time.Time) {
	t.Helper()
	te := newTokenEndpoint(t, 3600)
	h, _, clock := newOAuthNoticeHandler(t, "http://127.0.0.1:1", te.srv.URL, notifyURL, "", nil)
	te.reply = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"at-%[1]d","refresh_token":"rotated-token-%[1]d","token_type":"Bearer","expires_in":3600,"refresh_token_expires_in":%[2]d}`,
			te.calls.Load(), int64(lifetime(*clock)/time.Second))
	}
	h.SetOAuthRefreshSaver(func(_, keyName string, _ policy.OAuth2, _, newToken string) (bool, error) {
		h.Swap(h.Config(), map[string]string{keyName: newToken, "CLIENT_SECRET": testSecret, "NOTIFY_TOKEN": testNotifyToken})
		return true, nil
	})
	return h, te, clock
}

func TestOAuthRotationKeepsSentWarnings(t *testing.T) {
	// Renews itself for 30 h at each use: only the first sight warns, when
	// nothing shows yet that it renews.
	nc := newNoticeCapture(t)
	h, _, clock := rotatingOAuthHandler(t, nc.srv.URL, func(time.Time) time.Duration { return 30 * time.Hour })
	for range 5 {
		h.checkOAuthConnections(context.Background())
		h.CheckOAuthExpiries()
		waitNotices(h)
		*clock = clock.Add(24 * time.Hour)
	}
	if got := nc.got(); len(got) != 1 {
		t.Fatalf("self-renewing sign-in: %d notices, want 1: %q", len(got), got)
	}

	// A fixed end warns once at 48 h and once at 12 h, across rotations.
	nc = newNoticeCapture(t)
	var end time.Time
	h, _, clock = rotatingOAuthHandler(t, nc.srv.URL, func(now time.Time) time.Duration { return end.Sub(now) })
	end = clock.Add(72 * time.Hour)
	for range 17 {
		h.checkOAuthConnections(context.Background())
		h.CheckOAuthExpiries()
		waitNotices(h)
		*clock = clock.Add(4 * time.Hour)
	}
	if got := nc.got(); len(got) != 2 {
		t.Fatalf("fixed end: %d notices, want 2: %q", len(got), got)
	}
}

func TestOAuthStopLetsRunningCheckSaveAndStartsNoOther(t *testing.T) {
	h, te, clock := rotatingOAuthHandler(t, "", func(time.Time) time.Duration { return 90 * 24 * time.Hour })
	te.gate = make(chan struct{})
	h.oauthNotices.mu.Lock()
	h.oauthNotices.ensureLocked()
	ctx := h.oauthNotices.ctx
	h.oauthNotices.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.checkOAuthConnections(ctx)
	}()
	for te.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	h.StopOAuthMonitor()
	close(te.gate)
	<-done
	if got := h.snap.Load().keys["API_KEY"]; got != "rotated-token-1" {
		t.Fatalf("the token rotated while stopping was not saved: key = %q", got)
	}
	*clock = clock.Add(48 * time.Hour)
	h.checkOAuthConnections(ctx)
	if te.calls.Load() != 1 {
		t.Fatalf("a check started after the stop: %d token requests", te.calls.Load())
	}
}

func TestGcloud401AloneSendsNoSignInNotice(t *testing.T) {
	nc := newNoticeCapture(t)
	h, _, _ := newOAuthNoticeHandler(t, "http://127.0.0.1:1", "http://127.0.0.1:1", nc.srv.URL, "", nil)
	acc := policy.GoogleAccount{Executable: "/usr/bin/gcloud", ConfigDir: "/tmp/gcloud-test", Account: "alice@example.com"}
	cfg := *h.Config()
	cfg.GoogleAccounts = map[string]policy.GoogleAccount{"work": acc}
	h.Swap(&cfg, h.snap.Load().keys)
	entry := &googleEntry{}
	entry.token = "ya29.gcloud"
	h.google.entries = map[policy.GoogleAccount]*googleEntry{acc: entry}
	h.googleAnswered(context.Background(), acc, "ya29.gcloud", 1, http.StatusUnauthorized)
	if !entry.refused {
		t.Fatal("the 401 was not recorded")
	}
	waitNotices(h)
	if got := nc.got(); len(got) != 0 {
		t.Fatalf("a 401 alone sent %q", got)
	}
}
