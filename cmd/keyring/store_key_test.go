package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/admin"
	dashboardpkg "github.com/gitmoot/keyring/internal/dashboard"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/relay"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

func TestStoreKeyCLIRefusesArgAndNonLoopbackHTTP(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"store-key", "--role", "agent1", "--service", "svc1", "leaked-secret-arg"}, strings.NewReader("ignored\n"), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("positional arg: exit = %d, want 2; stderr = %s", code, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "leaked-secret-arg") {
		t.Fatalf("error output echoed positional arg")
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"store-key", "--role", "agent1", "--service", "svc1", "--relay", "http://example.com:7700"}, strings.NewReader("sk-never-send-over-http\n"), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("non-loopback plain http: exit = %d, want 1; stderr = %s", code, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "sk-never-send-over-http") {
		t.Fatalf("error output echoed secret")
	}
}

func TestStoreKeyEndToEndThroughRelayAndProposalApproval(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "keys.json")
	metaPath := filepath.Join(dir, "keymeta.json")
	accessPath := filepath.Join(dir, "access.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	pwPath := filepath.Join(dir, "admin.pw")
	reqPath := filepath.Join(dir, "requests.json")

	if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := admin.NewPasswordHash("test-password-123", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwPath, []byte(hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pwHash, err := admin.ParsePasswordHash(hash)
	if err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	agentTok, agentSHA, err := policy.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	rules := policy.Rules{
		Listen:            "127.0.0.1:7701",
		AllowSources:      []string{"127.0.0.1"},
		AuditLog:          auditPath,
		AccessFile:        accessPath,
		AdminListen:       "127.0.0.1:7702",
		AdminPasswordFile: pwPath,
	}
	initAccess := policy.AccessList{
		Services: map[string]policy.Service{},
		Roles: map[string]policy.Role{
			"worker": {TokenSHA256: agentSHA, Access: map[string]policy.Access{}},
		},
	}
	cfg, err := policy.SaveAccess(rules, initAccess)
	if err != nil {
		t.Fatal(err)
	}

	var auditBuf bytes.Buffer
	proxyHandler := server.New(cfg, map[string]string{}, &auditBuf)
	reqs := requests.Open(reqPath)
	proxyHandler.SetRequests(reqs)

	changes := &sync.Mutex{}
	kw := storeKeys{path: storePath, metaPath: metaPath, mu: changes, proxy: proxyHandler}
	proxyHandler.SetAgentKeySaver(kw.StoreAgentKey)

	adm := admin.New("127.0.0.1:7702", pwHash, &bytes.Buffer{})
	dash := &dashboardpkg.Backend{
		Mu: changes, StorePath: storePath, MetaPath: metaPath, Requests: reqs,
		Proxy: proxyHandler, Admin: adm,
	}
	dashboardpkg.Register(dash)

	keyringSrv := httptest.NewServer(proxyHandler)
	defer keyringSrv.Close()

	keyringURL, err := url.Parse(keyringSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	relayHandler := relay.New(keyringURL, map[string]string{"worker": agentTok})
	relaySrv := httptest.NewServer(relayHandler)
	defer relaySrv.Close()

	// 1. Agent proposes a new service.
	var reqOut, reqErr bytes.Buffer
	code := run([]string{
		"request", "--upstream", keyringSrv.URL, "--role", "worker",
		"--new-service", "demo-api", "--base", upstream.URL, "--auth", "bearer",
	}, strings.NewReader(""), &reqOut, &reqErr)
	if code != 0 {
		t.Fatalf("keyring request failed (%d): %s %s", code, reqOut.String(), reqErr.String())
	}
	pending, err := reqs.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending requests = %v, err = %v", pending, err)
	}
	reqID := pending[0].ID

	dashReq := func(method, target string, body io.Reader) *http.Request {
		r := httptest.NewRequest(method, target, body)
		r.Host = "127.0.0.1:7702"
		r.RemoteAddr = "127.0.0.1:54321"
		if method == http.MethodPost {
			r.Header.Set("Origin", "http://127.0.0.1:7702")
		}
		return r
	}

	// 2. Owner logs into dashboard, sees request card copy, and approves with key left empty.
	loginForm := url.Values{"password": {"test-password-123"}}
	loginReq := dashReq(http.MethodPost, "/login", strings.NewReader(loginForm.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginW := httptest.NewRecorder()
	adm.ServeHTTP(loginW, loginReq)
	if loginW.Code != http.StatusSeeOther {
		t.Fatalf("dashboard login = %d", loginW.Code)
	}
	cookies := loginW.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("no session cookie after login")
	}

	accessReq := dashReq(http.MethodGet, "/access", nil)
	for _, c := range cookies {
		accessReq.AddCookie(c)
	}
	accessW := httptest.NewRecorder()
	adm.ServeHTTP(accessW, accessReq)
	if accessW.Code != http.StatusOK {
		t.Fatalf("GET /access = %d", accessW.Code)
	}
	accessPage := accessW.Body.String()
	if !strings.Contains(accessPage, "write-only: it can never read or replace it") {
		t.Fatalf("request card missing write-only explanation:\n%s", accessPage)
	}
	csrf := extractCSRF(t, accessPage)

	approveForm := url.Values{
		"csrf":     {csrf},
		"key":      {"+new"},
		"new_key":  {"DEMO_API_KEY"},
		"password": {"test-password-123"},
		"answer":   {"approve"},
	}
	appReq := dashReq(http.MethodPost, "/requests/"+reqID, strings.NewReader(approveForm.Encode()))
	appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		appReq.AddCookie(c)
	}
	appW := httptest.NewRecorder()
	adm.ServeHTTP(appW, appReq)
	if appW.Code != http.StatusSeeOther || appW.Header().Get("Location") != "/access?done=approved&key=waiting" {
		t.Fatalf("approve = %d loc=%q body=%s", appW.Code, appW.Header().Get("Location"), appW.Body.String())
	}

	// 3. keyring services reports missing key and store-key command.
	var svcOut, svcErr bytes.Buffer
	if code := run([]string{"services", "--role", "worker", "--relay", relaySrv.URL}, strings.NewReader(""), &svcOut, &svcErr); code != 0 {
		t.Fatalf("keyring services failed (%d): %s", code, svcErr.String())
	}
	wantCmd := "keyring store-key --role worker --service demo-api"
	if !strings.Contains(svcOut.String(), "Key missing for demo-api") || !strings.Contains(svcOut.String(), wantCmd) {
		t.Fatalf("services output missing store-key hint:\n%s", svcOut.String())
	}

	// 4. Agent stores the key through the real relay via stdin.
	const secretVal = "sk-e2e-secret-99887766"
	var skOut, skErr bytes.Buffer
	code = run([]string{"store-key", "--role", "worker", "--service", "demo-api", "--relay", relaySrv.URL}, strings.NewReader(secretVal+"\n"), &skOut, &skErr)
	if code != 0 {
		t.Fatalf("keyring store-key failed (%d): out=%q err=%q", code, skOut.String(), skErr.String())
	}
	if strings.TrimSpace(skOut.String()) != "stored DEMO_API_KEY for demo-api" {
		t.Fatalf("store-key stdout = %q", skOut.String())
	}
	if strings.Contains(skOut.String()+skErr.String(), secretVal) {
		t.Fatalf("store-key output leaked value")
	}

	// 5. Key page in dashboard shows which agent stored it.
	keyReq := dashReq(http.MethodGet, "/keys/DEMO_API_KEY", nil)
	for _, c := range cookies {
		keyReq.AddCookie(c)
	}
	keyW := httptest.NewRecorder()
	adm.ServeHTTP(keyW, keyReq)
	if keyW.Code != http.StatusOK {
		t.Fatalf("GET /keys/DEMO_API_KEY = %d", keyW.Code)
	}
	if !strings.Contains(keyW.Body.String(), "Stored by") || !strings.Contains(keyW.Body.String(), "worker") {
		t.Fatalf("key page missing Stored by worker:\n%s", keyW.Body.String())
	}

	// 6. Second store attempt fails with 409 and does not replace the key.
	skOut.Reset()
	skErr.Reset()
	code = run([]string{"store-key", "--role", "worker", "--service", "demo-api", "--relay", relaySrv.URL}, strings.NewReader("sk-replacement-attempt\n"), &skOut, &skErr)
	if code != 1 || !strings.Contains(skErr.String(), "409") {
		t.Fatalf("second store-key: code=%d err=%q, want 1 with 409", code, skErr.String())
	}
	if strings.Contains(skErr.String(), "sk-replacement-attempt") {
		t.Fatalf("second store-key error echoed secret")
	}

	// 7. Proxied call through the real relay sends the stored key upstream.
	resp, err := http.Get(relaySrv.URL + "/worker/demo-api/v1/check")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("proxied call = %d: %s", resp.StatusCode, string(b))
	}
	if gotAuth != "Bearer "+secretVal {
		t.Fatalf("upstream Authorization = %q, want Bearer %q", gotAuth, secretVal)
	}

	// 8. Persisted in store file on disk.
	disk, err := store.Load(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if disk["DEMO_API_KEY"] != secretVal {
		t.Fatalf("disk store = %v", disk)
	}
	if strings.Contains(auditBuf.String(), secretVal) {
		t.Fatalf("audit log leaked value")
	}
}

func TestStoreKeysStoreAgentKeyConcurrentCommitStore(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "keys.json")
	metaPath := filepath.Join(dir, "keymeta.json")
	if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := "test-agent-token-0123456789abcdef"
	sum := sha256.Sum256([]byte(tok))
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{"127.0.0.1"},
			AuditLog:     filepath.Join(dir, "audit.jsonl"),
			AccessFile:   filepath.Join(dir, "access.json"),
		},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"svc": {Base: "https://api.example.com", Key: "SVC_KEY", Auth: policy.AuthBearer},
			},
			Roles: map[string]policy.Role{
				"a1": {
					TokenSHA256: hex.EncodeToString(sum[:]),
					Access:      map[string]policy.Access{"svc": {Methods: []string{"GET"}, Paths: []string{"/"}}},
				},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h := server.New(cfg, map[string]string{}, &bytes.Buffer{})
	kw := storeKeys{path: storePath, metaPath: metaPath, mu: &sync.Mutex{}, proxy: h}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	vals := []string{"sk-commit-1", "sk-commit-2"}
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, errs[idx] = kw.StoreAgentKey(tok, "svc", vals[idx], time.Now())
		}(i)
	}
	close(start)
	wg.Wait()

	okCount, errCount := 0, 0
	var winner string
	for i, e := range errs {
		if e == nil {
			okCount++
			winner = vals[i]
		} else {
			errCount++
		}
	}
	if okCount != 1 || errCount != 1 {
		t.Fatalf("concurrent StoreAgentKey: errs = %v, want 1 nil and 1 error", errs)
	}
	disk, err := store.Load(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if disk["SVC_KEY"] != winner {
		t.Fatalf("disk value = %q, want %q", disk["SVC_KEY"], winner)
	}
}

func TestStoreKeyF1ThroughRealRelay(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "keys.json")
	metaPath := filepath.Join(dir, "keymeta.json")
	if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := "test-relay-f1-token-0123456789abcdef"
	sum := sha256.Sum256([]byte(tok))
	cfg := &policy.Config{
		Rules: policy.Rules{
			Listen:       "127.0.0.1:7701",
			AllowSources: []string{"127.0.0.1"},
			AuditLog:     filepath.Join(dir, "audit.jsonl"),
			AccessFile:   filepath.Join(dir, "access.json"),
		},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"demo-api": {Base: "https://api.example.com", Key: "DEMO_KEY", Auth: policy.AuthBearer},
			},
			Roles: map[string]policy.Role{
				"worker": {
					TokenSHA256: hex.EncodeToString(sum[:]),
					Access:      map[string]policy.Access{"demo-api": {Methods: []string{"GET"}, Paths: []string{"/"}}},
				},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	h := server.New(cfg, map[string]string{}, &audit)
	kw := storeKeys{path: storePath, metaPath: metaPath, mu: &sync.Mutex{}, proxy: h}
	h.SetAgentKeySaver(kw.StoreAgentKey)
	keyringSrv := httptest.NewServer(h)
	defer keyringSrv.Close()

	upURL, err := relay.CheckUpstream(keyringSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	rl := relay.New(upURL, map[string]string{"worker": tok})
	relaySrv := httptest.NewServer(rl)
	defer relaySrv.Close()

	cases := []struct {
		name       string
		ct         string
		origin     string
		secFetch   string
		wantStatus int
	}{
		{name: "simple text/plain POST", ct: "text/plain", wantStatus: http.StatusUnsupportedMediaType},
		{name: "cross-site Origin header", ct: "application/json", origin: "https://evil.example", wantStatus: http.StatusForbidden},
		{name: "Sec-Fetch-Site cross-site", ct: "application/json", secFetch: "cross-site", wantStatus: http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			audit.Reset()
			req, err := http.NewRequest(http.MethodPost, relaySrv.URL+"/worker/_keyring/keys/demo-api", strings.NewReader(`{"value":"sk-csrf-planted"}`))
			if err != nil {
				t.Fatal(err)
			}
			if tc.ct != "" {
				req.Header.Set("Content-Type", tc.ct)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.secFetch != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetch)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			disk, err := store.Load(storePath)
			if err != nil {
				t.Fatal(err)
			}
			if len(disk) != 0 {
				t.Fatalf("store modified through relay: %v", disk)
			}
			if strings.TrimSpace(audit.String()) == "" {
				t.Fatalf("expected audit entry for relay refusal")
			}
		})
	}
}

func TestStoreKeyCLINeverSendsACutValue(t *testing.T) {
	var sent []string
	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = append(sent, string(body))
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"service":"demo-api","key":"DEMO_KEY"}`)
	}))
	defer relaySrv.Close()
	store := func(input string) int {
		var stdout, stderr bytes.Buffer
		return run([]string{"store-key", "--role", "worker", "--service", "demo-api", "--relay", relaySrv.URL}, strings.NewReader(input), &stdout, &stderr)
	}
	for _, spaces := range []int{0, 4, 200, server.AgentKeyBodyLimit} {
		for _, size := range []int{server.AgentKeyMaxBytes + 1, server.AgentKeyMaxBytes + 500, 3 * server.AgentKeyBodyLimit} {
			if code := store(strings.Repeat(" ", spaces) + strings.Repeat("k", size)); code == 0 || len(sent) != 0 {
				t.Fatalf("%d spaces + %d byte key: exit %d, %d requests sent; want a refusal and none", spaces, size, code, len(sent))
			}
		}
	}
	key := strings.Repeat("k", server.AgentKeyMaxBytes)
	if code := store("    " + key + "\n"); code != 0 || len(sent) != 1 || !strings.Contains(sent[0], `"`+key+`"`) {
		t.Fatalf("largest allowed key: exit %d, %d requests; want it sent whole", code, len(sent))
	}
}

func TestStoreKeyCLIF2InvalidUTF8AndTrimming(t *testing.T) {
	t.Run("CLI refuses invalid UTF-8 before sending", func(t *testing.T) {
		called := false
		relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusCreated)
		}))
		defer relaySrv.Close()

		var stdout, stderr bytes.Buffer
		bad := "sk-cli-bad-\xff\xfe-utf8\n"
		code := run([]string{"store-key", "--role", "worker", "--service", "demo-api", "--relay", relaySrv.URL}, strings.NewReader(bad), &stdout, &stderr)
		if code == 0 {
			t.Fatalf("expected CLI to refuse invalid UTF-8")
		}
		if called {
			t.Fatalf("CLI sent HTTP request despite invalid UTF-8")
		}
		if strings.Contains(stdout.String()+stderr.String(), "sk-cli-bad-") {
			t.Fatalf("CLI output leaked secret prefix: %s", stderr.String())
		}
	})

	t.Run("CLI trims surrounding spaces and tabs", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "keys.json")
		metaPath := filepath.Join(dir, "keymeta.json")
		if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tok := "test-cli-trim-token-0123456789abcdef"
		sum := sha256.Sum256([]byte(tok))
		cfg := &policy.Config{
			Rules: policy.Rules{
				Listen:       "127.0.0.1:7701",
				AllowSources: []string{"127.0.0.1"},
				AuditLog:     filepath.Join(dir, "audit.jsonl"),
				AccessFile:   filepath.Join(dir, "access.json"),
			},
			AccessList: policy.AccessList{
				Services: map[string]policy.Service{
					"demo-api": {Base: "https://api.example.com", Key: "DEMO_KEY", Auth: policy.AuthBearer},
				},
				Roles: map[string]policy.Role{
					"worker": {
						TokenSHA256: hex.EncodeToString(sum[:]),
						Access:      map[string]policy.Access{"demo-api": {Methods: []string{"GET"}, Paths: []string{"/"}}},
					},
				},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		h := server.New(cfg, map[string]string{}, &bytes.Buffer{})
		kw := storeKeys{path: storePath, metaPath: metaPath, mu: &sync.Mutex{}, proxy: h}
		h.SetAgentKeySaver(kw.StoreAgentKey)
		keyringSrv := httptest.NewServer(h)
		defer keyringSrv.Close()
		upURL, _ := relay.CheckUpstream(keyringSrv.URL)
		relaySrv := httptest.NewServer(relay.New(upURL, map[string]string{"worker": tok}))
		defer relaySrv.Close()

		var stdout, stderr bytes.Buffer
		code := run([]string{"store-key", "--role", "worker", "--service", "demo-api", "--relay", relaySrv.URL}, strings.NewReader(" \t sk-cli-trimmed \t\r\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("store-key failed (%d): %s", code, stderr.String())
		}
		disk, err := store.Load(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if disk["DEMO_KEY"] != "sk-cli-trimmed" {
			t.Fatalf("stored = %q, want sk-cli-trimmed", disk["DEMO_KEY"])
		}
	})
}

func TestStoreKeysF3F4F7EndToEnd(t *testing.T) {
	newCfg := func(t *testing.T, dir, keyName string) (*policy.Config, string) {
		t.Helper()
		tok := "test-f347-token-0123456789abcdef"
		sum := sha256.Sum256([]byte(tok))
		cfg := &policy.Config{
			Rules: policy.Rules{
				Listen:       "127.0.0.1:7701",
				AllowSources: []string{"127.0.0.1"},
				AuditLog:     filepath.Join(dir, "audit.jsonl"),
				AccessFile:   filepath.Join(dir, "access.json"),
			},
			AccessList: policy.AccessList{
				Services: map[string]policy.Service{
					"svc": {Base: "https://api.example.com", Key: keyName, Auth: policy.AuthBearer},
				},
				Roles: map[string]policy.Role{
					"a1": {
						TokenSHA256: hex.EncodeToString(sum[:]),
						Access:      map[string]policy.Access{"svc": {Methods: []string{"GET"}, Paths: []string{"/"}}},
					},
				},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		return cfg, tok
	}

	t.Run("F3 store failure audits error without secret", func(t *testing.T) {
		dir := t.TempDir()
		// Make storePath a directory so store.Load fails with "is not a regular file".
		storePath := filepath.Join(dir, "keys-dir")
		if err := os.Mkdir(storePath, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg, tok := newCfg(t, dir, "SVC_KEY")
		var audit bytes.Buffer
		h := server.New(cfg, map[string]string{}, &audit)
		kw := storeKeys{path: storePath, metaPath: filepath.Join(dir, "keymeta.json"), mu: &sync.Mutex{}, proxy: h}
		h.SetAgentKeySaver(kw.StoreAgentKey)

		const secret = "sk-real-store-err-secret"
		req := httptest.NewRequest(http.MethodPost, server.KeysPrefix+"svc", strings.NewReader(`{"value":"`+secret+`"}`))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(server.TokenHeader, tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)

		if w.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body = %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "regular file") {
			t.Fatalf("agent response leaked store error: %s", w.Body.String())
		}
		if !strings.Contains(audit.String(), "not a regular file") {
			t.Fatalf("audit missing store error: %s", audit.String())
		}
		if strings.Contains(w.Body.String()+audit.String(), secret) {
			t.Fatalf("response or audit leaked secret")
		}
	})

	t.Run("F3 note failure keeps 201 and audits stored-by failure", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "keys.json")
		if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Make metaPath a directory so NoteAgentKeyChange fails while store write succeeds.
		metaPath := filepath.Join(dir, "keymeta-dir")
		if err := os.Mkdir(metaPath, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg, tok := newCfg(t, dir, "SVC_KEY")
		var audit bytes.Buffer
		h := server.New(cfg, map[string]string{}, &audit)
		kw := storeKeys{path: storePath, metaPath: metaPath, mu: &sync.Mutex{}, proxy: h}
		h.SetAgentKeySaver(kw.StoreAgentKey)

		const secret = "sk-real-note-err-secret"
		req := httptest.NewRequest(http.MethodPost, server.KeysPrefix+"svc", strings.NewReader(`{"value":"`+secret+`"}`))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(server.TokenHeader, tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)

		if w.Code != http.StatusCreated {
			t.Fatalf("status = %d, want 201; body = %s", w.Code, w.Body.String())
		}
		disk, err := store.Load(storePath)
		if err != nil || disk["SVC_KEY"] != secret {
			t.Fatalf("store = %v err=%v, want %q", disk, err, secret)
		}
		if !strings.Contains(audit.String(), `\"stored by\" note could not be saved`) {
			t.Fatalf("audit missing stored-by note warning: %s", audit.String())
		}
		if strings.Contains(w.Body.String()+audit.String(), secret) {
			t.Fatalf("response or audit leaked secret")
		}
	})

	t.Run("F4 KEY.part records AddedBy under base name", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "keys.json")
		metaPath := filepath.Join(dir, "keymeta.json")
		if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, tok := newCfg(t, dir, "PARTKEY.api")
		h := server.New(cfg, map[string]string{}, &bytes.Buffer{})
		kw := storeKeys{path: storePath, metaPath: metaPath, mu: &sync.Mutex{}, proxy: h}
		if _, err := kw.StoreAgentKey(tok, "svc", "sk-part-val", time.Now()); err != nil {
			t.Fatalf("StoreAgentKey: %v", err)
		}
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			t.Fatal(err)
		}
		var meta map[string]dashboardpkg.KeyMeta
		if err := json.Unmarshal(raw, &meta); err != nil {
			t.Fatal(err)
		}
		if meta["PARTKEY"].AddedBy != "a1" {
			t.Fatalf("meta[PARTKEY].AddedBy = %q, want a1 (meta=%+v)", meta["PARTKEY"].AddedBy, meta)
		}
		if _, wrong := meta["PARTKEY.api"]; wrong {
			t.Fatalf("meta should not contain PARTKEY.api: %+v", meta)
		}
	})

	t.Run("F7 locked StoreAgentKey stores normalized value", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "keys.json")
		metaPath := filepath.Join(dir, "keymeta.json")
		if err := os.WriteFile(storePath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, tok := newCfg(t, dir, "SVC_KEY")
		h := server.New(cfg, map[string]string{}, &bytes.Buffer{})
		kw := storeKeys{path: storePath, metaPath: metaPath, mu: &sync.Mutex{}, proxy: h}
		if _, err := kw.StoreAgentKey(tok, "svc", " \t sk-direct-unnorm \t\r\n", time.Now()); err != nil {
			t.Fatalf("StoreAgentKey: %v", err)
		}
		disk, err := store.Load(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if disk["SVC_KEY"] != "sk-direct-unnorm" {
			t.Fatalf("stored = %q, want %q", disk["SVC_KEY"], "sk-direct-unnorm")
		}
	})
}

func TestStoreKeyTerminalPromptRefusesLongValue(t *testing.T) {
	orig := isTerminalReader
	t.Cleanup(func() { isTerminalReader = orig })

	t.Run("prompt refuses value at or above limit", func(t *testing.T) {
		isTerminalReader = func(io.Reader) bool { return true }
		for _, n := range []int{agentKeyPromptLimit, 1024, 4095} {
			val := strings.Repeat("a", n)
			var stdout, stderr bytes.Buffer
			code := run([]string{"store-key", "--role", "worker", "--service", "demo-api", "--relay", "http://127.0.0.1:1"}, strings.NewReader(val+"\n"), &stdout, &stderr)
			if code == 0 {
				t.Fatalf("len=%d: expected refusal, got exit 0", n)
			}
			if !strings.Contains(stderr.String(), "pipe") {
				t.Fatalf("len=%d: stderr = %q, want pipe guidance", n, stderr.String())
			}
			if strings.Contains(stderr.String(), val[:32]) {
				t.Fatalf("len=%d: stderr leaked key value", n)
			}
		}
	})

	t.Run("prompt accepts short value", func(t *testing.T) {
		isTerminalReader = func(io.Reader) bool { return true }
		var stderr bytes.Buffer
		got, err := readAgentKeyStdin(strings.NewReader("sk-short-prompt-key\n"), &stderr, "demo-api")
		if err != nil {
			t.Fatalf("readAgentKeyStdin: %v", err)
		}
		if got != "sk-short-prompt-key" {
			t.Fatalf("got %q, want sk-short-prompt-key", got)
		}
	})

	t.Run("pipe accepts long value", func(t *testing.T) {
		isTerminalReader = func(io.Reader) bool { return false }
		long := strings.Repeat("b", 2000)
		var stderr bytes.Buffer
		got, err := readAgentKeyStdin(strings.NewReader(long+"\n"), &stderr, "demo-api")
		if err != nil {
			t.Fatalf("readAgentKeyStdin pipe: %v", err)
		}
		if strings.TrimSpace(got) != long {
			t.Fatalf("pipe len = %d, want %d", len(strings.TrimSpace(got)), len(long))
		}
	})
}

func extractCSRF(t *testing.T, html string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(html, marker)
	if i < 0 {
		t.Fatalf("no csrf token found in page")
	}
	rest := html[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatalf("unterminated csrf token")
	}
	return rest[:j]
}
