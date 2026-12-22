package dashboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/admin"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	listen   = "127.0.0.1:7702"
	origin   = "http://127.0.0.1:7702"
	password = "dashboard test password"
	token    = "role-token-phobos-0123456789"
	oldValue = "sk-dash-old-VALUE-0123456789"
	newValue = "sk-dash-new-VALUE-9876543210"
)

type env struct {
	t        *testing.T
	backend  *Backend
	admin    *admin.Server
	proxy    *server.Handler
	audit    *bytes.Buffer
	now      *time.Time
	cookie   string
	csrf     string
	seenAuth atomic.Value // last Authorization the fake service got
	status   atomic.Int32 // what the fake service answers
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t}
	e.status.Store(200)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.seenAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(int(e.status.Load()))
		// Echo the key, as a careless API might.
		_, _ = io.WriteString(w, "echo "+r.Header.Get("Authorization"))
	}))
	t.Cleanup(api.Close)
	dir := t.TempDir()
	// The fake service is also the relay's notify listener; the notice
	// token is not stored until a test stores it.
	rules := policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{"127.0.0.1"}, AuditLog: filepath.Join(dir, "audit.log"), AccessFile: filepath.Join(dir, "access.json"),
		Notify: &policy.Notify{Channel: policy.NotifyGram, URL: api.URL + "/notify", TokenKey: noticeTokenKey}}
	sum := sha256.Sum256([]byte(token))
	access := policy.AccessList{
		Services: map[string]policy.Service{"api": {Base: api.URL, Key: "API_KEY", Auth: policy.AuthBearer, TestPath: "/v1/check"}},
		Roles:    map[string]policy.Role{"phobos": {TokenSHA256: hex.EncodeToString(sum[:]), Access: map[string]policy.Access{"api": {Paths: []string{"/v1"}}}}},
	}
	cfg, err := policy.SaveAccess(rules, access)
	if err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "keys.json")
	if err := store.Set(storePath, "API_KEY", oldValue); err != nil {
		t.Fatal(err)
	}
	keys, _ := store.Load(storePath)
	e.audit = &bytes.Buffer{}
	e.proxy = server.New(cfg, keys, e.audit)
	line, _ := admin.NewPasswordHash(password, 1000)
	hash, _ := admin.ParsePasswordHash(line)
	e.admin = admin.New(listen, hash, e.audit)
	now := time.Now().UTC()
	e.now = &now
	clock := func() time.Time { return *e.now }
	e.admin.SetClock(clock)
	e.backend = &Backend{Mu: &sync.Mutex{}, StorePath: storePath, MetaPath: filepath.Join(dir, "keymeta.json"), Proxy: e.proxy, Admin: e.admin, Now: clock}
	Register(e.backend)
	e.login()
	return e
}

func (e *env) request(method, path string, form url.Values) *httptest.ResponseRecorder {
	var body io.Reader = http.NoBody
	if form != nil {
		form.Set("csrf", e.csrf)
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.Host = listen
	if method != "GET" {
		r.Header.Set("Origin", origin)
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if e.cookie != "" {
		r.AddCookie(&http.Cookie{Name: "keyring_session", Value: e.cookie})
	}
	w := httptest.NewRecorder()
	e.admin.ServeHTTP(w, r)
	return w
}

func (e *env) login() {
	w := e.request("POST", "/login", url.Values{"password": {password}})
	for _, c := range w.Result().Cookies() {
		if c.Name == "keyring_session" {
			e.cookie = c.Value
		}
	}
	if e.cookie == "" {
		e.t.Fatalf("login failed: %d", w.Code)
	}
	e.csrf = e.admin.CSRF(e.cookie)
}

// everyPage fetches every page a user can see and returns the combined HTML.
func (e *env) everyPage(names ...string) string {
	var all strings.Builder
	for _, p := range append([]string{"/keys", "/keys?q=api", "/new/key"}, names...) {
		w := e.request("GET", p, nil)
		all.WriteString(w.Body.String())
	}
	return all.String()
}

func (e *env) proxyCall() int {
	r := httptest.NewRequest("GET", "/api/v1/x", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set(server.TokenHeader, token)
	w := httptest.NewRecorder()
	e.proxy.ServeHTTP(w, r)
	return w.Code
}

// reload puts the access file and the store on disk in force with the
// running rules, as serve does on SIGHUP: a stored Bitcoin key a proxy
// service would use is refused at request time.
func (e *env) reload(t *testing.T) {
	t.Helper()
	access, err := policy.LoadAccess(e.backend.rules().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Rules: e.backend.rules(), AccessList: access}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(cfg, keys)
}

func TestKeysPageListsWithoutValues(t *testing.T) {
	e := newEnv(t)
	e.proxyCall()
	w := e.request("GET", "/keys", nil)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "API_KEY") || !strings.Contains(body, `href="/agents/phobos"`) || !strings.Contains(body, "just now") {
		t.Fatalf("keys page %d:\n%s", w.Code, body)
	}
	if strings.Contains(e.everyPage("/keys/API_KEY"), oldValue) {
		t.Fatal("a page shows the key value")
	}
	if w := e.request("GET", "/", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys" {
		t.Fatalf("home: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// addAndConnect adds a key (name and value only), then connects it.
func (e *env) addAndConnect(name, value string, connect url.Values) (add, conn *httptest.ResponseRecorder) {
	add = e.request("POST", "/keys", url.Values{"name": {name}, "value": {value}, "password": {password}})
	connect.Set("password", password)
	conn = e.request("POST", "/keys/"+name+"/connect", connect)
	return add, conn
}

func TestAddKeyNeedsOnlyNameAndValueAndConnectsLater(t *testing.T) {
	e := newEnv(t)
	const value = "sk-added-VALUE-abcdef012345"
	before, _ := os.ReadFile(e.proxy.Config().AccessFile)
	w := e.request("POST", "/keys", url.Values{"name": {"TAVILY_API_KEY"}, "value": {value}, "password": {password}})
	if w.Code != http.StatusSeeOther || strings.Contains(w.Body.String(), value) {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	keys, _ := store.Load(e.backend.StorePath)
	if keys["TAVILY_API_KEY"] != value {
		t.Fatal("value not stored")
	}
	if after, _ := os.ReadFile(e.proxy.Config().AccessFile); !bytes.Equal(before, after) {
		t.Fatal("adding a key changed the access file")
	}
	// The key page suggests the API from the name.
	page := e.request("GET", "/keys/TAVILY_API_KEY", nil).Body.String()
	if !strings.Contains(page, `value="tavily" selected`) || !strings.Contains(page, `value="https://api.tavily.com"`) || !strings.Contains(page, "not connected yet") {
		t.Fatalf("key page does not suggest Tavily:\n%s", page)
	}
	w = e.request("POST", "/keys/TAVILY_API_KEY/connect", url.Values{"preset": {"tavily"}, "service": {"tavily"}, "base": {"https://api.tavily.com"},
		"auth": {"bearer"}, "test_path": {"/usage"}, "password": {password}})
	if w.Header().Get("Location") != "/keys/TAVILY_API_KEY?done=connected" {
		t.Fatalf("connect: %d %s", w.Code, w.Body.String())
	}
	if svc, ok := e.proxy.Config().Services["tavily"]; !ok || svc.Key != "TAVILY_API_KEY" || svc.TestPath != "/usage" {
		t.Fatalf("service not added to the running proxy: %+v", e.proxy.Config().Services)
	}
	if strings.Contains(e.everyPage("/keys/TAVILY_API_KEY"), value) || strings.Contains(e.audit.String(), value) {
		t.Fatal("the value appears in a page or the audit log")
	}
	for _, ev := range []string{`"admin":"key_added"`, `"admin":"key_connected"`} {
		if !strings.Contains(e.audit.String(), ev) {
			t.Fatalf("audit lacks %s: %s", ev, e.audit.String())
		}
	}
}

func TestConnectTakesSettingsPastedFromAnAgent(t *testing.T) {
	e := newEnv(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("CF-R2-Jurisdiction") != "default" || r.Header.Get("X-Acme-Key") != "sk-acme-0123456789" {
			t.Error("owner-pasted service lost its fixed header or stored credential")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	_, w := e.addAndConnect("ACME_KEY", "sk-acme-0123456789", url.Values{
		"pasted": {`{"service":"acme","base":"` + up.URL + `","auth":"header","header":"X-Acme-Key","test_path":"/v1/ping","fixed_headers":{"CF-R2-Jurisdiction":"default"}}`}})
	if w.Header().Get("Location") != "/keys/ACME_KEY?done=connected" {
		t.Fatalf("connect with pasted settings: %d %s", w.Code, w.Body.String())
	}
	svc := e.proxy.Config().Services["acme"]
	if svc.Key != "ACME_KEY" || svc.Auth != "header" || svc.Header != "X-Acme-Key" || svc.Base != up.URL {
		t.Fatalf("service from pasted settings: %+v", svc)
	}
	if status, err := e.proxy.TestKey(context.Background(), e.proxy.TestView(map[string]string{svc.Key: "sk-acme-0123456789"}), "acme"); err != nil || status != http.StatusNoContent {
		t.Fatalf("owner-pasted service cannot reach configured upstream: %d %v", status, err)
	}
	for _, role := range e.proxy.Config().Roles {
		if _, granted := role.Access["acme"]; granted {
			t.Fatal("connecting a key implicitly granted agent access")
		}
	}
	// A pinned self-signed service, pasted and typed; the pin reaches the
	// access file the running proxy loads.
	pin := strings.Repeat("5a", 32)
	w = e.request("POST", "/keys/ACME_KEY/connect", url.Values{"password": {password},
		"pasted": {`{"service":"mac","base":"https://100.111.92.43:9443","auth":"bearer","test_path":"/v1/capabilities","tls_pin_sha256":"` + pin + `"}`}})
	if w.Header().Get("Location") != "/keys/ACME_KEY?done=connected" {
		t.Fatalf("connect with pasted pin: %d %s", w.Code, w.Body.String())
	}
	w = e.request("POST", "/keys/ACME_KEY/connect", url.Values{"password": {password}, "service": {"mac2"},
		"base": {"https://100.111.92.43:9443"}, "auth": {"bearer"}, "tls_pin_sha256": {pin}})
	if w.Header().Get("Location") != "/keys/ACME_KEY?done=connected" {
		t.Fatalf("connect with typed pin: %d %s", w.Code, w.Body.String())
	}
	saved, _ := os.ReadFile(e.proxy.Config().AccessFile)
	if strings.Count(string(saved), `"tls_pin_sha256": "`+pin+`"`) != 2 {
		t.Fatalf("pins not saved: %s", saved)
	}
	w = e.request("POST", "/keys/ACME_KEY/connect", url.Values{"password": {password}, "service": {"mac3"},
		"base": {"https://100.111.92.43:9443"}, "auth": {"bearer"}, "tls_pin_sha256": {"not-hex"}})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed pin: %d", w.Code)
	}
	for name, pasted := range map[string]string{
		"not json":      `service: acme2`,
		"unknown field": `{"service":"acme2","base":"https://api.acme.example","auth":"bearer","keys":"OTHER_KEY"}`,
		"another key":   `{"service":"acme2","base":"https://api.acme.example","auth":"bearer","key":"OTHER_KEY"}`,
		"trailing text": `{"service":"acme2","base":"https://api.acme.example","auth":"bearer"} {"x":1}`,
		"stray brace":   `{"service":"acme2","base":"https://api.acme.example","auth":"bearer"}}`,
	} {
		w := e.request("POST", "/keys/ACME_KEY/connect", url.Values{"pasted": {pasted}, "password": {password}})
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, w.Code)
		}
	}
	if _, ok := e.proxy.Config().Services["acme2"]; ok {
		t.Fatal("refused settings were applied")
	}
}

func TestRefusedAddOrConnectLeavesNothingBehind(t *testing.T) {
	e := newEnv(t)
	before, _ := os.ReadFile(e.proxy.Config().AccessFile)
	_, w := e.addAndConnect("BAD_KEY", "sk-bad-VALUE-0123456789", url.Values{"service": {"bad"}, "base": {"http://example.com"}, "auth": {"bearer"}})
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "sk-bad-VALUE") {
		t.Fatalf("plain-http service: %d", w.Code)
	}
	if after, _ := os.ReadFile(e.proxy.Config().AccessFile); !bytes.Equal(before, after) {
		t.Fatal("access file changed by a refused connect")
	}
	if _, w := e.addAndConnect("BAD_KEY", "x", url.Values{"service": {"api"}, "base": {"https://example.com"}, "auth": {"bearer"}}); w.Code != http.StatusConflict {
		t.Fatalf("service name taken: %d, want 409", w.Code)
	}
	if w := e.request("POST", "/keys/GHOST_KEY/connect", url.Values{"service": {"ghost"}, "base": {"https://example.com"}, "auth": {"bearer"}, "password": {password}}); w.Code != http.StatusNotFound {
		t.Fatalf("connect an unknown key: %d, want 404", w.Code)
	}
	if w := e.request("POST", "/keys", url.Values{"name": {"API_KEY"}, "value": {"x"}, "password": {password}}); w.Code != http.StatusConflict {
		t.Fatalf("existing name: %d, want 409", w.Code)
	}
	if w := e.request("POST", "/keys", url.Values{"name": {"1bad"}, "value": {"x"}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("bad name: %d", w.Code)
	}
}

func TestConnectNeedsThePassword(t *testing.T) {
	e := newEnv(t)
	e.request("POST", "/keys", url.Values{"name": {"ACME_KEY"}, "value": {"sk-acme-0123456789"}, "password": {password}})
	w := e.request("POST", "/keys/ACME_KEY/connect", url.Values{"service": {"acme"}, "base": {"https://api.acme.example"}, "auth": {"bearer"}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("connect without password: %d, want 403", w.Code)
	}
	if _, ok := e.proxy.Config().Services["acme"]; ok {
		t.Fatal("connected without the password")
	}
}

func TestAddedKeyServesAServiceWaitingForIt(t *testing.T) {
	e := newEnv(t)
	// The access file already names a key that is not stored yet: its calls
	// answer 503 until the key is added, then work without a reload.
	if err := store.Delete(e.backend.StorePath, "API_KEY"); err != nil {
		t.Fatal(err)
	}
	keys, _ := store.Load(e.backend.StorePath)
	e.proxy.Swap(e.proxy.Config(), keys)
	if code := e.proxyCall(); code != http.StatusServiceUnavailable {
		t.Fatalf("before: %d, want 503", code)
	}
	e.request("POST", "/keys", url.Values{"name": {"API_KEY"}, "value": {newValue}, "password": {password}})
	if code := e.proxyCall(); code != 200 || e.seenAuth.Load() != "Bearer "+newValue {
		t.Fatalf("after adding the key: %d %v", code, e.seenAuth.Load())
	}
}

func TestSensitiveChangesNeedThePasswordEveryTime(t *testing.T) {
	e := newEnv(t) // just logged in: that alone must not be enough
	if w := e.request("POST", "/keys", url.Values{"name": {"NEW_KEY"}, "value": {"v-0123456789"}}); w.Code != http.StatusForbidden {
		t.Fatalf("add without password: %d, want 403", w.Code)
	}
	w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}})
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=password") {
		t.Fatalf("replace without password: %d %s", w.Code, loc)
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["API_KEY"] != oldValue {
		t.Fatal("replaced without the password")
	}
	if w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}, "password": {"wrong password here"}}); !strings.Contains(w.Header().Get("Location"), "error=password") {
		t.Fatal("wrong password accepted")
	}
	if w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}, "password": {password}}); !strings.Contains(w.Header().Get("Location"), "done=replaced") {
		t.Fatalf("with password: %s", w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/API_KEY/delete", url.Values{"confirm_in_use": {"yes"}}); !strings.Contains(w.Header().Get("Location"), "error=password") {
		t.Fatalf("delete right after a confirmed change, without password: %s", w.Header().Get("Location"))
	}
}

func TestReplaceTakesEffectAndClearsLeaked(t *testing.T) {
	e := newEnv(t)
	if code := e.proxyCall(); code != 200 || e.seenAuth.Load() != "Bearer "+oldValue {
		t.Fatalf("before: %d %v", code, e.seenAuth.Load())
	}
	if w := e.request("POST", "/keys/API_KEY/leaked", url.Values{}); !strings.Contains(w.Header().Get("Location"), "error=password") {
		t.Fatalf("marked leaked without the password: %s", w.Header().Get("Location"))
	}
	e.request("POST", "/keys/API_KEY/leaked", url.Values{"password": {password}})
	if !strings.Contains(e.request("GET", "/keys", nil).Body.String(), "Leaked") {
		t.Fatal("leaked flag not shown")
	}
	e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}, "password": {password}})
	if code := e.proxyCall(); code != 200 || e.seenAuth.Load() != "Bearer "+newValue {
		t.Fatalf("after replace the proxy sent %v", e.seenAuth.Load())
	}
	page := e.request("GET", "/keys", nil).Body.String()
	if strings.Contains(page, "Leaked") || !strings.Contains(page, "Not tested") {
		t.Fatal("replace did not clear the leaked flag")
	}
	if strings.Contains(e.everyPage("/keys/API_KEY"), newValue) {
		t.Fatal("new value shown")
	}
}

func TestTestButtonStoresStatusWithoutTheBody(t *testing.T) {
	e := newEnv(t)
	e.status.Store(401)
	w := e.request("POST", "/keys/API_KEY/test", url.Values{})
	if !strings.Contains(w.Header().Get("Location"), "done=tested") {
		t.Fatalf("test: %d %s", w.Code, w.Header().Get("Location"))
	}
	page := e.request("GET", "/keys/API_KEY", nil).Body.String()
	if !strings.Contains(page, "Failing: 401 Unauthorized") || strings.Contains(page, oldValue) || strings.Contains(page, "echo") {
		t.Fatalf("after failing test:\n%s", page)
	}
	e.status.Store(200)
	e.request("POST", "/keys/API_KEY/test", url.Values{})
	if !strings.Contains(e.request("GET", "/keys", nil).Body.String(), "Working") {
		t.Fatal("working status not stored")
	}
	if e.seenAuth.Load() != "Bearer "+oldValue {
		t.Fatal("test did not send the key the way the proxy does")
	}
}

func TestDeleteInUseNeedsConfirmation(t *testing.T) {
	e := newEnv(t)
	if w := e.request("POST", "/keys/API_KEY/delete", url.Values{"password": {password}}); !strings.Contains(w.Header().Get("Location"), "error=in-use") {
		t.Fatalf("delete in use: %s", w.Header().Get("Location"))
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["API_KEY"] == "" {
		t.Fatal("deleted without confirmation")
	}
	if w := e.request("POST", "/keys/API_KEY/delete", url.Values{"confirm_in_use": {"yes"}, "password": {password}}); !strings.Contains(w.Header().Get("Location"), "done=deleted") {
		t.Fatalf("confirmed delete: %s", w.Header().Get("Location"))
	}
	if code := e.proxyCall(); code != http.StatusServiceUnavailable {
		t.Fatalf("proxy after delete: %d, want 503", code)
	}
	if !strings.Contains(e.request("GET", "/keys", nil).Body.String(), "No value stored") {
		t.Fatal("deleted key not shown as missing")
	}
}

func TestRemoveCompletely(t *testing.T) {
	for _, missing := range []bool{false, true} {
		label := "stored"
		if missing {
			label = "already-deleted"
		}
		t.Run(label, func(t *testing.T) {
			e := newEnv(t)
			next, err := policy.LoadAccess(e.backend.rules().AccessFile)
			if err != nil {
				t.Fatal(err)
			}
			// Both services using this key must go; another service and its
			// credential and role grant must survive.
			next.Services["alias"] = next.Services["api"]
			other := next.Services["api"]
			other.Key = "OTHER_KEY"
			next.Services["other"] = other
			next.Roles["phobos"].Access["alias"] = policy.Access{Paths: []string{"/"}}
			next.Roles["phobos"].Access["other"] = policy.Access{Paths: []string{"/"}}
			if err := store.Set(e.backend.StorePath, "OTHER_KEY", newValue); err != nil {
				t.Fatal(err)
			}
			if err := e.backend.saveAndApply(next); err != nil {
				t.Fatal(err)
			}
			if err := e.backend.saveMeta(map[string]KeyMeta{"API_KEY": {LeakedAt: e.now}, "OTHER_KEY": {LeakedAt: e.now}}); err != nil {
				t.Fatal(err)
			}
			if missing {
				w := e.request("POST", "/keys/API_KEY/delete", url.Values{"password": {password}, "confirm_in_use": {"yes"}})
				if w.Code != http.StatusSeeOther {
					t.Fatalf("delete value: %d", w.Code)
				}
			}
			for _, form := range []url.Values{
				{"remove_services": {"yes"}, "confirm_in_use": {"yes"}},
				{"remove_services": {"yes"}, "password": {password}},
			} {
				w := e.request("POST", "/keys/API_KEY/delete", form)
				if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=") {
					t.Fatalf("unconfirmed removal: %d %s", w.Code, w.Header().Get("Location"))
				}
				if _, ok := e.proxy.Config().Services["api"]; !ok {
					t.Fatal("removed service without password and in-use confirmation")
				}
			}
			w := e.request("POST", "/keys/API_KEY/delete", url.Values{
				"password": {password}, "confirm_in_use": {"yes"}, "remove_services": {"yes"},
			})
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys?done=deleted" {
				t.Fatalf("remove completely: %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
			}
			if code := e.proxyCall(); code != http.StatusForbidden {
				t.Fatalf("removed service still callable: %d", code)
			}
			access, err := policy.LoadAccess(e.backend.rules().AccessFile)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range []policy.AccessList{access, e.proxy.Config().AccessList} {
				if len(a.Services) != 1 || a.Services["other"].Key != "OTHER_KEY" {
					t.Fatalf("services after removal: %+v", a.Services)
				}
				role := a.Roles["phobos"]
				if len(role.Access) != 1 || role.Access["other"].Paths[0] != "/" || role.TokenSHA256 == "" {
					t.Fatalf("unrelated role access changed: %+v", role)
				}
			}
			keys, err := store.Load(e.backend.StorePath)
			if err != nil || len(keys) != 1 || keys["OTHER_KEY"] != newValue {
				t.Fatalf("wrong keys left: %v", err)
			}
			meta, err := e.backend.loadMeta()
			if err != nil || len(meta) != 1 || meta["OTHER_KEY"].LeakedAt == nil {
				t.Fatalf("wrong metadata left: %+v %v", meta, err)
			}
			// Reload from disk as serve/SIGHUP would: the row must not return.
			e.reload(t)
			if w := e.request("GET", "/keys/API_KEY", nil); w.Code != http.StatusNotFound {
				t.Fatalf("removed detail page: %d", w.Code)
			}
			if strings.Contains(e.request("GET", "/keys", nil).Body.String(), "API_KEY") {
				t.Fatal("removed key returned to the dashboard after reload")
			}
			if strings.Contains(e.audit.String(), oldValue) || strings.Contains(e.audit.String(), newValue) {
				t.Fatal("removal leaked a credential in the audit log")
			}
		})
	}
}

func TestPagesNeedALoggedInSession(t *testing.T) {
	e := newEnv(t)
	e.cookie = ""
	if w := e.request("GET", "/keys", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("keys without session: %d", w.Code)
	}
	if w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}}); w.Code != http.StatusUnauthorized {
		t.Fatalf("replace without session: %d", w.Code)
	}
	if keys, _ := store.Load(e.backend.StorePath); keys["API_KEY"] != oldValue {
		t.Fatal("changed without a session")
	}
}

func TestChangesKeepRulesReloadedSinceStart(t *testing.T) {
	e := newEnv(t)
	// A SIGHUP reload narrowed allow_sources after the dashboard started.
	cfg := e.proxy.Config()
	narrowed := *cfg
	narrowed.AllowSources = []string{"127.0.0.9"}
	if err := narrowed.Validate(); err != nil {
		t.Fatal(err)
	}
	keys, _ := store.Load(e.backend.StorePath)
	e.proxy.Swap(&narrowed, keys)
	if code := e.proxyCall(); code != http.StatusForbidden {
		t.Fatalf("after the reload: %d, want 403", code)
	}
	e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}, "password": {password}})
	if code := e.proxyCall(); code != http.StatusForbidden {
		t.Fatalf("a dashboard change reopened the reloaded source list: %d", code)
	}
}

func TestTestResultOfAReplacedValueIsDropped(t *testing.T) {
	e := newEnv(t)
	started, release := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	}))
	defer slow.Close()
	access, _ := policy.LoadAccess(e.proxy.Config().AccessFile)
	svc := access.Services["api"]
	svc.Base = slow.URL
	access.Services["api"] = svc
	if _, err := policy.SaveAccess(e.proxy.Config().Rules, access); err != nil {
		t.Fatal(err)
	}
	e.reload(t)
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- e.request("POST", "/keys/API_KEY/test", url.Values{}) }()
	<-started
	e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}, "password": {password}})
	close(release)
	if w := <-done; !strings.Contains(w.Header().Get("Location"), "error=changed") {
		t.Fatalf("test finishing after a replace: %s", w.Header().Get("Location"))
	}
	if !strings.Contains(e.request("GET", "/keys", nil).Body.String(), "Not tested") {
		t.Fatal("the replaced value shows a result it never had")
	}
}

func TestChangesToUnknownKeysAreRefused(t *testing.T) {
	e := newEnv(t)
	before, _ := os.ReadFile(e.backend.StorePath)
	for _, action := range []string{"leaked", "replace", "delete"} {
		w := e.request("POST", "/keys/GHOST_KEY/"+action, url.Values{"value": {newValue}, "password": {password}, "confirm_in_use": {"yes"}})
		if w.Code != http.StatusNotFound && !strings.Contains(w.Header().Get("Location"), "error=no-value") {
			t.Errorf("%s on an unknown key: %d %s", action, w.Code, w.Header().Get("Location"))
		}
	}
	if after, _ := os.ReadFile(e.backend.StorePath); !bytes.Equal(before, after) {
		t.Fatal("the store changed")
	}
	if _, err := os.Stat(e.backend.MetaPath); err == nil {
		if raw, _ := os.ReadFile(e.backend.MetaPath); strings.Contains(string(raw), "GHOST_KEY") {
			t.Fatal("keymeta.json holds an unknown key")
		}
	}
}

func TestKeyNamedNewHasADetailPage(t *testing.T) {
	e := newEnv(t)
	if err := store.Set(e.backend.StorePath, "new", "sk-named-new-0123456789"); err != nil {
		t.Fatal(err)
	}
	if body := e.request("GET", "/keys/new", nil).Body.String(); !strings.Contains(body, "<h2>new") && !strings.Contains(body, ">new<") {
		t.Fatalf("/keys/new is not the key's page:\n%s", body)
	}
	if w := e.request("GET", "/new/key", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Add a key") {
		t.Fatalf("add form: %d", w.Code)
	}
}

// rowOrder returns the key names in the order the keys table lists them.
func rowOrder(page string) []string {
	var out []string
	for _, part := range strings.Split(page, `<a class="kname" href="/keys/`)[1:] {
		out = append(out, part[:strings.Index(part, `"`)])
	}
	return out
}

func TestKeysTableFiltersSortsAndShowsDetails(t *testing.T) {
	e := newEnv(t)
	for _, k := range []string{"AAA_UNUSED_KEY", "ZZZ_UNUSED_KEY"} {
		e.request("POST", "/keys", url.Values{"name": {k}, "value": {"sk-" + k + "-0123456789"}, "password": {password}})
	}
	e.proxyCall()
	e.proxyCall()
	page := e.request("GET", "/keys", nil).Body.String()
	if got := rowOrder(page); strings.Join(got, ",") != "AAA_UNUSED_KEY,API_KEY,ZZZ_UNUSED_KEY" {
		t.Fatalf("default order %v, want by name", got)
	}
	// API_KEY: limited access for phobos (amber chip), 2 calls in its 7-day chart.
	if !strings.Contains(page, `class="chip lim" href="/agents/phobos"`) || !strings.Contains(page, `title="2 calls in 7 days"`) {
		t.Fatalf("details missing:\n%s", page)
	}
	// Keys added here carry the date; the fixture's API_KEY does not.
	if !strings.Contains(page, e.now.UTC().Format("2 Jan 2006")) || !strings.Contains(page, `<td class="mute">—</td>`) {
		t.Fatalf("updated column wrong:\n%s", page)
	}
	if got := rowOrder(e.request("GET", "/keys?sort=today&desc=1", nil).Body.String()); got[0] != "API_KEY" {
		t.Fatalf("by calls today, most first: %v", got)
	}
	if got := rowOrder(e.request("GET", "/keys?sort=name&desc=1", nil).Body.String()); strings.Join(got, ",") != "ZZZ_UNUSED_KEY,API_KEY,AAA_UNUSED_KEY" {
		t.Fatalf("by name, reversed: %v", got)
	}
	// Sort links keep the filter and search, not a one-time notice.
	if page := e.request("GET", "/keys?show=unused&q=unused&done=deleted", nil).Body.String(); !strings.Contains(page, `href="/keys?desc=1&amp;q=unused&amp;show=unused&amp;sort=today"`) || strings.Contains(page, "sort=today&amp;done") || strings.Contains(page, "done=deleted&amp;") {
		t.Fatalf("sort link:\n%s", page)
	}
	unused := e.request("GET", "/keys?show=unused", nil).Body.String()
	if got := rowOrder(unused); strings.Join(got, ",") != "AAA_UNUSED_KEY,ZZZ_UNUSED_KEY" || !strings.Contains(unused, `Unused <b>2</b>`) {
		t.Fatalf("unused filter: %v", got)
	}
	// Replacing a value moves its date; a test result does not wipe it.
	*e.now = e.now.Add(20 * time.Minute)
	e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {newValue}, "password": {password}})
	e.request("POST", "/keys/API_KEY/test", url.Values{})
	meta, err := e.backend.loadMeta()
	if err != nil {
		t.Fatal(err)
	}
	if m := meta["API_KEY"]; m.UpdatedAt == nil || !m.UpdatedAt.Equal(e.now.UTC()) || m.Status != "working" {
		t.Fatalf("after replace and test: %+v", m)
	}
	if got := rowOrder(e.request("GET", "/keys?show=working", nil).Body.String()); strings.Join(got, ",") != "API_KEY" {
		t.Fatalf("working filter: %v", got)
	}
}

func TestOAuthRefreshFailureShowsOnTheKey(t *testing.T) {
	e := newEnv(t)
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	}))
	t.Cleanup(tokens.Close)
	cfg := e.proxy.Config()
	access := cfg.AccessList
	svc := access.Services["api"]
	svc.Auth = policy.AuthOAuth2
	svc.OAuth2 = &policy.OAuth2{TokenURL: tokens.URL, ClientID: "client-id", ClientSecretKey: "CLIENT_SECRET"}
	access.Services = map[string]policy.Service{"api": svc}
	next, err := policy.SaveAccess(cfg.Rules, access)
	if err != nil {
		t.Fatal(err)
	}
	e.proxy.Swap(next, map[string]string{"API_KEY": oldValue})

	page := e.request("GET", "/keys", nil).Body.String()
	if !strings.Contains(page, "CLIENT_SECRET") {
		t.Fatalf("the client secret the service needs is not listed:\n%s", page)
	}
	e.proxy.Swap(next, map[string]string{"API_KEY": oldValue, "CLIENT_SECRET": newValue})
	if code := e.proxyCall(); code != http.StatusServiceUnavailable {
		t.Fatalf("proxy call with a revoked refresh token: %d", code)
	}
	page = e.request("GET", "/keys/API_KEY", nil).Body.String()
	if !strings.Contains(page, "Failing: oauth2 refresh failed: the provider rejected the refresh token or client (invalid_grant)") || strings.Contains(page, oldValue) || strings.Contains(page, newValue) {
		t.Fatalf("refresh failure not shown on the key:\n%s", page)
	}
}

// A pasted key often has stray whitespace around it; that is trimmed, not
// stored. A value with a line break or control character inside cannot go in an
// HTTP header, so it is refused with a clear message instead of being stored
// and then failing every call (gitmoot/keyring#109).
func TestKeyValuesAreTrimmedAndControlCharactersRefused(t *testing.T) {
	e := newEnv(t)
	stored := func() string {
		keys, err := store.Load(e.backend.StorePath)
		if err != nil {
			t.Fatal(err)
		}
		return keys["API_KEY"]
	}
	for _, tc := range []struct{ name, pasted string }{
		{"trailing space", newValue + " "},
		{"leading space", " " + newValue},
		{"trailing tab and newline", newValue + "\t\r\n"},
		{"leading and trailing", "  \t" + newValue + " \n"},
	} {
		w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {tc.pasted}, "password": {password}})
		if w.Header().Get("Location") != "/keys/API_KEY?done=replaced" || stored() != newValue {
			t.Fatalf("%s: location %q, stored %q, want the trimmed value", tc.name, w.Header().Get("Location"), stored())
		}
		e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {oldValue}, "password": {password}})
	}
	for _, tc := range []struct{ name, pasted string }{
		{"line break inside", "sk-first\nsk-second"},
		{"escape character", "sk-abc\x1bdef"},
		{"NUL", "sk-abc\x00def"},
		{"DEL", "sk-abc\x7fdef"},
	} {
		w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {tc.pasted}, "password": {password}})
		if stored() != oldValue {
			t.Fatalf("%s: the value was replaced by %q", tc.name, stored())
		}
		if !strings.HasPrefix(w.Header().Get("Location"), "/keys/API_KEY?error=value") {
			t.Fatalf("%s: location %q, want a refusal", tc.name, w.Header().Get("Location"))
		}
		add := e.request("POST", "/keys", url.Values{"name": {"NEW_KEY"}, "value": {tc.pasted}, "password": {password}})
		if add.Code != http.StatusBadRequest {
			t.Fatalf("%s: adding it answered %d, want 400", tc.name, add.Code)
		}
		if keys, _ := store.Load(e.backend.StorePath); keys["NEW_KEY"] != "" {
			t.Fatalf("%s: a key with a control character was stored", tc.name)
		}
	}
	page := e.request("GET", "/keys/API_KEY?error=value-control", nil).Body.String()
	if !strings.Contains(page, "line break or control character") {
		t.Fatalf("the refusal does not explain itself:\n%s", page)
	}
	// A key that is only whitespace is still "no value".
	if w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {"  \t \n"}, "password": {password}}); !strings.Contains(w.Header().Get("Location"), "error=value") || stored() != oldValue {
		t.Fatalf("whitespace-only value: %q, stored %q", w.Header().Get("Location"), stored())
	}
}

// A refresh token stored as one value of a key (GMAIL_LENSCALE.refresh) shows
// Google's refusal on that key's page too.
func TestOAuthRefreshFailureShowsOnAKeyWithNamedValues(t *testing.T) {
	e := newEnv(t)
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	}))
	t.Cleanup(tokens.Close)
	cfg := e.proxy.Config()
	access := cfg.AccessList
	svc := access.Services["api"]
	svc.Key, svc.Auth = "GMAIL_LENSCALE.refresh", policy.AuthOAuth2
	svc.OAuth2 = &policy.OAuth2{TokenURL: tokens.URL, ClientID: "client-id", ClientSecretKey: "GMAIL_LENSCALE.secret"}
	access.Services = map[string]policy.Service{"api": svc}
	next, err := policy.SaveAccess(cfg.Rules, access)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"GMAIL_LENSCALE.refresh": oldValue, "GMAIL_LENSCALE.secret": newValue} {
		if err := store.Set(e.backend.StorePath, name, v); err != nil {
			t.Fatal(err)
		}
	}
	keys, _ := store.Load(e.backend.StorePath)
	e.proxy.Swap(next, keys)
	if code := e.proxyCall(); code != http.StatusServiceUnavailable {
		t.Fatalf("proxy call with a revoked refresh token: %d", code)
	}
	page := e.request("GET", "/keys/GMAIL_LENSCALE", nil).Body.String()
	if !strings.Contains(page, "Failing: oauth2 refresh failed: the provider rejected the refresh token or client (invalid_grant)") {
		t.Fatalf("refresh failure not shown on the key with named values:\n%s", page)
	}
}

// PR #282 F1: every dashboard route prefix (registered in internal/admin or
// internal/dashboard, plus every OAuth provider ID) must be refused as a
// consent public_url path sharing admin_https.host.
func TestDashboardRoutePrefixesRefusedByConsent(t *testing.T) {
	prefixes := map[string]bool{}
	for _, p := range oauthProviders {
		prefixes[p.ID] = true
	}
	note := func(pattern string) {
		if _, path, ok := strings.Cut(pattern, " "); ok {
			pattern = path
		}
		seg := strings.TrimPrefix(pattern, "/")
		if i := strings.IndexByte(seg, '/'); i >= 0 {
			seg = seg[:i]
		}
		if seg != "" && seg != "{$}" {
			prefixes[seg] = true
		}
	}
	fset := gotoken.NewFileSet()
	for _, dir := range []struct {
		path   string
		method string
	}{
		{"../admin", "HandleFunc"},
		{".", "Handle"},
	} {
		entries, err := os.ReadDir(dir.path)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir.path, err)
		}
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir.path, name), nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != dir.method {
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != gotoken.STRING {
					return true
				}
				if s, err := strconv.Unquote(lit.Value); err == nil {
					note(s)
				}
				return true
			})
		}
	}
	if len(prefixes) < 10 {
		t.Fatalf("expected to discover dashboard route prefixes, got only %v", prefixes)
	}

	dir := t.TempDir()
	makeCfg := func(path string) *policy.Config {
		return &policy.Config{
			Rules: policy.Rules{
				Listen:            "127.0.0.1:7701",
				AdminListen:       "127.0.0.1:7702",
				AdminPasswordFile: filepath.Join(dir, "admin.pw"),
				AuditLog:          filepath.Join(dir, "audit.log"),
				AllowSources:      []string{"127.0.0.1/32"},
				AdminHTTPS: &policy.AdminHTTPS{
					Host:    "keyring.example.com",
					Devices: []string{"100.64.0.5"},
				},
				Consent: &policy.Consent{
					Listen:          "127.0.0.1:7703",
					APIListen:       "127.0.0.1:7704",
					PublicURL:       "https://keyring.example.com/" + path,
					APIAllowSources: []string{"127.0.0.1/32"},
					APITokenSHA256:  strings.Repeat("a", 64),
				},
			},
		}
	}
	if err := makeCfg("connect").Validate(); err != nil {
		t.Fatalf("non-colliding consent path /connect rejected: %v", err)
	}
	for prefix := range prefixes {
		err := makeCfg(prefix).Validate()
		if err == nil || !strings.Contains(err.Error(), "collides with a dashboard route") {
			t.Errorf("consent public_url /%s: got %v, want dashboard route collision error", prefix, err)
		}
	}
}
