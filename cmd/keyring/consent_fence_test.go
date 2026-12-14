package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// Consent links write and publish keys inside the seal fence, as the
// dashboard does: a replaced or deleted value can be a seal key. Each write
// is decided on the map it reads and publishes that map, so a value another
// writer stored while it waited on the fence is on disk and in force after.
func TestConsentKeysWriteInsideTheFence(t *testing.T) {
	var seen atomic.Value
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("Authorization"))
	}))
	t.Cleanup(api.Close)
	dir := t.TempDir()
	const token = "role-token-phobos-0123456789"
	sum := sha256.Sum256([]byte(token))
	cfg, err := policy.SaveAccess(
		policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{"127.0.0.1"}, AuditLog: filepath.Join(dir, "audit.log"), AccessFile: filepath.Join(dir, "access.json")},
		policy.AccessList{
			Services: map[string]policy.Service{"api": {Base: api.URL, Key: "API_KEY", Auth: policy.AuthBearer}},
			Roles:    map[string]policy.Role{"phobos": {TokenSHA256: hex.EncodeToString(sum[:]), Access: map[string]policy.Access{"api": {Paths: []string{"/v1"}}}}},
		})
	if err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "keys.json")
	if err := store.Set(storePath, "API_KEY", "sk-api-0000000000"); err != nil {
		t.Fatal(err)
	}
	keys, err := store.Load(storePath)
	if err != nil {
		t.Fatal(err)
	}
	k := storeKeys{path: storePath, metaPath: filepath.Join(dir, "keymeta.json"), mu: &sync.Mutex{}, proxy: server.New(cfg, keys, &bytes.Buffer{})}
	sent := func() string {
		r := httptest.NewRequest("GET", "/api/v1/x", nil)
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header.Set(server.TokenHeader, token)
		w := httptest.NewRecorder()
		k.proxy.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("proxy call: %d %s", w.Code, w.Body)
		}
		got, _ := seen.Load().(string)
		return got
	}
	for i, c := range []struct {
		name  string
		write func() error
		done  func(keys map[string]string) bool
	}{
		{"Set", func() error { return k.Set("OTHER", "sk-other-0123456789") }, func(keys map[string]string) bool { return keys["OTHER"] == "sk-other-0123456789" }},
		{"SetAll", func() error { return k.SetAll(map[string]string{"MORE": "sk-more-0123456789"}) }, func(keys map[string]string) bool { return keys["MORE"] == "sk-more-0123456789" }},
		{"Delete", func() error { return k.Delete("OTHER") }, func(keys map[string]string) bool { _, ok := keys["OTHER"]; return !ok }},
		{"DeleteAll", func() error { return k.DeleteAll([]string{"MORE"}) }, func(keys map[string]string) bool { _, ok := keys["MORE"]; return !ok }},
	} {
		rotated := "sk-api-rotated-" + string(rune('a'+i)) + "-0123456789"
		before, err := store.Load(storePath)
		if err != nil {
			t.Fatal(err)
		}
		held, release := make(chan struct{}), make(chan struct{})
		go func() {
			_ = k.proxy.SealFence(func() error {
				close(held)
				<-release
				return nil
			})
		}()
		<-held
		done := make(chan error, 1)
		go func() { done <- c.write() }()
		for deadline := time.Now().Add(10 * time.Second); k.proxy.SealFenceWaiting() < 1; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				close(release)
				t.Fatalf("%s never reached the seal fence", c.name)
			}
		}
		now, err := store.Load(storePath)
		if err != nil {
			t.Fatal(err)
		}
		changed := !maps.Equal(now, before)
		// Another writer changes the key the proxy sends meanwhile.
		if err := store.Set(storePath, "API_KEY", rotated); err != nil {
			t.Fatal(err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if changed {
			t.Fatalf("%s wrote the store while the seal fence was held", c.name)
		}
		after, err := store.Load(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if !c.done(after) || after["API_KEY"] != rotated {
			t.Fatalf("%s: the store on disk lacks a change: %v", c.name, after)
		}
		if got := sent(); got != "Bearer "+rotated {
			t.Fatalf("%s: the proxy sends %q, not the store on disk", c.name, got)
		}
	}
}

func TestStoreKeysRotateRefreshTokenCASAndOAuthCheck(t *testing.T) {
	dir := t.TempDir()
	oauthCfg := policy.OAuth2{
		TokenURL:      "https://login.microsoftonline.com/common/oauth2/v2.0/token",
		ClientID:      "14d82eec-204b-4c2f-b7e8-296a70dab67e",
		DeviceAuthURL: "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode",
		Scopes:        []string{"https://graph.microsoft.com/User.Read", "offline_access"},
	}
	cfg, err := policy.SaveAccess(
		policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{"127.0.0.1"}, AuditLog: filepath.Join(dir, "audit.log"), AccessFile: filepath.Join(dir, "access.json")},
		policy.AccessList{
			Services: map[string]policy.Service{
				"ms": {Base: "https://graph.microsoft.com", Key: "MS_REFRESH", Auth: policy.AuthOAuth2, OAuth2: &oauthCfg},
			},
			Roles: map[string]policy.Role{},
		})
	if err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "keys.json")
	if err := store.Set(storePath, "MS_REFRESH", "rt-1"); err != nil {
		t.Fatal(err)
	}
	keys, err := store.Load(storePath)
	if err != nil {
		t.Fatal(err)
	}
	k := storeKeys{path: storePath, metaPath: filepath.Join(dir, "keymeta.json"), mu: &sync.Mutex{}, proxy: server.New(cfg, keys, &bytes.Buffer{})}

	// Happy path: matching old token and oauth2 block -> rotated token saved.
	saved, err := k.RotateRefreshToken("ms", "MS_REFRESH", oauthCfg, "rt-1", "rt-2")
	if err != nil || !saved {
		t.Fatalf("RotateRefreshToken matching = (%v, %v), want (true, nil)", saved, err)
	}
	after, _ := store.Load(storePath)
	if after["MS_REFRESH"] != "rt-2" {
		t.Fatalf("store after rotation = %q, want rt-2", after["MS_REFRESH"])
	}

	// CAS mismatch (concurrent dashboard edit replaced rt-2 with rt-dashboard): must not overwrite.
	if err := k.Set("MS_REFRESH", "rt-dashboard"); err != nil {
		t.Fatal(err)
	}
	saved, err = k.RotateRefreshToken("ms", "MS_REFRESH", oauthCfg, "rt-2", "rt-stale")
	if err != nil || saved {
		t.Fatalf("RotateRefreshToken CAS mismatch = (%v, %v), want (false, nil)", saved, err)
	}
	after, _ = store.Load(storePath)
	if after["MS_REFRESH"] != "rt-dashboard" {
		t.Fatalf("CAS mismatch overwrote concurrent edit: %q", after["MS_REFRESH"])
	}

	// OAuth2 block changed: must not overwrite.
	otherOAuth := oauthCfg
	otherOAuth.ClientID = "00000000-0000-0000-0000-000000000001"
	saved, err = k.RotateRefreshToken("ms", "MS_REFRESH", otherOAuth, "rt-dashboard", "rt-wrong-client")
	if err != nil || saved {
		t.Fatalf("RotateRefreshToken oauth mismatch = (%v, %v), want (false, nil)", saved, err)
	}
	after, _ = store.Load(storePath)
	if after["MS_REFRESH"] != "rt-dashboard" {
		t.Fatalf("oauth mismatch overwrote key: %q", after["MS_REFRESH"])
	}
}
