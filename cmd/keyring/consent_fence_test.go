package main

import (
	"bytes"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// Consent links write and publish keys inside the seal fence, as the
// dashboard does: a replaced or deleted value can be a seal key.
func TestConsentKeysWriteInsideTheFence(t *testing.T) {
	rules, storePath := bitcoinRules(t)
	cfg, err := policy.Load(rules)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(storePath, "OLD", "sk-old-0123456789"); err != nil {
		t.Fatal(err)
	}
	k := storeKeys{path: storePath, metaPath: filepath.Join(filepath.Dir(storePath), "keymeta.json"), mu: &sync.Mutex{}, proxy: server.New(cfg, nil, &bytes.Buffer{})}
	for _, c := range []struct {
		name  string
		write func() error
	}{
		{"Set", func() error { return k.Set("API_KEY", "sk-api-0123456789") }},
		{"SetAll", func() error { return k.SetAll(map[string]string{"OTHER": "sk-other-0123456789"}) }},
		{"Delete", func() error { return k.Delete("API_KEY") }},
		{"DeleteAll", func() error { return k.DeleteAll([]string{"OTHER"}) }},
	} {
		name, write := c.name, c.write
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
		go func() { done <- write() }()
		time.Sleep(200 * time.Millisecond)
		now, _ := store.Load(storePath)
		changed := len(now) != len(before)
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if changed {
			t.Fatalf("%s wrote the store while the seal fence was held", name)
		}
	}
}
