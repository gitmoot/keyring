package main

import (
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/consent"
	dashboardpkg "github.com/gitmoot/keyring/internal/dashboard"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

// storeKeys writes keys for consent links the way the dashboard does: under
// the shared change lock, through the dashboard's store write
// (dashboard.CommitStore: the change is checked on the map written and that
// map is put in force inside the seal fence), then noting the change for
// the dashboard.
type storeKeys struct {
	path, metaPath string
	mu             *sync.Mutex
	proxy          *server.Handler
}

func (k storeKeys) Load() (map[string]string, error) { return store.Load(k.path) }

func (k storeKeys) Set(name, value string) error {
	return k.SetAll(map[string]string{name: value})
}

// SetAll stores values and puts them in force; the change gives no service
// but a Bitcoin signing service a Bitcoin key
// (server.Handler.CheckStoredKeyChange).
func (k storeKeys) SetAll(values map[string]string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(cfg *policy.Config, keys map[string]string) error {
		for name, value := range values {
			if !store.ValidName(name) {
				return fmt.Errorf("invalid key name %q: use letters, digits and _", name)
			}
			if value == "" {
				return errors.New("empty value")
			}
		}
		maps.Copy(keys, values)
		return k.proxy.CheckStoredKeyChange(cfg.AccessList, keys)
	}})
	if err != nil {
		return err
	}
	return k.noteAll(maps.Keys(values), false)
}

// Delete removes one stored key; a missing one is an error.
func (k storeKeys) Delete(name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(_ *policy.Config, keys map[string]string) error {
		if _, ok := keys[name]; !ok {
			return fmt.Errorf("no key named %q", name)
		}
		delete(keys, name)
		return nil
	}})
	if err != nil {
		return err
	}
	return k.noteAll(slices.Values([]string{name}), true)
}

// DeleteAll removes names in one store write.
func (k storeKeys) DeleteAll(names []string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(_ *policy.Config, keys map[string]string) error {
		for _, name := range names {
			delete(keys, name)
		}
		return nil
	}})
	if err != nil {
		return err
	}
	return k.noteAll(slices.Values(names), true)
}

func (k storeKeys) noteAll(names iter.Seq[string], deleted bool) error {
	for name := range names {
		if err := dashboardpkg.NoteKeyChange(k.metaPath, name, deleted, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

// startConsent serves consent links when the rules turn them on: the pages
// on consent.listen and the API on consent.api_listen. It returns the
// servers to close, none when consent is off.
func startConsent(cfg *policy.Config, keys consent.Keys, proxy *server.Handler, audit io.Writer, stderr io.Writer) ([]*http.Server, error) {
	k := cfg.Consent
	if k == nil {
		return nil, nil
	}
	c := consent.New(proxy.Config, keys, audit)
	var servers []*http.Server
	for _, l := range []struct {
		addr, what string
		handler    http.Handler
	}{
		{k.Listen, "consent pages", c.PagesHandler()},
		{k.APIListen, "consent API", c.APIHandler()},
	} {
		listener, err := net.Listen("tcp", l.addr)
		if err != nil {
			for _, s := range servers {
				s.Close()
			}
			return nil, fmt.Errorf("%s: %w", l.what, err)
		}
		srv := &http.Server{
			Handler:           l.handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       time.Minute,
			WriteTimeout:      time.Minute,
			IdleTimeout:       2 * time.Minute,
		}
		what := l.what
		go func() {
			if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintf(stderr, "%s stopped: %v\n", what, err)
			}
		}()
		servers = append(servers, srv)
		fmt.Fprintf(stderr, "%s on http://%s\n", what, l.addr)
	}
	fmt.Fprintf(stderr, "consent links point at %s\n", k.PublicBase())
	return servers, nil
}
