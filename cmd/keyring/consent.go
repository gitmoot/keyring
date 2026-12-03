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
// the shared change lock, noting the change for the dashboard, and swapping
// the new keys into the proxy.
type storeKeys struct {
	path, metaPath string
	mu             *sync.Mutex
	proxy          *server.Handler
}

func (k storeKeys) Load() (map[string]string, error) { return store.Load(k.path) }

func (k storeKeys) Set(name, value string) error {
	return k.set(map[string]string{name: value})
}

func (k storeKeys) Delete(name string) error {
	return k.change(name, true, func() (map[string]string, error) {
		return store.Update(k.path, func(keys map[string]string) error {
			if _, ok := keys[name]; !ok {
				return fmt.Errorf("no key named %q", name)
			}
			delete(keys, name)
			return nil
		})
	})
}

func (k storeKeys) SetAll(values map[string]string) error {
	return k.set(values)
}

// set stores values and puts them in force. The store write itself checks
// the map it is about to write, so the change gives no service but a Bitcoin
// signing service a Bitcoin key (server.Handler.CheckStoredKeyChange), and
// that same map is written and swapped into the proxy (store.SetChecked),
// inside the seal fence: replacing a value can retire a seal value.
func (k storeKeys) set(values map[string]string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.proxy.SealFence(func() error {
		cfg := k.proxy.Config()
		keys, err := store.SetChecked(k.path, values, func(keys map[string]string) error {
			return k.proxy.CheckStoredKeyChange(cfg.AccessList, keys)
		})
		if err != nil {
			return err
		}
		k.proxy.Swap(cfg, keys)
		return nil
	}); err != nil {
		return err
	}
	return k.noteAll(maps.Keys(values), false)
}

// DeleteAll removes names in one store write and publishes the store it
// wrote, inside the seal fence.
func (k storeKeys) DeleteAll(names []string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.publish(func() (map[string]string, error) {
		return store.Update(k.path, func(keys map[string]string) error {
			for _, name := range names {
				delete(keys, name)
			}
			return nil
		})
	}); err != nil {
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

// publish runs write, a store write returning the store it wrote, and swaps
// that store into the proxy, inside the seal fence: once the write is
// durable no seal call answers with a value it removed or replaced.
func (k storeKeys) publish(write func() (map[string]string, error)) error {
	return k.proxy.SealFence(func() error {
		keys, err := write()
		if err != nil {
			return err
		}
		k.proxy.Swap(k.proxy.Config(), keys)
		return nil
	})
}

func (k storeKeys) change(name string, deleted bool, write func() (map[string]string, error)) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.publish(write); err != nil {
		return err
	}
	return dashboardpkg.NoteKeyChange(k.metaPath, name, deleted, time.Now())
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
