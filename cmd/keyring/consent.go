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
	err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(cfg *policy.Config, keys map[string]string) error {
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
	err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(_ *policy.Config, keys map[string]string) error {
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
	err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(_ *policy.Config, keys map[string]string) error {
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

// RotateRefreshToken persists a rotated OAuth2 refresh token under keyName
// through the same change lock and CommitStore fence as dashboard and consent
// writes. It only replaces keyName when the store still holds oldToken and the
// service's oauth2 block is unchanged.
func (k storeKeys) RotateRefreshToken(service, keyName string, expected policy.OAuth2, oldToken, newToken string) (bool, error) {
	if err := policy.RefuseStoredKeys(newToken); err != nil {
		return false, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	var skipped bool
	err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(cfg *policy.Config, keys map[string]string) error {
		cur, ok := cfg.Services[service]
		if !ok || cur.Auth != policy.AuthOAuth2 || cur.Key != keyName || !cur.OAuth2.Equal(&expected) {
			skipped = true
			return store.ErrUnchanged
		}
		if keys[keyName] != oldToken {
			skipped = true
			return store.ErrUnchanged
		}
		keys[keyName] = newToken
		return k.proxy.CheckStoredKeyChange(cfg.AccessList, keys)
	}})
	if err != nil {
		return false, err
	}
	if skipped {
		return false, nil
	}
	_ = k.noteAll(slices.Values([]string{keyName}), false)
	return true, nil
}

// StoreAgentKey persists an agent-supplied key value for an empty, eligible
// service under the shared change lock and CommitStore fence. Every
// precondition (caller, grant, service kind, key sharing, other roles,
// emptiness, value normalization, and stored-key checks) is checked against
// the live config and store map inside CommitStore.
func (k storeKeys) StoreAgentKey(token, service, value string, now time.Time) (server.AgentKeyCheck, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var res server.AgentKeyCheck
	err := dashboardpkg.CommitStore(k.proxy, k.path, dashboardpkg.StoreChange{Edit: func(cfg *policy.Config, keys map[string]string) error {
		var normalized string
		var checkErr error
		res, normalized, checkErr = server.ValidateAgentKeyStore(cfg, keys, token, service, value, now)
		if checkErr != nil {
			return checkErr
		}
		keys[res.Key] = normalized
		if err := k.proxy.CheckStoredKeyChange(cfg.AccessList, keys); err != nil {
			return &server.AgentKeyRefusal{Status: http.StatusBadRequest, Note: err.Error()}
		}
		return nil
	}})
	if err != nil {
		return res, err
	}
	if noteErr := dashboardpkg.NoteAgentKeyChange(k.metaPath, res.Key, res.Role, now); noteErr != nil {
		res.NoteErr = noteErr.Error()
	}
	return res, nil
}

// startConsent serves consent links when the rules turn them on: the pages
// on consent.listen and the API on consent.api_listen. It returns the
// servers to close, none when consent is off.
func startConsent(cfg *policy.Config, c *consent.Server, stderr io.Writer) ([]*http.Server, error) {
	if c == nil {
		return nil, nil
	}
	k := cfg.Consent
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
