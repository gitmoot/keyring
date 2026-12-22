package dashboard

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

// whileFenced holds the seal fence, as a seal call that already decided
// does, starts send, waits until send's change is waiting on the fence, runs
// during and lets the fence go. It returns send's response.
func (e *env) whileFenced(send func() *httptest.ResponseRecorder, during func()) *httptest.ResponseRecorder {
	e.t.Helper()
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	let := func() { once.Do(func() { close(release) }) }
	e.t.Cleanup(let)
	go func() {
		_ = e.proxy.SealFence(func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- send() }()
	for deadline := time.Now().Add(10 * time.Second); e.proxy.SealFenceWaiting() < 1; time.Sleep(time.Millisecond) {
		select {
		case w := <-done:
			e.t.Fatalf("the change finished without waiting on the seal fence: %d %s", w.Code, w.Header().Get("Location"))
		default:
		}
		if time.Now().After(deadline) {
			e.t.Fatal("the change never reached the seal fence")
		}
	}
	during()
	let()
	return <-done
}

// storeAt loads the store as it is on disk.
func (e *env) storeAt() map[string]string {
	e.t.Helper()
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		e.t.Fatal(err)
	}
	return keys
}

// Creating a seal service publishes the access file and store it wrote
// inside the seal fence, like every key or access change (#226).
func TestSealCreatePublishesInsideTheFence(t *testing.T) {
	e := newEnv(t)
	if err := e.proxy.OpenSeal(e.backend.StorePath); err != nil {
		t.Fatal(err)
	}
	w := e.whileFenced(func() *httptest.ResponseRecorder {
		return e.request("POST", "/new/seal", url.Values{"service": {"names"}, "password": {password}})
	}, func() {
		if _, ok := e.proxy.Config().Services["names"]; ok {
			t.Fatal("the seal service was published while the fence was held")
		}
		if _, ok := e.storeAt()["NAMES.1"]; ok {
			t.Fatal("the seal key was stored while the fence was held")
		}
	})
	if w.Header().Get("Location") != "/services/names?done=seal-created" {
		t.Fatalf("create seal service: %d %s", w.Code, w.Body)
	}
	if _, ok := e.storeAt()["NAMES.1"]; !ok {
		t.Fatal("the seal key is not stored")
	}
	if e.proxy.Config().Services["names"].Key != "NAMES" {
		t.Fatal("the seal service is not published")
	}
}

// Delete value only removes every value in one store write: when it fails
// (a value went meanwhile), no value is deleted, so the proxy never keeps
// serving a seal key that is gone from disk (#227).
func TestSealDeleteValuesIsOneWrite(t *testing.T) {
	e := newEnv(t)
	e.newSeal()
	if w := e.request("POST", "/services/names/seal-rotate", url.Values{"password": {password}}); w.Header().Get("Location") != "/services/names?done=seal-rotated" {
		t.Fatalf("rotate: %d %s", w.Code, w.Body)
	}
	w := e.whileFenced(func() *httptest.ResponseRecorder {
		return e.request("POST", "/keys/NAMES/delete", url.Values{"password": {password}, "confirm_in_use": {"yes"}, "confirm_seal": {"yes"}})
	}, func() {
		if err := store.Delete(e.backend.StorePath, "NAMES.1"); err != nil {
			t.Fatal(err)
		}
	})
	if w.Code == http.StatusSeeOther && !strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("the delete succeeded though a value was gone: %s", w.Header().Get("Location"))
	}
	if _, ok := e.storeAt()["NAMES.2"]; !ok {
		t.Fatal("a failed delete removed NAMES.2 from the store; the proxy still serves it")
	}
	if e.proxy.Config().Services["names"].Key != "NAMES" {
		t.Fatal("a failed delete changed the running seal service")
	}
}

// removeValue picks the value, checks it is not the last one and deletes
// it on the store read the deletion writes: a value removed meanwhile makes
// the chosen one the last, and it is kept (#228).
func TestRemoveValueChecksTheStoreItWrites(t *testing.T) {
	e := newEnv(t)
	e.request("POST", "/keys", url.Values{"name": {"CLAUDE_KEYS"}, "value": {"sk-ant-a-0000", "sk-ant-b-1111"}, "password": {password}})
	w := e.whileFenced(func() *httptest.ResponseRecorder {
		return e.request("POST", "/keys/CLAUDE_KEYS/remove-value", url.Values{"part": {"1"}, "password": {password}})
	}, func() {
		if err := store.Delete(e.backend.StorePath, "CLAUDE_KEYS.2"); err != nil {
			t.Fatal(err)
		}
	})
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=value-only") {
		t.Fatalf("remove the last value: %d %s", w.Code, loc)
	}
	keys := e.storeAt()
	if keys["CLAUDE_KEYS.1"] != "sk-ant-a-0000" {
		t.Fatal("the key's last value was removed")
	}
	if code := e.proxyCall(); code != 200 || e.seenAuth.Load() != "Bearer "+oldValue {
		t.Fatalf("the running keys after a refused removal: %d %v", code, e.seenAuth.Load())
	}
}

// Every store write the dashboard makes is decided on the map the write
// reads and publishes exactly that map, inside the seal fence: a value
// another writer (keyring set, a consent link) stored while the change
// waited on the fence is on disk and in force afterwards, never rolled back
// in the proxy by a map read before the fence (#226 review).
func TestKeyWritesPublishWhatTheyCommit(t *testing.T) {
	const value = "sk-new-0123456789"
	for _, c := range []struct {
		name  string
		setup func(e *env)
		send  func(e *env) *httptest.ResponseRecorder
		done  func(keys map[string]string) bool
	}{
		{"add", nil, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys", url.Values{"name": {"NEW_KEY"}, "value": {value}, "password": {password}})
		}, func(keys map[string]string) bool { return keys["NEW_KEY"] == value }},
		{"replace", nil, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys/OLD_KEY/replace", url.Values{"value": {value}, "password": {password}})
		}, func(keys map[string]string) bool { return keys["OLD_KEY"] == value }},
		{"upload", nil, func(e *env) *httptest.ResponseRecorder {
			return e.upload(map[string]string{"name": "NEW_KEY", "password": password}, "key.txt", []byte(value), e.csrf)
		}, func(keys map[string]string) bool { return keys["NEW_KEY"] == value }},
		{"add-value", nil, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys/OLD_KEY/add-value", url.Values{"value": {value}, "password": {password}})
		}, func(keys map[string]string) bool {
			return keys["OLD_KEY.1"] == "sk-old-0123456789" && keys["OLD_KEY.2"] == value
		}},
		{"rename", nil, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys/OLD_KEY/rename", url.Values{"new_name": {"RENAMED"}, "password": {password}})
		}, func(keys map[string]string) bool {
			_, old := keys["OLD_KEY"]
			return !old && keys["RENAMED"] == "sk-old-0123456789"
		}},
		{"remove-value", func(e *env) {
			e.request("POST", "/keys", url.Values{"name": {"CLAUDE_KEYS"}, "value": {"sk-ant-a-0000", "sk-ant-b-1111"}, "password": {password}})
		}, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys/CLAUDE_KEYS/remove-value", url.Values{"part": {"1"}, "password": {password}})
		}, func(keys map[string]string) bool {
			_, one := keys["CLAUDE_KEYS.1"]
			return !one && keys["CLAUDE_KEYS.2"] == "sk-ant-b-1111"
		}},
		{"delete", nil, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys/OLD_KEY/delete", url.Values{"password": {password}})
		}, func(keys map[string]string) bool { _, old := keys["OLD_KEY"]; return !old }},
		{"seal-create", func(e *env) {
			if err := e.proxy.OpenSeal(e.backend.StorePath); err != nil {
				e.t.Fatal(err)
			}
		}, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/new/seal", url.Values{"service": {"names"}, "password": {password}})
		}, func(keys map[string]string) bool { _, ok := keys["NAMES.1"]; return ok }},
		{"seal-rotate", func(e *env) { e.newSeal() }, func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/services/names/seal-rotate", url.Values{"password": {password}})
		}, func(keys map[string]string) bool { _, ok := keys["NAMES.2"]; return ok }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.request("POST", "/keys", url.Values{"name": {"OLD_KEY"}, "value": {"sk-old-0123456789"}, "password": {password}})
			if c.setup != nil {
				c.setup(e)
			}
			before := e.storeAt()
			w := e.whileFenced(func() *httptest.ResponseRecorder { return c.send(e) }, func() {
				if !maps.Equal(e.storeAt(), before) {
					t.Fatal("the store was written while the seal fence was held")
				}
				// Another writer changes a key the proxy sends meanwhile.
				if err := store.Set(e.backend.StorePath, "API_KEY", newValue); err != nil {
					t.Fatal(err)
				}
			})
			if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "error") {
				t.Fatalf("%s: %d %s %s", c.name, w.Code, w.Header().Get("Location"), w.Body)
			}
			keys := e.storeAt()
			if !c.done(keys) || keys["API_KEY"] != newValue {
				t.Fatalf("%s: the store on disk lacks a change: %v", c.name, slices.Sorted(maps.Keys(keys)))
			}
			if code := e.proxyCall(); code != 200 || e.seenAuth.Load() != "Bearer "+newValue {
				t.Fatalf("%s: the proxy does not serve the store on disk: %d %v", c.name, code, e.seenAuth.Load())
			}
		})
	}
}

// Remove completely, for a key no value of which is stored, is an access
// change only: it does not touch the store, so a store that cannot be
// locked (here its directory does not exist) does not fail it.
func TestRemoveCompletelyWithoutValuesSkipsTheStore(t *testing.T) {
	e := newEnv(t)
	e.backend.StorePath = filepath.Join(t.TempDir(), "absent", "keys.json")
	w := e.request("POST", "/keys/API_KEY/delete", url.Values{"password": {password}, "remove_services": {"yes"}, "confirm_in_use": {"yes"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys?done=deleted" {
		t.Fatalf("remove completely: %d %s %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if _, ok := e.proxy.Config().Services["api"]; ok {
		t.Fatal("the service that used the key is still in force")
	}
}

// An access change reads the keys it puts in force inside the seal fence:
// a key another writer stores while the change waits on the fence is what
// the proxy sends afterwards, not the value read before it.
func TestAccessSavePublishesTheStoreOnDisk(t *testing.T) {
	e := newEnv(t)
	access, err := policy.LoadAccess(e.backend.rules().AccessFile)
	if err != nil {
		t.Fatal(err)
	}
	_, sha, err := policy.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	access.Roles["deimos"] = policy.Role{TokenSHA256: sha, Access: map[string]policy.Access{"api": {Paths: []string{"/v1"}}}}
	if _, err := policy.SaveAccess(e.backend.rules(), access); err != nil {
		t.Fatal(err)
	}
	e.reload(t)
	if _, ok := e.proxy.Config().Roles["deimos"]; !ok {
		t.Fatal("the agent to revoke is not in force")
	}
	w := e.whileFenced(func() *httptest.ResponseRecorder {
		return e.request("POST", "/agents/deimos/revoke", url.Values{"password": {password}, "confirm": {"yes"}})
	}, func() {
		if err := store.Set(e.backend.StorePath, "API_KEY", newValue); err != nil {
			t.Fatal(err)
		}
	})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/access?done=revoked" {
		t.Fatalf("revoke: %d %s", w.Code, w.Header().Get("Location"))
	}
	if _, ok := e.proxy.Config().Roles["deimos"]; ok {
		t.Fatal("the revoked agent is still in force")
	}
	if code := e.proxyCall(); code != 200 || e.seenAuth.Load() != "Bearer "+newValue {
		t.Fatalf("the proxy does not serve the store on disk: %d %v", code, e.seenAuth.Load())
	}
}

// A rename checks its source and destination on the store read inside the
// seal fence: when another writer removed the key's value and stored a
// value under the new name while the rename waited, it is refused and
// writes nothing, so no service is pointed at that other credential.
func TestRenameChecksNamesOnTheStoreItPublishes(t *testing.T) {
	e := newEnv(t)
	const other = "sk-other-credential-0123456789"
	before, _ := os.ReadFile(e.backend.rules().AccessFile)
	w := e.whileFenced(func() *httptest.ResponseRecorder {
		return e.request("POST", "/keys/API_KEY/rename", url.Values{"new_name": {"RENAMED"}, "password": {password}})
	}, func() {
		if err := store.Delete(e.backend.StorePath, "API_KEY"); err != nil {
			t.Fatal(err)
		}
		if err := store.Set(e.backend.StorePath, "RENAMED", other); err != nil {
			t.Fatal(err)
		}
	})
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || loc != "/keys/API_KEY?error=name-taken" {
		t.Fatalf("rename: %d %s", w.Code, loc)
	}
	if after, _ := os.ReadFile(e.backend.rules().AccessFile); string(after) != string(before) {
		t.Fatal("a refused rename changed the access file")
	}
	if key := e.proxy.Config().Services["api"].Key; key != "API_KEY" {
		t.Fatalf("the service in force sends %q", key)
	}
	if e.proxyCall(); e.seenAuth.Load() == "Bearer "+other {
		t.Fatal("the proxy sends the other credential")
	}
}

// A value renamed is still stored, on the read inside the seal fence: one
// removed while the rename waited is refused, and nothing is written.
func TestRenameValueRefusesAValueRemovedMeanwhile(t *testing.T) {
	e := newEnv(t)
	e.request("POST", "/keys", url.Values{"name": {"CLAUDE_KEYS"}, "value": {"sk-ant-a-0000", "sk-ant-b-1111"}, "password": {password}})
	var keys map[string]string
	w := e.whileFenced(func() *httptest.ResponseRecorder {
		return e.request("POST", "/keys/CLAUDE_KEYS/rename-value", url.Values{"part": {"1"}, "new_part": {"main"}, "password": {password}})
	}, func() {
		if err := store.Delete(e.backend.StorePath, "CLAUDE_KEYS.1"); err != nil {
			t.Fatal(err)
		}
		keys = e.storeAt()
	})
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || loc != "/keys/CLAUDE_KEYS?error=value-unknown" {
		t.Fatalf("rename value: %d %s", w.Code, loc)
	}
	if after := e.storeAt(); !maps.Equal(after, keys) {
		t.Fatalf("a refused rename wrote the store: %v", slices.Sorted(maps.Keys(after)))
	}
}

// Renaming a key no value of which is stored moves service references
// only: the store is not rewritten nor locked (here its directory may not
// exist), and the rename is in force.
func TestRenameWithoutValuesLeavesTheStore(t *testing.T) {
	for _, absent := range []bool{false, true} {
		e := newEnv(t)
		e.withService("waiting", policy.Service{Base: e.proxy.Config().Services["api"].Base, Key: "LATER", Auth: policy.AuthBearer})
		if absent {
			e.backend.StorePath = filepath.Join(t.TempDir(), "absent", "keys.json")
		}
		before, _ := os.Stat(e.backend.StorePath)
		w := e.request("POST", "/keys/LATER/rename", url.Values{"new_name": {"RENAMED"}, "password": {password}})
		if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "error") {
			t.Fatalf("rename (store absent %v): %d %s %s", absent, w.Code, w.Header().Get("Location"), w.Body)
		}
		after, _ := os.Stat(e.backend.StorePath)
		if absent && after != nil || !absent && !os.SameFile(before, after) {
			t.Fatalf("the store was written (store absent %v)", absent)
		}
		if key := e.proxy.Config().Services["waiting"].Key; key != "RENAMED" {
			t.Fatalf("the service in force sends %q", key)
		}
	}
}

// Approving a proposed service picks its key on the store it puts in
// force: a choice another writer undid while the approval waited on the
// seal fence saves nothing, and the request stays pending.
func TestApprovalChecksItsKeyOnTheStoreItPublishes(t *testing.T) {
	for _, c := range []struct {
		name   string
		form   url.Values
		during func(e *env) error
	}{
		{"picked key removed", url.Values{"key": {"API_KEY"}}, func(e *env) error {
			return store.Delete(e.backend.StorePath, "API_KEY")
		}},
		{"name to add later stored", url.Values{"key": {"+new"}, "new_key": {"ECHO_API_KEY"}}, func(e *env) error {
			return store.Set(e.backend.StorePath, "ECHO_API_KEY", "echo-secret")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			req := e.propose()
			before, _ := os.ReadFile(e.proxy.Config().AccessFile)
			w := e.whileFenced(func() *httptest.ResponseRecorder { return e.approve(req, c.form) }, func() {
				if err := c.during(e); err != nil {
					t.Fatal(err)
				}
			})
			if w.Code != http.StatusConflict {
				t.Fatalf("approve: %d %s", w.Code, w.Header().Get("Location"))
			}
			if after, _ := os.ReadFile(e.proxy.Config().AccessFile); string(after) != string(before) {
				t.Fatal("a refused approval changed the access file")
			}
			if _, ok := e.proxy.Config().Services["echo"]; ok {
				t.Fatal("the proposed service is in force")
			}
			if list, _ := e.backend.Requests.Pending(); len(list) != 1 {
				t.Fatalf("a refused approval took the request: %+v", list)
			}
		})
	}
}

// F1: if restoring key notes fails after a refusal inside commitGeneratedKey,
// callers must report the failure via b.fail (500) rather than hiding it
// behind the refusal sentinel.
func TestCommitGeneratedKeyMetaRestoreFailureReportsError(t *testing.T) {
	t.Run("addSeal", func(t *testing.T) {
		e := newEnv(t)
		metaDir := filepath.Join(t.TempDir(), "meta")
		if err := os.MkdirAll(metaDir, 0o700); err != nil {
			t.Fatal(err)
		}
		e.backend.MetaPath = filepath.Join(metaDir, "meta.json")
		if err := e.proxy.OpenSeal(e.backend.StorePath); err != nil {
			t.Fatal(err)
		}
		w := e.whileFenced(func() *httptest.ResponseRecorder {
			return e.request("POST", "/new/seal", url.Values{"service": {"names"}, "password": {password}})
		}, func() {
			if err := store.Set(e.backend.StorePath, "NAMES", "existing"); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(metaDir); err != nil {
				t.Fatal(err)
			}
		})
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("addSeal status = %d, want 500; body:\n%s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "putting the key notes back failed too") {
			t.Fatalf("addSeal body missing restore failure:\n%s", w.Body.String())
		}
	})

	t.Run("answerRequest bitcoin", func(t *testing.T) {
		e := newEnv(t)
		metaDir := filepath.Join(t.TempDir(), "meta")
		if err := os.MkdirAll(metaDir, 0o700); err != nil {
			t.Fatal(err)
		}
		e.backend.MetaPath = filepath.Join(metaDir, "meta.json")
		req := e.proposeBitcoin("btc-signet", bitcoin.Signet)
		w := e.whileFenced(func() *httptest.ResponseRecorder {
			return e.approve(req, url.Values{})
		}, func() {
			if err := store.Set(e.backend.StorePath, "BTC_SIGNET", "existing"); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(metaDir); err != nil {
				t.Fatal(err)
			}
		})
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("answerRequest status = %d, want 500; body:\n%s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "putting the key notes back failed too") {
			t.Fatalf("answerRequest body missing restore failure:\n%s", w.Body.String())
		}
	})
}
