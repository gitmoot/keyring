package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/store"
)

// whileFenced holds the seal fence, as a seal call that already decided
// does, starts send, and checks it has not finished (published) before the
// fence is let go. during runs while the fence is held and send waits on it.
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
	time.Sleep(300 * time.Millisecond)
	select {
	case w := <-done:
		e.t.Fatalf("the change finished while the seal fence was held: %d %s", w.Code, w.Header().Get("Location"))
	default:
	}
	during()
	let()
	return <-done
}

// Creating a seal service publishes the access file and store it read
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
	})
	if w.Header().Get("Location") != "/services/names?done=seal-created" {
		t.Fatalf("create seal service: %d %s", w.Code, w.Body)
	}
	if _, ok := e.proxy.Config().Services["names"]; !ok {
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
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["NAMES.2"]; !ok {
		t.Fatal("a failed delete removed NAMES.2 from the store; the proxy still serves it")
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
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["CLAUDE_KEYS.1"]; !ok {
		t.Fatal("the key's last value was removed")
	}
}

// Every other store write the dashboard publishes waits for the seal fence
// too: adding a key, replacing a value and uploading a key file (#226
// audit).
func TestKeyWritesPublishInsideTheFence(t *testing.T) {
	for name, send := range map[string]func(e *env) *httptest.ResponseRecorder{
		"add": func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys", url.Values{"name": {"NEW_KEY"}, "value": {"sk-new-0123456789"}, "password": {password}})
		},
		"replace": func(e *env) *httptest.ResponseRecorder {
			return e.request("POST", "/keys/OLD_KEY/replace", url.Values{"value": {"sk-new-0123456789"}, "password": {password}})
		},
		"upload": func(e *env) *httptest.ResponseRecorder {
			return e.upload(map[string]string{"name": "NEW_KEY", "password": password}, "key.txt", []byte("sk-new-0123456789"), e.csrf)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.request("POST", "/keys", url.Values{"name": {"OLD_KEY"}, "value": {"sk-old-0123456789"}, "password": {password}})
			before, err := store.Load(e.backend.StorePath)
			if err != nil {
				t.Fatal(err)
			}
			w := e.whileFenced(func() *httptest.ResponseRecorder { return send(e) }, func() {
				if now, _ := store.Load(e.backend.StorePath); len(now) != len(before) || now["OLD_KEY"] != before["OLD_KEY"] {
					t.Fatal("the store was written while the seal fence was held")
				}
			})
			if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "error") {
				t.Fatalf("%s: %d %s %s", name, w.Code, w.Header().Get("Location"), w.Body)
			}
		})
	}
}
