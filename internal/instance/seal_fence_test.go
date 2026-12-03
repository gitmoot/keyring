package instance

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A state change is written and published inside the seal fence: a key
// replaced or removed can be a seal key, so no seal call answers between
// the state file and the proxy changing.
func TestStateChangeWaitsForTheSealFence(t *testing.T) {
	up := upstreamEcho(t)
	statePath := filepath.Join(t.TempDir(), "state.sealed")
	x := newInst(t, statePath)
	x.setUp("alice", newKey(t), up.URL, "alice-secret-value")
	before, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	held, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = x.in.proxy.SealFence(func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	done := make(chan int, 1)
	go func() {
		code, _ := x.call("PUT", "/keys/API_KEY", map[string]any{"value": "alice-new-value"})
		done <- code
	}()
	time.Sleep(200 * time.Millisecond)
	now, _ := os.ReadFile(statePath)
	close(release)
	if code := <-done; code/100 != 2 {
		t.Fatalf("replace key: %d", code)
	}
	if !bytes.Equal(before, now) {
		t.Fatal("the state file was written while the seal fence was held")
	}
}
