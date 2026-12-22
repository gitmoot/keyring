package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// drainBodyTimeout is how long calls carrying a request body get to
	// finish when the keyring stops (e.g. during an upgrade).
	drainBodyTimeout = 20 * time.Second
	// drainBodylessTimeout is how long bodyless calls (reads, streams,
	// long polls), WebSockets and egress tunnels get before being cut, so
	// an endless stream cannot hold every upgrade for the full timeout.
	drainBodylessTimeout = 2 * time.Second
)

type drainLimits struct {
	body     time.Duration
	bodyless time.Duration
}

var defaultDrainLimits = drainLimits{
	body:     drainBodyTimeout,
	bodyless: drainBodylessTimeout,
}

type trackedCall struct {
	hasBody bool
	cancel  context.CancelFunc
	cut     bool
}

// callTracker wraps an http.Handler to track every in-flight call, including
// hijacked WebSockets and egress tunnels that http.Server.Shutdown ignores.
// On drain it cancels bodyless/upgraded calls after limits.bodyless and all
// remaining calls after limits.body, waiting until every handler returns (and
// its deferred audit and usage writes finish).
type callTracker struct {
	next http.Handler

	mu       sync.Mutex
	draining bool
	shortCut bool
	longCut  bool
	nextID   uint64
	calls    map[uint64]*trackedCall
	finished int
	cut      int
	empty    chan struct{}
}

func newCallTracker(next http.Handler) *callTracker {
	return &callTracker{
		next:  next,
		calls: make(map[uint64]*trackedCall),
	}
}

func (t *callTracker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	hasBody := r.ContentLength != 0 && !strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	call := &trackedCall{hasBody: hasBody, cancel: cancel}

	t.mu.Lock()
	t.nextID++
	id := t.nextID
	t.calls[id] = call
	if t.draining && (t.longCut || (!hasBody && t.shortCut)) {
		call.cut = true
		cancel()
	}
	t.mu.Unlock()

	defer func() {
		t.mu.Lock()
		delete(t.calls, id)
		if t.draining {
			if call.cut {
				t.cut++
			} else {
				t.finished++
			}
			if len(t.calls) == 0 && t.empty != nil {
				close(t.empty)
				t.empty = nil
			}
		}
		t.mu.Unlock()
	}()

	t.next.ServeHTTP(w, r.WithContext(ctx))
}

func (t *callTracker) drain(limits drainLimits, stderr io.Writer) (started, finished, cut int) {
	t.mu.Lock()
	t.draining = true
	started = len(t.calls)
	var empty chan struct{}
	if started > 0 {
		empty = make(chan struct{})
		t.empty = empty
	}
	t.mu.Unlock()

	fmt.Fprintf(stderr, "stopping: waiting up to %s for %d running calls\n", limits.body, started)
	if started == 0 {
		fmt.Fprintf(stderr, "stopped: 0 finished, 0 cut\n")
		return 0, 0, 0
	}

	shortTimer := time.NewTimer(limits.bodyless)
	defer shortTimer.Stop()
	longTimer := time.NewTimer(limits.body)
	defer longTimer.Stop()

	shortC := shortTimer.C
	longC := longTimer.C
	for {
		select {
		case <-empty:
			t.mu.Lock()
			finished, cut = t.finished, t.cut
			t.mu.Unlock()
			fmt.Fprintf(stderr, "stopped: %d finished, %d cut\n", finished, cut)
			return started, finished, cut
		case <-shortC:
			shortC = nil
			t.cancelMatching(false)
		case <-longC:
			longC = nil
			t.cancelMatching(true)
		}
	}
}

func (t *callTracker) cancelMatching(all bool) {
	t.mu.Lock()
	if all {
		t.longCut = true
	} else {
		t.shortCut = true
	}
	var cancels []context.CancelFunc
	for _, c := range t.calls {
		if (all || !c.hasBody) && !c.cut {
			c.cut = true
			cancels = append(cancels, c.cancel)
		}
	}
	t.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// serveTracked runs handler on listener until ctx is cancelled, then stops
// accepting new connections and drains in-flight calls according to limits
// before returning. stop is called as soon as Serve returns (restoring default
// signal handling so a second signal exits at once, and ending ctx if Serve
// failed on its own).
func serveTracked(ctx context.Context, stop context.CancelFunc, listener net.Listener, handler http.Handler, limits drainLimits, stderr io.Writer) error {
	tracker := newCallTracker(handler)
	srv := &http.Server{
		Handler:           tracker,
		ReadHeaderTimeout: 10 * time.Second,
		// Request bodies are small API payloads. No WriteTimeout: model
		// replies can stream for minutes.
		ReadTimeout: 5 * time.Minute,
		IdleTimeout: 2 * time.Minute,
	}
	serveDone := make(chan struct{})
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		shutCtx, shutCancel := context.WithCancel(context.Background())
		defer shutCancel()
		shutDone := make(chan struct{})
		go func() {
			defer close(shutDone)
			_ = srv.Shutdown(shutCtx)
		}()
		<-serveDone
		tracker.drain(limits, stderr)
		shutCancel()
		<-shutDone
	}()
	serveErr := srv.Serve(listener)
	close(serveDone)
	stop() // also ends the goroutines when Serve failed on its own
	<-drained
	return serveErr
}
