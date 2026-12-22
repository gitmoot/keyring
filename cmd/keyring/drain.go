package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/server"
)

const (
	// Drain timing budget. Worst-case total: drainLongTimeout +
	// drainGraceTimeout + drainFinalTimeout = 24s (strictly below the
	// relay's 25s retry window and launchd's 30s ExitTimeOut).
	//
	// Dependents that must move together if these change:
	//   - deploy/mac/install.sh: ExitTimeOut (30s) must exceed worst-case drain (24s).
	//   - deploy/mac/install.sh: restart_daemon wait (40s) must exceed ExitTimeOut (30s).
	//   - internal/relay/relay.go: defaultDialRetry.window (25s) must exceed worst-case drain (24s).
	drainLongTimeout  = 20 * time.Second
	drainShortTimeout = 5 * time.Second
	drainGraceTimeout = 2 * time.Second
	drainFinalTimeout = 2 * time.Second
)

type drainLimits struct {
	long  time.Duration
	short time.Duration
	grace time.Duration
	final time.Duration
}

var defaultDrainLimits = drainLimits{
	long:  drainLongTimeout,
	short: drainShortTimeout,
	grace: drainGraceTimeout,
	final: drainFinalTimeout,
}

func isShortDrain(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return true
	}
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.ContentLength == 0
}

type trackedCall struct {
	short  bool
	cancel context.CancelCauseFunc
	cut    bool

	closeMu     sync.Mutex
	w           http.ResponseWriter
	hijacked    net.Conn
	forceClosed bool
	done        bool
}

func (c *trackedCall) setHijacked(conn net.Conn) {
	c.closeMu.Lock()
	c.hijacked = conn
	alreadyClosed := c.forceClosed
	c.closeMu.Unlock()
	if alreadyClosed {
		_ = conn.Close()
	}
}

func (c *trackedCall) closeConn() {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	c.forceClosed = true
	if c.done {
		return
	}
	if c.hijacked != nil {
		_ = c.hijacked.Close()
		return
	}
	rc := http.NewResponseController(c.w)
	past := time.Unix(1, 0)
	_ = rc.SetReadDeadline(past)
	_ = rc.SetWriteDeadline(past)
}

type trackResponseWriter struct {
	http.ResponseWriter
	call *trackedCall
}

func (w *trackResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *trackResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *trackResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	conn, brw, err := hj.Hijack()
	if err == nil {
		w.call.setHijacked(conn)
	}
	return conn, brw, err
}

// callTracker wraps an http.Handler to track every in-flight call, including
// hijacked WebSockets and egress tunnels that http.Server.Shutdown ignores.
// On drain it cancels short-limit calls (bodyless GET/HEAD, WebSockets and
// tunnels) after limits.short and all remaining calls after limits.long,
// allowing limits.grace for handlers to finish before force-closing only the
// cut calls' connections, and at most limits.final after closing all server
// connections so the process always proceeds to its final saves and exits.
type callTracker struct {
	next http.Handler

	mu        sync.Mutex
	draining  bool
	shortCut  bool
	longCut   bool
	closedAll bool
	nextID    uint64
	calls     map[uint64]*trackedCall
	finished  int
	cut       int
	empty     chan struct{}
	noLong    chan struct{}
}

func newCallTracker(next http.Handler) *callTracker {
	return &callTracker{
		next:  next,
		calls: make(map[uint64]*trackedCall),
	}
}

func (t *callTracker) hasLongLocked() bool {
	for _, c := range t.calls {
		if !c.short {
			return true
		}
	}
	return false
}

func (t *callTracker) hasLong() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.hasLongLocked()
}

func (t *callTracker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)

	short := isShortDrain(r)
	call := &trackedCall{short: short, cancel: cancel, w: w}

	t.mu.Lock()
	t.nextID++
	id := t.nextID
	t.calls[id] = call
	shouldCut := t.draining && (t.longCut || (short && t.shortCut))
	shouldClose := t.draining && t.closedAll
	if shouldCut {
		call.cut = true
	}
	t.mu.Unlock()

	if shouldCut {
		cancel(server.ErrDrainCut)
	}
	if shouldClose {
		call.closeConn()
	}

	defer func() {
		call.closeMu.Lock()
		call.done = true
		call.closeMu.Unlock()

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
			if t.noLong != nil && !t.hasLongLocked() {
				close(t.noLong)
				t.noLong = nil
			}
		}
		t.mu.Unlock()
	}()

	t.next.ServeHTTP(&trackResponseWriter{ResponseWriter: w, call: call}, r.WithContext(ctx))
}

func (t *callTracker) drain(limits drainLimits, closeServer func(), stderr io.Writer) {
	t.mu.Lock()
	t.draining = true
	started := len(t.calls)
	var empty, noLong chan struct{}
	if started > 0 {
		empty = make(chan struct{})
		t.empty = empty
		if t.hasLongLocked() {
			noLong = make(chan struct{})
			t.noLong = noLong
		}
	}
	t.mu.Unlock()

	fmt.Fprintf(stderr, "stopping: waiting up to %s for %d running calls\n", limits.long, started)
	if started == 0 {
		fmt.Fprintf(stderr, "stopped: 0 finished, 0 cut\n")
		return
	}

	shortTimer := time.NewTimer(limits.short)
	defer shortTimer.Stop()
	longTimer := time.NewTimer(limits.long)
	defer longTimer.Stop()

	var shortGraceTimer, longGraceTimer, finalTimer *time.Timer
	defer func() {
		if shortGraceTimer != nil {
			shortGraceTimer.Stop()
		}
		if longGraceTimer != nil {
			longGraceTimer.Stop()
		}
		if finalTimer != nil {
			finalTimer.Stop()
		}
	}()

	shortC := shortTimer.C
	longC := longTimer.C
	noLongC := noLong
	var shortGraceC, longGraceC, finalC <-chan time.Time
	shortClosed := false

	startFinal := func() {
		if finalTimer != nil {
			return
		}
		t.mu.Lock()
		t.closedAll = true
		t.mu.Unlock()
		if closeServer != nil {
			closeServer()
		}
		t.closeCutConns()
		longTimer.Stop()
		longC = nil
		if longGraceTimer != nil {
			longGraceTimer.Stop()
			longGraceC = nil
		}
		finalTimer = time.NewTimer(limits.final)
		finalC = finalTimer.C
	}

	for {
		select {
		case <-empty:
			t.mu.Lock()
			finished, cut := t.finished, t.cut
			t.noLong = nil
			t.mu.Unlock()
			fmt.Fprintf(stderr, "stopped: %d finished, %d cut\n", finished, cut)
			return

		case <-shortC:
			shortC = nil
			t.cancelMatching(false)
			shortGraceTimer = time.NewTimer(limits.grace)
			shortGraceC = shortGraceTimer.C

		case <-shortGraceC:
			shortGraceC = nil
			shortClosed = true
			t.closeCutConns()
			if !t.hasLong() {
				startFinal()
			}

		case <-noLongC:
			noLongC = nil
			if shortClosed {
				startFinal()
			}

		case <-longC:
			longC = nil
			shortTimer.Stop()
			shortC = nil
			if shortGraceTimer != nil {
				shortGraceTimer.Stop()
				shortGraceC = nil
			}
			t.cancelMatching(true)
			longGraceTimer = time.NewTimer(limits.grace)
			longGraceC = longGraceTimer.C

		case <-longGraceC:
			longGraceC = nil
			startFinal()

		case <-finalC:
			t.mu.Lock()
			finished, cut, still := t.finished, t.cut, len(t.calls)
			t.empty = nil
			t.noLong = nil
			t.mu.Unlock()
			fmt.Fprintf(stderr, "stopped: %d finished, %d cut, %d still running\n", finished, cut, still)
			return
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
	var cancels []context.CancelCauseFunc
	for _, c := range t.calls {
		if (all || c.short) && !c.cut {
			c.cut = true
			cancels = append(cancels, c.cancel)
		}
	}
	t.mu.Unlock()
	for _, cancel := range cancels {
		cancel(server.ErrDrainCut)
	}
}

func (t *callTracker) closeCutConns() {
	t.mu.Lock()
	var calls []*trackedCall
	for _, c := range t.calls {
		if c.cut {
			calls = append(calls, c)
		}
	}
	t.mu.Unlock()
	for _, c := range calls {
		c.closeConn()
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
		tracker.drain(limits, func() { _ = srv.Close() }, stderr)
		shutCancel()
		<-shutDone
	}()
	serveErr := srv.Serve(listener)
	close(serveDone)
	stop() // also ends the goroutines when Serve failed on its own
	<-drained
	return serveErr
}
