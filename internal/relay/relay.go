// Package relay runs on the agent machine. It takes "/<role>/<service>/<path>"
// on a loopback port, adds that role's token, and forwards the call to the
// keyring on another machine. It never holds an API key, and it never falls
// back to local keys when the keyring cannot be reached.
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gitmoot/keyring/internal/framing"
	"github.com/gitmoot/keyring/internal/plainhttp"
)

const (
	// TokenHeader must match the keyring's server.TokenHeader.
	TokenHeader = "X-Keyring-Token"
	// SentHeader is set on relay-made 502 answers for proxied calls:
	// "no" when no attempt ever began writing the request, or "maybe"
	// when a request may have been sent to the keyring.
	SentHeader = "X-Keyring-Relay-Sent"
	SentNo     = "no"
	SentMaybe  = "maybe"
	HealthPath = "/_relay/health"
	// keyringHealth is the keyring's own health path.
	keyringHealth = "/_keyring/health"
)

var (
	roleName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	tokenText = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{16,512}$`)
)

// Relay forwards calls to one keyring.
type Relay struct {
	upstream      *url.URL
	tokens        atomic.Pointer[map[string]string]
	client        *http.Client
	uidRoles      map[uint32]string
	peerUIDLookup PeerUIDLookup
}

// CheckUpstream accepts https, or plain http only to a tailnet or loopback
// address: the tailnet already encrypts, and the role token must not cross
// any other network in clear.
func CheckUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("upstream %q is not a URL", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("upstream %q: want scheme://host:port only", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !plainhttp.Allowed(u.Hostname()) {
			return nil, fmt.Errorf("upstream %q: plain http only to a tailnet (100.64.0.0/10) or loopback IP; otherwise use https", raw)
		}
	default:
		return nil, fmt.Errorf("upstream %q: want http or https", raw)
	}
	u.Path = ""
	return u, nil
}

// LoadTokens reads "<role>.token" files from dir. The directory must be a real
// directory (not a symlink), owned by the user running the relay, and closed
// to other users; each token file likewise. Files are checked after they are
// opened, with symlinks refused, so a file swapped between check and read is
// never trusted.
func LoadTokens(dir string) (map[string]string, error) {
	if err := privateDir(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	tokens := map[string]string{}
	for _, e := range entries {
		role, ok := strings.CutSuffix(e.Name(), ".token")
		if !ok || e.IsDir() {
			continue
		}
		if !roleName.MatchString(role) {
			return nil, fmt.Errorf("token file %s: invalid role name", e.Name())
		}
		token, err := ReadToken(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		tokens[role] = token
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("no <role>.token files in %s", dir)
	}
	return tokens, nil
}

// ReadToken reads a role token file: a regular file, not through a symlink,
// private to its owner.
func ReadToken(path string) (string, error) {
	// O_NONBLOCK: opening a FIFO must not wait for a writer; the regular-file
	// check below then refuses it.
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow|nonBlock, 0)
	if err != nil {
		return "", fmt.Errorf("%s: open without following symlinks: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s must be a regular file", path)
	}
	if err := private(path, fi, 0o077, "chmod 600"); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if !tokenText.MatchString(token) {
		// Never print the file's content.
		return "", fmt.Errorf("%s does not hold a valid token", path)
	}
	return token, nil
}

// privateDir protects both the relay's tokens and its approval outbox.
func privateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s must be a directory, not a symlink or file", dir)
	}
	if err := private(dir, info, 0o077, "chmod 700"); err != nil {
		return err
	}
	// Whoever can rename entries in the parent could swap the directory after
	// this check, so the parent must be closed to other users too.
	parent := filepath.Dir(filepath.Clean(dir))
	pinfo, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if !pinfo.IsDir() {
		return fmt.Errorf("%s must be a real directory", parent)
	}
	return private(parent, pinfo, 0o022, "chmod go-w")
}

// private checks that info is owned by the current user and has none of the
// bits in open set.
func private(path string, info os.FileInfo, open os.FileMode, fix string) error {
	if perm := info.Mode().Perm(); perm&open != 0 {
		return fmt.Errorf("%s is open to other users (mode %04o); run %s %s", path, perm, fix, path)
	}
	uid, ok := ownerUID(info)
	if !ok {
		return fmt.Errorf("%s: cannot read owner on this platform", path)
	}
	if uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not the relay's user (uid %d)", path, uid, os.Geteuid())
	}
	return nil
}

type dialRetry struct {
	window  time.Duration // max total wait on ECONNREFUSED
	initial time.Duration // starting pause
	maxWait time.Duration // pause cap
}

// defaultDialRetry controls how long the relay retries ECONNREFUSED on a
// bodyless call. window must exceed the keyring's worst-case drain
// (see cmd/keyring/drain.go).
var defaultDialRetry = dialRetry{
	window:  25 * time.Second,
	initial: 100 * time.Millisecond,
	maxWait: 500 * time.Millisecond,
}

// dialRetryDoneKey carries the caller's Done channel on requests that may wait
// on ECONNREFUSED. Only bodyless calls (ContentLength == 0) set it: Go's
// net/http server only notices a client disconnect once a request body is read,
// so waiting on a call with a body could send it after the caller gave up and
// retried.
type dialRetryDoneKey struct{}

// wrapDialContext retries TCP dials that fail with ECONNREFUSED for up to
// retry.window, backing off from retry.initial up to retry.maxWait. Only
// contexts carrying dialRetryDoneKey are retried; other dial errors and calls
// without the marker (health checks, calls with a body) fail immediately.
func wrapDialContext(base func(context.Context, string, string) (net.Conn, error), retry dialRetry) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		callerDone, ok := ctx.Value(dialRetryDoneKey{}).(<-chan struct{})
		if !ok {
			return base(ctx, network, addr)
		}
		// http.Transport detaches dialCtx from the request's cancellation via
		// context.WithoutCancel, keeping values. Watch the caller's Done channel
		// too so a cancelled caller stops the retry loop at once.
		deadline := time.Now().Add(retry.window)
		wait := retry.initial
		for {
			conn, err := base(ctx, network, addr)
			if err == nil || !errors.Is(err, syscall.ECONNREFUSED) {
				return conn, err
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, err
			}
			timer := time.NewTimer(min(wait, remaining))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-callerDone:
				timer.Stop()
				return nil, context.Canceled
			case <-timer.C:
			}
			wait = min(wait*2, retry.maxWait)
		}
	}
}

// New builds a relay. upstream must have passed CheckUpstream. The caller must
// not modify tokens afterward.
func New(upstream *url.URL, tokens map[string]string) *Relay {
	return newRelay(upstream, tokens, defaultDialRetry)
}

func newRelay(upstream *url.URL, tokens map[string]string, retry dialRetry) *Relay {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 5 * time.Minute
	transport.DisableCompression = true // pass bodies through untouched
	transport.DialContext = wrapDialContext(transport.DialContext, retry)
	rl := &Relay{
		upstream: upstream,
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	rl.tokens.Store(&tokens)
	return rl
}

// Reload replaces the role-to-token map for subsequent requests without
// interrupting in-flight requests or open upgraded connections. The caller
// must not modify tokens afterward. It returns sorted role names that were
// added, removed, or given a different token.
func (rl *Relay) Reload(tokens map[string]string) (added, removed, changed []string) {
	old := *rl.tokens.Swap(&tokens)
	for role, tok := range tokens {
		prev, ok := old[role]
		if !ok {
			added = append(added, role)
		} else if prev != tok {
			changed = append(changed, role)
		}
	}
	for role := range old {
		if _, ok := tokens[role]; !ok {
			removed = append(removed, role)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	return added, removed, changed
}

// Roles returns the sorted role names currently loaded in the relay.
func (rl *Relay) Roles() []string {
	m := *rl.tokens.Load()
	roles := make([]string, 0, len(m))
	for role := range m {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	return roles
}

var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (rl *Relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == HealthPath {
		rl.health(w, r)
		return
	}
	var peer peerUIDResult
	if len(rl.uidRoles) > 0 {
		var present bool
		peer, present = r.Context().Value(peerUIDKey{}).(peerUIDResult)
		if !present || !peer.ok {
			http.Error(w, "relay: cannot tell which local account is calling", http.StatusForbidden)
			return
		}
	}
	escaped := r.URL.EscapedPath()
	role, rest, ok := strings.Cut(strings.TrimPrefix(escaped, "/"), "/")
	if !ok || !roleName.MatchString(role) || rest == "" {
		http.Error(w, "relay: path must be /<role>/<service>/<path>", http.StatusBadRequest)
		return
	}
	if len(rl.uidRoles) > 0 {
		if allowed, mapped := rl.uidRoles[peer.uid]; mapped && role != allowed {
			http.Error(w, "relay: this account may use only role "+allowed, http.StatusForbidden)
			return
		}
	}
	token, ok := (*rl.tokens.Load())[role]
	if !ok {
		http.Error(w, "relay: no token for role "+role, http.StatusForbidden)
		return
	}
	// Forward the rest as the caller wrote it; the keyring applies the rules.
	target, err := url.Parse(rl.upstream.String() + "/" + rest)
	if err != nil {
		http.Error(w, "relay: bad path", http.StatusBadRequest)
		return
	}
	target.RawQuery = r.URL.RawQuery
	target.ForceQuery = r.URL.ForceQuery
	outCtx := r.Context()
	if r.ContentLength == 0 {
		outCtx = context.WithValue(outCtx, dialRetryDoneKey{}, r.Context().Done())
	}
	var wrote atomic.Bool
	outCtx = httptrace.WithClientTrace(outCtx, &httptrace.ClientTrace{
		WroteHeaderField: func(string, []string) { wrote.Store(true) },
		WroteRequest:     func(httptrace.WroteRequestInfo) { wrote.Store(true) },
	})
	out, err := http.NewRequestWithContext(outCtx, r.Method, target.String(), r.Body)
	if err != nil {
		http.Error(w, "relay: bad request", http.StatusBadRequest)
		return
	}
	out.Header = r.Header.Clone()
	for _, field := range r.Header.Values("Connection") {
		for _, name := range strings.Split(field, ",") {
			out.Header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHop {
		out.Header.Del(name)
	}
	out.Header.Del(SentHeader)
	out.Header.Set(TokenHeader, token)
	out.ContentLength = r.ContentLength
	// A WebSocket goes on to the keyring, which decides whether the
	// service takes one (#255).
	upgrade := isWebSocketUpgrade(r)
	if upgrade {
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Upgrade", "websocket")
	}
	resp, err := rl.client.Do(out)
	if err != nil {
		if r.Context().Err() != nil {
			return // the caller went away
		}
		if wrote.Load() {
			writeMaybeSent502(w, "the connection to the keyring at "+rl.upstream.Host+" broke")
		} else {
			w.Header().Set(SentHeader, SentNo)
			http.Error(w, "relay: keyring unreachable at "+rl.upstream.Host+"; the call was not sent, so it is safe to retry; calls never fall back to local keys", http.StatusBadGateway)
		}
		return
	}
	if upgrade && resp.StatusCode == http.StatusSwitchingProtocols {
		pipeUpgrade(w, resp)
		return
	}
	defer resp.Body.Close()
	var whole []byte // the complete answer for an HTTP/1.0 caller
	if !r.ProtoAtLeast(1, 1) && r.Method != http.MethodHead {
		// An HTTP/1.0 reply has no chunks, so a closed connection is its
		// only end and a cut stream would look complete. Such a caller
		// gets the whole answer with its length, or a 502. (A HEAD reply
		// has no body to cut and keeps the streaming path below.)
		var err error
		whole, err = io.ReadAll(io.LimitReader(resp.Body, framing.HTTP10AnswerLimit+1))
		if err != nil {
			writeMaybeSent502(w, "the keyring's answer broke off")
			return
		}
		if len(whole) > framing.HTTP10AnswerLimit {
			writeMaybeSent502(w, "answer too large for an HTTP/1.0 caller")
			return
		}
	}
	for name, values := range resp.Header {
		if hopByHopHeader(name) || strings.EqualFold(name, SentHeader) {
			continue
		}
		for _, v := range values {
			w.Header().Add(name, v)
		}
	}
	if whole != nil {
		w.Header().Set("Content-Length", strconv.Itoa(len(whole)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(whole)
		return
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr == io.EOF {
			return
		}
		if readErr != nil {
			// Pass a cut stream on as a broken connection, never a
			// clean end that looks complete.
			panic(http.ErrAbortHandler)
		}
	}
}

func writeMaybeSent502(w http.ResponseWriter, reason string) {
	w.Header().Set(SentHeader, SentMaybe)
	http.Error(w, "relay: "+reason+"; the call may have been sent, so check before you retry anything that costs money or changes data", http.StatusBadGateway)
}

func (rl *Relay) health(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, rl.upstream.String()+keyringHealth, nil)
	if err == nil {
		if resp, err := rl.client.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				_, _ = io.WriteString(w, "ok: keyring reachable at "+rl.upstream.Host+"\n")
				return
			}
		}
	}
	http.Error(w, "relay: keyring unreachable at "+rl.upstream.Host, http.StatusBadGateway)
}
