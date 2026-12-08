package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

// Key pools (owner, 2026-11-22): a service with key_pool sends each call with
// one of its key's values and, when the provider says that value is the
// problem, sends it again with the next. P0 is staying up when a key dies or
// runs out; the dashboard shows each value's state and use.

// poolBodyLimit is the largest request body kept to send again. A larger
// body goes out once, with the first value in line.
const poolBodyLimit = 32 << 20

// poolPeek is how much of a 400 answer is read to tell a spend limit from a
// bad request. Error answers are small JSON; the bytes are passed on.
const poolPeek = 16 << 10

// verdict is what an answer says about the value that was sent.
type verdict struct {
	keyProblem bool
	// hard: the value itself is bad (rejected, no credit, spend limit), not
	// just busy; the dashboard shows it as failing.
	hard   bool
	cool   time.Duration
	reason string
}

// judge reads an answer, received at now, for a key problem. Only answers
// that mean the request was refused because of the key count: a malformed
// request (other 400s) or the provider being down (5xx) would fail with
// every key.
func judge(svc policy.Service, resp *http.Response, now time.Time) verdict {
	anthropic := isAnthropic(svc)
	gemini := isGemini(svc)
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return verdict{true, true, time.Hour, "401 key rejected"}
	case http.StatusForbidden:
		return verdict{true, true, time.Hour, "403 key not allowed"}
	case http.StatusPaymentRequired:
		return verdict{true, true, time.Hour, "402 billing problem"}
	case http.StatusTooManyRequests:
		if wait, ok := retryAfter(resp.Header.Get("Retry-After"), now); ok {
			return verdict{true, false, wait, "429 rate limit"}
		}
		if anthropic {
			// Anthropic: a 429 without retry-after is the monthly spend
			// cap, which keeps failing until access resumes.
			return verdict{true, true, time.Hour, "429 spend cap reached"}
		}
		return verdict{true, false, time.Minute, "429 rate limit"}
	case http.StatusBadRequest:
		// Anthropic signals a spend limit with a 400; Gemini signals an
		// invalid API key with a 400; any other 400 is passed on untouched.
		// Never classify or retry when reading the body failed (e.g. a
		// truncated response).
		if anthropic {
			if body, err := peekBody(resp); err == nil && spendLimitMessage(body) {
				return verdict{true, true, time.Hour, "400 spend limit or credit exhausted"}
			}
		} else if gemini {
			if body, err := peekBody(resp); err == nil && geminiInvalidKey(body) {
				return verdict{true, true, time.Hour, "400 key rejected"}
			}
		}
	}
	return verdict{}
}

// isAnthropic reports whether svc calls the Anthropic API, whose answers
// have their own meanings.
func isAnthropic(svc policy.Service) bool {
	return strings.EqualFold(svc.Provider(), "api.anthropic.com")
}

// isGemini reports whether svc calls the Gemini API, which signals an invalid
// API key with a 400 INVALID_ARGUMENT / API_KEY_INVALID error.
func isGemini(svc policy.Service) bool {
	return strings.EqualFold(svc.Provider(), "generativelanguage.googleapis.com")
}

// retryAfter reads Retry-After, delay-seconds or an HTTP-date (RFC 9110
// 10.2.3), as a wait from now bounded to [1 s, 1 h].
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	var wait time.Duration
	if v != "" && strings.Trim(v, "0123456789") == "" {
		// Too many digits for a uint64 is still a long wait.
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n > 3600 {
			n = 3600
		}
		wait = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		wait = t.Sub(now)
	} else {
		return 0, false
	}
	return min(max(wait, time.Second), time.Hour), true
}

// spendLimitMessage reports whether an Anthropic error body says a spend
// limit or the credit balance stopped the request.
func spendLimitMessage(body []byte) bool {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil {
		return false
	}
	m := strings.ToLower(e.Error.Message)
	return strings.Contains(m, "spend limit") || strings.Contains(m, "usage limit") || strings.Contains(m, "credit balance")
}

// geminiInvalidKey reports whether a Gemini API 400 error body says the API
// key itself is invalid: status INVALID_ARGUMENT with a details reason of
// API_KEY_INVALID, or (as a text fallback) status INVALID_ARGUMENT whose
// message starts with Google's invalid-key message.
func geminiInvalidKey(body []byte) bool {
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error.Status != "INVALID_ARGUMENT" {
		return false
	}
	for _, d := range e.Error.Details {
		if d.Reason == "API_KEY_INVALID" {
			return true
		}
	}
	return strings.HasPrefix(e.Error.Message, "API key not valid. Please pass a valid API key.")
}

// poolKey is what the keyring knows about one value of a pooled key. It is
// tied to the value's generation: replacing the value starts over, and so
// does putting an old value back.
type poolKey struct {
	gen             uint64
	coolUntil       time.Time
	hard            bool
	lastStatus      int
	reason          string
	lastFailure     time.Time
	lastOK          time.Time
	failDay         string
	failures        int
	serviceFailures map[string]int
}

type poolBook struct {
	mu   sync.Mutex
	keys map[string]*poolKey
	// gen numbers each value a store key is given (snapshot.gens).
	gen uint64
}

// generations numbers the values of keys for a snapshot replacing old: a
// value that did not change keeps its number, any other gets a new one, so
// an answer to a value never counts for one stored later, even with the
// same bytes. What is known about a value no longer stored is dropped.
// Callers hold mu.
func (b *poolBook) generations(old *snapshot, keys map[string]string) map[string]uint64 {
	gens := make(map[string]uint64, len(keys))
	for name, value := range keys {
		if old != nil {
			if prev, ok := old.keys[name]; ok && prev == value {
				gens[name] = old.gens[name]
				continue
			}
		}
		b.gen++
		gens[name] = b.gen
	}
	for name, k := range b.keys {
		if k.gen != gens[name] {
			delete(b.keys, name)
		}
	}
	return gens
}

// current is the entry for name if it is about value generation gen, else
// nil. Callers hold mu.
func (b *poolBook) current(name string, gen uint64) *poolKey {
	if k := b.keys[name]; k != nil && k.gen == gen {
		return k
	}
	return nil
}

// order lists the members to try: those not set aside in pool order, then
// those set aside, soonest back first. A call never fails locally because
// every value is set aside: they are still tried. Ordering only reads.
func (b *poolBook) order(members []string, gens map[string]uint64, now time.Time) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var ready, waiting []string
	until := map[string]time.Time{}
	for _, name := range members {
		if k := b.current(name, gens[name]); k != nil && now.Before(k.coolUntil) {
			waiting = append(waiting, name)
			until[name] = k.coolUntil
		} else {
			ready = append(ready, name)
		}
	}
	slices.SortStableFunc(waiting, func(x, y string) int { return until[x].Compare(until[y]) })
	return append(ready, waiting...)
}

// sendable keeps the members whose value can go out the way svc sends it
// (a header value may not hold a line break or control character).
func sendable(svc policy.Service, members []string, keys map[string]string) []string {
	var out []string
	for _, name := range members {
		if unsendableKey(svc, keys[name], keys) == "" {
			out = append(out, name)
		}
	}
	return out
}

// poolEntry is the entry to record an answer to generation gen of name, or
// nil when that value is no longer the one stored: an answer to a value
// replaced while the call was out says nothing about what is stored now.
// Swap publishes snapshots with mu held, so the check holds while the
// answer is recorded. Callers hold h.pool.mu.
func (h *Handler) poolEntry(name string, gen uint64) *poolKey {
	if h.snap.Load().gens[name] != gen {
		return nil
	}
	if k := h.pool.current(name, gen); k != nil {
		return k
	}
	if h.pool.keys == nil {
		h.pool.keys = map[string]*poolKey{}
	}
	k := &poolKey{gen: gen}
	h.pool.keys[name] = k
	return k
}

// poolFailed sets generation gen of name aside after a refusal received
// at now for service.
func (h *Handler) poolFailed(service, name string, gen uint64, status int, v verdict, now time.Time) {
	h.pool.mu.Lock()
	defer h.pool.mu.Unlock()
	k := h.poolEntry(name, gen)
	if k == nil {
		return
	}
	k.coolUntil, k.hard, k.lastStatus, k.reason, k.lastFailure = now.Add(v.cool), v.hard, status, v.reason, now
	day := now.UTC().Format("2006-01-02")
	if k.failDay != day {
		k.failDay, k.failures, k.serviceFailures = day, 0, nil
	}
	k.failures++
	if service != "" {
		if k.serviceFailures == nil {
			k.serviceFailures = map[string]int{}
		}
		k.serviceFailures[service]++
	}
}

// poolWorked records that generation gen of name was accepted at now.
func (h *Handler) poolWorked(name string, gen uint64, now time.Time) {
	h.pool.mu.Lock()
	defer h.pool.mu.Unlock()
	if k := h.poolEntry(name, gen); k != nil {
		k.coolUntil, k.hard, k.lastOK = time.Time{}, false, now
	}
}

// PoolKeyStatus is one pooled value as the dashboard shows it. No value, no
// part of one.
type PoolKeyStatus struct {
	// State: "failing" (set aside, the value itself is the problem, or no
	// service pooling it can send it), "cooling" (set aside, busy),
	// "working" (worked last), or "" (nothing known since the value was
	// stored or the keyring started).
	State         string
	Until         time.Time
	Status        int
	Reason        string
	LastFailure   time.Time
	FailuresToday int
	// Unsendable names the pooling services that cannot send the value: it
	// has a line break or control character and they put it in a header.
	// CannotSend: none of the services pooling it can.
	Unsendable []string
	CannotSend bool
}

// PoolKeyStatus reports what the keyring knows about the pooled store key
// name, for its current value.
func (h *Handler) PoolKeyStatus(name string) PoolKeyStatus {
	snap := h.snap.Load()
	value := snap.keys[name]
	pooling := 0
	var unsendable []string
	for sname, svc := range snap.config.Services {
		if policy.InPool(svc, name, value) {
			pooling++
			if unsendableKey(svc, value, snap.keys) != "" {
				unsendable = append(unsendable, sname)
			}
		}
	}
	slices.Sort(unsendable)
	if len(unsendable) > 0 && len(unsendable) == pooling {
		return PoolKeyStatus{State: "failing", Reason: "the value has a line break or control character and cannot be sent; replace it", Unsendable: unsendable, CannotSend: true}
	}
	st := h.poolKeyRuntimeStatus("", name, snap.gens[name], h.now())
	st.Unsendable = unsendable
	return st
}

// poolKeyRuntimeStatus reads the in-memory health for generation gen of name
// at now, without reloading h.snap. When service is non-empty, FailuresToday
// counts only refusals recorded for that service.
func (h *Handler) poolKeyRuntimeStatus(service, name string, gen uint64, now time.Time) PoolKeyStatus {
	h.pool.mu.Lock()
	defer h.pool.mu.Unlock()
	k := h.pool.current(name, gen)
	if k == nil {
		return PoolKeyStatus{}
	}
	st := PoolKeyStatus{Until: k.coolUntil, Status: k.lastStatus, Reason: k.reason, LastFailure: k.lastFailure}
	if k.failDay == now.UTC().Format("2006-01-02") {
		if service != "" {
			st.FailuresToday = k.serviceFailures[service]
		} else {
			st.FailuresToday = k.failures
		}
	}
	switch {
	case now.Before(k.coolUntil) && k.hard:
		st.State = "failing"
	case now.Before(k.coolUntil):
		st.State = "cooling"
	case !k.lastOK.IsZero() && k.lastOK.After(k.lastFailure):
		st.State = "working"
	}
	return st
}

// replayable holds a request body so it can be sent more than once.
type replayable struct {
	buf  []byte
	rest io.Reader // non-nil: the body was larger than poolBodyLimit
}

func readReplayable(r *http.Request) (*replayable, error) {
	if r.ContentLength > poolBodyLimit {
		return &replayable{rest: r.Body}, nil
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, poolBodyLimit+1))
	if err != nil {
		return nil, err
	}
	if len(buf) > poolBodyLimit {
		return &replayable{buf: buf, rest: r.Body}, nil
	}
	return &replayable{buf: buf}, nil
}

// once reports whether the body can be sent only one time.
func (p *replayable) once() bool { return p.rest != nil }

func (p *replayable) body(length int64) (io.Reader, int64) {
	if p.rest != nil {
		return io.MultiReader(bytes.NewReader(p.buf), p.rest), length
	}
	return bytes.NewReader(p.buf), int64(len(p.buf))
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// peekBody reads up to poolPeek bytes of the answer and puts them back in
// front of the rest, so the caller still gets the whole answer (including any
// read error encountered while peeking).
func peekBody(resp *http.Response) ([]byte, error) {
	peek, err := io.ReadAll(io.LimitReader(resp.Body, poolPeek))
	rest := io.Reader(resp.Body)
	if err != nil {
		rest = errReader{err}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(peek), rest), resp.Body}
	return peek, err
}
