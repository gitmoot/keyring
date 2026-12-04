package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/gitmoot/keyring/internal/policy"
)

// Bitfinex REST v2 authenticated calls (auth bitfinex-hmac, #234). The stored
// value is "APIKEY:SECRET"; each call gets bfx-apikey, bfx-nonce and
// bfx-signature = hex HMAC-SHA384(secret, "/api" + path + nonce + body),
// signed over exactly the path and body sent. The secret never goes upstream.
// Only POST is signed: the query is not signed, and a bodyless call carries
// no nonce Bitfinex checks, so a signed GET or HEAD could be replayed.
// bitfinexCheck alone admits a call and sendBitfinex alone builds, signs and
// sends one, for the proxy and the key test alike.

// bitfinexBodyLimit caps the body read to be signed; a larger call is 413.
const bitfinexBodyLimit = 1 << 20

// bitfinexMaxNonce is the largest nonce Bitfinex accepts: its documented
// ceiling, JavaScript's MAX_SAFE_INTEGER, 2^53-1 = 9007199254740991
// (docs.bitfinex.com/docs/requirements-and-limitations, "Nonce
// MAX_SAFE_INTEGER"). No saved nonce is above it, and no call takes one.
const bitfinexMaxNonce = 1<<53 - 1

// bitfinexNoncesBytes bounds the nonces file, read and written: each key
// takes about 90 bytes, so it holds over ten thousand API keys.
const bitfinexNoncesBytes = 1 << 20

// bitfinexWithdrawNote is the refusal of a withdrawal, whatever the grant.
const bitfinexWithdrawNote = "Bitfinex withdrawals (/v2/auth/w/withdraw) are never signed by the keyring"

// bitfinexRefusal is a Bitfinex call refused before anything was sent: the
// proxy answers status with note (and refunds the call), the key test
// returns it as its error.
type bitfinexRefusal struct {
	status int
	note   string
}

func (e *bitfinexRefusal) Error() string { return e.note }

var (
	errBitfinexWithdraw     = &bitfinexRefusal{http.StatusForbidden, bitfinexWithdrawNote}
	errBitfinexMethod       = &bitfinexRefusal{http.StatusMethodNotAllowed, "Bitfinex calls are POST only (a signed call without a body could be replayed); nothing was sent"}
	errBitfinexGaveUp       = &bitfinexRefusal{http.StatusServiceUnavailable, "the call ended while waiting for the key's previous Bitfinex call; nothing was sent"}
	errBitfinexNonceUnsaved = &bitfinexRefusal{http.StatusServiceUnavailable, "the Bitfinex nonce could not be saved; nothing was sent"}
	errBitfinexNoncesFull   = &bitfinexRefusal{http.StatusServiceUnavailable, "the Bitfinex nonces file is full (1 MiB) and the nonce could not be saved; nothing was sent"}
	errBitfinexNoncesFile   = &bitfinexRefusal{http.StatusServiceUnavailable, "the Bitfinex nonces file cannot be trusted (see the keyring's start log); nothing was sent"}
	errBitfinexNonceLimit   = &bitfinexRefusal{http.StatusServiceUnavailable, "the next Bitfinex nonce would be above Bitfinex's limit (2^53-1); nothing was sent"}
)

// bitfinexKey is a parsed "APIKEY:SECRET" value.
type bitfinexKey struct {
	apiKey, secret string
}

// parseBitfinexKey splits value at its first ":". Both parts must be
// nonempty printable ASCII without spaces.
func parseBitfinexKey(value string) (bitfinexKey, bool) {
	apiKey, secret, ok := strings.Cut(value, ":")
	if !ok || apiKey == "" || secret == "" {
		return bitfinexKey{}, false
	}
	for i := range len(value) {
		if c := value[i]; c <= ' ' || c > '~' {
			return bitfinexKey{}, false
		}
	}
	return bitfinexKey{apiKey, secret}, true
}

// bitfinexKeyID names an API key in the nonces file and the lanes: the hex
// SHA-256 of the API key, never the key itself.
func bitfinexKeyID(apiKey string) string {
	sum := sha256.Sum256([]byte(apiKey))
	return hex.EncodeToString(sum[:])
}

// bitfinexNonces serializes and numbers the Bitfinex calls of each API key.
// Bitfinex refuses a nonce not above the last it accepted for the key, so a
// key's calls go one at a time, in nonce order, each from taking its nonce
// until Bitfinex's answer headers are in (lane); calls on different keys do
// not wait for each other. Each nonce is the largest of one more than the
// key's last, the clock in microseconds, and one more than the last saved
// in path (BitfinexNoncesPath), which keeps it increasing across restarts
// even when the clock went back; never above bitfinexMaxNonce. With path ""
// (OpenBitfinexNonces not called) nonces are kept in memory only.
type bitfinexNonces struct {
	mu    sync.Mutex
	lanes map[string]chan struct{}
	last  map[string]int64
	path  string
	// unavailable: the file could not be trusted at start; every call is
	// refused until it is fixed and the keyring restarted.
	unavailable bool
}

// bitfinexNoncesFile is the nonces file: the last nonce taken per key ID.
type bitfinexNoncesFile struct {
	Version int              `json:"version"`
	Nonces  map[string]int64 `json:"nonces"`
}

// BitfinexNoncesPath is where the keyring whose store is base saves the last
// Bitfinex nonce of each API key.
func BitfinexNoncesPath(base string) string {
	return base + ".bitfinex-nonces.json"
}

// OpenBitfinexNonces loads and from then on saves the Bitfinex nonces in
// BitfinexNoncesPath(base); call it once before serving. A file that cannot
// be trusted is left as it is, and every Bitfinex call is refused until it
// is fixed: one above bitfinexNoncesBytes, not version 1 with a "nonces"
// object, naming a member twice, or holding an entry that is not a key ID
// with a nonce from 1 to bitfinexMaxNonce.
func (h *Handler) OpenBitfinexNonces(base string) error {
	n := &h.bitfinexNonces
	n.mu.Lock()
	defer n.mu.Unlock()
	n.path, n.unavailable = BitfinexNoncesPath(base), true
	const what = "bitfinex nonces"
	var file bitfinexNoncesFile
	raw, found, err := readStateFile(n.path, what, bitfinexNoncesBytes)
	if err != nil {
		return err
	}
	if found {
		// encoding/json keeps the last of two members with one name, so a
		// repeated key ID could lower its watermark: such a file is not one
		// this keyring wrote.
		if jsonRepeatsName(raw) {
			return errors.New(what + " file is not valid")
		}
		if err := decodeStateFile(raw, what, &file); err != nil {
			return err
		}
		// A missing or null "nonces" would read as no nonces at all, and
		// let a damaged file reset every key's watermark.
		if file.Version != 1 || file.Nonces == nil {
			return errors.New("bitfinex nonces file is not valid")
		}
		for id, v := range file.Nonces {
			if _, err := hex.DecodeString(id); err != nil || len(id) != 2*sha256.Size || id != strings.ToLower(id) || v <= 0 || v > bitfinexMaxNonce {
				return errors.New("bitfinex nonces file is not valid")
			}
		}
	}
	if n.last == nil {
		n.last = map[string]int64{}
	}
	for id, v := range file.Nonces {
		n.last[id] = max(n.last[id], v)
	}
	n.unavailable = false
	return nil
}

// lane is the one-call-at-a-time slot of the key id.
func (n *bitfinexNonces) lane(id string) chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lanes == nil {
		n.lanes = map[string]chan struct{}{}
	}
	l := n.lanes[id]
	if l == nil {
		l = make(chan struct{}, 1)
		n.lanes[id] = l
	}
	return l
}

// next takes the next nonce of the key id at the clock now (microseconds),
// saved before it is returned; nothing is taken when it cannot be saved or
// would be above bitfinexMaxNonce.
func (n *bitfinexNonces) next(id string, now int64) (int64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.unavailable {
		return 0, errBitfinexNoncesFile
	}
	if n.last == nil {
		n.last = map[string]int64{}
	}
	// before is at most bitfinexMaxNonce, so before+1 cannot overflow.
	before, had := n.last[id]
	v := max(before+1, now)
	if v > bitfinexMaxNonce {
		return 0, errBitfinexNonceLimit
	}
	n.last[id] = v
	if n.path != "" {
		// Marshaled from n.last itself: n.mu is held, so no call changes it.
		if err := writeStateFile(n.path, bitfinexNoncesBytes, bitfinexNoncesFile{Version: 1, Nonces: n.last}, errBitfinexNoncesFull); err != nil {
			if had {
				n.last[id] = before
			} else {
				delete(n.last, id)
			}
			if err != errBitfinexNoncesFull {
				err = errBitfinexNonceUnsaved
			}
			return 0, err
		}
	}
	return v, nil
}

// jsonRepeatsName reports whether an object in the JSON text raw names a
// member twice, names compared case folded as encoding/json matches struct
// fields, or raw is not JSON.
func jsonRepeatsName(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var repeats func() bool
	repeats = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return true
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				tok, err := dec.Token()
				name, ok := tok.(string)
				if err != nil || !ok {
					return true
				}
				folded := strings.ToLower(strings.ToUpper(name))
				if seen[folded] || repeats() {
					return true
				}
				seen[folded] = true
			}
		case json.Delim('['):
			for dec.More() {
				if repeats() {
					return true
				}
			}
		default:
			return false
		}
		_, err = dec.Token() // the closing delimiter
		return err != nil
	}
	return repeats()
}

// bitfinexWithdraw reports whether the escaped path sent upstream would
// reach a withdrawal endpoint. The path is read the most lenient way a server
// might: %-escapes undone (repeatedly), case folded, "\" as "/", matrix
// parameters (";...") and trailing dots or spaces of each segment dropped,
// then "//", "." and ".." resolved. Any path that then contains
// /v2/auth/w/withdraw (also under a prefix such as /api) is refused.
func bitfinexWithdraw(escaped string) bool {
	p := escaped
	for {
		u, err := url.PathUnescape(p)
		if err != nil {
			return true // not a path a server reads one way: refuse
		}
		if u == p {
			break
		}
		p = u
	}
	segments := strings.Split(strings.ReplaceAll(strings.ToLower(p), `\`, "/"), "/")
	for i, s := range segments {
		s, _, _ = strings.Cut(s, ";")
		if s != "." && s != ".." {
			s = strings.TrimRight(s, ". ")
		}
		segments[i] = s
	}
	return strings.Contains(path.Clean("/"+strings.Join(segments, "/")), "/v2/auth/w/withdraw")
}

// bitfinexCall is a Bitfinex call bitfinexCheck admitted: a POST to target,
// a URL that reaches no withdrawal. Only bitfinexCheck makes one, and
// sendBitfinex sends nothing else, so no call is signed unchecked.
type bitfinexCall struct {
	target *url.URL
}

// bitfinexCheck admits a Bitfinex call of svc with method to the checked
// path rest below the base, with rawQuery: errBitfinexMethod unless method
// is POST, errBitfinexWithdraw when the URL that would be signed and sent
// reaches a withdrawal. It holds the one method and withdrawal check; the
// proxy runs it before it reads the body or counts the call, the key test
// before it sends.
func bitfinexCheck(svc policy.Service, method, rest, rawQuery string) (bitfinexCall, error) {
	if method != http.MethodPost {
		return bitfinexCall{}, errBitfinexMethod
	}
	target := outboundURL(svc, rest)
	target.RawQuery = rawQuery
	if bitfinexWithdraw(target.EscapedPath()) {
		return bitfinexCall{}, errBitfinexWithdraw
	}
	return bitfinexCall{target}, nil
}

// sendBitfinex builds, signs and sends call (from bitfinexCheck, its URL
// sent as it is), a Bitfinex call of svc with key, with header and exactly
// body. It removes every caller-sent bfx-* header in any casing,
// Authorization and the idempotency headers, waits for the key's previous
// call to be answered (a ctx that ends first sends nothing and takes no
// nonce), takes and saves the nonce, signs the escaped path (without its
// query) and body, and sends. The key's next call may go once the answer
// headers are in. It never retries a call whose outcome is unknown. The
// transport may send the same request again only when the server never got
// it or reported it unprocessed (HTTP/2 REFUSED_STREAM, or a GOAWAY that
// leaves the stream out); a call that may have been processed is a POST
// without an Idempotency-Key whose body cannot be read again (no GetBody),
// so the transport does not resend it either, and Bitfinex processes a
// signed call, and its nonce, at most once. A *bitfinexRefusal means
// nothing was sent.
func (h *Handler) sendBitfinex(ctx context.Context, svc policy.Service, key bitfinexKey, call bitfinexCall, header http.Header, body []byte) (*http.Response, error) {
	out, err := http.NewRequestWithContext(ctx, http.MethodPost, call.target.String(), nil)
	if err != nil {
		return nil, err
	}
	out.URL = call.target
	if len(body) > 0 {
		out.Body = io.NopCloser(bytes.NewReader(body))
	}
	out.ContentLength = int64(len(body))
	for name := range header {
		switch lower := strings.ToLower(name); {
		case strings.HasPrefix(lower, "bfx-"), lower == "authorization", lower == "idempotency-key", lower == "x-idempotency-key":
			delete(header, name)
		}
	}
	out.Header = header

	id := bitfinexKeyID(key.apiKey)
	n := &h.bitfinexNonces
	lane := n.lane(id)
	select {
	case lane <- struct{}{}:
	case <-ctx.Done():
		return nil, errBitfinexGaveUp
	}
	defer func() { <-lane }()
	if ctx.Err() != nil {
		return nil, errBitfinexGaveUp
	}
	v, err := n.next(id, h.now().UnixMicro())
	if err != nil {
		return nil, err
	}
	nonce := strconv.FormatInt(v, 10)
	mac := hmac.New(sha512.New384, []byte(key.secret))
	mac.Write([]byte("/api" + call.target.EscapedPath() + nonce))
	mac.Write(body)
	out.Header.Set("bfx-apikey", key.apiKey)
	out.Header.Set("bfx-nonce", nonce)
	out.Header.Set("bfx-signature", hex.EncodeToString(mac.Sum(nil)))
	return h.clientFor(svc).Do(out)
}
