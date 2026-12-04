package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"maps"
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
// sendBitfinex alone builds, signs and sends such a call, for the proxy and
// the key test alike.

// bitfinexBodyLimit caps the body read to be signed; a larger call is 413.
const bitfinexBodyLimit = 1 << 20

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
	errBitfinexGaveUp       = &bitfinexRefusal{http.StatusServiceUnavailable, "the call ended while waiting for the key's previous Bitfinex call; nothing was sent"}
	errBitfinexNonceUnsaved = &bitfinexRefusal{http.StatusServiceUnavailable, "the Bitfinex nonce could not be saved; nothing was sent"}
	errBitfinexNoncesFile   = &bitfinexRefusal{http.StatusServiceUnavailable, "the Bitfinex nonces file cannot be trusted (see the keyring's start log); nothing was sent"}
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
// even when the clock went back. With path "" (OpenBitfinexNonces not
// called) nonces are kept in memory only.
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
// is fixed.
func (h *Handler) OpenBitfinexNonces(base string) error {
	n := &h.bitfinexNonces
	n.mu.Lock()
	defer n.mu.Unlock()
	n.path, n.unavailable = BitfinexNoncesPath(base), true
	var file bitfinexNoncesFile
	found, err := readSealState(n.path, "bitfinex nonces", &file)
	if err != nil {
		return err
	}
	if found {
		if file.Version != 1 {
			return errors.New("bitfinex nonces file is not valid")
		}
		for id, v := range file.Nonces {
			if _, err := hex.DecodeString(id); err != nil || len(id) != 2*sha256.Size || id != strings.ToLower(id) || v <= 0 {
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
// saved before it is returned; nothing is taken when it cannot be saved.
func (n *bitfinexNonces) next(id string, now int64) (int64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.unavailable {
		return 0, errBitfinexNoncesFile
	}
	if n.last == nil {
		n.last = map[string]int64{}
	}
	before, had := n.last[id]
	v := max(before+1, now)
	n.last[id] = v
	if n.path != "" {
		if err := writeSealState(n.path, bitfinexNoncesFile{Version: 1, Nonces: maps.Clone(n.last)}); err != nil {
			if had {
				n.last[id] = before
			} else {
				delete(n.last, id)
			}
			return 0, errBitfinexNonceUnsaved
		}
	}
	return v, nil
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

// sendBitfinex builds, signs and sends a Bitfinex call of svc with key: the
// checked path rest below the base, rawQuery, header and exactly body. It
// refuses a withdrawal on the URL it would send, before taking a nonce. It
// then removes every caller-sent bfx-* header in any casing (and
// Authorization), waits for the key's previous call to be answered (a ctx
// that ends first sends nothing and takes no nonce), takes and saves the
// nonce, signs the escaped path (without its query) and body, and sends.
// The key's next call may go once the answer headers are in. It never
// retries. A *bitfinexRefusal means nothing was sent.
func (h *Handler) sendBitfinex(ctx context.Context, svc policy.Service, key bitfinexKey, method, rest, rawQuery string, header http.Header, body []byte) (*http.Response, error) {
	target := outboundURL(svc, rest)
	target.RawQuery = rawQuery
	out, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	escaped := out.URL.EscapedPath()
	if bitfinexWithdraw(escaped) {
		return nil, errBitfinexWithdraw
	}
	setFixedHeaders(header, svc)
	for name := range header {
		if lower := strings.ToLower(name); strings.HasPrefix(lower, "bfx-") || lower == "authorization" {
			delete(header, name)
		}
	}
	out.Header = header
	out.ContentLength = int64(len(body))

	id := bitfinexKeyID(key.apiKey)
	lane := h.bitfinexNonces.lane(id)
	select {
	case lane <- struct{}{}:
	case <-ctx.Done():
		return nil, errBitfinexGaveUp
	}
	defer func() { <-lane }()
	if ctx.Err() != nil {
		return nil, errBitfinexGaveUp
	}
	n, err := h.bitfinexNonces.next(id, h.now().UnixMicro())
	if err != nil {
		return nil, err
	}
	nonce := strconv.FormatInt(n, 10)
	mac := hmac.New(sha512.New384, []byte(key.secret))
	mac.Write([]byte("/api" + escaped + nonce))
	mac.Write(body)
	out.Header.Set("bfx-apikey", key.apiKey)
	out.Header.Set("bfx-nonce", nonce)
	out.Header.Set("bfx-signature", hex.EncodeToString(mac.Sum(nil)))
	return h.clientFor(svc).Do(out)
}
