package server

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
)

// Bitfinex REST v2 authenticated calls (auth bitfinex-hmac, #234). The stored
// value is "APIKEY:SECRET"; each call gets bfx-apikey, bfx-nonce and
// bfx-signature = hex HMAC-SHA384(secret, "/api" + path + nonce + body),
// signed over exactly the path and body sent. The secret never goes upstream.

// bitfinexBodyLimit caps the body read to be signed; a larger call is 413.
const bitfinexBodyLimit = 1 << 20

// bitfinexWithdrawNote is the refusal of a withdrawal, whatever the grant.
const bitfinexWithdrawNote = "Bitfinex withdrawals (/v2/auth/w/withdraw) are never signed by the keyring"

var errBitfinexWithdraw = errors.New(bitfinexWithdrawNote)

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

// bitfinexNonce hands out strictly increasing nonces: microseconds since the
// epoch, or one more than the last when the clock has not moved past it (or
// went back). It is per process, shared by every bitfinex-hmac service; a
// shared counter is only stricter than one per key. Being clock-based, it
// keeps increasing across restarts.
type bitfinexNonce struct {
	mu   sync.Mutex
	last int64
}

func (n *bitfinexNonce) next(now func() int64) int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	v := max(n.last+1, now())
	n.last = v
	return v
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

// signBitfinex signs out, whose body is exactly body: it removes every
// caller-sent bfx-* header in any casing (and Authorization), then sets
// bfx-apikey, bfx-nonce and bfx-signature over the escaped path out sends
// (without its query). A withdrawal path is refused, nothing set.
func (h *Handler) signBitfinex(out *http.Request, key bitfinexKey, body []byte) error {
	escaped := out.URL.EscapedPath()
	if bitfinexWithdraw(escaped) {
		return errBitfinexWithdraw
	}
	for name := range out.Header {
		if lower := strings.ToLower(name); strings.HasPrefix(lower, "bfx-") || lower == "authorization" {
			delete(out.Header, name)
		}
	}
	nonce := strconv.FormatInt(h.bitfinexNonce.next(func() int64 { return h.now().UnixMicro() }), 10)
	mac := hmac.New(sha512.New384, []byte(key.secret))
	mac.Write([]byte("/api" + escaped + nonce))
	mac.Write(body)
	out.Header.Set("bfx-apikey", key.apiKey)
	out.Header.Set("bfx-nonce", nonce)
	out.Header.Set("bfx-signature", hex.EncodeToString(mac.Sum(nil)))
	return nil
}
