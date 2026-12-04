package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

const (
	bfxAPIKey = "bfx-test-key"
	bfxSecret = "bfx-test-secret"
	bfxValue  = bfxAPIKey + ":" + bfxSecret
	// bfxEpoch is 2024-12-04T08:13:20Z in microseconds: the nonce a call
	// signed at that instant carries.
	bfxEpoch = 1733300000000000
)

// bfxRecorder stands in for api.bitfinex.com: it keeps each request with its
// body and echoes the API key, as a careless API might.
type bfxRecorder struct {
	mu     sync.Mutex
	calls  []*http.Request
	bodies [][]byte
}

func (b *bfxRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.calls = append(b.calls, r.Clone(context.Background()))
	b.bodies = append(b.bodies, body)
	b.mu.Unlock()
	return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`["echo","` + r.Header.Get("bfx-apikey") + `"]`))}, nil
}

func (b *bfxRecorder) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.calls)
}

func bfxHandler(t *testing.T, value string, paths ...string) (*Handler, *bfxRecorder, *bytes.Buffer) {
	t.Helper()
	if len(paths) == 0 {
		paths = []string{"/v2/auth"}
	}
	h, audit := newHandlerKey(t, policy.BitfinexBase, policy.Service{Auth: policy.AuthBitfinex, TestPath: "/v2/auth/r/info/user"}, policy.Access{Paths: paths, Methods: []string{"POST"}}, value)
	rec := &bfxRecorder{}
	h.client = &http.Client{Transport: rec}
	return h, rec, audit
}

// bfxCall posts body to the Bitfinex service "api" at the escaped path.
func bfxCall(h http.Handler, escapedPath string, body []byte, header http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api"+escapedPath, bytes.NewReader(body))
	r.RemoteAddr = caller + ":51000"
	for name, values := range header {
		r.Header[name] = values
	}
	r.Header.Set(TokenHeader, testToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// bfxSigned reports whether r carries a valid signature over exactly the
// path it went to and body, with the test key.
func bfxSigned(r *http.Request, body []byte) bool {
	if r.Header.Get("bfx-apikey") != bfxAPIKey || len(r.Header.Values("bfx-signature")) != 1 || len(r.Header.Values("bfx-nonce")) != 1 {
		return false
	}
	mac := hmac.New(sha512.New384, []byte(bfxSecret))
	mac.Write([]byte("/api" + r.URL.EscapedPath() + r.Header.Get("bfx-nonce")))
	mac.Write(body)
	return hmac.Equal([]byte(r.Header.Get("bfx-signature")), []byte(hex.EncodeToString(mac.Sum(nil))))
}

// The signature is Bitfinex's documented HMAC-SHA384 over
// "/api" + path + nonce + body, checked against a vector computed outside Go:
//
//	printf '%s' '/api/v2/auth/r/info/user1733300000000000{}' | openssl dgst -sha384 -hmac bfx-test-secret
func TestBitfinexSignatureVector(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	h.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
	w := bfxCall(h, "/v2/auth/r/info/user", []byte("{}"), http.Header{"Content-Type": {"application/json"}})
	if w.Code != 200 || rec.count() != 1 {
		t.Fatalf("call: %d %s, %d upstream", w.Code, w.Body, rec.count())
	}
	got := rec.calls[0]
	for name, want := range map[string]string{
		"bfx-apikey":    bfxAPIKey,
		"bfx-nonce":     "1733300000000000",
		"bfx-signature": "f7f46dea635c6a15b40eb95aabc6c9adbabc6ac9740883638257fc67d77341bd6bf59cdc3d1d28a483f83226db82002f",
		"Content-Type":  "application/json",
	} {
		if v := got.Header.Get(name); v != want {
			t.Errorf("%s = %q, want %q", name, v, want)
		}
	}
	if got.URL.String() != "https://api.bitfinex.com/v2/auth/r/info/user" || got.Method != "POST" {
		t.Errorf("sent %s %s", got.Method, got.URL)
	}
	if strings.Contains(w.Body.String(), bfxAPIKey) || strings.Contains(w.Body.String(), bfxSecret) {
		t.Errorf("reply shows the key: %s", w.Body)
	}
	for _, r := range rec.calls {
		for name, values := range r.Header {
			if strings.Contains(strings.Join(values, " "), bfxSecret) {
				t.Errorf("secret sent upstream in %s", name)
			}
		}
	}
}

// The nonce only ever grows: across 50 concurrent calls on a stopped clock,
// and when the clock goes back.
func TestBitfinexNonceStrictlyIncreasing(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	h.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
	var wg sync.WaitGroup
	codes := make([]int, 50)
	for i := range codes {
		wg.Go(func() {
			codes[i] = bfxCall(h, "/v2/auth/r/wallets", []byte(`{"n":`+strconv.Itoa(i)+`}`), nil).Code
		})
	}
	wg.Wait()
	for i, code := range codes {
		if code != 200 {
			t.Fatalf("call %d: %d", i, code)
		}
	}
	// Calls may reach the transport in another order than they were signed,
	// so the nonces are checked as a set: on a stopped clock, one apart,
	// none repeated, each signed into its own call.
	seen := map[int64]bool{}
	last := int64(0)
	for i, r := range rec.calls {
		n, err := strconv.ParseInt(r.Header.Get("bfx-nonce"), 10, 64)
		if err != nil || seen[n] || n < bfxEpoch || n >= bfxEpoch+50 {
			t.Fatalf("call %d: nonce %q (seen %v)", i, r.Header.Get("bfx-nonce"), seen[n])
		}
		if !bfxSigned(r, rec.bodies[i]) {
			t.Fatalf("call %d: bad signature", i)
		}
		seen[n], last = true, max(last, n)
	}
	if len(seen) != 50 {
		t.Fatalf("%d nonces for 50 calls", len(seen))
	}

	// The clock jumps back an hour, then a second; the nonce still grows.
	var clock atomic.Int64
	clock.Store(bfxEpoch + 3_600_000_000)
	h.now = func() time.Time { return time.UnixMicro(clock.Load()) }
	for _, step := range []int64{0, -3_600_000_000, -1_000_000, 0, 7_200_000_000} {
		clock.Add(step)
		if w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil); w.Code != 200 {
			t.Fatalf("call: %d", w.Code)
		}
		n, _ := strconv.ParseInt(rec.calls[rec.count()-1].Header.Get("bfx-nonce"), 10, 64)
		if n <= last {
			t.Fatalf("clock %d: nonce %d after %d", clock.Load(), n, last)
		}
		if step > 0 && n != clock.Load() {
			t.Fatalf("clock moved on to %d, nonce %d", clock.Load(), n)
		}
		last = n
	}
}

// The caller's own bfx-* headers (any casing) and Authorization never reach
// Bitfinex, and the body goes upstream byte for byte, as signed.
func TestBitfinexReplacesCallerHeadersAndKeepsBody(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	body := []byte("{\"type\":\"EXCHANGE LIMIT\",\"amount\":\"0.1\"}\x00\xff\r\n ")
	w := bfxCall(h, "/v2/auth/w/order/submit", body, http.Header{
		"Bfx-Apikey":    {"caller-key"},
		"bfx-nonce":     {"1"},
		"BFX-SIGNATURE": {"caller-signature"},
		"bFx-Extra":     {"x"},
		"Authorization": {"Bearer caller"},
		"authorization": {"Basic caller"},
		"Content-Type":  {"application/json"},
	})
	if w.Code != 200 || rec.count() != 1 {
		t.Fatalf("call: %d %s", w.Code, w.Body)
	}
	got := rec.calls[0]
	for name, values := range got.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || strings.HasPrefix(lower, "bfx-") && len(values) != 1 {
			t.Errorf("upstream %s: %q", name, values)
		}
		switch lower {
		case "bfx-apikey", "bfx-nonce", "bfx-signature":
		default:
			if strings.HasPrefix(lower, "bfx-") {
				t.Errorf("caller header %s reached upstream", name)
			}
		}
	}
	if !bytes.Equal(rec.bodies[0], body) || got.ContentLength != int64(len(body)) {
		t.Errorf("upstream body %q (length %d), want %q", rec.bodies[0], got.ContentLength, body)
	}
	if !bfxSigned(got, body) || got.Header.Get("Content-Type") != "application/json" {
		t.Errorf("upstream headers %v", got.Header)
	}
}

// Withdrawal paths are refused, whatever the grant, however written; nothing
// is sent and the refusal is audited. An order still goes through.
func TestBitfinexRefusesWithdraw(t *testing.T) {
	h, rec, audit := bfxHandler(t, bfxValue, "/")
	for _, p := range []string{
		"/v2/auth/w/withdraw",
		"/V2/AUTH/W/WITHDRAW",
		"/v2/auth/w/WithDraw",
		"/v2/auth/w%2Fwithdraw",
		"/v2/auth/w%2fwithdraw",
		"/v2/auth/w/%77ithdraw",
		"/v2/auth/w/%2577ithdraw",
		"/%76%32/auth/w/withdraw",
		"//v2/auth/w/withdraw",
		"/v2//auth///w/withdraw",
		"/v2/auth/w/./withdraw",
		"/v2/auth/w/%2E/withdraw",
		"/v2/auth/x/../w/withdraw",
		"/v2/auth/x/%2e%2e/w/withdraw",
		"/v2/auth/w/withdraw.",
		"/v2/auth/w/withdraw/",
		"/v2/auth/w./withdraw",
		"/v2/auth/w/withdraw;x=1",
		"/v2/auth/w/withdraw%3Bx",
		"/v2/auth/w%5Cwithdraw",
		"/api/v2/auth/w/withdraw",
		"/v2/auth/w/withdraw?x=1",
	} {
		audit.Reset()
		w := bfxCall(h, p, []byte(`{"wallet":"exchange","method":"bitcoin","amount":"1","address":"x"}`), nil)
		if w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
		if w.Code == http.StatusForbidden && !strings.Contains(w.Body.String(), "withdraw") {
			t.Errorf("%s: refusal does not say why: %s", p, w.Body)
		}
		if rec := lastAudit(t, audit); rec.Status != w.Code {
			t.Errorf("%s: audit %+v", p, rec)
		}
		if strings.Contains(audit.String(), bfxSecret) || strings.Contains(audit.String(), bfxAPIKey) {
			t.Errorf("%s: audit shows the key", p)
		}
	}
	if n := rec.count(); n != 0 {
		t.Fatalf("%d withdrawals reached Bitfinex: %v", n, rec.calls[0].URL)
	}
	if w := bfxCall(h, "/v2/auth/w/order/submit", []byte("{}"), nil); w.Code != 200 || rec.count() != 1 {
		t.Fatalf("order: %d %s", w.Code, w.Body)
	}
	// Movements and other near names are not withdrawals.
	for _, p := range []string{"/v2/auth/r/movements/BTC/hist", "/v2/auth/w/deposit/address", "/v2/auth/r/withdraw/hist"} {
		if w := bfxCall(h, p, []byte("{}"), nil); w.Code != 200 {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
}

// The signer refuses a withdrawal on the URL it would sign, whatever path
// form reached it (the second line behind the proxy's early check).
func TestBitfinexSignerRefusesWithdraw(t *testing.T) {
	h, _, _ := bfxHandler(t, bfxValue)
	key, _ := parseBitfinexKey(bfxValue)
	for _, raw := range []string{
		"https://api.bitfinex.com/v2/auth/w/withdraw",
		"https://api.bitfinex.com/v2/auth/w%2Fwithdraw",
		"https://api.bitfinex.com/v2/auth/w/%77ithdraw",
		"https://api.bitfinex.com/v2/auth/w/%2577ithdraw",
		"https://api.bitfinex.com//v2/auth/w/withdraw",
		"https://api.bitfinex.com/v2/auth/w/./withdraw",
		"https://api.bitfinex.com/v2/auth/x/../w/withdraw",
		"https://api.bitfinex.com/v2/auth/x/%2E%2E/w/withdraw",
		"https://api.bitfinex.com/V2/Auth/W/Withdraw..",
	} {
		out, err := http.NewRequest("POST", raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.signBitfinex(out, key, nil); err == nil || out.Header.Get("bfx-signature") != "" {
			t.Errorf("%s signed", raw)
		}
	}
	for _, p := range []string{"/v2/auth/w/order/submit", "/v2/auth/r/info/user", "/v2/auth/r/withdraw", "/v2/auth/w/deposit/address"} {
		if bitfinexWithdraw(p) {
			t.Errorf("%s refused", p)
		}
	}
	// Matched as a substring: a longer name under it is refused too, and so
	// is a path that does not unescape.
	for _, p := range []string{"/v2/auth/w/withdrawal", "/v2/auth/r/info%zz"} {
		if !bitfinexWithdraw(p) {
			t.Errorf("%s passed", p)
		}
	}
}

// A body over 1 MiB is refused before anything is charged or sent, whether
// its length is declared or not; exactly 1 MiB goes through.
func TestBitfinexBodyLimit(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	big := bytes.Repeat([]byte("a"), bitfinexBodyLimit+1)
	if w := bfxCall(h, "/v2/auth/w/order/submit", big, nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("declared length: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "/api/v2/auth/w/order/submit", io.MultiReader(bytes.NewReader(big)))
	r.RemoteAddr = caller + ":51000"
	r.Header.Set(TokenHeader, testToken)
	r.ContentLength = -1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("unknown length: %d", w.Code)
	}
	if rec.count() != 0 {
		t.Fatal("an oversized body was sent")
	}
	limit := big[:bitfinexBodyLimit]
	if w := bfxCall(h, "/v2/auth/w/order/submit", limit, nil); w.Code != 200 || !bytes.Equal(rec.bodies[0], limit) || !bfxSigned(rec.calls[0], limit) {
		t.Errorf("1 MiB body: %d", w.Code)
	}
}

// A stored value that is not APIKEY:SECRET is refused without being shown,
// before anything is sent.
func TestBitfinexMalformedValue(t *testing.T) {
	for _, value := range []string{
		"no-colon-value-7f3a",
		":secret-only-7f3a",
		"key-only-7f3a:",
		"key 7f3a:secret",
		"key-7f3a:sec ret",
		"key-7f3a:secret\n",
		"key-7f3a:secret\x01",
		"kéy-7f3a:secret",
	} {
		h, rec, audit := bfxHandler(t, value)
		w := bfxCall(h, "/v2/auth/r/info/user", []byte("{}"), nil)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "APIKEY:SECRET") {
			t.Errorf("%q: %d %s", value, w.Code, w.Body)
		}
		for _, part := range []string{"7f3a", "secret"} {
			if strings.Contains(w.Body.String(), part) || strings.Contains(audit.String(), part) {
				t.Errorf("%q: answer or audit shows the value: %s %s", value, w.Body, audit)
			}
		}
		if rec.count() != 0 {
			t.Errorf("%q: sent", value)
		}
		svc := h.snap.Load().config.Services["api"]
		if _, err := h.TestKey(context.Background(), svc, value); err == nil || strings.Contains(err.Error(), "7f3a") {
			t.Errorf("%q: test %v", value, err)
		}
	}
	if k, ok := parseBitfinexKey("key:sec:ret"); !ok || k.apiKey != "key" || k.secret != "sec:ret" {
		t.Errorf("split at the first colon: %+v %v", k, ok)
	}
}

// The dashboard's key test posts {} as JSON to the test path, signed.
func TestBitfinexKeyTest(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	svc := h.snap.Load().config.Services["api"]
	code, err := h.TestKey(context.Background(), svc, bfxValue)
	if err != nil || code != 200 || rec.count() != 1 {
		t.Fatalf("test: %d %v", code, err)
	}
	got := rec.calls[0]
	if got.Method != "POST" || got.URL.Path != "/v2/auth/r/info/user" || string(rec.bodies[0]) != "{}" ||
		got.Header.Get("Content-Type") != "application/json" || !bfxSigned(got, rec.bodies[0]) {
		t.Fatalf("test sent %s %s %q %v", got.Method, got.URL, rec.bodies[0], got.Header)
	}
}

// Seeded property pass: random paths (half of them disguised withdrawals)
// and random bodies never panic, never get a withdrawal to Bitfinex, and
// every call that is sent carries a valid signature over exactly what went.
func TestBitfinexProperty(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue, "/")
	rng := rand.New(rand.NewPCG(234, 2024))
	pick := func(s ...string) string { return s[rng.IntN(len(s))] }
	disguise := func(s string) string {
		var b strings.Builder
		for _, c := range []byte(s) {
			switch rng.IntN(6) {
			case 0:
				fmt.Fprintf(&b, "%%%02X", c)
			case 1:
				fmt.Fprintf(&b, "%%%02x", c)
			case 2:
				b.WriteString(strings.ToUpper(string(c)))
			default:
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	sep := func() string { return pick("/", "/", "//", "/./", "/x/../", "%2F", "/%2e/") }
	sent := 0
	for i := range 400 {
		var p string
		if i%2 == 0 {
			p = pick("", "/x/..", "/.", "/", "/api") + "/" + disguise("v2") + sep() + disguise("auth") + sep() + disguise("w") + sep() +
				disguise("withdraw") + pick("", "/", ".", "..", "./", ";a=b", "?x=1")
		} else {
			p = "/v2/auth/" + pick("r", "w") + "/" + pick("info/user", "wallets", "order/submit", "orders", "positions", "ledgers/hist")
			if rng.IntN(3) == 0 {
				p += "/" + url.PathEscape(string(rune(0x21+rng.IntN(0x5e))))
			}
		}
		body := make([]byte, rng.IntN(2048))
		for j := range body {
			body[j] = byte(rng.Uint32())
		}
		before := rec.count()
		w := bfxCall(h, p, body, http.Header{"Bfx-Nonce": {"1"}})
		if after := rec.count(); after != before {
			sent++
			if w.Code != 200 || after != before+1 {
				t.Fatalf("%q: %d with %d sent", p, w.Code, after-before)
			}
			got, gotBody := rec.calls[before], rec.bodies[before]
			if !bytes.Equal(gotBody, body) || got.ContentLength != int64(len(body)) || !bfxSigned(got, gotBody) {
				t.Fatalf("%q: not signed over what was sent", p)
			}
			if bitfinexWithdraw(got.URL.EscapedPath()) {
				t.Fatalf("%q reached Bitfinex as %s", p, got.URL.EscapedPath())
			}
		}
		if i%2 == 0 && rec.count() != before {
			t.Fatalf("withdrawal %q reached Bitfinex", p)
		}
	}
	for _, r := range rec.calls {
		if decoded, _ := url.PathUnescape(r.URL.EscapedPath()); strings.Contains(strings.ToLower(decoded), "withdraw") {
			t.Fatalf("%s reached Bitfinex", r.URL)
		}
	}
	if sent < 150 {
		t.Fatalf("only %d of 200 ordinary calls sent", sent)
	}
}
