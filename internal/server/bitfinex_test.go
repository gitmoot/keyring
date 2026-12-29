package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
// body, in the order they arrive, and echoes the API key, as a careless API
// might. Like Bitfinex it accepts a nonce only above the last it accepted
// for the API key, answering 10114 "nonce: small" otherwise. A request
// takes up to jitter to arrive, so calls sent close together may overtake
// one another.
type bfxRecorder struct {
	jitter time.Duration

	mu       sync.Mutex
	calls    []*http.Request
	bodies   [][]byte
	accepted map[string]int64
}

func (b *bfxRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
	}
	if b.jitter > 0 {
		time.Sleep(rand.N(b.jitter))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, r.Clone(context.Background()))
	b.bodies = append(b.bodies, body)
	if b.accepted == nil {
		b.accepted = map[string]int64{}
	}
	apiKey := r.Header.Get("bfx-apikey")
	nonce, err := strconv.ParseInt(r.Header.Get("bfx-nonce"), 10, 64)
	if err != nil || nonce <= b.accepted[apiKey] {
		return &http.Response{StatusCode: 400, Request: r, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`["error",10114,"nonce: small"]`))}, nil
	}
	b.accepted[apiKey] = nonce
	return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`["echo","` + apiKey + `"]`))}, nil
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

// Calls on one key are taken in turn, from nonce to Bitfinex's answer: 50
// concurrent calls over a transport whose latency varies all reach Bitfinex
// in nonce order and are all accepted. The nonce only ever grows, also when
// the clock goes back.
func TestBitfinexNonceStrictlyIncreasing(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	rec.jitter = 2 * time.Millisecond
	h.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
	var wg sync.WaitGroup
	codes := make([]int, 50)
	for i := range codes {
		wg.Go(func() {
			codes[i] = bfxCall(h, "/v2/auth/r/wallets", []byte(`{"n":`+strconv.Itoa(i)+`}`), nil).Code
		})
	}
	// The dashboard's key test waits its turn on the same key.
	var testCode int
	var testErr error
	wg.Go(func() { testCode, testErr = testKeyValue(context.Background(), h, "api", bfxValue) })
	wg.Wait()
	for i, code := range codes {
		if code != 200 {
			t.Fatalf("call %d: %d", i, code)
		}
	}
	if testErr != nil || testCode != 200 {
		t.Fatalf("key test: %d %v", testCode, testErr)
	}
	// On a stopped clock: one apart, in the order they arrived, each signed
	// into its own call.
	if rec.count() != 51 {
		t.Fatalf("%d calls reached Bitfinex, want 51", rec.count())
	}
	last := int64(bfxEpoch - 1)
	for i, r := range rec.calls {
		n, err := strconv.ParseInt(r.Header.Get("bfx-nonce"), 10, 64)
		if err != nil || n != last+1 {
			t.Fatalf("call %d: nonce %q after %d", i, r.Header.Get("bfx-nonce"), last)
		}
		if !bfxSigned(r, rec.bodies[i]) {
			t.Fatalf("call %d: bad signature", i)
		}
		last = n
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

// The caller's own bfx-* headers (any casing), Authorization and
// idempotency headers never reach Bitfinex, the body goes upstream byte for
// byte, as signed, and the transport cannot send it again (no GetBody).
func TestBitfinexReplacesCallerHeadersAndKeepsBody(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	body := []byte("{\"type\":\"EXCHANGE LIMIT\",\"amount\":\"0.1\"}\x00\xff\r\n ")
	w := bfxCall(h, "/v2/auth/w/order/submit", body, http.Header{
		"Bfx-Apikey":        {"caller-key"},
		"bfx-nonce":         {"1"},
		"BFX-SIGNATURE":     {"caller-signature"},
		"bFx-Extra":         {"x"},
		"Authorization":     {"Bearer caller"},
		"authorization":     {"Basic caller"},
		"Idempotency-Key":   {"a"},
		"IDEMPOTENCY-KEY":   {"b"},
		"x-Idempotency-key": {"c"},
		"X-IDEMPOTENCY-KEY": {"d"},
		"Content-Type":      {"application/json"},
	})
	if w.Code != 200 || rec.count() != 1 {
		t.Fatalf("call: %d %s", w.Code, w.Body)
	}
	got := rec.calls[0]
	for name, values := range got.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == "idempotency-key" || lower == "x-idempotency-key" || strings.HasPrefix(lower, "bfx-") && len(values) != 1 {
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
	if got.GetBody != nil {
		t.Error("the transport could send the signed call again (GetBody)")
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

// countingReader counts the reads of its body.
type countingReader struct {
	r     io.Reader
	reads atomic.Int32
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.r.Read(p)
}

// A withdrawal is refused before its body is read or the call is counted:
// a role with no requests left today still gets the 403 that says why, and
// its body is never read.
func TestBitfinexWithdrawRefusedBeforeQuota(t *testing.T) {
	h, audit := newHandlerKey(t, policy.BitfinexBase, policy.Service{Auth: policy.AuthBitfinex}, policy.Access{Paths: []string{"/v2/auth"}, Methods: []string{"POST"}, DailyRequests: 1}, bfxValue)
	rec := &bfxRecorder{}
	h.client = &http.Client{Transport: rec}
	if w := bfxCall(h, "/v2/auth/w/order/submit", []byte("{}"), nil); w.Code != 200 {
		t.Fatalf("order: %d %s", w.Code, w.Body)
	}
	if w := bfxCall(h, "/v2/auth/w/order/submit", []byte("{}"), nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("over the daily requests: %d %s", w.Code, w.Body)
	}
	body := &countingReader{r: strings.NewReader(`{"wallet":"exchange","method":"bitcoin","amount":"1","address":"x"}`)}
	r := httptest.NewRequest("POST", "/api/v2/auth/w/withdraw", body)
	r.RemoteAddr = caller + ":51000"
	r.Header.Set(TokenHeader, testToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "withdraw") {
		t.Fatalf("withdrawal: %d %s", w.Code, w.Body)
	}
	if n := body.reads.Load(); n != 0 {
		t.Fatalf("the withdrawal's body was read %d times", n)
	}
	if got := lastAudit(t, audit); got.Status != http.StatusForbidden || rec.count() != 1 {
		t.Fatalf("audit %+v, %d sent", got, rec.count())
	}
}

// On a real HTTP/1 server the refused withdrawal is answered at once even
// when the caller holds the rest of its body back: the 403 closes the
// connection rather than reading the body first.
func TestBitfinexWithdrawNotDrained(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = caller + ":51000"
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() // before srv.Close, which waits for the request to end
	// 1000 bytes declared, a few sent, the rest held back.
	if _, err := fmt.Fprintf(conn, "POST /api/v2/auth/w/withdraw HTTP/1.1\r\nHost: keyring\r\n%s: %s\r\nContent-Length: 1000\r\n\r\n{\"wallet\":\"exchange\",", TokenHeader, testToken); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer while the body is held back: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !resp.Close {
		t.Fatalf("withdrawal: %d, connection closed %v", resp.StatusCode, resp.Close)
	}
	if rec.count() != 0 {
		t.Fatal("the withdrawal was sent")
	}
}

// The one withdrawal check (bitfinexCheck) runs on the URL sendBitfinex
// sends, whatever path form reached it, before a nonce is taken: nothing is
// sent, for the proxy and the key test alike.
func TestBitfinexSignerRefusesWithdraw(t *testing.T) {
	h, rec, _ := bfxHandler(t, bfxValue)
	svc := h.snap.Load().config.Services["api"]
	for _, rest := range []string{
		"/v2/auth/w/withdraw",
		"/v2/auth/w%2Fwithdraw",
		"/v2/auth/w/%77ithdraw",
		"/v2/auth/w/%2577ithdraw",
		"//v2/auth/w/withdraw",
		"/v2/auth/w/./withdraw",
		"/v2/auth/x/../w/withdraw",
		"/v2/auth/x/%2E%2E/w/withdraw",
		"/V2/Auth/W/Withdraw..",
		`/v2/auth/w\withdraw`,
	} {
		call, err := bitfinexCheck(svc, "POST", rest, "")
		if err != errBitfinexWithdraw || call.target != nil {
			t.Errorf("%s: %v", rest, err)
		}
		test := *h.snap.Load().config
		test.Services = maps.Clone(test.Services)
		withdraw := svc
		withdraw.TestPath = rest
		test.Services["api"] = withdraw
		if _, err := h.TestKey(context.Background(), TestView{config: &test, keys: h.snap.Load().keys}, "api"); err != errBitfinexWithdraw {
			t.Errorf("key test %s: %v", rest, err)
		}
	}
	if rec.count() != 0 || len(h.bitfinexNonces.last) != 0 {
		t.Fatalf("%d sent, nonces taken: %v", rec.count(), h.bitfinexNonces.last)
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

// Only POST is signed (a signed call without a body could be replayed):
// GET, HEAD and every other method are refused with 405 and Allow: POST,
// on a connection that then closes; nothing is sent and no nonce is taken.
func TestBitfinexPostOnly(t *testing.T) {
	h, rec, audit := bfxHandler(t, bfxValue)
	svc := h.snap.Load().config.Services["api"]
	for _, method := range []string{"GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		r := httptest.NewRequest(method, "/api/v2/auth/r/wallets", nil)
		r.RemoteAddr = caller + ":51000"
		r.Header.Set(TokenHeader, testToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" || w.Header().Get("Connection") != "close" || !strings.Contains(w.Body.String(), "POST only") {
			t.Errorf("%s: %d %v %s", method, w.Code, w.Header(), w.Body)
		}
		if got := lastAudit(t, audit); got.Status != http.StatusMethodNotAllowed {
			t.Errorf("%s: audit %+v", method, got)
		}
		if call, err := bitfinexCheck(svc, method, "/v2/auth/r/wallets", ""); err != errBitfinexMethod || call.target != nil {
			t.Errorf("%s: check %v", method, err)
		}
	}
	if rec.count() != 0 || len(h.bitfinexNonces.last) != 0 {
		t.Fatalf("%d sent, nonces %v", rec.count(), h.bitfinexNonces.last)
	}
	if w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil); w.Code != 200 {
		t.Fatalf("POST: %d %s", w.Code, w.Body)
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
		if _, err := testKeyValue(context.Background(), h, "api", value); err == nil || strings.Contains(err.Error(), "7f3a") {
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
	code, err := testKeyValue(context.Background(), h, "api", bfxValue)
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

// bfxGate holds the first call in the transport until release is closed.
type bfxGate struct {
	*bfxRecorder
	entered, release chan struct{}
	once             sync.Once
}

func (g *bfxGate) RoundTrip(r *http.Request) (*http.Response, error) {
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.entered)
		<-g.release
	}
	return g.bfxRecorder.RoundTrip(r)
}

// A call waiting for the key's previous call gives up when its request
// ends: it is answered 503, nothing is sent and no nonce is taken, so the
// next call carries the nonce after the first one's. synctest.Wait returns
// once the second call is durably blocked waiting for the key's turn.
func TestBitfinexWaitingCallGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, rec, audit := bfxHandler(t, bfxValue)
		h.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
		gate := &bfxGate{bfxRecorder: rec, entered: make(chan struct{}), release: make(chan struct{})}
		h.client = &http.Client{Transport: gate}
		first := make(chan int)
		go func() { first <- bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil).Code }()
		<-gate.entered

		ctx, cancel := context.WithCancel(context.Background())
		r := httptest.NewRequestWithContext(ctx, "POST", "/api/v2/auth/r/wallets", strings.NewReader("{}"))
		r.RemoteAddr = caller + ":51000"
		r.Header.Set(TokenHeader, testToken)
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { h.ServeHTTP(w, r); close(done) }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatalf("the second call did not wait for the key's turn: %d %s", w.Code, w.Body)
		default:
		}
		cancel()
		<-done
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "nothing was sent") {
			t.Fatalf("gave up: %d %s", w.Code, w.Body)
		}
		// The key test gives up the same way.
		if _, err := testKeyValue(ctx, h, "api", bfxValue); err != errBitfinexGaveUp {
			t.Fatalf("key test: %v", err)
		}
		close(gate.release)
		if code := <-first; code != 200 {
			t.Fatalf("first call: %d", code)
		}
		if w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil); w.Code != 200 {
			t.Fatalf("next call: %d %s", w.Code, w.Body)
		}
		if rec.count() != 2 || rec.calls[0].Header.Get("bfx-nonce") != strconv.Itoa(bfxEpoch) || rec.calls[1].Header.Get("bfx-nonce") != strconv.Itoa(bfxEpoch+1) {
			t.Fatalf("%d sent, nonces %v", rec.count(), rec.calls)
		}
		if !strings.Contains(audit.String(), `"status":503`) {
			t.Fatalf("the call that gave up is not audited: %s", audit)
		}
	})
}

// The last nonce of each key is saved before its call goes: a keyring
// started again on a clock a second behind still signs above it. The file
// names the key by its hash, never the key or the secret.
func TestBitfinexNonceSurvivesRestart(t *testing.T) {
	base := filepath.Join(t.TempDir(), "keys.json")
	h1, _, _ := bfxHandler(t, bfxValue)
	if err := h1.OpenBitfinexNonces(base); err != nil {
		t.Fatal(err)
	}
	h1.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
	for range 3 {
		if w := bfxCall(h1, "/v2/auth/r/wallets", []byte("{}"), nil); w.Code != 200 {
			t.Fatalf("call: %d %s", w.Code, w.Body)
		}
	}
	path := BitfinexNoncesPath(base)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("nonces file mode %v", info.Mode())
	}
	if want := `{"version":1,"nonces":{"` + bitfinexKeyID(bfxAPIKey) + `":` + strconv.Itoa(bfxEpoch+2) + "}}\n"; string(raw) != want {
		t.Errorf("nonces file %s, want %s", raw, want)
	}
	if strings.Contains(string(raw), bfxAPIKey) || strings.Contains(string(raw), bfxSecret) {
		t.Fatal("the nonces file shows the key")
	}

	h2, rec2, _ := bfxHandler(t, bfxValue)
	if err := h2.OpenBitfinexNonces(base); err != nil {
		t.Fatal(err)
	}
	h2.now = func() time.Time { return time.UnixMicro(bfxEpoch - 1_000_000) }
	if w := bfxCall(h2, "/v2/auth/r/wallets", []byte("{}"), nil); w.Code != 200 {
		t.Fatalf("after restart: %d %s", w.Code, w.Body)
	}
	if n := rec2.calls[0].Header.Get("bfx-nonce"); n != strconv.Itoa(bfxEpoch+3) {
		t.Fatalf("after restart on a clock 1s behind: nonce %s, want %d", n, bfxEpoch+3)
	}
}

// A nonce that cannot be saved is not used: the call is refused with 503
// and nothing is sent; once the file can be written the nonce is taken.
func TestBitfinexNonceUnsavedSendsNothing(t *testing.T) {
	base := filepath.Join(t.TempDir(), "keys.json")
	h, rec, audit := bfxHandler(t, bfxValue)
	if err := h.OpenBitfinexNonces(base); err != nil {
		t.Fatal(err)
	}
	h.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
	path := BitfinexNoncesPath(base)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "could not be saved") {
		t.Fatalf("unsaved: %d %s", w.Code, w.Body)
	}
	if got := lastAudit(t, audit); got.Status != http.StatusServiceUnavailable {
		t.Fatalf("audit %+v", got)
	}
	if _, err := testKeyValue(context.Background(), h, "api", bfxValue); err != errBitfinexNonceUnsaved {
		t.Fatalf("key test: %v", err)
	}
	if rec.count() != 0 {
		t.Fatal("a call was sent with an unsaved nonce")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil); w.Code != 200 || rec.calls[0].Header.Get("bfx-nonce") != strconv.Itoa(bfxEpoch) {
		t.Fatalf("after the fix: %d %s", w.Code, w.Body)
	}
}

// The nonces file is bounded (1 MiB): a nonce whose file would be larger is
// not used, the call is refused with 503 and nothing is sent.
func TestBitfinexNoncesFileFull(t *testing.T) {
	base := filepath.Join(t.TempDir(), "keys.json")
	h, rec, _ := bfxHandler(t, bfxValue)
	if err := h.OpenBitfinexNonces(base); err != nil {
		t.Fatal(err)
	}
	h.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
	for i := range bitfinexNoncesBytes / 64 {
		h.bitfinexNonces.last[fmt.Sprintf("%064x", i)] = bfxEpoch
	}
	w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "is full") {
		t.Fatalf("full: %d %s", w.Code, w.Body)
	}
	if _, err := testKeyValue(context.Background(), h, "api", bfxValue); err != errBitfinexNoncesFull {
		t.Fatalf("key test: %v", err)
	}
	if _, ok := h.bitfinexNonces.last[bitfinexKeyID(bfxAPIKey)]; ok || rec.count() != 0 {
		t.Fatalf("nonce kept %v, %d sent", ok, rec.count())
	}
	if _, err := os.Stat(BitfinexNoncesPath(base)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nonces file written: %v", err)
	}
}

// A nonces file the keyring cannot trust is left as it is, and every
// Bitfinex call is refused until it is fixed: a lower saved nonce could
// otherwise be signed again.
func TestBitfinexUntrustedNoncesFile(t *testing.T) {
	id := bitfinexKeyID(bfxAPIKey)
	for name, file := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"open to others":         {`{"version":1,"nonces":{}}`, 0o644},
		"version":                {`{"version":2,"nonces":{}}`, 0o600},
		"no nonces":              {`{"version":1}`, 0o600},
		"null nonces":            {`{"version":1,"nonces":null}`, 0o600},
		"key not hashed":         {`{"version":1,"nonces":{"` + bfxAPIKey + `":5}}`, 0o600},
		"upper case id":          {`{"version":1,"nonces":{"` + strings.ToUpper(id) + `":5}}`, 0o600},
		"nonce":                  {`{"version":1,"nonces":{"` + id + `":0}}`, 0o600},
		"negative nonce":         {`{"version":1,"nonces":{"` + id + `":-1}}`, 0o600},
		"above 2^53-1":           {`{"version":1,"nonces":{"` + id + `":9007199254740992}}`, 0o600},
		"unknown field":          {`{"version":1,"nonces":{},"x":1}`, 0o600},
		"not json":               {`{"version":1,`, 0o600},
		"repeated id":            {`{"version":1,"nonces":{"` + id + `":100,"` + id + `":5}}`, 0o600},
		"repeated nonces":        {`{"version":1,"nonces":{"` + id + `":100},"nonces":{"` + id + `":5}}`, 0o600},
		"nonces in another case": {`{"version":1,"nonces":{"` + id + `":100},"Nonces":{"` + id + `":5}}`, 0o600},
		"over 1 MiB":             {`{"version":1,"nonces":{}}` + strings.Repeat(" ", bitfinexNoncesBytes), 0o600},
	} {
		base := filepath.Join(t.TempDir(), "keys.json")
		path := BitfinexNoncesPath(base)
		if err := os.WriteFile(path, []byte(file.body), file.mode); err != nil {
			t.Fatal(err)
		}
		h, rec, _ := bfxHandler(t, bfxValue)
		if err := h.OpenBitfinexNonces(base); err == nil {
			t.Errorf("%s: opened", name)
		}
		w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "cannot be trusted") || rec.count() != 0 {
			t.Errorf("%s: %d %s, %d sent", name, w.Code, w.Body, rec.count())
		}
		if raw, _ := os.ReadFile(path); string(raw) != file.body {
			t.Errorf("%s: file replaced: %s", name, raw)
		}
	}
}

// Bitfinex takes a nonce up to 2^53-1 (MAX_SAFE_INTEGER): the last one is
// signed, and a call whose nonce would be above it, after a saved nonce at
// the limit or on a clock beyond it, is refused with 503 and nothing sent.
func TestBitfinexNonceLimit(t *testing.T) {
	base := filepath.Join(t.TempDir(), "keys.json")
	saved := `{"version":1,"nonces":{"` + bitfinexKeyID(bfxAPIKey) + `":` + strconv.FormatInt(bitfinexMaxNonce-1, 10) + "}}\n"
	if err := os.WriteFile(BitfinexNoncesPath(base), []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}
	h, rec, audit := bfxHandler(t, bfxValue)
	if err := h.OpenBitfinexNonces(base); err != nil {
		t.Fatal(err)
	}
	h.now = func() time.Time { return time.UnixMicro(bfxEpoch) }
	if w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil); w.Code != 200 || rec.calls[0].Header.Get("bfx-nonce") != strconv.FormatInt(bitfinexMaxNonce, 10) {
		t.Fatalf("the last nonce: %d %s", w.Code, w.Body)
	}
	refused := func(name string, h *Handler, rec *bfxRecorder, sent int) {
		t.Helper()
		w := bfxCall(h, "/v2/auth/r/wallets", []byte("{}"), nil)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "above Bitfinex's limit") || rec.count() != sent {
			t.Fatalf("%s: %d %s, %d sent", name, w.Code, w.Body, rec.count())
		}
		if _, err := testKeyValue(context.Background(), h, "api", bfxValue); err != errBitfinexNonceLimit || rec.count() != sent {
			t.Fatalf("%s: key test %v, %d sent", name, err, rec.count())
		}
	}
	refused("after the last nonce", h, rec, 1)
	if got := lastAudit(t, audit); got.Status != http.StatusServiceUnavailable {
		t.Fatalf("audit %+v", got)
	}
	clock, recClock, _ := bfxHandler(t, bfxValue)
	clock.now = func() time.Time { return time.UnixMicro(bitfinexMaxNonce + 1) }
	refused("clock beyond the limit", clock, recClock, 0)
}

// The APIKEY:SECRET of a bitfinex-hmac service is only signed with: the
// same value under another name, as the key of a service of another kind,
// an extra header, an OAuth client secret or a key pool value, is refused
// before anything is sent, and the key test refuses it too. The Bitfinex
// service itself keeps working.
func TestBitfinexKeyNotSentByOtherServices(t *testing.T) {
	other := "https://api.example.com"
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"bfx":   {Base: policy.BitfinexBase, Auth: policy.AuthBitfinex, Key: "BFX", TestPath: "/v2/auth/r/info/user"},
				"plain": {Base: other, Auth: policy.AuthBearer, Key: "COPY", TestPath: "/me"},
				"extra": {Base: other, Auth: policy.AuthBearer, Key: "OWN", ExtraHeaders: map[string]string{"X-Second": "COPY2"}},
				"oauth": {Base: other, Auth: policy.AuthOAuth2, Key: "REFRESH", TestPath: "/me", OAuth2: &policy.OAuth2{TokenURL: other + "/token", ClientID: "client", ClientSecretKey: "COPY3"}},
				"pool":  {Base: other, Auth: policy.AuthBearer, Key: "POOL", KeyPool: true, TestPath: "/me"},
			},
			Roles: map[string]policy.Role{
				"phobos": {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{
					"bfx": allowAll, "plain": allowAll, "extra": allowAll, "oauth": allowAll, "pool": allowAll,
				}},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{"BFX": bfxValue, "COPY": bfxValue, "COPY2": bfxValue, "OWN": "own-token", "REFRESH": "refresh-token", "COPY3": bfxValue, "POOL.1": bfxValue}
	audit := &bytes.Buffer{}
	h := New(cfg, keys, audit)
	rec := &bfxRecorder{}
	h.client = &http.Client{Transport: rec}
	for _, target := range []string{"/plain/me", "/extra/me", "/oauth/me", "/pool/me"} {
		w := call(h, "POST", target, testToken, nil)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), policy.ErrBitfinexKeyRefused.Error()) {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
	for name, key := range map[string]string{"plain": bfxValue, "extra": "own-token", "oauth": "refresh-token", "pool": bfxValue} {
		k := maps.Clone(keys)
		k[cfg.Services[name].Key] = key
		if _, err := h.TestKey(context.Background(), TestView{config: cfg, keys: k}, name); !errors.Is(err, policy.ErrBitfinexKeyRefused) {
			t.Errorf("key test %s: %v", name, err)
		}
	}
	// The key test is judged on the store it is given, not the one the
	// keyring loaded: the Bitfinex key replaced on disk, and the new value
	// stored for other services, before a reload, is refused too.
	rotated := maps.Clone(keys)
	rotated["BFX"], rotated["COPY"], rotated["COPY2"] = "bfx-new-key:bfx-new-secret", "bfx-new-key:bfx-new-secret", "bfx-new-key:bfx-new-secret"
	for _, name := range []string{"plain", "extra"} {
		if _, err := h.TestKey(context.Background(), TestView{config: cfg, keys: rotated}, name); !errors.Is(err, policy.ErrBitfinexKeyRefused) {
			t.Errorf("key test %s on the rotated store: %v", name, err)
		}
	}
	// The other way round: the Bitfinex key alone replaced on disk, before
	// a reload, leaves the value the proxy still signs with under COPY, which
	// no bitfinex-hmac service names on disk. The values the proxy signs
	// with now (TestView) are refused too.
	stale := maps.Clone(keys)
	stale["BFX"] = "bfx-new-key:bfx-new-secret"
	view := h.TestView(stale)
	if !view.live[bfxValue] || len(view.live) != 1 {
		t.Fatalf("live Bitfinex values: %d, want the one in force", len(view.live))
	}
	if _, err := h.TestKey(context.Background(), view, "plain"); !errors.Is(err, policy.ErrBitfinexKeyRefused) {
		t.Errorf("key test of an alias of the live value after a rotation on disk: %v", err)
	}
	// It is judged on the settings read with that store, never the ones in
	// force: with the Bitfinex key renamed BFX2 since (settings and store
	// put in force together), the pair read before is still refused, and
	// so is the pair after.
	renamed := *cfg
	renamed.Services = maps.Clone(cfg.Services)
	bfx := renamed.Services["bfx"]
	bfx.Key = "BFX2"
	renamed.Services["bfx"] = bfx
	if err := renamed.Validate(); err != nil {
		t.Fatal(err)
	}
	renamedKeys := maps.Clone(keys)
	renamedKeys["BFX2"] = renamedKeys["BFX"]
	delete(renamedKeys, "BFX")
	h.Swap(&renamed, renamedKeys)
	if _, err := h.TestKey(context.Background(), TestView{config: cfg, keys: keys}, "plain"); !errors.Is(err, policy.ErrBitfinexKeyRefused) {
		t.Errorf("key test on the pair read before the rename: %v", err)
	}
	if _, err := h.TestKey(context.Background(), TestView{config: &renamed, keys: renamedKeys}, "plain"); !errors.Is(err, policy.ErrBitfinexKeyRefused) {
		t.Errorf("key test on the pair after the rename: %v", err)
	}
	if _, err := h.TestKey(context.Background(), TestView{config: cfg, keys: keys}, "gone"); err == nil {
		t.Error("key test of a service the settings do not have")
	}
	if rec.count() != 0 {
		t.Fatalf("%d calls sent the Bitfinex value", rec.count())
	}
	if w := call(h, "POST", "/bfx/v2/auth/r/wallets", testToken, nil); w.Code != 200 || rec.count() != 1 {
		t.Fatalf("bitfinex service: %d %s", w.Code, w.Body)
	}
	if strings.Contains(audit.String(), bfxSecret) {
		t.Fatal("audit shows the secret")
	}
}

// A notice token holding the APIKEY:SECRET of a bitfinex-hmac service is
// never sent: a mainnet signature is refused for want of a notice, and a
// notice (the test one through SendNotice, the automatic one after a
// signature) is refused before the relay is called, never showing the value.
func TestBitfinexKeyNotNoticeToken(t *testing.T) {
	relay, notifyURL := startFakeRelay(t, http.StatusNoContent)
	cfg := mainnetConfig(t, mainnetLimits, notifyURL)
	cfg.Services["bfx"] = policy.Service{Base: policy.BitfinexBase, Auth: policy.AuthBitfinex, Key: "BFX"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	keys := maps.Clone(mainnetKeys)
	keys["BFX"], keys[cfg.Notify.TokenKey] = bfxValue, bfxValue
	audit := &lockedBuffer{}
	h := startMainnet(t, cfg, keys, audit, t.TempDir())
	const why = "notify: the notice token KEYRING_NOTIFY_TOKEN holds the APIKEY:SECRET of a bitfinex-hmac service"
	w := signCall(h, "POST", mainnetSignPath, signBody(mainnet65k(t), 0, 1), testToken)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "bitcoin unavailable: "+why) {
		t.Fatalf("sign: %d %s", w.Code, w.Body)
	}
	var refused *policy.StoredKeyError
	if err := SendNotice(context.Background(), TestView{config: cfg, keys: keys}, "keyring: test"); !errors.As(err, &refused) || !refused.Notice {
		t.Fatalf("SendNotice = %v", err)
	}
	// The Bitfinex key alone replaced on disk before a reload: no
	// bitfinex-hmac service names the token's value there any more, but the
	// proxy still signs with it (live), so the notice is refused all the same.
	stale := maps.Clone(keys)
	stale["BFX"] = "bfx-new-key:bfx-new-secret"
	if err := SendNotice(context.Background(), h.TestView(stale), "keyring: test"); !errors.As(err, &refused) || !refused.Notice {
		t.Fatalf("SendNotice with the live value as token after a rotation on disk = %v", err)
	}
	h.notifySignature(cfg, keys, "phobos", "btc-main", "/"+bitcoinSignAction, "keyring: mainnet signature")
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(audit.String(), `"note":"signature notice not sent: `+why); {
		if time.Now().After(deadline) {
			t.Fatalf("the refused notice is not audited: %s", audit.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := relay.notices(0); len(got) != 0 {
		t.Fatalf("the relay got %q", got)
	}
	if strings.Contains(w.Body.String()+audit.String(), bfxSecret) {
		t.Fatal("the answer or the audit shows the key")
	}
}
