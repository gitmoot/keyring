package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/policy"
)

const evmTestPath = "/_keyring/evm/wallet/"
const evmTestID = "0xabababababababababababababababababababababababababababababababab"

type orderTransport struct {
	t                        *testing.T
	ledger                   string
	lost                     bool
	revoke                   func()
	disconnect               context.CancelFunc
	places, cancels, lookups int
}

func (tr *orderTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "clob.polymarket.com" || r.URL.Scheme != "https" || r.URL.RawQuery != "" {
		tr.t.Errorf("unexpected destination")
	}
	var out string
	switch r.Method + " " + r.URL.Path {
	case "GET /auth/derive-api-key":
		if tr.revoke != nil {
			tr.revoke()
		}
		out = `{"apiKey":"synthetic-api","passphrase":"synthetic-passphrase","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`
	case "POST /order":
		tr.places++
		if tr.disconnect != nil {
			tr.disconnect()
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
		}
		raw, err := os.ReadFile(tr.ledger)
		if err != nil || !strings.Contains(string(raw), `"amount":1000000`) {
			tr.t.Error("attempt not reserved before POST")
		}
		if tr.lost {
			return nil, errors.New("synthetic ambiguous submission")
		}
		out = `{"success":true,"orderID":"` + evmTestID + `","status":"live"}`
	case "DELETE /orders":
		tr.cancels++
		raw, err := os.ReadFile(tr.ledger)
		if err != nil || !strings.Contains(string(raw), evmTestID) {
			tr.t.Error("cancel before durable receipt")
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `["`+evmTestID+`"]` {
			tr.t.Error("cancel did not target receipt")
		}
		out = `{"canceled":["` + evmTestID + `"],"not_canceled":{}}`
	case "GET /data/order/" + evmTestID:
		tr.lookups++
		out = `{"id":"` + evmTestID + `","status":"CANCELED"}`
	default:
		tr.t.Errorf("unexpected CLOB request %s", r.URL.Path)
		return nil, errors.New("unexpected request")
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(out)), Header: make(http.Header)}, nil
}

type evmFixture struct {
	h                    *Handler
	cfg                  *policy.Config
	keys                 map[string]string
	tr                   *orderTransport
	relay                *fakeRelay
	audit                *lockedBuffer
	store, body, address string
	now                  time.Time
}

func evmTest(t *testing.T) *evmFixture {
	t.Helper()
	key, err := evm.Generate()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := evm.Address(key)
	if err != nil {
		t.Fatal(err)
	}
	relay, url := startFakeRelay(t, 200)
	cfg := &policy.Config{Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log", Notify: &policy.Notify{Channel: policy.NotifyGram, URL: url, TokenKey: "NOTICE"}}, AccessList: policy.AccessList{
		Services: map[string]policy.Service{"wallet": {Auth: policy.AuthEVM, Key: "WALLET"}}, Roles: map[string]policy.Role{"seat": {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{"wallet": {Paths: []string{"/"}}}}}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := &evmFixture{cfg: cfg, keys: map[string]string{"WALLET": key, "NOTICE": "offline-test"}, relay: relay, audit: &lockedBuffer{}, store: filepath.Join(t.TempDir(), "keys.json"), address: addr, now: time.Date(2026, 1, 1, 23, 58, 0, 0, time.UTC)}
	f.tr = &orderTransport{t: t, ledger: f.store + ".evm-orders.json"}
	f.restart(t)
	f.body = fmt.Sprintf(`{"chain_id":137,"signer":%q,"deposit":"0x2222222222222222222222222222222222222222","exchange":"position","token_id":"123","side":"BUY","maker_amount":1000000,"taker_amount":5000000}`, addr)
	return f
}
func (f *evmFixture) restart(t *testing.T) {
	t.Helper()
	f.h = New(f.cfg, f.keys, f.audit)
	f.h.client.Transport = f.tr
	f.h.now = func() time.Time { return f.now }
	if err := f.h.OpenEVMOrders(f.store); err != nil {
		t.Fatal(err)
	}
}
func (f *evmFixture) grant(t *testing.T, duration time.Duration) {
	t.Helper()
	end := f.now.Add(duration)
	g := &evm.Grant{Signer: f.address, Deposit: "0x2222222222222222222222222222222222222222", Exchange: "position", TokenID: "123", Side: "BUY", MakerAmount: 1_000_000, TakerAmount: 5_000_000, MaxDaily: 1_000_000}
	f.cfg.Roles["seat"].Access["wallet"] = policy.Access{Methods: []string{"GET", "POST", "DELETE"}, Paths: []string{"/"}, Expires: &end, EVM: g}
	if err := f.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f.h.Swap(f.cfg, f.keys)
}
func (f *evmFixture) call(t *testing.T, method, op, body string, want int) string {
	t.Helper()
	w := signCall(f.h, method, evmTestPath+op, body, testToken)
	if w.Code != want {
		t.Fatalf("%s %s: got %d want %d: %s", method, op, w.Code, want, w.Body.String())
	}
	if w.Code == 200 && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable wallet response")
	}
	return w.Body.String()
}

func TestEVMOrderBoundaries(t *testing.T) {
	f := evmTest(t)
	if addr := f.call(t, "GET", "address", "", 200); strings.TrimSpace(addr) != `{"address":"`+f.address+`"}` {
		t.Fatal("unexpected public identity")
	}
	f.call(t, "POST", "order", f.body, 403)
	f.call(t, "GET", "address?chain_id=1", "", 400)
	f.call(t, "POST", "address", "", 405)
	if w := signCall(f.h, "POST", "/wallet/order", f.body, testToken); w.Code != 403 {
		t.Fatalf("proxy route %d", w.Code)
	}
	if w := signCall(f.h, "GET", evmTestPath+"address", "", "wrong"); w.Code != 401 {
		t.Fatal("unauthenticated address")
	}
	f.grant(t, 2*time.Minute)
	f.call(t, "POST", "order", f.body, 403)
	f.grant(t, 24*time.Hour)
	f.call(t, "POST", "order", f.body, 403)
	f.grant(t, 10*time.Minute)
	for _, pair := range [][2]string{{"137", "1"}, {"position", "neg-risk"}, {"123", "0123"}, {"BUY", "SELL"}, {"1000000", "1000001"}, {"5000000", "5000001"}, {f.address, "0x1111111111111111111111111111111111111111"}, {"0x2222222222222222222222222222222222222222", "EOA"}, {`{`, `{"chain_id":137,`}, {`{`, `{"domain":{},`}, {`}`, `} {}`}} {
		f.call(t, "POST", "order", strings.Replace(f.body, pair[0], pair[1], 1), 400)
	}
	f.call(t, "GET", "order", "", 404)
	f.call(t, "DELETE", "orders", "{}", 404)
	for _, op := range []string{"sign", "personal_sign", "approve", "order/", "transactions", "orders/all"} {
		w := signCall(f.h, "POST", evmTestPath+op, f.body, testToken)
		if w.Code < 400 {
			t.Fatalf("accepted %s", op)
		}
	}
	if f.tr.places != 0 || f.tr.cancels != 0 {
		t.Fatal("invalid request reached provider")
	}
}

func TestEVMOneShotRecovery(t *testing.T) {
	f := evmTest(t)
	f.grant(t, 10*time.Minute)
	result := f.call(t, "POST", "order", f.body, 200)
	var got evmResult
	if json.Unmarshal([]byte(result), &got) != nil || got.Status != "canceled" || got.OrderID != evmTestID || got.ReceiptUnsaved || f.tr.cancels != 1 {
		t.Fatalf("missing auto cancellation: %s", result)
	}
	if len(f.relay.notices(1)) != 1 {
		t.Fatal("missing owner notice")
	}
	f.restart(t)
	f.call(t, "POST", "order", f.body, 409)
	f.call(t, "DELETE", "orders", `{"order_id":"0x`+strings.Repeat("1", 64)+`"}`, 403)
	f.call(t, "DELETE", "orders", `{"order_id":"`+evmTestID+`"}`, 200)
	f.call(t, "GET", "order", "", 200)
	f.grant(t, 12*time.Minute)
	f.call(t, "POST", "order", f.body, 429)
	if f.tr.places != 1 || f.tr.cancels != 2 || f.tr.lookups != 1 {
		t.Fatal("unexpected retries or missing recovery")
	}
	raw, err := os.ReadFile(f.tr.ledger)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{f.keys["WALLET"], "synthetic-api", "synthetic-passphrase", "POLY_SIGNATURE", `"signature"`} {
		if strings.Contains(result+f.audit.String()+string(raw), s) {
			t.Fatal("secret disclosed")
		}
	}
}

func TestEVMDisconnectDuringPlacement(t *testing.T) {
	f := evmTest(t)
	f.grant(t, 10*time.Minute)
	request := func(ctx context.Context) int {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, evmTestPath+"order", strings.NewReader(f.body))
		r.RemoteAddr = caller + ":51000"
		r.Header.Set(TokenHeader, testToken)
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w.Code
	}
	gone, disconnect := context.WithCancel(t.Context())
	disconnect()
	if request(gone) != http.StatusRequestTimeout || f.tr.places != 0 {
		t.Fatal("started an order after the caller was already gone")
	}
	ctx, drop := context.WithCancel(t.Context())
	defer drop()
	f.tr.disconnect = drop
	if request(ctx) != 200 || ctx.Err() == nil || f.tr.places != 1 || f.tr.cancels != 1 {
		t.Fatal("disconnect discarded the accepted order instead of cancelling it")
	}
	if len(f.relay.notices(1)) != 1 {
		t.Fatal("missing order notice")
	}
	f.restart(t)
	if !strings.Contains(f.call(t, "GET", "order", "", 200), evmTestID) {
		t.Fatal("lost order receipt after disconnect")
	}
}

func TestEVMAmbiguityAcrossMidnight(t *testing.T) {
	f := evmTest(t)
	f.grant(t, 10*time.Minute)
	f.tr.lost = true
	if !strings.Contains(f.call(t, "POST", "order", f.body, 502), "unresolved") {
		t.Fatal("lost receipt reported as final")
	}
	if len(f.relay.notices(1)) != 1 {
		t.Fatal("missing owner notice")
	}
	f.now = f.now.Add(3 * time.Minute)
	f.restart(t)
	f.call(t, "POST", "order", f.body, 409)
	if !strings.Contains(f.call(t, "GET", "order", "", 200), "unresolved") {
		t.Fatal("forgot uncertainty")
	}
	f.call(t, "DELETE", "orders", "{}", 409)
	if f.tr.places != 1 || f.tr.cancels != 0 {
		t.Fatal("retried an uncertain order")
	}
	if err := os.WriteFile(f.tr.ledger, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	f.h = New(f.cfg, f.keys, f.audit)
	f.h.now = func() time.Time { return f.now }
	f.h.client.Transport = f.tr
	if f.h.OpenEVMOrders(f.store) == nil {
		t.Fatal("corrupt ledger reopened")
	}
	f.call(t, "POST", "order", f.body, 503)
	if err := os.Remove(f.tr.ledger); err != nil {
		t.Fatal(err)
	}
	if f.h.OpenEVMOrders(f.store) == nil {
		t.Fatal("lost ledger recreated under live authorization")
	}
}

func TestEVMReloadWhileDeriving(t *testing.T) {
	f := evmTest(t)
	f.grant(t, 10*time.Minute)
	f.tr.revoke = func() { f.h.Swap(f.cfg, f.keys) }
	f.call(t, "POST", "order", f.body, 502)
	if f.tr.places != 0 || len(f.relay.notices(1)) != 1 {
		t.Fatal("order submitted after snapshot changed")
	}
}

func TestEVMConcurrentReservation(t *testing.T) {
	f := evmTest(t)
	f.grant(t, 10*time.Minute)
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for range cap(codes) {
		wg.Go(func() { codes <- signCall(f.h, "POST", evmTestPath+"order", f.body, testToken).Code })
	}
	wg.Wait()
	close(codes)
	successes := 0
	for code := range codes {
		if code == 200 {
			successes++
		} else if code != 409 {
			t.Fatalf("status %d", code)
		}
	}
	if successes != 1 || f.tr.places != 1 || len(f.relay.notices(1)) != 1 {
		t.Fatal("not a single order")
	}
}

func TestEVMExactConfirmation(t *testing.T) {
	r := rand.New(rand.NewPCG(1234, 5678))
	for i := range 320 {
		n := r.IntN(2_000_000)
		want := map[string]any{"amount": json.Number(strconv.Itoa(n))}
		body := fmt.Sprintf(`{"amount":%d}`, n)
		switch i % 5 {
		case 1:
			body = fmt.Sprintf(`{"amount":%d,"amount":%d}`, n+1, n)
		case 2:
			body = strings.Replace(body, "amount", "Amount", 1)
		case 3:
			body += strings.Repeat(" ", 2049)
		case 4:
			body = fmt.Sprintf(`{"amount":%d.0}`, n)
		}
		if matchesEVMBody(strings.NewReader(body), want) != (i%5 == 0) {
			t.Fatalf("case %d", i)
		}
	}
}
