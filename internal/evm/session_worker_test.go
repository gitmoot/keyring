package evm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const syntheticOrderID = "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

func sessionSocket(t *testing.T, name string, h http.Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return path
}

type offlineSession struct {
	bindings        string
	orderID         atomic.Pointer[string]
	worker          *SessionWorker
	owner           *SessionOwner
	control         *SessionControl
	lease           sessionLease
	orders, creates atomic.Int32
	fail, revoked   atomic.Bool
	readers         [2]atomic.Pointer[string]
	ownerReader     *Polygon
}

func fixtureBindings(t *testing.T, c *SessionControl) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.PrepareBindings(dir); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, c.id.ID)
}

func fixtureOrderID(t *testing.T, signer string, o wireOrder) string {
	t.Helper()
	addr, _ := parseAddress(signer)
	inner := unwrapSessionEnvelope(t, o.Signature, addr)
	return digestHex(append([]byte{0x19, 1}, inner[65:129]...))
}

func syntheticSession(t *testing.T) *offlineSession {
	t.Helper()
	f := new(offlineSession)
	key, addr, _, _ := testSessionOwnerIdentities(t)
	a, _ := parseAddress(addr)
	proxy := depositProxy(a, false)
	wallet := proxy.address
	ts := time.Now().Unix()
	reader := func(i int) *Polygon {
		return &Polygon{client: newHTTPClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			v := inventedVenue{t: t, wallet: proxy, owner: a, timestamp: ts}
			if fault := f.readers[i].Load(); fault != nil {
				if *fault == "offline" {
					return nil, errors.New("reader offline")
				}
				v.fault = *fault
			}
			return v.rpc(r)
		}))}
	}
	f.ownerReader = reader(0)
	expiry := time.Now().Add(24 * time.Hour).Unix()
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "clob.polymarket.com" {
			return nil, errors.New("unexpected host")
		}
		a := r.Header.Get("POLY_ADDRESS")
		switch r.Method + " " + r.URL.Path {
		case "GET /auth/derive-api-key":
			if a == addr {
				return jsonResponse(200, `{"apiKey":"owner","secret":"YWJjZA==","passphrase":"offline-owner"}`), nil
			}
		case "POST /auth/api-key":
			if a == f.worker.id.Signer && r.Header.Get("POLY_NONCE") == "0" && r.Header.Get("POLY_SIGNATURE") != "" {
				f.creates.Add(1)
				return jsonResponse(201, `{"apiKey":"session","secret":"MTIzNA==","passphrase":"offline-session"}`), nil
			}
		case "GET /v1/user/session-signers":
			if a != addr || r.Header.Get("POLY_API_KEY") != "owner" {
				break
			}
			signers := fmt.Sprintf(`[{"address":%q,"scopes":["CLOB"],"valid_until":%d}]`, f.worker.id.Signer, expiry)
			if f.revoked.Load() {
				signers = "[]"
			}
			return jsonResponse(200, fmt.Sprintf(`{"wallet":%q,"signers":%s}`, wallet, signers)), nil
		case "POST /order":
			f.orders.Add(1)
			if f.fail.Load() {
				return nil, errors.New("sensitive upstream message")
			}
			var payload struct {
				Order wireOrder `json:"order"`
				Owner string    `json:"owner"`
			}
			if json.NewDecoder(r.Body).Decode(&payload) != nil || a != f.worker.id.Signer || payload.Owner != "session" || payload.Order.Maker != wallet || payload.Order.MakerAmount != "1000000" || payload.Order.TakerAmount != "5000000" {
				break
			}
			id := fixtureOrderID(t, a, payload.Order)
			f.orderID.Store(&id)
			return jsonResponse(200, `{"success":true,"orderID":"`+id+`"}`), nil
		}
		return nil, errors.New("unexpected synthetic request")
	})
	var err error
	f.worker, err = NewRecoveryWorker(tr, addr, wallet, reader(1))
	if err != nil {
		t.Fatal(err)
	}
	f.owner, err = NewSessionOwner(tr, key, wallet, f.worker.id.Signer)
	if err != nil {
		t.Fatal(err)
	}
	f.lease = sessionLease{f.worker.id, SessionPolicy{Exchange: "position", TokenID: "123", Side: "BUY", Tick: "0.01", Limit: "0.2", MaxSize: "5"}, "CLOB", expiry, time.Now().Unix()}
	path := sessionSocket(t, "control.sock", http.HandlerFunc(f.worker.Control))
	f.control, err = ConnectSession(t.Context(), path, f.owner)
	if err != nil {
		t.Fatal(err)
	}
	f.bindings = fixtureBindings(t, f.control)
	return f
}

func (f *offlineSession) enable(t *testing.T) {
	t.Helper()
	if err := f.control.monitor(t.Context(), f.ownerReader, f.lease.Policy); err != nil {
		t.Fatal(err)
	}
	if err := f.control.refresh(t.Context(), f.owner, f.lease.Policy, f.lease.Expiry); err != nil {
		t.Fatal(err)
	}
}

func (f *offlineSession) body(id int) string {
	return fmt.Sprintf(`{"session_id":%q,"request_id":"%032x","exchange":"position","token_id":"123","side":"BUY","post_only":true,"size":"5","price":"0.2","tick":"0.01"}`, f.worker.id.ID, id)
}

func TestDublinDurableIntent(t *testing.T) {
	f := syntheticSession(t)
	f.enable(t)
	tr := f.worker.client.Transport
	path := filepath.Join(f.bindings, "00000000000000000000000000000001.json")
	var stored []byte
	f.worker.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		// The exchange can receive and lose the reply to this order.
		// Open by name before accepting even one byte of the request.
		var err error
		stored, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		resp.Body.Close()
		return nil, errors.New("lost after acceptance")
	})
	for _, n := range []int{1, 1, 2} {
		if code, id := f.worker.place(t.Context(), strings.NewReader(f.body(n))); code != 502 || id != "" {
			t.Fatalf("unknown result became refundable or accepted: %d %q", code, id)
		}
	}
	f.worker.stop()
	if f.orders.Load() != 1 {
		t.Fatal("resubmitted after lost response")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("missing or exposed owner record")
	}
	// Exact allowlist: no credential, signature, salt or raw submission.
	want, _ := json.Marshal(orderBinding{f.worker.id, "00000000000000000000000000000001", *f.orderID.Load(),
		passiveTerms{"position", "123", "BUY", "0.2", "5", "0.01", true}, 1000000, 5000000})
	if string(stored) != string(want) {
		t.Fatal("wrong durable identity, terms or order hash")
	}
	restart := SessionControl{id: f.worker.id}
	if restart.PrepareBindings(filepath.Dir(f.bindings)) == nil {
		t.Fatal("reopened a possibly dispatched session")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(want) {
		t.Fatal("lost pre-dispatch record after restart")
	}
}

func TestDublinBindingUnavailable(t *testing.T) {
	for _, fault := range []string{"torn", "missing", "insecure", "late"} {
		t.Run(fault, func(t *testing.T) {
			f := syntheticSession(t)
			path := filepath.Join(f.bindings, "00000000000000000000000000000001.json")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var err error
			switch fault {
			case "torn":
				err = os.WriteFile(path, []byte("{"), 0600)
			case "missing":
				err = os.Remove(f.bindings)
			case "insecure":
				err = os.Chmod(f.bindings, 0755)
			case "late":
				save := f.control.record
				f.control.record = func(b orderBinding) error {
					// The original request expires while the owner is writing.
					cancel()
					return save(b)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			f.enable(t)
			if code, _ := f.worker.place(ctx, strings.NewReader(f.body(1))); code != 502 {
				t.Fatalf("unsafe write result: %d", code)
			}
			if code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(2))); code != 502 || f.orders.Load() != 0 {
				t.Fatal("new submission after binding failure")
			}
			if fault == "late" {
				<-f.control.done
				if _, err := os.Stat(path); err != nil {
					t.Fatal("late record did not survive")
				}
			}
			if fault == "torn" {
				if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
					t.Fatal("overwrote a crash remnant")
				}
			}
		})
	}
}

func TestDublinMakerInterop(t *testing.T) {
	t.Run("recovery permanently fences even without chain proof", func(t *testing.T) {
		f := syntheticSession(t)
		f.enable(t)
		fault := "offline"
		f.readers[1].Store(&fault)
		r := httptest.NewRequest("POST", "/v1/recovery", strings.NewReader(fmt.Sprintf(`{"session_id":%q}`, f.worker.id.ID)))
		r.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		f.worker.ServeHTTP(out, r)
		code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(1)))
		if out.Code != 502 || code != 502 || f.orders.Load() != 0 {
			t.Fatalf("recovery=%d, placement=%d, submissions=%d", out.Code, code, f.orders.Load())
		}
	})
	f := syntheticSession(t)
	socket := sessionSocket(t, "orders.sock", f.worker)
	client := newHTTPClient(&http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}})
	defer client.CloseIdleConnections()
	post := func(path, body string, want int) {
		t.Helper()
		resp, err := client.Post("http://maker/v1/"+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s got %d want %d", path, resp.StatusCode, want)
		}
		if want == 204 {
			if len(raw) != 0 {
				t.Fatal("ack body")
			}
			return
		}
		var result map[string]any
		if json.Unmarshal(raw, &result) != nil || result["elapsed_us"] == nil || result["status"] != map[int]string{200: "accepted", 403: "refused", 502: "uncertain"}[want] {
			t.Fatalf("wrong receipt for %d", want)
		}
		if want == 200 {
			if len(result) != 3 || result["order_id"] != *f.orderID.Load() {
				t.Fatal("wrong acceptance")
			}
		} else if len(result) != 2 {
			t.Fatal("unexpected private data in receipt")
		}
	}
	post("order", f.body(1), 403)
	if f.creates.Load() != 0 || f.orders.Load() != 0 {
		t.Fatal("unapproved worker contacted provider")
	}
	f.enable(t)
	post("order", f.body(1), 200)
	post("order", f.body(1), 502)
	post("order", f.body(2), 403)
	ack := fmt.Sprintf(`{"session_id":%q,"request_id":"%032x","order_id":%q}`, f.worker.id.ID, 1, *f.orderID.Load())
	post("ack", strings.Replace(ack, *f.orderID.Load(), unrelatedID, 1), 403)
	post("order", f.body(2), 403)
	post("ack", ack, 204)
	post("order", f.body(1), 502)
	f.fail.Store(true)
	post("order", f.body(2), 502)
	post("ack", ack, 403)
	post("order", f.body(3), 502)
	if f.orders.Load() != 2 || f.creates.Load() != 1 {
		t.Fatalf("%d orders %d enrollments", f.orders.Load(), f.creates.Load())
	}
}

func TestDublinRefusals(t *testing.T) {
	const cross = `{"error":"invalid post-only order: order crosses book"}`
	const balance = `{"success":false,"errorMsg":"not enough balance / allowance"}`
	for _, tc := range []struct {
		status   int
		body     string
		definite bool
	}{
		{400, cross, true}, {200, balance, true},
		{502, cross, false}, {200, cross, false},
		{400, `{"error":"could not process order"}`, false},
		{400, `{"error":"order 123 is invalid. Duplicated."}`, false},
		{400, cross + `{}`, false}, {200, balance[:len(balance)-1], false},
		{200, `{"success":true,"success":false,"errorMsg":"not enough balance / allowance"}`, false},
		{200, `{"success":false,"success":true,"orderID":"` + syntheticOrderID + `"}`, false},
		{200, `{"success":false,"errorMsg":"not enough balance / allowance","orderID":"` + syntheticOrderID + `"}`, false},
		{400, `{"error":"invalid post-only order: order crosses book","status":"matched"}`, false},
		{400, `{"error":"invalid post-only order: order crosses book","takingAmount":"5"}`, false},
	} {
		f := syntheticSession(t)
		f.enable(t)
		tr := f.worker.client.Transport
		calls := 0
		f.worker.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return jsonResponse(tc.status, tc.body), nil
			}
			return tr.RoundTrip(r)
		})
		first, next, attempts := 502, 502, 1
		if tc.definite {
			first, next, attempts = 403, 200, 2
		}
		for i, want := range []int{first, 502, next} {
			code, id := f.worker.place(t.Context(), strings.NewReader(f.body(1+i/2)))
			if code != want || code != 200 && id != "" {
				t.Fatalf("%d %s: attempt %d got %d want %d", tc.status, tc.body, i, code, want)
			}
		}
		if calls != attempts {
			t.Fatalf("submitted %d times, want %d", calls, attempts)
		}
	}
}

func TestDublinReadRecovery(t *testing.T) {
	f := syntheticSession(t)
	f.owner.pollInterval = time.Millisecond
	tr := f.owner.client.Transport
	reads := 0
	f.owner.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/user/session-signers" {
			reads++
			switch reads {
			case 1:
				return nil, errors.New("interrupted")
			case 2:
				return jsonResponse(429, `{}`), nil
			case 3:
				return jsonResponse(502, `{}`), nil
			case 5:
				return jsonResponse(403, `{}`), nil
			}
		}
		return tr.RoundTrip(r)
	})
	f.enable(t)
	if code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(1))); code != 200 || reads != 4 {
		t.Fatalf("after transient failures: status %d reads %d", code, reads)
	}
	if err := f.control.refresh(t.Context(), f.owner, f.lease.Policy, f.lease.Expiry); err == nil || reads != 5 {
		t.Fatal("retried or accepted permanent denial")
	}
}

func TestDublinStopWarning(t *testing.T) {
	f := syntheticSession(t)
	f.revoked.Store(true)
	tr := f.control.client.Transport
	f.control.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == "DELETE" {
			return jsonResponse(503, `{}`), nil
		}
		return tr.RoundTrip(r)
	})
	err := f.control.Maintain(t.Context(), f.owner, f.lease.Policy, f.lease.Expiry, f.ownerReader)
	if !errors.Is(err, errSessionSignerAbsent) || !strings.Contains(err.Error(), "local stop unconfirmed") {
		t.Fatalf("lost monitor failure or warning: %v", err)
	}
}

func TestDublinAuthorityBoundaries(t *testing.T) {
	f := syntheticSession(t)
	for _, change := range []func(*sessionLease){
		func(l *sessionLease) { l.Scope = "ALL" }, func(l *sessionLease) { l.Scope = "COMBOSRFQ" },
		func(l *sessionLease) { l.Wallet = l.Owner }, func(l *sessionLease) { l.Signer = l.Owner }, func(l *sessionLease) { l.Owner = l.Signer },
		func(l *sessionLease) { l.Checked -= 16 }, func(l *sessionLease) { l.Expiry = time.Now().Unix() }, func(l *sessionLease) { l.Checked += 3600 },
	} {
		l := f.lease
		change(&l)
		if f.worker.renew(t.Context(), l) {
			t.Fatal("wrong authority accepted")
		}
	}
	if f.creates.Load() != 0 {
		t.Fatal("invalid lease enrolled a signer")
	}
	f.revoked.Store(true)
	if err := f.control.Maintain(t.Context(), f.owner, f.lease.Policy, f.lease.Expiry, f.ownerReader); !errors.Is(err, errSessionSignerAbsent) {
		t.Fatalf("revocation not observed: %v", err)
	}
	f.revoked.Store(false)
	if code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(2))); code != 502 || f.orders.Load() != 0 {
		t.Fatal("revoked signer still active")
	}
	if f.worker.renew(t.Context(), f.lease) {
		t.Fatal("stopped process reactivated")
	}
}

func TestDublinExpiredLease(t *testing.T) {
	f := syntheticSession(t)
	f.enable(t)
	f.worker.mu.Lock()
	f.worker.deadline = time.Now().Add(-time.Second)
	f.worker.lease.Checked -= 16
	f.worker.mu.Unlock()
	code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(1)))
	if code != 502 || f.orders.Load() != 0 {
		t.Fatal("stale controller could place")
	}
	f.lease.Checked = time.Now().Unix()
	if f.worker.renew(t.Context(), f.lease) {
		t.Fatal("lapsed lease reactivated")
	}
}

func TestDublinInputIsolation(t *testing.T) {
	f := syntheticSession(t)
	f.enable(t)
	good := f.body(1)
	for _, pair := range [][2]string{{`"0.2"`, `"0.21"`}, {`"0.2"`, `"0.199"`}, {`"0.2"`, `0.2`}, {`"0.2"`, `"0.2","price":"0.2"`}, {`"5"`, `"5.01"`}, {`"5"`, `"-1"`}, {`"5"`, `"1e1"`}, {`true`, `false`}, {`"BUY"`, `"SELL"`}, {`"position"`, `"standard"`}, {`"123"`, `"124"`}, {`"0.01"`, `"0.001"`}, {`"token_id"`, `"Token_ID"`}, {`}`, `,"url":"other"}`}, {`}`, `}{}`}, {`}`, `}` + strings.Repeat(" ", 2049)}} {
		body := strings.Replace(good, pair[0], pair[1], 1)
		code, _ := f.worker.place(t.Context(), strings.NewReader(body))
		if code != 403 {
			t.Fatalf("accepted mutation %v", pair)
		}
	}
	for i := 1; i <= 300; i++ {
		bad := strings.Replace(good, `"0.2"`, fmt.Sprintf(`"0.%04d"`, i*10+1), 1)
		if code, _ := f.worker.place(t.Context(), strings.NewReader(bad)); code != 403 {
			t.Fatalf("off-tick case %d", i)
		}
	}
	for _, path := range []string{"/lease", "/identity", "/v1/order?chain=1", "/v1/ack/", "/sign"} {
		r := httptest.NewRequest("POST", path, strings.NewReader(good))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.worker.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(path)
		}
	}
	if f.orders.Load() != 0 {
		t.Fatal("invalid requests reached exchange")
	}
	if code, _ := f.worker.place(t.Context(), strings.NewReader(good)); code != 200 {
		t.Fatal("valid request refused")
	}
	p := f.lease.Policy
	p.Side = "SELL"
	if a, b, ok := p.amounts("0.21", "4.02"); !ok || a != 4020000 || b != 844200 {
		t.Fatal("incorrect SELL conversion")
	}
	if _, _, ok := p.amounts("0.19", "5"); ok {
		t.Fatal("sold below minimum")
	}
}

func TestDublinEnrollmentFailures(t *testing.T) {
	key, addr, _, _ := testSessionOwnerIdentities(t)
	for _, status := range []int{200, 301, 401, 403, 404, 429, 500} {
		client := newHTTPClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != "POST" {
				t.Fatal("derived credentials on ambiguous response")
			}
			return jsonResponse(status, `{"error":"private failure"}`), nil
		}))
		if _, err := provision(t.Context(), client, key, addr, time.Now()); err == nil || strings.Contains(err.Error(), "private failure") {
			t.Fatal("unexpected credential error")
		}
	}
}
