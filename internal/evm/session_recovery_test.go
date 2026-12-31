package evm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	publicSigner = "0x0000000000000000000000000000000000000001"
	sessionRef   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	requestRef   = "11111111111111111111111111111111"
	acceptedID   = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	unrelatedID  = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	requestBody  = `{"session_id":"` + sessionRef + `","request_id":"` + requestRef + `","exchange":"position","token_id":"23","side":"BUY","price":"0.41","size":"5.25","tick":"0.01","post_only":true}`
	fenceBody    = `{"session_id":"` + sessionRef + `"}`
	proofBody    = `{"session_id":"` + sessionRef + `","request_id":"` + requestRef + `"}`
	cancelBody   = `{"session_id":"` + sessionRef + `","request_id":"` + requestRef + `","order_id":"` + acceptedID + `"}`
)

type inventedVenue struct {
	t              *testing.T
	wallet         walletProxy
	owner          [20]byte
	timestamp      int64
	fault          string
	posts, deletes int
	orderID        string
	terminal       bool
}

type fixtureRead struct {
	ID     int
	Method string
	Params []any
}

func (v *inventedVenue) rpc(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if r.URL.Host != "polygon" || r.Method != "POST" || r.Header.Get("POLY_ADDRESS") != "" || err != nil || len(body) == 0 {
		v.t.Fatal("private RPC boundary")
	}
	if body[0] == '[' {
		var requests []fixtureRead
		if json.Unmarshal(body, &requests) != nil {
			v.t.Fatal("invalid batch")
		}
		var replies []string
		for i := len(requests) - 1; i >= 0; i-- {
			replies = append(replies, v.answer(requests[i]))
		}
		return jsonResponse(200, "["+strings.Join(replies, ",")+"]"), nil
	}
	var q fixtureRead
	if json.Unmarshal(body, &q) != nil {
		v.t.Fatal("invalid request")
	}
	return jsonResponse(200, v.answer(q)), nil
}

func (v *inventedVenue) answer(q fixtureRead) string {
	owner, _ := parseAddress(publicSigner)
	if v.owner != ([20]byte{}) {
		owner = v.owner
	}
	impl, _ := parseAddress(depositImplementation)
	var result any
	switch q.Method {
	case "eth_chainId":
		result = "0x89"
		if v.fault == "chain" {
			result = "0x1"
		}
	case "eth_getBlockByNumber":
		n := "0x20"
		if q.Params[0] == "latest" {
			n = "0x21"
		}
		if q.Params[0] == "0x10" {
			n = "0x10"
		}
		ts := time.Now().Unix()
		if v.timestamp != 0 {
			ts = v.timestamp
		}
		if v.fault == "stale" {
			ts -= 600
		}
		result = map[string]string{"hash": fmt.Sprintf("0x%064s", n[2:]), "number": n, "timestamp": fmt.Sprintf("0x%x", ts)}
		if v.fault == "fork" {
			result.(map[string]string)["hash"] = unrelatedID
		}
	case "eth_getCode":
		result = "0x"
		switch q.Params[0] {
		case v.wallet.address:
			result = v.wallet.runtime
			if v.fault == "runtime" {
				result = "0x01"
			}
			if v.fault == "absent" {
				result = "0x"
			}
		case depositImplementation:
			result = "0x6001"
		default:
			if v.fault == "ambiguous" {
				result = depositProxy(owner, !v.wallet.beacon).runtime
			}
		}
	case "eth_getStorageAt":
		result = addressWord(impl)
		if v.wallet.beacon {
			b, _ := parseAddress(depositBeacon)
			result = addressWord(b)
		}
		if v.fault == "slot" {
			result = addressWord(owner)
		}
	case "eth_call":
		call := q.Params[0].(map[string]any)
		if call["to"] == depositBeacon && call["data"] == "0x5c60da1b" {
			result = addressWord(impl)
		} else if call["to"] == v.wallet.address && call["data"] == "0x8da5cb5b" {
			result = addressWord(owner)
			if v.fault == "transferred" && strings.HasSuffix(q.Params[1].(map[string]any)["blockHash"].(string), "21") {
				result = addressWord(impl)
			}
		} else {
			v.t.Fatal("unexpected contract read")
		}
	case "eth_getTransactionReceipt":
		wallet, _ := parseAddress(v.wallet.address)
		data := fmt.Sprintf("0x%064x%064x%064x%064x%064x%064x%064x", 0, 23, 820000, 2000000, 10000, 0, 0)
		switch v.fault {
		case "spent", "spent but cancelled":
			quote, shares := 1000000, 2439024
			if strings.HasSuffix(q.Params[0].(string), "2") {
				quote, shares = 1152500, 2810975
			}
			data = fmt.Sprintf("0x%064x%064x%064x%064x%064x%064x%064x", 0, 23, quote, shares, 10000, 0, 0)
		case "rounded buy":
			data = fmt.Sprintf("0x%064x%064x%064x%064x%064x%064x%064x", 0, 23, 1000000, 2439024, 10000, 0, 0)
		case "rounded sell":
			data = fmt.Sprintf("0x%064x%064x%064x%064x%064x%064x%064x", 1, 23, 2421300, 999996, 10000, 0, 0)
		case "rounded up":
			data = fmt.Sprintf("0x%064x%064x%064x%064x%064x%064x%064x", 1, 23, 2421300, 999997, 10000, 0, 0)
		}
		if v.fault == "fee missing" {
			data = data[:258]
		}
		event := map[string]any{"address": polygonExchanges["position"].contract, "topics": []string{filledTopic, v.orderID, addressWord(wallet), addressWord(owner)}, "data": data, "removed": false}
		switch v.fault {
		case "removed":
			event["removed"] = true
		case "missing removed":
			delete(event, "removed")
		case "null removed":
			event["removed"] = nil
		}
		block := "0x10"
		if v.fault == "unfinalized" {
			block = "0x30"
		}
		result = map[string]any{"transactionHash": q.Params[0], "blockHash": fmt.Sprintf("0x%064x", 16), "blockNumber": block, "status": "0x1", "logs": []any{event}}
	default:
		v.t.Fatalf("unexpected method %s", q.Method)
	}
	raw, _ := json.Marshal(result)
	if v.fault == "alias" {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":"0x1","Result":"0x89"}`, q.ID)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":%s}`, q.ID, raw)
}

func TestDepositIdentity(t *testing.T) {
	owner, _ := parseAddress(publicSigner)
	// Independent expected vectors from Polymarket/ts-sdk 4e6c3635 wallet.test.ts.
	for beacon, expected := range map[bool]string{false: "0x57ffbc34de23124faeb8387fcd689d314e57accd", true: "0x94bf330955a0b957662feaf878de77bf25f76cd9"} {
		v := &inventedVenue{t: t, wallet: depositProxy(owner, beacon)}
		p := &Polygon{client: newHTTPClient(roundTripFunc(v.rpc))}
		if got := p.Verify(t.Context(), publicSigner); strings.ToLower(got) != expected {
			t.Fatalf("beacon=%v: got %s want %s", beacon, got, expected)
		}
		for _, v.fault = range []string{"chain", "stale", "absent", "slot", "runtime", "ambiguous", "transferred", "alias"} {
			if got := p.Verify(t.Context(), publicSigner); got != "" {
				t.Fatalf("%s yielded verified wallet", v.fault)
			}
		}
	}
}

func (v *inventedVenue) clob(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	ts := r.Header.Get("POLY_TIMESTAMP")
	if r.URL.Host != "clob.polymarket.com" || r.URL.Scheme != "https" || r.Header.Get("POLY_API_KEY") != "invented" || r.Header.Get("POLY_ADDRESS") == "" || r.Header.Get("POLY_SIGNATURE") != computeL2HMAC([]byte("four"), ts, r.Method, r.URL.Path, body) {
		v.t.Fatal("unauthenticated or misrouted recovery")
	}
	if r.Method == "POST" && r.URL.Path == "/order" {
		v.posts++
		if v.posts > 1 || v.fault == "lost" {
			return nil, errors.New("private transport error")
		}
		var payload struct{ Order wireOrder }
		if json.Unmarshal(body, &payload) != nil {
			v.t.Fatal("invalid synthetic order")
		}
		v.orderID = fixtureOrderID(v.t, r.Header.Get("POLY_ADDRESS"), payload.Order)
		return jsonResponse(200, `{"success":true,"orderID":"`+v.orderID+`"}`), nil
	}
	acceptedID := v.orderID
	status, matched, ids := "LIVE", "2.0", `["one"]`
	if v.terminal {
		status, matched, ids = "CANCELED", "4", `["one","two"]`
		if v.fault == "spent" || v.fault == "spent but cancelled" {
			matched = "5.249999"
		}
		if v.fault == "spent" || v.fault == "partial matched" {
			status = "MATCHED"
		}
	}
	if v.fault == "inconsistent" {
		matched = "1"
	}
	wallet := v.wallet.address
	if v.fault == "different wallet" {
		wallet = publicSigner
	}
	order := fmt.Sprintf(`{"id":%q,"owner":"invented","maker_address":%q,"order_type":"GTC","side":"BUY","asset_id":"23","original_size":"5.2500","price":"0.410","status":%q,"size_matched":%q,"associate_trades":%s}`, acceptedID, wallet, status, matched, ids)
	if v.fault == "different terms" {
		order = strings.Replace(order, "0.410", "0.420", 1)
	}
	switch v.fault {
	case "deprecated omitted":
		order = strings.Split(order, `,"associate_trades"`)[0] + "}"
	case "deprecated empty":
		order = strings.Replace(order, ids, `[]`, 1)
	case "invalid":
		order = strings.Replace(order, `"CANCELED"`, `"INVALID"`, 1)
	}
	trade := func(id string, tx int) string {
		return fmt.Sprintf(`{"id":%q,"trader_side":"MAKER","status":"CONFIRMED","transaction_hash":"0x%064x","maker_orders":[{"order_id":%q,"maker_address":%q,"owner":"invented","asset_id":"23","side":"BUY","price":"0.41","matched_amount":"2"}]}`, id, tx, acceptedID, wallet)
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /data/order/" + acceptedID:
		return jsonResponse(200, order), nil
	case "GET /data/orders":
		if r.URL.RawQuery == "" || v.fault == "cycle" {
			other := strings.NewReplacer(acceptedID, unrelatedID, "invented", "other").Replace(order)
			return jsonResponse(200, `{"data":[`+other+`],"next_cursor":"MQ=="}`), nil
		}
		if r.URL.Query().Get("next_cursor") != "MQ==" {
			v.t.Fatal("missing page")
		}
		if v.terminal {
			order = ""
		}
		return jsonResponse(200, `{"data":[`+order+`],"next_cursor":"LTE="}`), nil
	case "GET /data/trades":
		rows := trade("one", 1) + "," + trade("one", 1)
		switch v.fault {
		case "prefixed":
			rows = strings.ReplaceAll(rows, `"CONFIRMED"`, `"TRADE_STATUS_CONFIRMED"`)
		case "pending":
			rows = strings.ReplaceAll(rows, `"CONFIRMED"`, `"TRADE_STATUS_MINED"`)
		case "failed", "conflicting status":
			id := "failed"
			if v.fault == "conflicting status" {
				id = "one"
			}
			rows += "," + strings.Replace(trade(id, 3), `"CONFIRMED"`, `"TRADE_STATUS_FAILED"`, 1)
		}
		if v.fault == "conflict" {
			rows += "," + trade("one", 2)
		}
		if v.terminal {
			rows += "," + trade("two", 2)
			if v.fault == "spent" || v.fault == "spent but cancelled" {
				rows = strings.ReplaceAll(trade("one", 1), `"matched_amount":"2"`, `"matched_amount":"2.439024"`) + "," +
					strings.ReplaceAll(trade("two", 2), `"matched_amount":"2"`, `"matched_amount":"2.810975"`)
			}
		}
		return jsonResponse(200, `{"data":[`+rows+`],"next_cursor":"LTE="}`), nil
	case "DELETE /order":
		if string(body) != `{"orderID":"`+acceptedID+`"}` {
			v.t.Fatal("wrong withdrawal target")
		}
		v.deletes++
		if v.fault == "ack only" {
			return jsonResponse(200, `{"canceled":["`+acceptedID+`"]}`), nil
		}
		v.terminal = true
		return nil, errors.New("interrupted")
	default:
		v.t.Fatalf("unexpected upstream %s %s", r.Method, r.URL.Path)
		return nil, nil
	}
}

func (v *inventedVenue) worker() *SessionWorker {
	owner, _ := parseAddress(publicSigner)
	v.wallet = depositProxy(owner, false)
	w, err := NewRecoveryWorker(roundTripFunc(v.clob), publicSigner, v.wallet.address, &Polygon{client: newHTTPClient(roundTripFunc(v.rpc))})
	if err != nil {
		v.t.Fatal(err)
	}
	w.id.ID = sessionRef
	v.timestamp = time.Now().Unix()
	path := sessionSocket(v.t, "control.sock", http.HandlerFunc(w.Control))
	c, err := ConnectSession(v.t.Context(), path, &SessionOwner{ownerAddr: w.id.Owner, walletAddr: w.id.Wallet, signerAddr: w.id.Signer})
	// Separate the monitor's immutable reader from faults injected on the
	// worker and venue. The two transports run on different goroutines.
	ownerReader := &inventedVenue{t: v.t, wallet: v.wallet, timestamp: v.timestamp}
	if err != nil {
		v.t.Fatal(err)
	}
	fixtureBindings(v.t, c)
	now := time.Now()
	w.lease = sessionLease{w.id, SessionPolicy{Exchange: "position", TokenID: "23", Side: "BUY", Tick: "0.01", Limit: "0.41", MaxSize: "5.25"}, "CLOB", now.Unix() + 600, now.Unix()}
	if c.monitor(v.t.Context(), &Polygon{client: newHTTPClient(roundTripFunc(ownerReader.rpc))}, w.lease.Policy) != nil {
		v.t.Fatal("private monitor unavailable")
	}
	w.deadline = now.Add(leaseLife)
	w.auth = sessionCredentials{creds: apiCreds{APIKey: "invented", Passphrase: "secret-pass"}, secret: []byte("four")}
	return w
}

func TestRestrictedRecovery(t *testing.T) {
	for _, scenario := range []string{"accepted", "lost", "mixed", "ack only"} {
		t.Run(scenario, func(t *testing.T) {
			v := &inventedVenue{t: t, fault: scenario}
			w := v.worker()
			post := func(path, body string, want int) string {
				t.Helper()
				r := httptest.NewRequest("POST", "/v1/"+path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				out := httptest.NewRecorder()
				w.ServeHTTP(out, r)
				raw := out.Body.String()
				if out.Code != want || strings.Contains(raw, "invented") || strings.Contains(raw, "secret") || strings.Contains(raw, unrelatedID) || strings.Contains(raw, "private") {
					t.Fatalf("%s: %d %s", path, out.Code, raw)
				}
				if want == 502 && path != "order" && raw != `{"status":"uncertain","placementsFenced":true}` {
					t.Fatalf("missing fence: %s", raw)
				}
				t.Logf("wire %s %d %s %s", path, out.Code, body, raw)
				return raw
			}
			if scenario == "lost" {
				post("order", requestBody, 502)
				post("recovery", fenceBody, 502)
				post("receipt", proofBody, 502)
				post("cancel", cancelBody, 403)
				if v.deletes != 0 {
					t.Fatal("guessed lost POST")
				}
				return
			}
			post("order", requestBody, 200)
			cancelBody := strings.Replace(cancelBody, acceptedID, v.orderID, 1)
			post("receipt", proofBody, 403)
			post("cancel", cancelBody, 403)
			second := strings.Replace(requestBody, requestRef, strings.Repeat("2", 32), 1)
			if scenario == "mixed" {
				post("ack", cancelBody, 204)
				post("order", second, 502)
				post("recovery", fenceBody, 502)
				post("receipt", proofBody, 200)
				post("cancel", cancelBody, 502)
				post("recovery", fenceBody, 502)
				if v.deletes != 1 {
					t.Fatal("failed to isolate known target")
				}
				return
			}
			before := post("recovery", fenceBody, 200)
			if !strings.Contains(before, `"matchedMicros":2000000`) || strings.Count(before, `"feeMicros":10000`) != 1 || !strings.Contains(before, `"quoteMicros":820000`) {
				t.Fatal("duplicate or inaccurate fill")
			}
			post("order", second, 502)
			post("ack", cancelBody, 403)
			if !strings.Contains(post("receipt", proofBody, 200), v.orderID) {
				t.Fatal("missing orphan proof")
			}
			post("cancel", strings.Replace(cancelBody, v.orderID, unrelatedID, 1), 403)
			if scenario == "accepted" {
				for _, v.fault = range []string{"cycle", "conflict", "inconsistent", "fee missing", "unfinalized", "different wallet", "different terms"} {
					post("recovery", fenceBody, 502)
					if strings.HasPrefix(v.fault, "different") {
						post("cancel", cancelBody, 502)
					}
				}
				v.fault = ""
			}
			after := post("cancel", cancelBody, 200)
			post("cancel", cancelBody, 403)
			if v.deletes != 1 || v.posts != 1 || post("recovery", fenceBody, 200) != after {
				t.Fatal("replay or inconsistent terminal evidence")
			}
			if scenario == "ack only" {
				if after != before {
					t.Fatal("ACK treated as settlement")
				}
			} else if !strings.Contains(after, `"status":"cancelled"`) || strings.Count(after, `"sharesMicros":2000000`) != 2 || !strings.Contains(after, `"matchedMicros":4000000`) {
				t.Fatal("late fill lost")
			}
		})
	}
}

func TestPublishedRecoveryEvidence(t *testing.T) {
	for _, fault := range []string{"prefixed", "deprecated omitted", "deprecated empty", "failed", "invalid", "pending", "conflicting status"} {
		t.Run(fault, func(t *testing.T) {
			v := &inventedVenue{t: t, fault: fault, terminal: fault == "invalid"}
			w := v.worker()
			if code, _ := w.place(t.Context(), strings.NewReader(requestBody)); code != 200 {
				t.Fatal("synthetic acceptance failed")
			}
			r := httptest.NewRequest("POST", "/v1/recovery", strings.NewReader(fenceBody))
			r.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			w.ServeHTTP(out, r)
			if fault == "pending" || fault == "conflicting status" {
				if out.Code != 502 {
					t.Fatal("unsettled trade reported as final")
				}
				return
			}
			want, count := "open", 1
			if v.terminal {
				want, count = "cancelled", 2
			}
			var snap recoverySnapshot
			if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &snap) != nil || len(snap.Orders) != 1 || snap.Orders[0].Status != want || len(snap.Orders[0].Fills) != count || snap.Orders[0].Matched != int64(count)*2000000 {
				t.Fatalf("wrong recovery %d %s", out.Code, out.Body)
			}
		})
	}
}

func TestRoundedBuyCompletion(t *testing.T) {
	for _, fault := range []string{"spent", "spent but cancelled", "partial matched"} {
		t.Run(fault, func(t *testing.T) {
			v := &inventedVenue{t: t, fault: fault, terminal: true}
			w := v.worker()
			if code, _ := w.place(t.Context(), strings.NewReader(requestBody)); code != 200 {
				t.Fatal("synthetic acceptance failed")
			}
			r := httptest.NewRequest("POST", "/v1/recovery", strings.NewReader(fenceBody))
			r.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			w.ServeHTTP(out, r)
			if fault != "spent" {
				if out.Code != 502 {
					t.Fatal("contradictory terminal status cleared")
				}
				return
			}
			var snap recoverySnapshot
			if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &snap) != nil || len(snap.Orders) != 1 || snap.Orders[0].Status != "filled" || snap.Orders[0].Matched != 5249999 || len(snap.Orders[0].Fills) != 2 || snap.Orders[0].Fills[0].Quote+snap.Orders[0].Fills[1].Quote != 2152500 {
				t.Fatalf("wrong rounded fill %d %s", out.Code, out.Body)
			}
			t.Logf("rounded recovery %d %s %s", out.Code, fenceBody, out.Body)
		})
	}
}

func TestSettlementRounding(t *testing.T) {
	for _, tc := range []struct {
		name, side, price string
		shares, quote     int64
	}{
		{"rounded buy", "BUY", "0.41", 2439024, 1000000},
		{"rounded sell", "SELL", "0.413", 2421300, 999996},
		{"rounded up", "SELL", "0.413", 2421300, 0},
		{"removed", "BUY", "0.41", 2000000, 0},
		{"missing removed", "BUY", "0.41", 2000000, 820000},
		{"null removed", "BUY", "0.41", 2000000, 820000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &inventedVenue{t: t, fault: tc.name, orderID: acceptedID}
			w := v.worker()
			e := orderEvidence{ID: acceptedID, Terms: passiveTerms{"position", "23", tc.side, tc.price, "5.25", "0.001", true}}
			f, ok := w.polygon.settlement(t.Context(), w.id.Wallet, &e, match{unrelatedID, tc.shares})
			if ok != (tc.quote != 0) || f.Quote != tc.quote || ok && (f.Shares != tc.shares || f.Fee != 10000) {
				t.Fatalf("wrong rounded settlement %+v, accepted=%v", f, ok)
			}
		})
	}
}

func TestEvidenceBoundaries(t *testing.T) {
	r := rand.New(rand.NewPCG(329, 18))
	for i := 0; i < 256; i++ {
		n := r.Int64N(1 << 53)
		v := fmt.Sprintf("%d.%06d", n/1000000, n%1000000)
		if micros(v) != n || micros(v+"1") != -1 || micros("-"+v) != -1 {
			t.Fatalf("unsafe conversion %s", v)
		}
		var dst struct{ Size string }
		if !evidenceJSON([]byte(`{"size":"`+v+`"}`), &dst) || dst.Size != v || evidenceJSON([]byte(`{"size":"`+v+`","Size":"0"}`), &dst) {
			t.Fatal("ambiguous size")
		}
	}
}
