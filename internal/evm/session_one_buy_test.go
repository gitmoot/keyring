package evm

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the owner wire as well as policy validation. Costs never come
// from the maker, including when a verified cost is explicitly zero.
func buyPolicy(t *testing.T, price, size, limit, fixed, fee string) SessionPolicy {
	t.Helper()
	var p SessionPolicy
	data := fmt.Sprintf(`{"exchange":"position","token_id":"23","side":"BUY","tick":"0.001","limit":%q,"max_size":%q,"one_buy":{"limit_cents":%q,"fixed_costs_cents":%q,"max_fee_cents":%q}}`, price, size, limit, fixed, fee)
	if err := json.Unmarshal([]byte(data), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDublinOneBuyCeiling(t *testing.T) {
	for _, tc := range []struct {
		size, limit, fixed, fee string
		ok                      bool
	}{
		{"10", "500", "2", "3", true}, {"10.01", "500", "2", "3", false},
		{"10", "500", "3", "3", false}, {"10", "500", "2", "4", false},
		{"10", "501", "0", "0", false}, {"10", "495", "0", "0", true},
		{"5", "248", "0", "0", true}, {"5", "247", "0", "0", false},
		{"5", "500", "", "0", false}, {"5", "500", "0", "", false},
		{"5", "500", "-1", "0", false}, {"5", "500", "0", "18446744073709551615", false},
	} {
		p := buyPolicy(t, "0.495", tc.size, tc.limit, tc.fixed, tc.fee)
		if p.Valid() != tc.ok {
			t.Errorf("wrong owner admission for %+v", tc)
		}
		p.Side = "SELL"
		if p.Valid() {
			t.Fatal("sale authorized with a one-buy budget")
		}
	}
	// Probe both sides of the cent boundary at every supported tick, with
	// deterministic prices and sizes. Compare against an integer ceiling.
	for i := 1; i <= 400; i++ {
		step := []int{1000, 100, 10, 1}[i%4]
		px := (i*41%(10000/step-1) + 1) * step
		shares := i*17%490 + 1
		decimal := func(n, scale int) string {
			return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%d.%0*d", n/scale, len(fmt.Sprint(scale))-1, n%scale), "0"), ".")
		}
		cost := (px*shares+9999)/10000 + 5
		for _, limit := range []int{cost - 1, cost} {
			p := buyPolicy(t, decimal(px, 10000), decimal(shares, 100), fmt.Sprint(limit), "2", "3")
			p.Tick = decimal(step, 10000)
			if p.Valid() != (cost == limit) {
				t.Fatalf("price=%d size=%d limit=%d", px, shares, limit)
			}
		}
	}
}

func buyRequest(w *SessionWorker, path, body string) (int, string) {
	r := httptest.NewRequest("POST", "/v1/"+path, strings.NewReader(strings.ReplaceAll(body, sessionRef, w.id.ID)))
	r.Header.Set("Content-Type", "application/json")
	out := httptest.NewRecorder()
	w.ServeHTTP(out, r)
	return out.Code, out.Body.String()
}

func TestDublinOneBuyConnection(t *testing.T) {
	for _, scenario := range []string{"ordinary", "healthy", "owner lost", "worker lost", "close", "truncated"} {
		t.Run(scenario, func(t *testing.T) {
			f := syntheticSession(t)
			pilot := scenario != "ordinary"
			if pilot {
				f.lease.Policy.OneBuy = BuyBudget{"100", "0", "0"}
			}
			var broken atomic.Bool
			var requests [2]atomic.Int32
			reader := func(i int, rpc http.RoundTripper) *Polygon {
				path := sessionSocket(t, "rpc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests[i].Add(1)
					if r.Close == pilot {
						t.Error("wrong connection lifetime")
					}
					r.URL.Host = r.Host
					resp, err := rpc.RoundTrip(r)
					if err != nil {
						t.Error(err)
						return
					}
					defer resp.Body.Close()
					if i == 1 && broken.Load() {
						switch scenario {
						case "close":
							w.Header().Set("Connection", "close")
						case "truncated":
							w.Header().Set("Content-Length", "100")
							io.WriteString(w, "[")
							return
						}
					}
					io.Copy(w, resp.Body)
				}))
				return NewPolygon(path, "", "")
			}
			w := f.worker
			f.ownerReader = reader(0, f.ownerReader.client.Transport)
			w.polygon = reader(1, w.polygon.client.Transport)
			f.enable(t)
			if f.ownerReader.Verify(t.Context(), w.id.Owner) != w.id.Wallet || w.polygon.Verify(t.Context(), w.id.Owner) != w.id.Wallet {
				t.Fatal("wallet check failed on healthy reader")
			}
			if scenario == "healthy" {
				return
			}
			i, target := 1, w.polygon
			if scenario == "owner lost" {
				i, target = 0, f.ownerReader
			}
			want := requests[i].Load()
			broken.Store(true)
			switch scenario {
			case "close", "truncated":
				want++ // Only the request that finds the failure may reach the peer.
			default:
				target.client.CloseIdleConnections()
			}
			for range 2 {
				got := target.Verify(t.Context(), w.id.Owner)
				if pilot && got != "" || !pilot && got != w.id.Wallet {
					t.Fatalf("unexpected wallet proof after connection loss: %q", got)
				}
			}
			if pilot && requests[i].Load() != want {
				t.Fatal("reader replayed or reconnected")
			}
		})
	}
}

func TestDublinOneBuyRecovery(t *testing.T) {
	for _, scenario := range []string{"late fill", "lost", "refusal", "chain", "different terms", "ack only", "unknown fee", "race"} {
		t.Run(scenario, func(t *testing.T) {
			f := syntheticSession(t)
			w := f.worker
			p := buyPolicy(t, "0.41", "5.25", "221", "2", "3")
			p.Tick = "0.01"
			f.lease.Policy = p
			owner, _ := parseAddress(w.id.Owner)
			v := &inventedVenue{t: t, owner: owner, wallet: depositProxy(owner, false), timestamp: time.Now().Unix()}
			peer := *v
			f.ownerReader.client.Transport = roundTripFunc(peer.rpc)
			w.polygon.client.Transport = roundTripFunc(v.rpc)
			w.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/auth/api-key" {
					return jsonResponse(201, `{"apiKey":"invented","secret":"Zm91cg==","passphrase":"secret-pass"}`), nil
				}
				if scenario == "refusal" && r.Method == "POST" {
					v.posts++
					return jsonResponse(400, `{"error":"invalid post-only order: order crosses book"}`), nil
				}
				return v.clob(r)
			})
			f.enable(t)
			post := func(path, body string, want int) string {
				t.Helper()
				code, out := buyRequest(w, path, body)
				if code != want {
					t.Fatalf("%s: %d want %d, %s", path, code, want, out)
				}
				return out
			}
			post("order", requestBody, 403)
			for _, bad := range []string{strings.Replace(requestBody, "BUY", "SELL", 1), strings.Replace(requestBody, "0.41", "0.4", 1), strings.Replace(requestBody, "5.25", "5.24", 1), strings.Replace(requestBody, "true", "false", 1), strings.Replace(requestBody, "{", `{"max_fee_cents":0,`, 1)} {
				post("order-once", bad, 403)
			}
			if v.posts != 0 {
				t.Fatal("invalid placement reached exchange")
			}
			status := 200
			if scenario == "lost" {
				v.fault = "lost"
				status = 502
			} else if scenario == "refusal" {
				status = 403
			}
			post("order-once", requestBody, status)
			second := strings.Replace(requestBody, requestRef, strings.Repeat("2", 32), 1)
			if status != 200 {
				post("order-once", second, 502)
				post("fence-cancel", cancelBody, 403)
				if v.posts != 1 || v.deletes != 0 {
					t.Fatal("retried or guessed an order")
				}
				return
			}
			exact := strings.Replace(cancelBody, acceptedID, v.orderID, 1)
			post("ack", exact, 403)
			post("order", second, 502)
			post("order-once", second, 502)
			post("fence-cancel", cancelBody, 403)
			post("fence-cancel", strings.Replace(exact, requestRef, strings.Repeat("2", 32), 1), 403)
			if v.deletes != 0 {
				t.Fatal("unbound cancellation")
			}
			v.fault = scenario
			switch scenario {
			case "chain", "different terms":
				post("fence-cancel", exact, 502)
				v.fault = ""
				post("cancel", exact, 403)
				post("fence-cancel", exact, 403)
				if v.deletes != 0 || !strings.Contains(post("recovery", fenceBody, 200), `"status":"open"`) {
					t.Fatal("unverified withdrawal")
				}
				return
			case "unknown fee":
				v.fault = "fee missing"
				post("fence-cancel", exact, 502)
			case "ack only":
				if !strings.Contains(post("fence-cancel", exact, 200), `"status":"open"`) {
					t.Fatal("ACK treated as settlement")
				}
			case "race":
				var wg sync.WaitGroup
				results := make(chan int, 8)
				for range cap(results) {
					wg.Go(func() { code, _ := buyRequest(w, "fence-cancel", exact); results <- code })
				}
				wg.Wait()
				close(results)
				wins := 0
				for code := range results {
					if code == 200 {
						wins++
					} else if code != 403 && code != 502 {
						t.Fatal(code)
					}
				}
				if wins != 1 {
					t.Fatalf("successful withdrawals: %d", wins)
				}
			default:
				out := post("fence-cancel", exact, 200)
				if post("recovery", fenceBody, 200) != out || !strings.Contains(out, `"matchedMicros":4000000`) || strings.Count(out, `"feeMicros":10000`) != 2 || !strings.Contains(out, `"status":"cancelled"`) {
					t.Fatal("lost late fill or fee")
				}
			}
			post("cancel", exact, 403)
			post("fence-cancel", exact, 403)
			post("order-once", second, 502)
			if v.posts != 1 || v.deletes != 1 {
				t.Fatal("repeated dispatch")
			}
		})
	}
}
