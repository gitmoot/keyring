package evm

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRestingReaderLoss(t *testing.T) {
	for _, fault := range []string{"stale", "chain", "transferred"} {
		t.Run(fault, func(t *testing.T) {
			v := &inventedVenue{t: t}
			w := v.worker()
			post := func(path, body string, want int) string {
				r := httptest.NewRequest("POST", "/v1/"+path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				out := httptest.NewRecorder()
				w.ServeHTTP(out, r)
				raw := out.Body.String()
				t.Logf("wire %s %d %s %s", path, out.Code, body, raw)
				if out.Code != want || want == 502 && !strings.Contains(raw, `"status":"uncertain"`) {
					t.Fatalf("unexpected %s response: %d %s", path, out.Code, raw)
				}
				return raw
			}
			post("order", requestBody, 200)
			cancelBody := strings.Replace(cancelBody, acceptedID, v.orderID, 1)
			post("ack", cancelBody, 204)
			v.fault = fault
			post("order", strings.Replace(requestBody, requestRef, strings.Repeat("2", 32), 1), 502)
			post("recovery", fenceBody, 502)
			post("receipt", proofBody, 200)
			post("cancel", cancelBody, 502)
			if v.posts != 1 || v.deletes != 0 {
				t.Fatal("reader failure allowed another venue write")
			}
			missing := strings.Replace(proofBody, requestRef, strings.Repeat("2", 32), 1)
			post("receipt", missing, 502)
			v.fault = ""
			if !strings.Contains(post("recovery", fenceBody, 200), `"status":"open"`) {
				t.Fatal("missing resting order")
			}
			post("receipt", missing, 502)
			cancelled := post("cancel", cancelBody, 200)
			if !strings.Contains(cancelled, `"matchedMicros":4000000`) || post("recovery", fenceBody, 200) != cancelled {
				t.Fatal("late fill lost after withdrawal")
			}
			post("order", strings.Replace(requestBody, requestRef, strings.Repeat("3", 32), 1), 502)
			if v.posts != 1 || v.deletes != 1 {
				t.Fatal("automatic resumption or repeated withdrawal")
			}
		})
	}
}

func TestDublinReaderFence(t *testing.T) {
	for _, fault := range []string{"offline", "stale", "fork", "transferred"} {
		for _, side := range []int{1, 2, 3} {
			if fault == "fork" && side == 3 {
				continue
			} // identical tips are not a disagreement
			for _, phase := range []string{"renew", "place", "accepted", "ack"} {
				t.Run(fmt.Sprintf("%s-%d-%s", fault, side, phase), func(t *testing.T) {
					f := syntheticSession(t)
					f.enable(t)
					refresh := func() error {
						f.worker.mu.Lock()
						f.worker.lease.Checked-- // previous successful check one second ago
						f.worker.mu.Unlock()
						return f.control.refresh(t.Context(), f.owner, f.lease.Policy, f.lease.Expiry)
					}
					if err := refresh(); err != nil {
						t.Fatal(err)
					}
					breakReaders := func() {
						for i := range f.readers {
							if side&(1<<i) != 0 {
								f.readers[i].Store(&fault)
							}
						}
					}
					if phase == "accepted" {
						tr := f.worker.client.Transport
						f.worker.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
							resp, err := tr.RoundTrip(r)
							breakReaders()
							return resp, err
						})
					} else if phase != "ack" {
						breakReaders()
					}
					wantPosts := int32(0)
					switch phase {
					case "renew":
						if refresh() == nil {
							t.Fatal("renewed without both readers")
						}
					case "ack":
						if code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(1))); code != 200 {
							t.Fatal("missing acceptance")
						}
						breakReaders()
						ack := fmt.Sprintf(`{"session_id":%q,"request_id":"%032x","order_id":%q}`, f.worker.id.ID, 1, *f.orderID.Load())
						if f.worker.ack(t.Context(), strings.NewReader(ack)) {
							t.Fatal("returned maker to ready")
						}
						wantPosts = 1
					default:
						if code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(1))); code != 502 {
							t.Fatalf("refundable placement status %d", code)
						}
						if phase == "accepted" {
							wantPosts = 1
						}
					}
					for i := range f.readers {
						f.readers[i].Store(nil)
					}
					if refresh() == nil {
						t.Fatal("restoration renewed a failed session")
					}
					if code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(2))); code != 502 || f.orders.Load() != wantPosts {
						t.Fatalf("status=%d posts=%d want %d", code, f.orders.Load(), wantPosts)
					}
					if wantPosts == 1 {
						for _, path := range []string{"recovery", "receipt"} {
							body := fmt.Sprintf(`{"session_id":%q}`, f.worker.id.ID)
							if path == "receipt" {
								body = fmt.Sprintf(`{"session_id":%q,"request_id":"%032x"}`, f.worker.id.ID, 1)
							}
							r := httptest.NewRequest("POST", "/v1/"+path, strings.NewReader(body))
							r.Header.Set("Content-Type", "application/json")
							out := httptest.NewRecorder()
							f.worker.ServeHTTP(out, r)
							if path == "receipt" && (out.Code != 200 || !strings.Contains(out.Body.String(), *f.orderID.Load())) {
								t.Fatal("lost exact receipt on reader failure")
							}
						}
					}
				})
			}
		}
	}
}

func TestDublinTipCatchup(t *testing.T) {
	v := &inventedVenue{t: t}
	w := v.worker()
	tr := w.polygon.client.Transport
	lag := true
	w.polygon.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if lag {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte(`"latest"`)) {
				lag = false
				body = bytes.Replace(body, []byte(`"latest"`), []byte(`"finalized"`), 1)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return tr.RoundTrip(r)
	})
	if code, id := w.place(t.Context(), strings.NewReader(requestBody)); code != 200 || id != v.orderID || v.posts != 1 || lag {
		t.Fatalf("brief tip lag blocked healthy order: %d posts=%d", code, v.posts)
	}
}

func TestDublinDelayedReceipt(t *testing.T) {
	v := &inventedVenue{t: t}
	w := v.worker()
	tr := w.client.Transport
	w.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := tr.RoundTrip(r)
		if r.URL.Path == "/order" && r.Method == "POST" {
			w.stop()
			if r.Context().Err() != nil {
				resp.Body.Close()
				return nil, r.Context().Err()
			}
		}
		return resp, err
	})
	if code, _ := w.place(t.Context(), strings.NewReader(requestBody)); code != 502 || v.posts != 1 {
		t.Fatal("monitor loss did not fence the order")
	}
	for _, q := range []struct{ path, body, want string }{{"recovery", fenceBody, `"status":"open"`}, {"receipt", proofBody, v.orderID}} {
		r := httptest.NewRequest("POST", "/v1/"+q.path, strings.NewReader(q.body))
		r.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		w.ServeHTTP(out, r)
		if out.Code != 200 || !strings.Contains(out.Body.String(), q.want) {
			t.Fatalf("lost delayed %s: %d %s", q.path, out.Code, out.Body.String())
		}
	}
}

func TestDublinRecoveryBeforeDispatch(t *testing.T) {
	v := &inventedVenue{t: t}
	w := v.worker()
	if code, _ := w.place(t.Context(), strings.NewReader(requestBody)); code != 200 || !w.ack(t.Context(), strings.NewReader(strings.Replace(cancelBody, acceptedID, v.orderID, 1))) {
		t.Fatal("initial order")
	}
	recoverNow := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/recovery", strings.NewReader(fenceBody))
		r.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		w.ServeHTTP(out, r)
		return out
	}
	tr := w.polygon.client.Transport
	fenced := false
	w.polygon.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if !fenced {
			fenced = true
			if recoverNow().Code != 502 {
				t.Fatal("premature recovery")
			}
		}
		return tr.RoundTrip(r)
	})
	if code, _ := w.place(t.Context(), strings.NewReader(strings.Replace(requestBody, requestRef, strings.Repeat("2", 32), 1))); code != 502 || v.posts != 1 {
		t.Fatal("order not fenced")
	}
	if out := recoverNow(); out.Code != 200 || !strings.Contains(out.Body.String(), v.orderID) {
		t.Fatalf("unsent order hid known receipt: %d %s", out.Code, out.Body.String())
	}
}

func TestDublinStopDuringEvidence(t *testing.T) {
	for _, phase := range []string{"disconnect", "stop", "expiry"} {
		t.Run(phase, func(t *testing.T) {
			f := syntheticSession(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if f.control.monitor(ctx, f.ownerReader, f.lease.Policy) != nil || f.control.refresh(ctx, f.owner, f.lease.Policy, f.lease.Expiry) != nil {
				t.Fatal("startup")
			}
			started := make(chan struct{})
			proceed := make(chan struct{})
			tr := f.worker.polygon.client.Transport
			f.worker.polygon.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				select {
				case <-started:
				default:
					close(started)
				}
				select {
				case <-proceed:
					return tr.RoundTrip(r)
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			})
			status := make(chan int, 1)
			go func() { code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(1))); status <- code }()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("missing reader check")
			}
			switch phase {
			case "disconnect":
				cancel()
				<-f.control.done
			case "stop":
				if f.control.Stop() != nil {
					t.Fatal("emergency stop blocked")
				}
			case "expiry":
				f.worker.mu.Lock()
				f.worker.deadline = time.Now().Add(-time.Second)
				f.worker.mu.Unlock()
				close(proceed)
			}
			select {
			case code := <-status:
				if code != 502 || f.orders.Load() != 0 {
					t.Fatalf("placed after stop %d", code)
				}
			case <-time.After(time.Second):
				t.Fatal("reader check blocked stop")
			}
			if f.control.monitor(t.Context(), f.ownerReader, f.lease.Policy) == nil {
				t.Fatal("monitor reconnected")
			}
		})
	}
}
