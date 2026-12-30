package evm

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDublinCandidateMismatch(t *testing.T) {
	f := syntheticSession(t)
	f.enable(t)
	f.worker.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		f.orders.Add(1)
		return jsonResponse(200, `{"success":true,"orderID":"`+unrelatedID+`"}`), nil
	})
	for _, n := range []int{1, 1, 2} {
		if code, id := f.worker.place(t.Context(), strings.NewReader(f.body(n))); code != 502 || id != "" {
			t.Fatalf("unrelated confirmation accepted: %d %q", code, id)
		}
	}
	if f.orders.Load() != 1 {
		t.Fatal("repeated dispatch after ambiguous response")
	}
}

func TestDublinBindingEcho(t *testing.T) {
	for _, field := range []string{"request_id", "candidate_order_id", "maker_amount"} {
		t.Run(field, func(t *testing.T) {
			f := syntheticSession(t)
			tr := f.control.client.Transport
			f.control.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, "/confirm/") {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					// Simulate a missing field without changing HTTP framing.
					body = bytes.Replace(body, []byte(`"`+field+`"`), []byte(`"_`+field[1:]+`"`), 1)
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				return tr.RoundTrip(r)
			})
			f.enable(t)
			for _, n := range []int{1, 2} {
				if code, _ := f.worker.place(t.Context(), strings.NewReader(f.body(n))); code != 502 || f.orders.Load() != 0 {
					t.Fatalf("incomplete confirmation allowed order: status %d, posts %d", code, f.orders.Load())
				}
			}
		})
	}
}
