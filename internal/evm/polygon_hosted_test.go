package evm

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Keep the single-dial guard, request origin and TLS verification. Only
// dial the loopback server and trust its test certificate.
type simulatedNode struct {
	calls atomic.Int32
	fault atomic.Pointer[string]
	order atomic.Pointer[string]
}

func simulatedQuickNode(t *testing.T, venue inventedVenue) (*Polygon, *simulatedNode) {
	t.Helper()
	p, err := NewQuickNodePolygon(depositImplementation, digestHex([]byte{0x60, 0x01}))
	if err != nil {
		t.Fatal(err)
	}
	n := new(simulatedNode)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.calls.Add(1)
		if r.Host != "rpc-mainnet.matic.quiknode.pro" || r.RequestURI != "/" || r.Proto != "HTTP/1.1" || r.Close || r.Header.Get("Authorization") != "" {
			t.Error("unexpected hosted request")
			w.WriteHeader(400)
			return
		}
		v := venue
		if fault := n.fault.Load(); fault != nil {
			v.fault = *fault
		}
		if id := n.order.Load(); id != nil {
			v.orderID = *id
		}
		r.URL.Host = "polygon" // Reuse the private reader's invented chain.
		resp, err := v.rpc(r)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if v.fault == "missing" && body[0] == '[' {
			var batch []json.RawMessage
			if json.Unmarshal(body, &batch) != nil {
				t.Error("bad invented batch")
				return
			}
			body, _ = json.Marshal(batch[1:])
		}
		out := string(body)
		switch v.fault {
		case "skew":
			out = strings.ReplaceAll(out, `"number":"0x20"`, `"number":"0x1e"`)
			out = strings.ReplaceAll(out, fmt.Sprintf(`"hash":"0x%064x"`, 32), fmt.Sprintf(`"hash":"0x%064x"`, 30))
		case "wrong fee":
			out = strings.ReplaceAll(out, fmt.Sprintf("%064x", 10000), fmt.Sprintf("%064x", 9999))
		case "block conflict":
			out = strings.ReplaceAll(out, fmt.Sprintf(`"hash":"0x%064x"`, 16), `"hash":"`+unrelatedID+`"`)
		case "timeout":
			<-r.Context().Done()
			return
		case "redirect":
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(307)
		case "throttle":
			w.WriteHeader(429)
		case "close":
			w.Header().Set("Connection", "close")
		}
		io.WriteString(w, out)
	}))
	t.Cleanup(srv.Close)
	tr := p.client.Transport.(*http.Transport)
	tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	tr.TLSClientConfig.ServerName = "example.com"
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx, "tcp", srv.Listener.Addr().String())
	}
	return p, n
}

func TestHostedRejectsUntrustedTLS(t *testing.T) {
	owner, _ := parseAddress(publicSigner)
	v := inventedVenue{t: t, wallet: depositProxy(owner, false), timestamp: time.Now().Unix()}
	for _, scenario := range []string{"trusted", "unknown authority", "wrong hostname"} {
		t.Run(scenario, func(t *testing.T) {
			p, node := simulatedQuickNode(t, v)
			cfg := p.client.Transport.(*http.Transport).TLSClientConfig
			switch scenario {
			case "unknown authority":
				cfg.RootCAs = x509.NewCertPool()
			case "wrong hostname":
				cfg.ServerName = "wrong.invalid"
			}
			got := p.Verify(t.Context(), publicSigner)
			if scenario == "trusted" {
				if got != v.wallet.address {
					t.Fatal("trusted loopback proof refused")
				}
			} else if got != "" || node.calls.Load() != 0 {
				t.Fatal("wallet query reached an unverified server")
			}
		})
	}
}

func TestHostedProof(t *testing.T) {
	owner, _ := parseAddress(publicSigner)
	for _, scenario := range []string{"healthy", "skew", "fork", "stale", "missing", "alias", "slot", "transferred", "disconnect", "close", "redirect", "throttle", "timeout", "bad pin"} {
		t.Run(scenario, func(t *testing.T) {
			v := inventedVenue{t: t, wallet: depositProxy(owner, true), timestamp: time.Now().Unix()}
			p, node := simulatedQuickNode(t, v)
			remote := p.proof(t.Context(), publicSigner, nil)
			if remote.Wallet != v.wallet.address {
				t.Fatal("healthy beacon proof failed")
			}
			switch scenario {
			case "healthy":
				start := time.Now()
				for range 10 {
					if p.Verify(t.Context(), publicSigner) != v.wallet.address {
						t.Fatal("persistent pair lost")
					}
				}
				t.Logf("10 warm loopback TLS wallet proofs: %v", time.Since(start))
				return
			case "disconnect":
				p.client.CloseIdleConnections()
			case "bad pin":
				p.codeHash = unrelatedID
			}
			node.fault.Store(&scenario)
			if scenario == "skew" || scenario == "fork" {
				id := SessionIdentity{Owner: publicSigner, Wallet: v.wallet.address}
				if p.agrees(t.Context(), id, remote) || node.calls.Load() != 4 {
					t.Fatal("worker accepted or retried a conflicting or lagging head")
				}
				return
			}
			ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
			defer cancel()
			if p.Verify(ctx, publicSigner) != "" {
				t.Fatal("unsafe proof accepted")
			}
			if scenario == "timeout" && ctx.Err() != context.DeadlineExceeded {
				t.Fatal("did not exercise deadline")
			}
			if scenario == "disconnect" && node.calls.Load() != 3 {
				t.Fatal("reconnected after reader loss")
			}
			if scenario == "throttle" || scenario == "timeout" || scenario == "redirect" {
				node.fault.Store(nil)
				if p.Verify(t.Context(), publicSigner) != "" || node.calls.Load() != 4 {
					t.Fatal("replayed or resumed after failed evidence")
				}
			}
		})
	}
}

func TestHostedWorkerRecovery(t *testing.T) {
	for _, scenario := range []string{"healthy", "ordinary lease", "lost placement", "stale", "fee missing", "removed", "missing removed", "null removed", "block conflict", "wrong fee"} {
		t.Run(scenario, func(t *testing.T) {
			f := syntheticSession(t)
			w := f.worker
			owner, _ := parseAddress(w.id.Owner)
			v := inventedVenue{t: t, owner: owner, wallet: depositProxy(owner, false), timestamp: time.Now().Unix()}
			reader, node := simulatedQuickNode(t, v)
			w.polygon = reader
			f.ownerReader, _ = simulatedQuickNode(t, v)
			if scenario == "ordinary lease" {
				if err := f.control.monitor(t.Context(), f.ownerReader, f.lease.Policy); err != nil {
					t.Fatal(err)
				}
				if f.control.refresh(t.Context(), f.owner, f.lease.Policy, f.lease.Expiry) == nil || f.creates.Load() != 0 || node.calls.Load() != 0 {
					t.Fatal("hosted worker admitted ordinary lease")
				}
				return
			}
			f.lease.Policy = buyPolicy(t, "0.41", "5.25", "221", "2", "3")
			f.lease.Policy.Tick = "0.01"
			w.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/auth/api-key" {
					return jsonResponse(201, `{"apiKey":"invented","secret":"Zm91cg==","passphrase":"secret-pass"}`), nil
				}
				return v.clob(r)
			})
			f.enable(t)
			if scenario == "lost placement" {
				v.fault = "lost"
			}
			start := time.Now()
			status, out := buyRequest(w, "order-once", requestBody)
			elapsed := time.Since(start)
			if scenario == "lost placement" {
				again, _ := buyRequest(w, "order-once", requestBody)
				if status != 502 || again != 502 || v.posts != 1 || v.deletes != 0 {
					t.Fatal("unknown placement was retried or treated as final")
				}
				return
			}
			if status != 200 {
				t.Fatalf("placement %d %s", status, out)
			}
			node.order.Store(&v.orderID)
			node.fault.Store(&scenario)
			exact := strings.Replace(cancelBody, acceptedID, v.orderID, 1)
			start = time.Now()
			code, out := buyRequest(w, "fence-cancel", exact)
			t.Logf("loopback placement %v, withdrawal and reconciliation %v, status %d, venue DELETE %d", elapsed, time.Since(start), code, v.deletes)
			deletes := 1
			switch scenario {
			case "healthy", "wrong fee":
				fee := 10000
				if scenario == "wrong fee" {
					// A plausible lie by the trusted provider is undetectable.
					fee = 9999
				}
				if code != 200 || strings.Count(out, fmt.Sprintf(`"feeMicros":%d`, fee)) != 2 || !strings.Contains(out, `"matchedMicros":4000000`) {
					t.Fatalf("unexpected settlement %s", out)
				}
			case "stale":
				deletes = 0
				fallthrough
			default:
				if code != 502 || !strings.Contains(out, `"status":"uncertain"`) {
					t.Fatalf("unverified settlement %s", out)
				}
			}
			if again, _ := buyRequest(w, "fence-cancel", exact); again != 403 || v.deletes != deletes || v.posts != 1 {
				t.Fatal("unsafe or repeated venue action")
			}
		})
	}
}
