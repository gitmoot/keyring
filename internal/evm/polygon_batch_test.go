package evm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Model the private filter: only bounded batches, and every state read
// must use one of the two canonical hashes, never a moving block tag.
func proofReader(t *testing.T, beacon bool, change func(int, []fixtureRead, []string)) (*Polygon, SessionIdentity, walletProof, *int) {
	t.Helper()
	owner, _ := parseAddress(publicSigner)
	v := inventedVenue{t: t, wallet: depositProxy(owner, beacon), timestamp: time.Now().Unix()}
	block := func(n int) chainBlock {
		return chainBlock{fmt.Sprintf("0x%064x", n), fmt.Sprintf("0x%x", n), fmt.Sprintf("0x%x", v.timestamp)}
	}
	remote := walletProof{v.wallet.address, digestHex([]byte{0x60, 1}), block(32), block(33)}
	id := SessionIdentity{Owner: publicSigner, Wallet: remote.Wallet}
	trips := 0
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		trips++
		var reads []fixtureRead
		if json.NewDecoder(r.Body).Decode(&reads) != nil || len(reads) < 1 || len(reads) > 8 {
			return jsonResponse(400, `{}`), nil
		}
		results := make([]string, len(reads))
		for i, q := range reads {
			switch q.Method {
			case "eth_chainId", "eth_getBlockByNumber":
			case "eth_call", "eth_getCode", "eth_getStorageAt":
				ref, ok := q.Params[len(q.Params)-1].(map[string]any)
				if !ok || len(ref) != 2 || ref["requireCanonical"] != true || ref["blockHash"] != remote.Final.Hash && ref["blockHash"] != remote.Latest.Hash {
					t.Fatalf("unpinned read: %v", q)
				}
			default:
				t.Fatalf("unexpected method %s", q.Method)
			}
			results[i] = v.answer(q)
		}
		change(trips, reads, results)
		return jsonResponse(200, "["+strings.Join(results, ",")+"]"), nil
	})
	return &Polygon{client: newHTTPClient(tr)}, id, remote, &trips
}

func TestPolygonProofTrips(t *testing.T) {
	for _, beacon := range []bool{false, true} {
		for _, scenario := range []string{"healthy", "ahead", "lag", "persistent", "fork", "older fork", "expired", "runtime split", "lost read"} {
			t.Run(fmt.Sprintf("%v/%s", beacon, scenario), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				p, id, peer, trips := proofReader(t, beacon, func(n int, reads []fixtureRead, answers []string) {
					if scenario == "expired" && n == 3 {
						cancel()
					}
					for i, q := range reads {
						if q.Method == "eth_getBlockByNumber" && q.Params[0] == "latest" {
							switch scenario {
							case "lag", "persistent":
								if n == 1 || scenario == "persistent" {
									answers[i] = strings.Replace(answers[i], fmt.Sprintf("0x%064x", 33), fmt.Sprintf("0x%064x", 32), 1)
									answers[i] = strings.Replace(answers[i], `"number":"0x21"`, `"number":"0x20"`, 1)
								}
							case "fork":
								answers[i] = strings.Replace(answers[i], fmt.Sprintf("0x%064x", 33), unrelatedID, 1)
							case "lost read":
								answers[i] = "null"
							}
						}
						if scenario == "runtime split" && q.Method == "eth_getCode" && q.Params[0] == depositImplementation && strings.HasSuffix(q.Params[1].(map[string]any)["blockHash"].(string), "21") {
							answers[i] = strings.Replace(answers[i], "0x6001", "0x6002", 1)
						}
					}
				})
				if scenario == "ahead" || scenario == "older fork" {
					peer.Final.Number = "0x10"
					peer.Final.Hash = fmt.Sprintf("0x%064x", 16)
					if scenario == "older fork" {
						peer.Final.Hash = unrelatedID
					}
				}
				want := scenario == "healthy" || scenario == "ahead" || scenario == "lag"
				if got := p.agrees(ctx, id, peer); got != want || *trips > 4 || scenario == "healthy" && *trips > 3 || scenario == "lost read" && *trips != 1 {
					t.Fatalf("agreement=%v want %v, %d trips", got, want, *trips)
				}
			})
		}
	}
}

func TestPolygonInvalidHeadHash(t *testing.T) {
	for tag, height := range map[string]int{"finalized": 32, "latest": 33} {
		valid := fmt.Sprintf(`"hash":"0x%064x",`, height)
		for _, bad := range []string{"", `"hash":null,`, `"hash":"",`, `"hash":"0x0",`, fmt.Sprintf(`"hash":"0x%064x",`, 0)} {
			t.Run(tag+"/"+bad, func(t *testing.T) {
				p, id, _, trips := proofReader(t, false, func(_ int, reads []fixtureRead, answers []string) {
					for i, q := range reads {
						if q.Method == "eth_getBlockByNumber" && q.Params[0] == tag {
							answers[i] = strings.Replace(answers[i], valid, bad, 1)
						}
					}
				})
				if got := p.Verify(t.Context(), id.Owner); got != "" || *trips != 1 {
					t.Fatalf("invalid %s hash: wallet %q, %d trips", tag, got, *trips)
				}
			})
		}
	}
}

func TestPolygonBatchEvidence(t *testing.T) {
	rng := rand.New(rand.NewPCG(333, 37))
	for trial := 0; trial < 300; trial++ {
		stage := rng.IntN(3) + 1
		p, id, peer, trips := proofReader(t, trial%2 == 0, func(n int, reads []fixtureRead, results []string) {
			rng.Shuffle(len(results), func(i, j int) { results[i], results[j] = results[j], results[i] })
			if n != stage {
				return
			}
			i := rng.IntN(len(results))
			s := results[i]
			switch trial % 10 {
			case 0:
				return // valid unordered control
			case 1:
				results[i] = results[(i+1)%len(results)]
			case 2:
				results[i] = s + "," + s
			case 3:
				results[i] = strings.Replace(s, `"id":`, `"id":9,"id":`, 1)
			case 4:
				results[i] = s[:strings.Index(s, `"id":`)] + `"id":999,` + s[strings.Index(s, `"result":`):]
			case 5:
				results[i] = strings.Replace(s, `"result":`, `"error":null,"result":`, 1)
			case 6:
				results[i] = strings.Replace(s, `"result":`, `"error":`, 1)
			case 7:
				results[i] = s[:strings.Index(s, `"result":`)] + `"result":null}`
			case 8:
				results[i] = strings.Replace(s, `"2.0"`, `"1.0"`, 1)
			case 9:
				results[i] = s[:len(s)-1]
			}
		})
		if got := p.agrees(t.Context(), id, peer); got != (trial%10 == 0) || !got && *trips != stage {
			t.Fatalf("trial %d: agreement=%v failed stage=%d trips=%d", trial, got, stage, *trips)
		}
	}
}

func TestDublinBatchFence(t *testing.T) {
	v := &inventedVenue{t: t}
	w := v.worker()
	base := w.polygon.client.Transport
	calls := 0
	w.polygon.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		resp, err := base.RoundTrip(r)
		if err != nil || calls != 2 || raw[0] != '[' {
			return resp, err
		}
		defer resp.Body.Close()
		var replies []json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&replies); err != nil {
			return nil, err
		}
		partial, _ := json.Marshal(replies[1:])
		return jsonResponse(200, string(partial)), nil
	})
	for i := 1; i <= 2; i++ {
		body := strings.Replace(requestBody, requestRef, strings.Repeat(fmt.Sprint(i), 32), 1)
		if status, _ := w.place(t.Context(), strings.NewReader(body)); status != 502 || v.posts != 0 || calls != 2 {
			t.Fatalf("incomplete proof: status=%d posts=%d reads=%d", status, v.posts, calls)
		}
	}
}
