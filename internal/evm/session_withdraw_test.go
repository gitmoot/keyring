package evm

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestOwnerExactWithdrawal(t *testing.T) {
	for _, scenario := range []string{"inspect", "rejected", "lost", "removed", "no credentials", "wrong wallet", "wrong signer", "unlisted", "duplicate", "incomplete", "changed", "cycle", "terminal"} {
		t.Run(scenario, func(t *testing.T) {
			key, owner, wallet, signer := testSessionOwnerIdentities(t)
			deletes, reads := 0, 0
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Scheme != "https" || r.URL.Host != "clob.polymarket.com" || r.Header.Get("POLY_ADDRESS") != owner {
					t.Fatal("wrong authority or host")
				}
				if r.Method == "GET" && r.URL.Path == derivePath {
					if scenario == "no credentials" {
						return jsonResponse(404, `{}`), nil
					}
					return jsonResponse(200, `{"apiKey":"owner","secret":"YWJjZA==","passphrase":"hidden"}`), nil
				}
				var body []byte
				if r.Body != nil {
					body, _ = io.ReadAll(r.Body)
				}
				if r.Header.Get("POLY_API_KEY") != "owner" || r.Header.Get("POLY_SIGNATURE") != computeL2HMAC([]byte("abcd"), r.Header.Get("POLY_TIMESTAMP"), r.Method, r.URL.Path, body) {
					t.Fatal("wrong L2 authentication")
				}
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/user/session-signers":
					return jsonResponse(200, fmt.Sprintf(`{"wallet":%q,"signers":[]}`, wallet)), nil
				case "GET /data/wallet-open-orders":
					if r.URL.Query().Get("session_keys") != signer {
						t.Fatal("unscoped read")
					}
					row := fmt.Sprintf(`{"id":%q,"maker_address":%q,"signer_address":%q,"asset_id":"23","side":"BUY","order_type":"GTC","price":"0.41","original_size":"5.25","size_matched":"2","status":"LIVE","owner":null}`, acceptedID, wallet, signer)
					if r.URL.Query().Get("cursor") == "" {
						reads++
						return jsonResponse(200, `{"data":[`+strings.Replace(row, acceptedID, unrelatedID, 1)+`],"next_cursor":"MQ=="}`), nil
					}
					if r.URL.Query().Get("cursor") != "MQ==" {
						t.Fatal("wrong cursor")
					}
					switch scenario {
					case "wrong wallet":
						row = strings.Replace(row, wallet, owner, 1)
					case "wrong signer":
						row = strings.Replace(row, signer, owner, 1)
					case "duplicate":
						row += "," + row
					case "terminal":
						row = strings.Replace(row, "LIVE", "CANCELED", 1)
					case "changed":
						if reads == 2 {
							row = strings.Replace(row, `"2"`, `"3"`, 1)
						}
					case "cycle":
						return jsonResponse(200, `{"data":[],"next_cursor":"MQ=="}`), nil
					case "incomplete":
						return jsonResponse(200, `{"data":[`+row+`]}`), nil
					case "removed":
						if deletes != 0 {
							row = ""
						}
					case "lost":
						if deletes != 0 {
							row = strings.Replace(row, `"2"`, `"4"`, 1)
						}
					}
					return jsonResponse(200, `{"data":[`+row+`],"next_cursor":""}`), nil
				case "DELETE /cancel-wallet-orders":
					deletes++
					if string(body) != `{"order_ids":["`+acceptedID+`"]}` || r.URL.RawQuery != "" {
						t.Fatal("wrong or broad withdrawal")
					}
					if scenario == "lost" {
						return nil, errors.New("private")
					}
					if scenario == "rejected" {
						return jsonResponse(403, `{"error":"private"}`), nil
					}
					return jsonResponse(200, `{"canceled":["`+acceptedID+`"]}`), nil
				default:
					t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
					return nil, nil
				}
			})
			o, err := NewSessionOwner(tr, key, wallet, signer)
			if err != nil {
				t.Fatal(err)
			}
			seen := false
			err = o.ReviewOpen(t.Context(), scenario != "inspect", func(orders []OpenSessionOrder) (string, error) {
				if len(orders) != 2 || orders[0].ID != unrelatedID || orders[1].ID != acceptedID || orders[1].Matched != "2" {
					t.Fatal("wrong order or fill preview")
				}
				seen = true
				if scenario == "unlisted" {
					return syntheticOrderID, nil
				}
				return acceptedID, nil
			})
			if scenario == "inspect" {
				if err != nil || !seen || deletes != 0 {
					t.Fatal("inspection failed")
				}
				return
			}
			if err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("resolved or leaked an uncertain result")
			}
			if want := map[string]string{"rejected": "still listed open, matched 2", "lost": "still listed open, matched 4", "removed": "no longer listed"}[scenario]; want != "" {
				if !seen || deletes != 1 || reads != 3 || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "keep exposure reserved") {
					t.Fatalf("deletes=%d reads=%d err=%v", deletes, reads, err)
				}
			} else if deletes != 0 {
				t.Fatal("withdrawal without exact current evidence")
			}
		})
	}
}
