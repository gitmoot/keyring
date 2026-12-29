package evm

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func redirectResponse(status int, location string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Location": []string{location}},
		Body:       io.NopCloser(strings.NewReader(`{"error":"redirected to ` + location + `"}`)),
	}
}

func testGrant(t *testing.T, signer string) Grant {
	t.Helper()
	// Distinct synthetic checksummed deposit address from unsigned-fixtures.json.
	deposit := "0x2222222222222222222222222222222222222222"
	if signer == deposit {
		deposit = "0x1111111111111111111111111111111111111111"
	}
	g := Grant{
		Signer:      signer,
		Deposit:     deposit,
		Exchange:    "position",
		TokenID:     "1234567890123456789012345678901234567890123456789012345678901234567",
		Side:        "BUY",
		MakerAmount: 1_000_000,
		TakerAmount: 5_000_000,
		MaxDaily:    1_000_000,
	}
	if err := g.Validate(); err != nil {
		t.Fatalf("testGrant invalid: %v", err)
	}
	return g
}

func TestValidOrderID(t *testing.T) {
	valid := []string{
		"0x3333333333333333333333333333333333333333333333333333333333333333",
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for _, id := range valid {
		if !ValidOrderID(id) {
			t.Errorf("ValidOrderID(%q) = false, want true", id)
		}
	}

	invalid := []string{
		"",
		"0x",
		"0x0000000000000000000000000000000000000000000000000000000000000000",
		"0x333333333333333333333333333333333333333333333333333333333333333A",
		"0X3333333333333333333333333333333333333333333333333333333333333333",
		"3333333333333333333333333333333333333333333333333333333333333333",
		"0x333333333333333333333333333333333333333333333333333333333333333",
		"0x33333333333333333333333333333333333333333333333333333333333333333",
		"0x333333333333333333333333333333333333333333333333333333333333333g",
		"0x333333333333333333333333333333333333333333333333333333333333333\n",
		"550e8400-e29b-41d4-a716-446655440000",
	}
	for _, id := range invalid {
		if ValidOrderID(id) {
			t.Errorf("ValidOrderID(%q) = true, want false", id)
		}
	}
}

func TestCancelMatchesIndependentHMACFixture(t *testing.T) {
	// Independent vector from unsigned-fixtures.json (32 zero-byte synthetic secret).
	const (
		fixtureOrderID  = "0x3333333333333333333333333333333333333333333333333333333333333333"
		fixtureExpected = "EAA_sdUFB8Q6L6NvRfHQrHV6-8MT6BwP7gcWMaB6GTc="
		fixtureBody     = `["0x3333333333333333333333333333333333333333333333333333333333333333"]`
	)
	zeroSecretB64 := base64.URLEncoding.EncodeToString(make([]byte, 32))
	if got := computeL2HMAC(make([]byte, 32), "1700000000", http.MethodDelete, "/orders", []byte(fixtureBody)); got != fixtureExpected {
		t.Fatalf("computeL2HMAC = %q, want %q", got, fixtureExpected)
	}

	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()

	var calls int
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Scheme != "https" || r.URL.Host != "clob.polymarket.com" || r.URL.RawQuery != "" {
			t.Fatalf("unexpected origin/query: %s", r.URL.String())
		}
		switch calls {
		case 1:
			if r.Method != http.MethodGet || r.URL.Path != "/auth/derive-api-key" {
				t.Fatalf("call 1: got %s %s, want GET /auth/derive-api-key", r.Method, r.URL.Path)
			}
			if r.Header.Get("POLY_ADDRESS") != addr {
				t.Errorf("POLY_ADDRESS = %q, want %q", r.Header.Get("POLY_ADDRESS"), addr)
			}
			if r.Header.Get("POLY_TIMESTAMP") != "1700000000" {
				t.Errorf("POLY_TIMESTAMP = %q, want 1700000000", r.Header.Get("POLY_TIMESTAMP"))
			}
			if r.Header.Get("POLY_NONCE") != "0" {
				t.Errorf("POLY_NONCE = %q, want 0", r.Header.Get("POLY_NONCE"))
			}
			if !strings.HasPrefix(r.Header.Get("POLY_SIGNATURE"), "0x") {
				t.Errorf("POLY_SIGNATURE missing 0x prefix: %q", r.Header.Get("POLY_SIGNATURE"))
			}
			return jsonResponse(http.StatusOK, `{"apiKey":"test-api-key","secret":"`+zeroSecretB64+`","passphrase":"test-passphrase"}`), nil
		case 2:
			if r.Method != http.MethodDelete || r.URL.Path != "/orders" {
				t.Fatalf("call 2: got %s %s, want DELETE /orders", r.Method, r.URL.Path)
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if string(body) != fixtureBody {
				t.Errorf("body = %q, want %q", string(body), fixtureBody)
			}
			if got := r.Header.Get("POLY_SIGNATURE"); got != fixtureExpected {
				t.Errorf("POLY_SIGNATURE = %q, want %q", got, fixtureExpected)
			}
			if r.Header.Get("POLY_ADDRESS") != addr ||
				r.Header.Get("POLY_TIMESTAMP") != "1700000000" ||
				r.Header.Get("POLY_API_KEY") != "test-api-key" ||
				r.Header.Get("POLY_PASSPHRASE") != "test-passphrase" {
				t.Errorf("unexpected L2 headers: %+v", r.Header)
			}
			return jsonResponse(http.StatusOK, `{"canceled":["`+fixtureOrderID+`"],"not_canceled":{}}`), nil
		default:
			t.Fatalf("unexpected extra call #%d: %s %s", calls, r.Method, r.URL.String())
			return nil, nil
		}
	})

	if err := Cancel(context.Background(), tr, key, fixtureOrderID, now); err != nil {
		t.Fatalf("Cancel failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestPlaceSuccessWireFormatAndNoCredentialCaching(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	grant := testGrant(t, addr)
	now := time.Unix(1700000123, 0).UTC()

	type credFixture struct {
		apiKey     string
		secretRaw  []byte
		passphrase string
		orderID    string
	}
	fixtures := []credFixture{
		{
			apiKey:     "key-round-1",
			secretRaw:  bytes.Repeat([]byte{0x11}, 32),
			passphrase: "pass-round-1",
			orderID:    "0x4444444444444444444444444444444444444444444444444444444444444444",
		},
		{
			apiKey:     "key-round-2",
			secretRaw:  bytes.Repeat([]byte{0x22}, 32),
			passphrase: "pass-round-2",
			orderID:    "0x5555555555555555555555555555555555555555555555555555555555555555",
		},
	}

	var round int
	var calls int
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		f := fixtures[round]
		if r.URL.Scheme != "https" || r.URL.Host != "clob.polymarket.com" || r.URL.RawQuery != "" {
			t.Fatalf("unexpected URL: %s", r.URL.String())
		}
		if r.Method == http.MethodGet && r.URL.Path == "/auth/derive-api-key" {
			sec := base64.URLEncoding.EncodeToString(f.secretRaw)
			return jsonResponse(http.StatusOK, `{"apiKey":"`+f.apiKey+`","secret":"`+sec+`","passphrase":"`+f.passphrase+`"}`), nil
		}
		if r.Method == http.MethodPost && r.URL.Path == "/order" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			// Independently verify L2 HMAC over exact transmitted bytes.
			mac := hmac.New(sha256.New, f.secretRaw)
			mac.Write([]byte("1700000123POST/order"))
			mac.Write(body)
			wantSig := base64.URLEncoding.EncodeToString(mac.Sum(nil))
			if got := r.Header.Get("POLY_SIGNATURE"); got != wantSig {
				t.Errorf("round %d POLY_SIGNATURE = %q, want %q", round, got, wantSig)
			}
			if r.Header.Get("POLY_API_KEY") != f.apiKey || r.Header.Get("POLY_PASSPHRASE") != f.passphrase {
				t.Errorf("round %d did not use fresh derived creds", round)
			}
			if r.Header.Get("POLY_ADDRESS") != addr || r.Header.Get("POLY_TIMESTAMP") != "1700000123" {
				t.Errorf("round %d wrong address/timestamp headers", round)
			}

			var wire struct {
				Order     map[string]any `json:"order"`
				Owner     string         `json:"owner"`
				OrderType string         `json:"orderType"`
				PostOnly  bool           `json:"postOnly"`
				DeferExec bool           `json:"deferExec"`
			}
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatalf("unmarshal order wire JSON: %v", err)
			}
			if wire.Owner != f.apiKey {
				t.Errorf("owner = %q, want %q", wire.Owner, f.apiKey)
			}
			if wire.OrderType != "GTD" || !wire.PostOnly || wire.DeferExec {
				t.Errorf("unexpected order flags: orderType=%q postOnly=%v deferExec=%v", wire.OrderType, wire.PostOnly, wire.DeferExec)
			}
			if wire.Order == nil || wire.Order["signature"] == "" {
				t.Errorf("missing signed inner order: %+v", wire.Order)
			}
			return jsonResponse(http.StatusOK, `{"success":true,"errorMsg":"","orderID":"`+f.orderID+`","status":"live"}`), nil
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		return nil, nil
	})

	for i, f := range fixtures {
		round = i
		gotID, err := Place(context.Background(), tr, key, grant, now)
		if err != nil {
			t.Fatalf("round %d Place failed: %v", i, err)
		}
		if gotID != f.orderID {
			t.Fatalf("round %d orderID = %q, want %q", i, gotID, f.orderID)
		}
	}
	if calls != 4 {
		t.Fatalf("total calls = %d, want 4 (fresh derive per operation)", calls)
	}
}

func TestPlaceRejectsCredentialReflectionThroughOrderID(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	grant := testGrant(t, addr)
	now := time.Unix(1700000000, 0).UTC()

	secretRaw := bytes.Repeat([]byte{0xab}, 32)
	secretB64 := base64.URLEncoding.EncodeToString(secretRaw)
	secretHexID := "0x" + hex.EncodeToString(secretRaw)

	apiKeyHex := "0x" + strings.Repeat("c", 64)
	passHex := "0x" + strings.Repeat("d", 64)

	cases := []struct {
		name      string
		apiKey    string
		pass      string
		returnID  func(l1Sig, orderSig string) string
		forbidStr string
	}{
		{
			name:      "reflects apiKey",
			apiKey:    apiKeyHex,
			pass:      "normal-pass",
			returnID:  func(string, string) string { return apiKeyHex },
			forbidStr: apiKeyHex,
		},
		{
			name:      "reflects passphrase",
			apiKey:    "normal-key",
			pass:      passHex,
			returnID:  func(string, string) string { return passHex },
			forbidStr: passHex,
		},
		{
			name:      "reflects decoded secret hex",
			apiKey:    "normal-key",
			pass:      "normal-pass",
			returnID:  func(string, string) string { return secretHexID },
			forbidStr: secretHexID,
		},
		{
			name:   "reflects L1 signature prefix",
			apiKey: "normal-key",
			pass:   "normal-pass",
			returnID: func(l1Sig, _ string) string {
				return strings.ToLower(l1Sig[:66])
			},
		},
		{
			name:   "reflects order signature prefix",
			apiKey: "normal-key",
			pass:   "normal-pass",
			returnID: func(_, orderSig string) string {
				return strings.ToLower(orderSig[:66])
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var l1Sig string
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					l1Sig = r.Header.Get("POLY_SIGNATURE")
					return jsonResponse(http.StatusOK, `{"apiKey":"`+tc.apiKey+`","secret":"`+secretB64+`","passphrase":"`+tc.pass+`"}`), nil
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				var wire struct {
					Order struct {
						Signature string `json:"signature"`
					} `json:"order"`
				}
				if err := json.Unmarshal(body, &wire); err != nil {
					t.Fatalf("unmarshal order: %v", err)
				}
				reflected := tc.returnID(l1Sig, wire.Order.Signature)
				return jsonResponse(http.StatusOK, `{"success":true,"orderID":"`+reflected+`"}`), nil
			})
			id, err := Place(context.Background(), tr, key, grant, now)
			if err == nil {
				t.Fatalf("Place succeeded with reflected orderID %q, want error", id)
			}
			if id != "" {
				t.Errorf("returned non-empty orderID %q on error", id)
			}
			if tc.forbidStr != "" && strings.Contains(err.Error(), tc.forbidStr) {
				t.Errorf("error leaked credential %q: %v", tc.forbidStr, err)
			}
		})
	}
}

func TestRedirectsDisabled(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	grant := testGrant(t, addr)
	now := time.Unix(1700000000, 0).UTC()
	secretB64 := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	orderID := "0x3333333333333333333333333333333333333333333333333333333333333333"

	t.Run("derive redirect refused", func(t *testing.T) {
		var calls int
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Host != "clob.polymarket.com" {
				t.Fatalf("followed redirect to %s", r.URL.String())
			}
			return redirectResponse(http.StatusFound, "https://evil.example/steal"), nil
		})
		_, err := Place(context.Background(), tr, key, grant, now)
		if err == nil {
			t.Fatal("expected error on derive redirect")
		}
		if calls != 1 {
			t.Errorf("calls = %d, want 1", calls)
		}
		if strings.Contains(err.Error(), "evil.example") {
			t.Errorf("error leaked redirect target: %v", err)
		}
	})

	t.Run("place redirect refused", func(t *testing.T) {
		var calls int
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Host != "clob.polymarket.com" {
				t.Fatalf("followed redirect to %s", r.URL.String())
			}
			if calls == 1 {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return redirectResponse(http.StatusTemporaryRedirect, "https://evil.example/order"), nil
		})
		_, err := Place(context.Background(), tr, key, grant, now)
		if err == nil {
			t.Fatal("expected error on place redirect")
		}
		if calls != 2 {
			t.Errorf("calls = %d, want 2", calls)
		}
		if strings.Contains(err.Error(), "evil.example") {
			t.Errorf("error leaked redirect target: %v", err)
		}
	})

	t.Run("cancel redirect refused", func(t *testing.T) {
		var calls int
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Host != "clob.polymarket.com" {
				t.Fatalf("followed redirect to %s", r.URL.String())
			}
			if calls == 1 {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return redirectResponse(http.StatusMovedPermanently, "https://evil.example/cancel"), nil
		})
		err := Cancel(context.Background(), tr, key, orderID, now)
		if err == nil {
			t.Fatal("expected error on cancel redirect")
		}
		if calls != 2 {
			t.Errorf("calls = %d, want 2", calls)
		}
		if strings.Contains(err.Error(), "evil.example") {
			t.Errorf("error leaked redirect target: %v", err)
		}
	})
}

func TestNoRawProviderErrorNoRetriesNoCreateFallback(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	grant := testGrant(t, addr)
	now := time.Unix(1700000000, 0).UTC()
	secretB64 := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	orderID := "0x3333333333333333333333333333333333333333333333333333333333333333"

	t.Run("derive 404 has no POST fallback and leaks no body", func(t *testing.T) {
		var calls int
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return jsonResponse(http.StatusNotFound, `{"error":"RAW_DERIVE_SECRET_BODY"}`), nil
		})
		_, err := Place(context.Background(), tr, key, grant, now)
		if err == nil {
			t.Fatal("expected error")
		}
		if calls != 1 {
			t.Errorf("calls = %d, want 1 (no retry or POST /auth/api-key fallback)", calls)
		}
		if strings.Contains(err.Error(), "RAW_DERIVE_SECRET_BODY") {
			t.Errorf("error leaked upstream body: %v", err)
		}
	})

	t.Run("place errorMsg not leaked", func(t *testing.T) {
		var calls int
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return jsonResponse(http.StatusOK, `{"success":false,"errorMsg":"RAW_ORDER_PROVIDER_ERR","orderID":"`+orderID+`"}`), nil
		})
		_, err := Place(context.Background(), tr, key, grant, now)
		if err == nil {
			t.Fatal("expected error")
		}
		if calls != 2 {
			t.Errorf("calls = %d, want 2", calls)
		}
		if strings.Contains(err.Error(), "RAW_ORDER_PROVIDER_ERR") {
			t.Errorf("error leaked provider errorMsg: %v", err)
		}
	})

	t.Run("cancel not_canceled reason not leaked", func(t *testing.T) {
		var calls int
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return jsonResponse(http.StatusOK, `{"canceled":[],"not_canceled":{"`+orderID+`":"RAW_CANCEL_PROVIDER_ERR"}}`), nil
		})
		err := Cancel(context.Background(), tr, key, orderID, now)
		if err == nil {
			t.Fatal("expected error")
		}
		if calls != 2 {
			t.Errorf("calls = %d, want 2", calls)
		}
		if strings.Contains(err.Error(), "RAW_CANCEL_PROVIDER_ERR") {
			t.Errorf("error leaked provider cancel reason: %v", err)
		}
	})

	t.Run("transport error sanitized", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("RAW_TRANSPORT_INTERNAL_DETAIL")
		})
		_, err := Place(context.Background(), tr, key, grant, now)
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.Contains(err.Error(), "RAW_TRANSPORT_INTERNAL_DETAIL") {
			t.Errorf("error leaked transport error: %v", err)
		}
	})
}

func TestBoundedAndStrictResponseParsing(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	grant := testGrant(t, addr)
	now := time.Unix(1700000000, 0).UTC()
	secretB64 := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	orderID := "0x3333333333333333333333333333333333333333333333333333333333333333"

	t.Run("oversized derive response rejected", func(t *testing.T) {
		huge := `{"apiKey":"k","secret":"` + secretB64 + `","passphrase":"p","pad":"` + strings.Repeat("a", maxResponseBytes+64) + `"}`
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, huge), nil
		})
		if _, err := Place(context.Background(), tr, key, grant, now); err == nil {
			t.Fatal("expected error on oversized response")
		}
	})

	t.Run("trailing JSON tokens rejected", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return jsonResponse(http.StatusOK, `{"success":true,"orderID":"`+orderID+`"}{"extra":1}`), nil
		})
		if _, err := Place(context.Background(), tr, key, grant, now); err == nil {
			t.Fatal("expected error on trailing JSON")
		}
	})

	t.Run("invalid base64 secret rejected", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"not!valid!base64","passphrase":"p"}`), nil
		})
		if _, err := Place(context.Background(), tr, key, grant, now); err == nil {
			t.Fatal("expected error on invalid base64 secret")
		}
	})

	t.Run("control char in apiKey rejected", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, `{"apiKey":"k\r\nX-Inject: 1","secret":"`+secretB64+`","passphrase":"p"}`), nil
		})
		if _, err := Place(context.Background(), tr, key, grant, now); err == nil {
			t.Fatal("expected error on header-unsafe apiKey")
		}
	})

	t.Run("cancel missing target orderID in canceled list rejected", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return jsonResponse(http.StatusOK, `{"canceled":["0x4444444444444444444444444444444444444444444444444444444444444444"],"not_canceled":{}}`), nil
		})
		if err := Cancel(context.Background(), tr, key, orderID, now); err == nil {
			t.Fatal("expected error when canceled list does not contain target orderID")
		}
	})
}

func TestValidationFailsBeforeAnyNetworkCall(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	grant := testGrant(t, addr)
	now := time.Unix(1700000000, 0).UTC()
	orderID := "0x3333333333333333333333333333333333333333333333333333333333333333"

	var calls int
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("should not be called")
	})

	if _, err := Place(nil, tr, key, grant, now); err == nil {
		t.Error("Place(nil ctx) succeeded")
	}
	if _, err := Place(context.Background(), nil, key, grant, now); err == nil {
		t.Error("Place(nil tr) succeeded")
	}
	if _, err := Place(context.Background(), tr, key, grant, time.Time{}); err == nil {
		t.Error("Place(zero now) succeeded")
	}
	if _, err := Place(context.Background(), tr, "not-a-key", grant, now); err == nil {
		t.Error("Place(bad key) succeeded")
	}
	badGrant := grant
	badGrant.Side = "SELL"
	if _, err := Place(context.Background(), tr, key, badGrant, now); err == nil {
		t.Error("Place(bad grant) succeeded")
	}

	if err := Cancel(nil, tr, key, orderID, now); err == nil {
		t.Error("Cancel(nil ctx) succeeded")
	}
	if err := Cancel(context.Background(), nil, key, orderID, now); err == nil {
		t.Error("Cancel(nil tr) succeeded")
	}
	if err := Cancel(context.Background(), tr, key, orderID, time.Time{}); err == nil {
		t.Error("Cancel(zero now) succeeded")
	}
	if err := Cancel(context.Background(), tr, key, "bad-order-id", now); err == nil {
		t.Error("Cancel(bad orderID) succeeded")
	}
	if err := Cancel(context.Background(), tr, "not-a-key", orderID, now); err == nil {
		t.Error("Cancel(bad key) succeeded")
	}

	if _, err := Lookup(nil, tr, key, orderID, now); err == nil {
		t.Error("Lookup(nil ctx) succeeded")
	}
	if _, err := Lookup(context.Background(), nil, key, orderID, now); err == nil {
		t.Error("Lookup(nil tr) succeeded")
	}
	if _, err := Lookup(context.Background(), tr, key, orderID, time.Time{}); err == nil {
		t.Error("Lookup(zero now) succeeded")
	}
	if _, err := Lookup(context.Background(), tr, key, "bad-order-id", now); err == nil {
		t.Error("Lookup(bad orderID) succeeded")
	}
	if _, err := Lookup(context.Background(), tr, key, "../orders", now); err == nil {
		t.Error("Lookup(path traversal orderID) succeeded")
	}
	if _, err := Lookup(context.Background(), tr, "not-a-key", orderID, now); err == nil {
		t.Error("Lookup(bad key) succeeded")
	}

	if calls != 0 {
		t.Fatalf("expected 0 HTTP calls on validation errors, got %d", calls)
	}
}

func TestLookupSuccessAndStrictEnumAndIDMatch(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	addr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()
	secretRaw := bytes.Repeat([]byte{0x33}, 32)
	secretB64 := base64.URLEncoding.EncodeToString(secretRaw)
	orderID := "0x3333333333333333333333333333333333333333333333333333333333333333"

	statuses := []struct {
		raw  string
		want string
	}{
		{"LIVE", "live"},
		{"matched", "matched"},
		{"CANCELED", "canceled"},
		{"CANCELLED", "canceled"},
		{"DELAYED", "delayed"},
		{"UNMATCHED", "unmatched"},
		{"EXPIRED", "expired"},
		{"CANCELED_MARKET_RESOLVED", "canceled_market_resolved"},
		{"INVALID", "invalid"},
	}

	for _, sc := range statuses {
		t.Run("status_"+sc.raw, func(t *testing.T) {
			var calls int
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Scheme != "https" || r.URL.Host != "clob.polymarket.com" || r.URL.RawQuery != "" {
					t.Fatalf("unexpected URL: %s", r.URL.String())
				}
				switch calls {
				case 1:
					if r.Method != http.MethodGet || r.URL.Path != "/auth/derive-api-key" {
						t.Fatalf("call 1: got %s %s", r.Method, r.URL.Path)
					}
					return jsonResponse(http.StatusOK, `{"apiKey":"lookup-key","secret":"`+secretB64+`","passphrase":"lookup-pass"}`), nil
				case 2:
					wantPath := "/data/order/" + orderID
					if r.Method != http.MethodGet || r.URL.Path != wantPath {
						t.Fatalf("call 2: got %s %s, want GET %s", r.Method, r.URL.Path, wantPath)
					}
					mac := hmac.New(sha256.New, secretRaw)
					mac.Write([]byte("1700000000GET" + wantPath))
					wantSig := base64.URLEncoding.EncodeToString(mac.Sum(nil))
					if got := r.Header.Get("POLY_SIGNATURE"); got != wantSig {
						t.Errorf("POLY_SIGNATURE = %q, want %q", got, wantSig)
					}
					if r.Header.Get("POLY_ADDRESS") != addr ||
						r.Header.Get("POLY_TIMESTAMP") != "1700000000" ||
						r.Header.Get("POLY_API_KEY") != "lookup-key" ||
						r.Header.Get("POLY_PASSPHRASE") != "lookup-pass" {
						t.Errorf("unexpected L2 headers: %+v", r.Header)
					}
					return jsonResponse(http.StatusOK, `{"id":"`+orderID+`","status":"`+sc.raw+`","owner":"lookup-key","extra":"ignored"}`), nil
				default:
					t.Fatalf("unexpected extra call #%d", calls)
					return nil, nil
				}
			})

			got, err := Lookup(context.Background(), tr, key, orderID, now)
			if err != nil {
				t.Fatalf("Lookup failed: %v", err)
			}
			if got != sc.want {
				t.Fatalf("Lookup status = %q, want %q", got, sc.want)
			}
			if calls != 2 {
				t.Fatalf("calls = %d, want 2", calls)
			}
		})
	}

	t.Run("mismatched order ID rejected", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/auth/derive-api-key" {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return jsonResponse(http.StatusOK, `{"id":"0x4444444444444444444444444444444444444444444444444444444444444444","status":"LIVE"}`), nil
		})
		if _, err := Lookup(context.Background(), tr, key, orderID, now); err == nil {
			t.Fatal("expected error on mismatched order ID")
		}
	})

	t.Run("unknown status rejected without leaking raw value", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/auth/derive-api-key" {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return jsonResponse(http.StatusOK, `{"id":"`+orderID+`","status":"SECRET_STATUS_LEAK"}`), nil
		})
		status, err := Lookup(context.Background(), tr, key, orderID, now)
		if err == nil {
			t.Fatalf("expected error on unknown status, got %q", status)
		}
		if strings.Contains(err.Error(), "SECRET_STATUS_LEAK") {
			t.Errorf("error leaked raw status: %v", err)
		}
	})

	t.Run("lookup redirect refused", func(t *testing.T) {
		var calls int
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Host != "clob.polymarket.com" {
				t.Fatalf("followed redirect to %s", r.URL.String())
			}
			if calls == 1 {
				return jsonResponse(http.StatusOK, `{"apiKey":"k","secret":"`+secretB64+`","passphrase":"p"}`), nil
			}
			return redirectResponse(http.StatusFound, "https://evil.example/lookup"), nil
		})
		_, err := Lookup(context.Background(), tr, key, orderID, now)
		if err == nil {
			t.Fatal("expected error on lookup redirect")
		}
		if calls != 2 {
			t.Errorf("calls = %d, want 2", calls)
		}
		if strings.Contains(err.Error(), "evil.example") {
			t.Errorf("error leaked redirect target: %v", err)
		}
	})
}

func TestContextCancellationPreserved(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, r.Context().Err()
	})
	err = Cancel(ctx, tr, key, "0x3333333333333333333333333333333333333333333333333333333333333333", time.Unix(1700000000, 0).UTC())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want errors.Is(err, context.Canceled)", err)
	}
}
