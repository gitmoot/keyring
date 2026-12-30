package evm

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// unwrapSessionEnvelope verifies the ERC-6492 session signer envelope around a
// POLY_1271 Deposit Wallet signature and returns the inner Deposit Wallet
// signature bytes.
func unwrapSessionEnvelope(t *testing.T, sigHex string, wantSessionEOA [20]byte) []byte {
	t.Helper()
	if !strings.HasPrefix(sigHex, "0x") {
		t.Fatalf("session signature missing 0x prefix: %q", sigHex)
	}
	raw, err := hex.DecodeString(sigHex[2:])
	if err != nil {
		t.Fatalf("decode session signature hex: %v", err)
	}
	// Minimum size: 4 ABI words (128) + 32-byte ERC-6492 magic.
	if len(raw) < 160 {
		t.Fatalf("session signature too short: %d bytes", len(raw))
	}
	if !bytes.Equal(raw[len(raw)-32:], erc6492Magic[:]) {
		t.Fatalf("ERC-6492 magic mismatch: got %x", raw[len(raw)-32:])
	}
	payload := raw[:len(raw)-32]

	wantSigner := encodeAddress(wantSessionEOA)
	if !bytes.Equal(payload[0:32], wantSigner[:]) {
		t.Fatalf("envelope signer_id = %x, want %x", payload[0:32], wantSigner[:])
	}
	var zero32 [32]byte
	if !bytes.Equal(payload[32:64], zero32[:]) {
		t.Fatalf("envelope slot 1 = %x, want bytes32(0)", payload[32:64])
	}
	wantOffset := encodeUint64(96)
	if !bytes.Equal(payload[64:96], wantOffset[:]) {
		t.Fatalf("envelope bytes offset = %x, want %x", payload[64:96], wantOffset[:])
	}
	for i := 96; i < 120; i++ {
		if payload[i] != 0 {
			t.Fatalf("envelope bytes length high bytes nonzero: %x", payload[96:128])
		}
	}
	innerLen := binary.BigEndian.Uint64(payload[120:128])
	pad := (32 - innerLen%32) % 32
	if uint64(len(payload)) != 128+innerLen+pad {
		t.Fatalf("envelope payload len = %d, want %d (innerLen=%d, pad=%d)", len(payload), 128+innerLen+pad, innerLen, pad)
	}
	for i := uint64(0); i < pad; i++ {
		if payload[128+innerLen+i] != 0 {
			t.Fatalf("envelope padding byte %d nonzero: %x", i, payload[128+innerLen+i])
		}
	}
	return payload[128 : 128+innerLen]
}

// TestSessionOrderEnvelopeAllThreeExchangesAgainstFixtures verifies the
// ERC-6492 + POLY_1271 signed wire order across all 3 Polygon exchange domains
// against the synthetic offline vectors in unsigned-fixtures.json.
func TestSessionOrderEnvelopeAllThreeExchangesAgainstFixtures(t *testing.T) {
	key := syntheticKeyFromHex(t, "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	priv, err := parsePrivateKey(key)
	if err != nil {
		t.Fatalf("parsePrivateKey: %v", err)
	}
	defer priv.Zero()

	eoa := pubKeyAddress(priv.PubKey())
	sessionAddr := checksumAddress(eoa)
	const (
		deposit  = "0x2222222222222222222222222222222222222222"
		tokenStr = "1234567890123456789012345678901234567890123456789012345678901234567"
	)
	now := time.Unix(1700000000, 0).UTC()

	const commonTail = "365e424919d9af12579fc09d8efbb78eb607ce559f6a3d95b7c27c599245e420" +
		"4f726465722875696e743235362073616c742c61646472657373206d616b65722c61646472657373207369676e65722c75696e7432353620746f6b656e49642c75696e74323536206d616b6572416d6f756e742c75696e743235362074616b6572416d6f756e742c75696e743820736964652c75696e7438207369676e6174757265547970652c75696e743235362074696d657374616d702c62797465733332206d657461646174612c62797465733332206275696c6465722900ba"

	cases := []struct {
		exchange          string
		wantDigest        string
		wantWrapperSuffix string
	}{
		{
			exchange:          "position",
			wantDigest:        "0xa55686cc4868bbab02dbd052d6aa3e6966696cc0e5dc69795d76a3d62a9f538b",
			wantWrapperSuffix: "466c63910185bbd55e8679264200c4e0abdcbb0c6264eb3d41d13326022e095b" + commonTail,
		},
		{
			exchange:          "standard",
			wantDigest:        "0xddc5ba2f19513438360872ddfd87f335c2ecca08d2cdd5944f5da5627b9213ff",
			wantWrapperSuffix: "3264e159346253e26a64e00b69032db0e7d32f94628de3e6eecb50304d7af3d2" + commonTail,
		},
		{
			exchange:          "neg-risk",
			wantDigest:        "0x578937c456f65e1df54f86aaf744188afcf1e371bc36a6346fcdc3d8a81642e9",
			wantWrapperSuffix: "9b858f53327b0bd13af8ec14cfb35234fb9eb7b0504d1a4e61f433840d30e81a" + commonTail,
		},
	}

	for _, tc := range cases {
		t.Run(tc.exchange, func(t *testing.T) {
			order := Grant{
				Signer:      sessionAddr,
				Deposit:     deposit,
				Exchange:    tc.exchange,
				TokenID:     tokenStr,
				Side:        "BUY",
				MakerAmount: 1_000_000,
				TakerAmount: 5_000_000,
			}
			var candidate string
			raw, err := signedSessionOrderWithSalt(priv, eoa, order, now, 12345, func(id string) bool {
				candidate = id
				return true
			})
			if err != nil {
				t.Fatalf("signedSessionOrderWithSalt: %v", err)
			}

			var wire wireOrder
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatalf("unmarshal wireOrder: %v", err)
			}
			if wire.Salt != 12345 || wire.Maker != deposit || wire.Signer != deposit {
				t.Fatalf("unexpected salt/maker/signer: %+v", wire)
			}
			if wire.SignatureType != sigTypePoly1271 || wire.Expiration != "0" {
				t.Fatalf("signatureType=%d expiration=%q, want 3 and 0", wire.SignatureType, wire.Expiration)
			}
			if wire.Timestamp != "1700000000000" || wire.Metadata != bytes32ZeroHex || wire.Builder != bytes32ZeroHex {
				t.Fatalf("unexpected timestamp/metadata/builder: %+v", wire)
			}

			innerDepositSig := unwrapSessionEnvelope(t, wire.Signature, eoa)
			wantSuffixBytes, err := hex.DecodeString(tc.wantWrapperSuffix)
			if err != nil {
				t.Fatalf("decode wantWrapperSuffix: %v", err)
			}
			if len(innerDepositSig) != 65+len(wantSuffixBytes) {
				t.Fatalf("inner Deposit Wallet sig len = %d, want %d", len(innerDepositSig), 65+len(wantSuffixBytes))
			}
			// Exchange.hashOrder: EIP-191 prefix, exchange domain and
			// unwrapped Order struct hash from the independent SDK vector.
			wantID := digestHex(append([]byte{0x19, 1}, wantSuffixBytes[:64]...))
			if candidate != wantID || candidate == tc.wantDigest {
				t.Fatalf("exchange hash %q, want %q", candidate, wantID)
			}
			if !bytes.Equal(innerDepositSig[65:], wantSuffixBytes) {
				t.Fatalf("wrapperSuffix = %x, want %x", innerDepositSig[65:], wantSuffixBytes)
			}

			wantDigestBytes, err := hex.DecodeString(strings.TrimPrefix(tc.wantDigest, "0x"))
			if err != nil {
				t.Fatalf("decode wantDigest: %v", err)
			}
			var digest [32]byte
			copy(digest[:], wantDigestBytes)

			innerECDSAHex := "0x" + hex.EncodeToString(innerDepositSig[:65])
			if recovered := recoverEOA(t, innerECDSAHex, digest); recovered != sessionAddr {
				t.Fatalf("recovered %s, want session EOA %s", recovered, sessionAddr)
			}
		})
	}
}

func TestSubmitSessionWireFormatBuySellAndHMAC(t *testing.T) {
	key := syntheticKeyFromHex(t, "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	sessionAddr, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	sessionEOA, err := parseAddress(sessionAddr)
	if err != nil {
		t.Fatalf("parseAddress: %v", err)
	}
	const (
		deposit  = "0x2222222222222222222222222222222222222222"
		tokenStr = "1234567890123456789012345678901234567890123456789012345678901234567"
	)
	now := time.Unix(1700000123, 456_000_000).UTC()
	secretRaw := make([]byte, 32)
	auth := sessionCredentials{
		creds: apiCreds{
			APIKey:     "session-api-key",
			Secret:     base64.URLEncoding.EncodeToString(secretRaw),
			Passphrase: "session-passphrase",
		},
		secret: secretRaw,
		l1:     "0x" + strings.Repeat("a", 130),
	}

	cases := []struct {
		name        string
		exchange    string
		side        string
		sideNum     uint8
		makerAmount int64
		takerAmount int64
	}{
		{
			name:        "buy-position-nonlegacy-amounts",
			exchange:    "position",
			side:        "BUY",
			sideNum:     0,
			makerAmount: 2_500_000,
			takerAmount: 10_000_000,
		},
		{
			name:        "sell-standard",
			exchange:    "standard",
			side:        "SELL",
			sideNum:     1,
			makerAmount: 7_000_000,
			takerAmount: 3_500_000,
		},
		{
			name:        "sell-neg-risk",
			exchange:    "neg-risk",
			side:        "SELL",
			sideNum:     1,
			makerAmount: 12_345_678,
			takerAmount: 6_000_000,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			var orderID string
			var boundAt int64
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodPost || r.URL.Scheme != "https" || r.URL.Host != "clob.polymarket.com" || r.URL.Path != "/order" || r.URL.RawQuery != "" {
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}

				// Verify L2 HMAC headers under session EOA.
				mac := hmac.New(sha256.New, secretRaw)
				ts := r.Header.Get("POLY_TIMESTAMP")
				seconds, err := strconv.ParseInt(ts, 10, 64)
				if err != nil || boundAt == 0 || seconds < boundAt || seconds > time.Now().Unix() {
					t.Fatalf("authentication timestamp %q not current after binding", ts)
				}
				mac.Write([]byte(ts + "POST/order"))
				mac.Write(body)
				wantHMAC := base64.URLEncoding.EncodeToString(mac.Sum(nil))
				if got := r.Header.Get("POLY_SIGNATURE"); got != wantHMAC {
					t.Errorf("POLY_SIGNATURE = %q, want %q", got, wantHMAC)
				}
				if r.Header.Get("POLY_ADDRESS") != sessionAddr {
					t.Errorf("POLY_ADDRESS = %q, want session %q", r.Header.Get("POLY_ADDRESS"), sessionAddr)
				}
				if r.Header.Get("POLY_API_KEY") != auth.creds.APIKey ||
					r.Header.Get("POLY_PASSPHRASE") != auth.creds.Passphrase {
					t.Errorf("unexpected L2 headers: %+v", r.Header)
				}

				var reqWire struct {
					Order     wireOrder `json:"order"`
					Owner     string    `json:"owner"`
					OrderType string    `json:"orderType"`
					PostOnly  bool      `json:"postOnly"`
					DeferExec bool      `json:"deferExec"`
				}
				if err := json.Unmarshal(body, &reqWire); err != nil {
					t.Fatalf("unmarshal request body: %v", err)
				}
				if reqWire.Owner != auth.creds.APIKey || reqWire.OrderType != "GTC" || !reqWire.PostOnly || reqWire.DeferExec {
					t.Fatalf("unexpected top-level request fields: owner=%q orderType=%q postOnly=%v deferExec=%v",
						reqWire.Owner, reqWire.OrderType, reqWire.PostOnly, reqWire.DeferExec)
				}

				o := reqWire.Order
				if o.Salt <= 0 || o.Salt > maxSafeSalt {
					t.Fatalf("salt %d out of safe range", o.Salt)
				}
				if o.Maker != deposit || o.Signer != deposit || o.SignatureType != sigTypePoly1271 {
					t.Fatalf("maker/signer/sigType = %s/%s/%d, want %s/%s/3", o.Maker, o.Signer, o.SignatureType, deposit, deposit)
				}
				if o.Side != tc.side ||
					o.MakerAmount != strconv.FormatInt(tc.makerAmount, 10) ||
					o.TakerAmount != strconv.FormatInt(tc.takerAmount, 10) ||
					o.TokenID != tokenStr ||
					o.Expiration != "0" ||
					o.Timestamp != "1700000123456" ||
					o.Metadata != bytes32ZeroHex ||
					o.Builder != bytes32ZeroHex {
					t.Fatalf("unexpected inner order fields: %+v", o)
				}

				// Verify actual signed wire ERC-6492 + POLY_1271 signature.
				dom := polygonExchanges[tc.exchange]
				contract, _ := parseAddress(dom.contract)
				depAddr, _ := parseAddress(deposit)
				tok, _ := parsePositiveUint256(tokenStr)
				fields := orderFields{
					salt:          uint64(o.Salt),
					maker:         depAddr,
					signer:        depAddr,
					tokenID:       tok,
					makerAmount:   uint64(tc.makerAmount),
					takerAmount:   uint64(tc.takerAmount),
					side:          tc.sideNum,
					signatureType: sigTypePoly1271,
					timestampMs:   1700000123456,
				}
				digest, domainSep, structHash, err := orderSigningDigest(fields, dom.version, contract)
				if err != nil {
					t.Fatalf("orderSigningDigest: %v", err)
				}
				innerDepositSig := unwrapSessionEnvelope(t, o.Signature, sessionEOA)
				wantSuffix := poly1271WrapperSuffix(domainSep, structHash)
				if len(innerDepositSig) != 65+len(wantSuffix) || !bytes.Equal(innerDepositSig[65:], wantSuffix) {
					t.Fatalf("inner POLY_1271 suffix mismatch")
				}
				if recovered := recoverEOA(t, "0x"+hex.EncodeToString(innerDepositSig[:65]), digest); recovered != sessionAddr {
					t.Fatalf("recovered %s, want %s", recovered, sessionAddr)
				}

				orderID = digestHex(append([]byte{0x19, 1}, innerDepositSig[65:129]...))
				return jsonResponse(http.StatusOK, `{"success":true,"errorMsg":"","orderID":"`+orderID+`"}`), nil
			})

			order := Grant{
				Signer:      sessionAddr,
				Deposit:     deposit,
				Exchange:    tc.exchange,
				TokenID:     tokenStr,
				Side:        tc.side,
				MakerAmount: tc.makerAmount,
				TakerAmount: tc.takerAmount,
			}
			// Pass plain http.Client without CheckRedirect to ensure submitSession enforces newHTTPClient.
			gotID, err := submitSession(context.Background(), &http.Client{Transport: tr}, key, auth, order, now, func(id string) bool {
				boundAt = time.Now().Unix()
				return ValidOrderID(id)
			})
			if err != nil {
				t.Fatalf("submitSession failed: %v", err)
			}
			if gotID != orderID {
				t.Fatalf("orderID = %q, want %q", gotID, orderID)
			}
			if calls != 1 {
				t.Fatalf("calls = %d, want 1 (no derive or auto-cancel)", calls)
			}
		})
	}
}

func TestSubmitSessionRefusalsRedirectsAndNoSecretEcho(t *testing.T) {
	key1 := syntheticKeyFromHex(t, "0000000000000000000000000000000000000000000000000000000000000001")
	key2 := syntheticKeyFromHex(t, "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	addr1, _ := Address(key1)
	addr2, _ := Address(key2)
	const deposit = "0x2222222222222222222222222222222222222222"
	now := time.Unix(1700000000, 0).UTC()

	secretRaw := bytes.Repeat([]byte{0xab}, 32)
	baseAuth := sessionCredentials{
		creds: apiCreds{
			APIKey:     "k",
			Secret:     base64.URLEncoding.EncodeToString(secretRaw),
			Passphrase: "p",
		},
		secret: secretRaw,
		l1:     "0x" + strings.Repeat("e", 130),
	}
	validOrder := Grant{
		Signer:      addr1,
		Deposit:     deposit,
		Exchange:    "position",
		TokenID:     "1234567890",
		Side:        "BUY",
		MakerAmount: 1_000_000,
		TakerAmount: 5_000_000,
	}

	t.Run("invalid inputs fail before network", func(t *testing.T) {
		var calls int
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return jsonResponse(http.StatusOK, `{"success":true,"orderID":"0x3333333333333333333333333333333333333333333333333333333333333333"}`), nil
		})}

		badAuthEmptySecret := baseAuth
		badAuthEmptySecret.secret = nil
		badAuthHeader := baseAuth
		badAuthHeader.creds.Passphrase = "bad\r\nheader"

		checkFail := func(name string, ctx context.Context, c *http.Client, k string, a sessionCredentials, o Grant, ts time.Time) {
			t.Helper()
			if id, err := submitSession(ctx, c, k, a, o, ts, ValidOrderID); err == nil || id != "" {
				t.Errorf("%s: got (%q, %v), want error and empty orderID", name, id, err)
			}
		}

		checkFail("nil ctx", nil, client, key1, baseAuth, validOrder, now)
		checkFail("nil client", context.Background(), nil, key1, baseAuth, validOrder, now)
		checkFail("nil transport", context.Background(), &http.Client{}, key1, baseAuth, validOrder, now)
		checkFail("zero time", context.Background(), client, key1, baseAuth, validOrder, time.Time{})
		checkFail("empty secret", context.Background(), client, key1, badAuthEmptySecret, validOrder, now)
		checkFail("bad header token", context.Background(), client, key1, badAuthHeader, validOrder, now)
		checkFail("bad key", context.Background(), client, "not-a-key", baseAuth, validOrder, now)
		checkFail("mismatched key", context.Background(), client, key2, baseAuth, validOrder, now)

		badOrders := []struct {
			name   string
			mutate func(*Grant)
		}{
			{"eoa deposit rejected", func(g *Grant) { g.Deposit = "EOA" }},
			{"deposit equals session", func(g *Grant) { g.Deposit = addr1 }},
			{"unchecksummed deposit", func(g *Grant) { g.Deposit = strings.ToLower(addr2) }},
			{"unrecognized exchange", func(g *Grant) { g.Exchange = "v1" }},
			{"invalid side", func(g *Grant) { g.Side = "HOLD" }},
			{"zero makerAmount", func(g *Grant) { g.MakerAmount = 0 }},
			{"negative takerAmount", func(g *Grant) { g.TakerAmount = -5 }},
			{"invalid tokenID", func(g *Grant) { g.TokenID = "0" }},
			{"unchecksummed signer", func(g *Grant) { g.Signer = strings.ToLower(addr1) }},
		}
		for _, tc := range badOrders {
			o := validOrder
			tc.mutate(&o)
			checkFail(tc.name, context.Background(), client, key1, baseAuth, o, now)
		}

		if calls != 0 {
			t.Fatalf("expected 0 HTTP calls on validation errors, got %d", calls)
		}
	})

	t.Run("redirect refused without leaking target", func(t *testing.T) {
		var calls int
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return redirectResponse(http.StatusTemporaryRedirect, "https://evil.example/session-order"), nil
		})}
		id, err := submitSession(context.Background(), client, key1, baseAuth, validOrder, now, ValidOrderID)
		if err == nil || id != "" {
			t.Fatalf("got (%q, %v), want redirect refusal", id, err)
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1", calls)
		}
		if strings.Contains(err.Error(), "evil.example") {
			t.Fatalf("error leaked redirect target: %v", err)
		}
	})

	t.Run("upstream rejection leaks no raw body and does not auto-cancel", func(t *testing.T) {
		var calls int
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return jsonResponse(http.StatusOK, `{"success":false,"errorMsg":"RAW_SESSION_UPSTREAM_ERR","orderID":"0x3333333333333333333333333333333333333333333333333333333333333333"}`), nil
		})}
		id, err := submitSession(context.Background(), client, key1, baseAuth, validOrder, now, ValidOrderID)
		if err == nil || id != "" {
			t.Fatalf("got (%q, %v), want rejection error", id, err)
		}
		if calls != 1 {
			t.Fatalf("calls = %d, want 1", calls)
		}
		if strings.Contains(err.Error(), "RAW_SESSION_UPSTREAM_ERR") {
			t.Fatalf("error leaked upstream errorMsg: %v", err)
		}
	})

	t.Run("rejects secret and session signature echoes in orderID", func(t *testing.T) {
		apiKeyHex := "0x" + strings.Repeat("c", 64)
		passHex := "0x" + strings.Repeat("d", 64)
		secretHexID := "0x" + hex.EncodeToString(secretRaw)

		echoCases := []struct {
			name     string
			auth     sessionCredentials
			returnID func(l2Header, orderSig string) string
		}{
			{
				name: "reflects apiKey",
				auth: sessionCredentials{
					creds:  apiCreds{APIKey: apiKeyHex, Secret: baseAuth.creds.Secret, Passphrase: "p"},
					secret: secretRaw,
					l1:     baseAuth.l1,
				},
				returnID: func(string, string) string { return apiKeyHex },
			},
			{
				name: "reflects passphrase",
				auth: sessionCredentials{
					creds:  apiCreds{APIKey: "k", Secret: baseAuth.creds.Secret, Passphrase: passHex},
					secret: secretRaw,
					l1:     baseAuth.l1,
				},
				returnID: func(string, string) string { return passHex },
			},
			{
				name:     "reflects decoded secret hex",
				auth:     baseAuth,
				returnID: func(string, string) string { return secretHexID },
			},
			{
				name:     "reflects L1 signature prefix",
				auth:     baseAuth,
				returnID: func(string, string) string { return strings.ToLower(baseAuth.l1[:66]) },
			},
			{
				name: "reflects L2 HMAC hex",
				auth: baseAuth,
				returnID: func(l2Header, _ string) string {
					raw, err := base64.URLEncoding.DecodeString(l2Header)
					if err != nil {
						t.Fatalf("decode L2 header: %v", err)
					}
					return "0x" + hex.EncodeToString(raw)
				},
			},
			{
				name: "reflects session ERC-6492 inner ECDSA signature r",
				auth: baseAuth,
				returnID: func(_, orderSig string) string {
					// Inner ECDSA r starts at byte offset 128 of the ERC-6492 payload (hex offset 2 + 256).
					return "0x" + strings.ToLower(orderSig[2+256:2+256+64])
				},
			},
			{
				name: "reflects raw signing response non-orderID",
				auth: baseAuth,
				returnID: func(_, orderSig string) string {
					return orderSig
				},
			},
		}

		for _, tc := range echoCases {
			t.Run(tc.name, func(t *testing.T) {
				client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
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
						t.Fatalf("unmarshal wire: %v", err)
					}
					reflected := tc.returnID(r.Header.Get("POLY_SIGNATURE"), wire.Order.Signature)
					return jsonResponse(http.StatusOK, `{"success":true,"orderID":"`+reflected+`"}`), nil
				})}

				id, err := submitSession(context.Background(), client, key1, tc.auth, validOrder, now, ValidOrderID)
				if err == nil || id != "" {
					t.Fatalf("submitSession accepted reflected/raw orderID %q (err=%v)", id, err)
				}
			})
		}
	})
}
