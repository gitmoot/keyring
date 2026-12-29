package evm

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

// recoverEOA recovers the Ethereum EOA address from a 65-byte Ethereum
// signature (r || s || v with v in {27, 28}) over a 32-byte digest.
func recoverEOA(t *testing.T, sigHex string, digest [32]byte) string {
	t.Helper()
	if !strings.HasPrefix(sigHex, "0x") {
		t.Fatalf("signature missing 0x prefix: %q", sigHex)
	}
	raw, err := hex.DecodeString(sigHex[2:])
	if err != nil {
		t.Fatalf("decode signature hex: %v", err)
	}
	if len(raw) != 65 {
		t.Fatalf("signature length = %d, want 65", len(raw))
	}
	v := raw[64]
	if v != 27 && v != 28 {
		t.Fatalf("signature v = %d, want 27 or 28", v)
	}
	// Verify canonical low-S (s <= N/2).
	s := new(big.Int).SetBytes(raw[32:64])
	halfN := new(big.Int).Rsh(btcec.S256().N, 1)
	if s.Sign() <= 0 || s.Cmp(halfN) > 0 {
		t.Fatalf("signature s is not canonical low-S: %x", raw[32:64])
	}

	compact := make([]byte, 65)
	compact[0] = v
	copy(compact[1:33], raw[0:32])
	copy(compact[33:65], raw[32:64])

	pub, wasCompressed, err := ecdsa.RecoverCompact(compact, digest[:])
	if err != nil {
		t.Fatalf("RecoverCompact failed: %v", err)
	}
	if wasCompressed {
		t.Fatal("expected uncompressed recovery flag for v in {27, 28}")
	}
	return checksumAddress(pubKeyAddress(pub))
}

// TestIndependentSevenDigestFixtures verifies all 7 offline synthetic vectors
// from unsigned-fixtures.json (SHA256 2853b35531f7437a68d22ad55b6d947f9ac793a899b8f68033458e31a4a1bc4b):
// 1 ClobAuth digest + 6 Polymarket V2 Order digests (position/standard/neg-risk x EOA/POLY_1271)
// and the 3 POLY_1271 wrapperSuffix values.
func TestIndependentSevenDigestFixtures(t *testing.T) {
	owner, err := parseAddress("0x1111111111111111111111111111111111111111")
	if err != nil {
		t.Fatalf("parse owner: %v", err)
	}
	deposit, err := parseAddress("0x2222222222222222222222222222222222222222")
	if err != nil {
		t.Fatalf("parse deposit: %v", err)
	}

	// Vector 1: ClobAuth (Polygon 137, ts="1700000000", nonce=0)
	authDig := clobAuthDigest(owner, "1700000000", 0)
	gotAuth := "0x" + hex.EncodeToString(authDig[:])
	const wantAuth = "0x4b7b33a86b09eee8d680746fda0dcc50f54f81cd5a66c0974f84a92c4b80c886"
	if gotAuth != wantAuth {
		t.Fatalf("ClobAuth digest = %s, want %s", gotAuth, wantAuth)
	}

	tokenID, err := parsePositiveUint256("1234567890123456789012345678901234567890123456789012345678901234567")
	if err != nil {
		t.Fatalf("parse tokenID: %v", err)
	}

	const commonTail = "365e424919d9af12579fc09d8efbb78eb607ce559f6a3d95b7c27c599245e420" +
		"4f726465722875696e743235362073616c742c61646472657373206d616b65722c61646472657373207369676e65722c75696e7432353620746f6b656e49642c75696e74323536206d616b6572416d6f756e742c75696e743235362074616b6572416d6f756e742c75696e743820736964652c75696e7438207369676e6174757265547970652c75696e743235362074696d657374616d702c62797465733332206d657461646174612c62797465733332206275696c6465722900ba"

	cases := []struct {
		name              string
		exchange          string
		sigType           uint8
		wantDigest        string
		wantWrapperSuffix string
	}{
		{
			name:       "position-eoa",
			exchange:   "position",
			sigType:    sigTypeEOA,
			wantDigest: "0x93fbd939614cb9ead209b7a2b0c0bd14b15d4dc30c94e3e3056dbbcd5ed4588a",
		},
		{
			name:              "position-poly1271",
			exchange:          "position",
			sigType:           sigTypePoly1271,
			wantDigest:        "0xa55686cc4868bbab02dbd052d6aa3e6966696cc0e5dc69795d76a3d62a9f538b",
			wantWrapperSuffix: "0x466c63910185bbd55e8679264200c4e0abdcbb0c6264eb3d41d13326022e095b" + commonTail,
		},
		{
			name:       "standard-eoa",
			exchange:   "standard",
			sigType:    sigTypeEOA,
			wantDigest: "0x48ea51f118be722d5b08d6d404416831d01ec0c1d2da8f7f87ed0217c1fc17df",
		},
		{
			name:              "standard-poly1271",
			exchange:          "standard",
			sigType:           sigTypePoly1271,
			wantDigest:        "0xddc5ba2f19513438360872ddfd87f335c2ecca08d2cdd5944f5da5627b9213ff",
			wantWrapperSuffix: "0x3264e159346253e26a64e00b69032db0e7d32f94628de3e6eecb50304d7af3d2" + commonTail,
		},
		{
			name:       "neg-risk-eoa",
			exchange:   "neg-risk",
			sigType:    sigTypeEOA,
			wantDigest: "0xdcef9d8bb67406a834bf0ae527d98e5f7fc5ff42a5ad893e6e4d36e24b3a5faa",
		},
		{
			name:              "neg-risk-poly1271",
			exchange:          "neg-risk",
			sigType:           sigTypePoly1271,
			wantDigest:        "0x578937c456f65e1df54f86aaf744188afcf1e371bc36a6346fcdc3d8a81642e9",
			wantWrapperSuffix: "0x9b858f53327b0bd13af8ec14cfb35234fb9eb7b0504d1a4e61f433840d30e81a" + commonTail,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dom := polygonExchanges[tc.exchange]
			contract, err := parseAddress(dom.contract)
			if err != nil {
				t.Fatalf("parse contract: %v", err)
			}
			addr := owner
			if tc.sigType == sigTypePoly1271 {
				addr = deposit
			}
			fields := orderFields{
				salt:          12345,
				maker:         addr,
				signer:        addr,
				tokenID:       tokenID,
				makerAmount:   1_000_000,
				takerAmount:   5_000_000,
				side:          0,
				signatureType: tc.sigType,
				timestampMs:   1700000000000,
			}
			digest, domainSep, structHash, err := orderSigningDigest(fields, dom.version, contract)
			if err != nil {
				t.Fatalf("orderSigningDigest: %v", err)
			}
			gotDigest := "0x" + hex.EncodeToString(digest[:])
			if gotDigest != tc.wantDigest {
				t.Fatalf("digest = %s, want %s", gotDigest, tc.wantDigest)
			}
			if tc.wantWrapperSuffix != "" {
				gotSuffix := "0x" + hex.EncodeToString(poly1271WrapperSuffix(domainSep, structHash))
				if gotSuffix != tc.wantWrapperSuffix {
					t.Fatalf("wrapperSuffix = %s, want %s", gotSuffix, tc.wantWrapperSuffix)
				}
			}
		})
	}
}

func TestAuthSignatureRecoversEOA(t *testing.T) {
	key := syntheticKeyFromHex(t, "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	eoa, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	now := time.Unix(1700000000, 123_000_000).UTC()

	sig, err := authSignature(key, now)
	if err != nil {
		t.Fatalf("authSignature: %v", err)
	}
	addrBytes, _ := parseAddress(eoa)
	digest := clobAuthDigest(addrBytes, "1700000000", 0)
	if recovered := recoverEOA(t, sig, digest); recovered != eoa {
		t.Fatalf("recovered %s, want %s", recovered, eoa)
	}

	// Reject zero/non-positive timestamps and invalid keys.
	if _, err := authSignature(key, time.Time{}); err == nil {
		t.Fatal("authSignature accepted zero time")
	}
	if _, err := authSignature(key, time.Unix(0, 0)); err == nil {
		t.Fatal("authSignature accepted unix 0")
	}
	if _, err := authSignature("bad-key", now); err == nil {
		t.Fatal("authSignature accepted invalid key")
	}
}

func TestSignedOrderEOAAndPoly1271(t *testing.T) {
	key := syntheticKeyFromHex(t, "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	eoa, err := Address(key)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	deposit := "0x2222222222222222222222222222222222222222"
	tokenStr := "1234567890123456789012345678901234567890123456789012345678901234567"
	now := time.Unix(1700000000, 456_000_000).UTC()

	for _, exchange := range []string{"position", "standard", "neg-risk"} {
		for _, dep := range []string{"EOA", deposit} {
			name := exchange + "-" + dep
			t.Run(name, func(t *testing.T) {
				grant := Grant{
					Signer:      eoa,
					Deposit:     dep,
					Exchange:    exchange,
					TokenID:     tokenStr,
					Side:        "BUY",
					MakerAmount: 1_000_000,
					TakerAmount: 5_000_000,
					MaxDaily:    1_000_000,
				}
				raw, err := signedOrder(key, grant, now)
				if err != nil {
					t.Fatalf("signedOrder: %v", err)
				}

				// Verify exact JSON fields (no extra fields like taker/owner/orderType).
				var obj map[string]any
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.UseNumber()
				if err := dec.Decode(&obj); err != nil {
					t.Fatalf("decode raw JSON: %v", err)
				}
				wantKeys := []string{
					"salt", "maker", "signer", "tokenId", "makerAmount", "takerAmount",
					"side", "signatureType", "timestamp", "expiration", "metadata", "builder", "signature",
				}
				if len(obj) != len(wantKeys) {
					t.Fatalf("JSON key count = %d, want %d (%v)", len(obj), len(wantKeys), obj)
				}
				for _, k := range wantKeys {
					if _, ok := obj[k]; !ok {
						t.Fatalf("missing JSON key %q", k)
					}
				}
				saltNum, ok := obj["salt"].(json.Number)
				if !ok {
					t.Fatalf("salt must be JSON number, got %T", obj["salt"])
				}
				saltVal, err := saltNum.Int64()
				if err != nil || saltVal <= 0 || saltVal > maxSafeSalt {
					t.Fatalf("salt %q out of safe positive JSON integer range", saltNum)
				}

				var order wireOrder
				if err := json.Unmarshal(raw, &order); err != nil {
					t.Fatalf("unmarshal wireOrder: %v", err)
				}
				wantAddr := eoa
				wantSigType := sigTypeEOA
				if dep != "EOA" {
					wantAddr = deposit
					wantSigType = sigTypePoly1271
				}
				if order.Maker != wantAddr || order.Signer != wantAddr {
					t.Fatalf("maker/signer = %s/%s, want %s", order.Maker, order.Signer, wantAddr)
				}
				if order.SignatureType != wantSigType {
					t.Fatalf("signatureType = %d, want %d", order.SignatureType, wantSigType)
				}
				if order.TokenID != tokenStr || order.MakerAmount != "1000000" || order.TakerAmount != "5000000" || order.Side != "BUY" {
					t.Fatalf("unexpected order fields: %+v", order)
				}
				if order.Timestamp != "1700000000456" {
					t.Fatalf("timestamp = %q, want 1700000000456", order.Timestamp)
				}
				if order.Expiration != "1700000190" {
					t.Fatalf("expiration = %q, want 1700000190 (now+190s)", order.Expiration)
				}
				if order.Metadata != bytes32ZeroHex || order.Builder != bytes32ZeroHex {
					t.Fatalf("metadata/builder not zero32: %q / %q", order.Metadata, order.Builder)
				}

				// Recompute digest from emitted JSON and verify signature recovery.
				dom := polygonExchanges[exchange]
				contract, _ := parseAddress(dom.contract)
				orderAddrBytes, _ := parseAddress(wantAddr)
				tok, _ := parsePositiveUint256(order.TokenID)
				fields := orderFields{
					salt:          uint64(order.Salt),
					maker:         orderAddrBytes,
					signer:        orderAddrBytes,
					tokenID:       tok,
					makerAmount:   1_000_000,
					takerAmount:   5_000_000,
					side:          0,
					signatureType: wantSigType,
					timestampMs:   1700000000456,
				}
				digest, domainSep, structHash, err := orderSigningDigest(fields, dom.version, contract)
				if err != nil {
					t.Fatalf("orderSigningDigest: %v", err)
				}

				if wantSigType == sigTypeEOA {
					if recovered := recoverEOA(t, order.Signature, digest); recovered != eoa {
						t.Fatalf("type 0 recovered %s, want %s", recovered, eoa)
					}
				} else {
					if !strings.HasPrefix(order.Signature, "0x") {
						t.Fatal("type 3 signature missing 0x prefix")
					}
					sigBytes, err := hex.DecodeString(order.Signature[2:])
					if err != nil {
						t.Fatalf("decode type 3 signature: %v", err)
					}
					wantSuffix := poly1271WrapperSuffix(domainSep, structHash)
					if len(sigBytes) != 65+len(wantSuffix) {
						t.Fatalf("type 3 signature length = %d, want %d", len(sigBytes), 65+len(wantSuffix))
					}
					if !bytes.Equal(sigBytes[65:], wantSuffix) {
						t.Fatal("type 3 wrapper suffix mismatch")
					}
					innerHex := "0x" + hex.EncodeToString(sigBytes[:65])
					if recovered := recoverEOA(t, innerHex, digest); recovered != eoa {
						t.Fatalf("type 3 inner signature recovered %s, want %s", recovered, eoa)
					}
				}
			})
		}
	}

	// Two calls must generate fresh salts.
	grant := Grant{
		Signer:      eoa,
		Deposit:     deposit,
		Exchange:    "position",
		TokenID:     tokenStr,
		Side:        "BUY",
		MakerAmount: 500_000,
		TakerAmount: 5_000_000,
		MaxDaily:    1_000_000,
	}
	r1, err := signedOrder(key, grant, now)
	if err != nil {
		t.Fatalf("first signedOrder: %v", err)
	}
	r2, err := signedOrder(key, grant, now)
	if err != nil {
		t.Fatalf("second signedOrder: %v", err)
	}
	var o1, o2 wireOrder
	_ = json.Unmarshal(r1, &o1)
	_ = json.Unmarshal(r2, &o2)
	if o1.Salt == o2.Salt {
		t.Fatalf("expected distinct random salts, both were %d", o1.Salt)
	}
}

func TestSignedOrderRefusals(t *testing.T) {
	key1 := syntheticKeyFromHex(t, "0000000000000000000000000000000000000000000000000000000000000001")
	key2 := syntheticKeyFromHex(t, "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	eoa1, _ := Address(key1)
	eoa2, _ := Address(key2)
	now := time.Unix(1700000000, 0).UTC()

	validGrant := Grant{
		Signer:      eoa1,
		Deposit:     "0x2222222222222222222222222222222222222222",
		Exchange:    "position",
		TokenID:     "1234567890",
		Side:        "BUY",
		MakerAmount: 500_000,
		TakerAmount: 5_000_000,
		MaxDaily:    1_000_000,
	}

	// Wrong key for grant.Signer
	if _, err := signedOrder(key2, validGrant, now); err == nil {
		t.Fatal("signedOrder accepted mismatched key/signer")
	}

	// Zero time
	if _, err := signedOrder(key1, validGrant, time.Time{}); err == nil {
		t.Fatal("signedOrder accepted zero time")
	}

	// Invalid grant variants
	badGrants := []Grant{
		func() Grant { g := validGrant; g.Exchange = "v1"; return g }(),
		func() Grant { g := validGrant; g.Deposit = eoa1; return g }(),
		func() Grant { g := validGrant; g.Side = "SELL"; return g }(),
		func() Grant { g := validGrant; g.TokenID = "0"; return g }(),
		func() Grant { g := validGrant; g.MakerAmount = 1_000_500; return g }(),
		func() Grant { g := validGrant; g.Signer = strings.ToLower(eoa2); return g }(),
	}
	for i, g := range badGrants {
		if _, err := signedOrder(key1, g, now); err == nil {
			t.Fatalf("badGrants[%d] unexpectedly succeeded", i)
		}
	}
}
