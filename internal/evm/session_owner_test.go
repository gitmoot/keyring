package evm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSessionOwnerIdentities(t *testing.T) (ownerKey, ownerAddr, walletAddr, signerAddr string) {
	t.Helper()
	var err error
	ownerKey, err = Generate()
	if err != nil {
		t.Fatalf("Generate owner: %v", err)
	}
	ownerAddr, err = Address(ownerKey)
	if err != nil {
		t.Fatalf("Address owner: %v", err)
	}
	walletAddr = "0x2222222222222222222222222222222222222222"
	signerAddr = "0x3333333333333333333333333333333333333333"
	if ownerAddr == walletAddr || ownerAddr == signerAddr {
		t.Fatalf("unexpected collision with synthetic addresses")
	}
	return ownerKey, ownerAddr, walletAddr, signerAddr
}

func testSessionOwnerCreds(secretByte byte) (apiKey, secretB64, passphrase string, secretRaw []byte) {
	secretRaw = bytes.Repeat([]byte{secretByte}, 32)
	return "owner-api-key", base64.URLEncoding.EncodeToString(secretRaw), "owner-passphrase", secretRaw
}

func independentBatchDigest(t *testing.T, wallet string, nonceStr string, deadlineStr string, calldata []byte) [32]byte {
	t.Helper()
	walletBytes, err := parseAddress(wallet)
	if err != nil {
		t.Fatalf("parseAddress(%q): %v", wallet, err)
	}
	nonce, ok := new(big.Int).SetString(nonceStr, 10)
	if !ok {
		t.Fatalf("invalid nonce %q", nonceStr)
	}
	deadline, err := strconv.ParseUint(deadlineStr, 10, 64)
	if err != nil {
		t.Fatalf("invalid deadline %q: %v", deadlineStr, err)
	}

	domTypeHash := keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	nameHash := keccak256([]byte("DepositWallet"))
	verHash := keccak256([]byte("1"))
	var chainWord, walletWord, zeroWord, nonceWord, deadlineWord [32]byte
	binary.BigEndian.PutUint64(chainWord[24:], 137)
	copy(walletWord[12:], walletBytes[:])
	nonce.FillBytes(nonceWord[:])
	binary.BigEndian.PutUint64(deadlineWord[24:], deadline)

	domainSep := keccak256(domTypeHash[:], nameHash[:], verHash[:], chainWord[:], walletWord[:])

	callTH := keccak256([]byte("Call(address target,uint256 value,bytes data)"))
	batchTH := keccak256([]byte("Batch(address wallet,uint256 nonce,uint256 deadline,Call[] calls)Call(address target,uint256 value,bytes data)"))

	dataHash := keccak256(calldata)
	callHash := keccak256(callTH[:], walletWord[:], zeroWord[:], dataHash[:])
	callsHash := keccak256(callHash[:])
	structHash := keccak256(batchTH[:], walletWord[:], nonceWord[:], deadlineWord[:], callsHash[:])

	return keccak256([]byte{0x19, 0x01}, domainSep[:], structHash[:])
}

func assertNoSecretLeak(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("error leaked secret material: %q", msg)
		}
	}
}

func TestNewSessionOwnerValidation(t *testing.T) {
	ownerKey, ownerAddr, walletAddr, signerAddr := testSessionOwnerIdentities(t)
	tr := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unexpected transport call")
	})

	if _, err := NewSessionOwner(nil, ownerKey, walletAddr, signerAddr); err == nil {
		t.Fatal("expected error for nil transport")
	}
	badKey := "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if _, err := NewSessionOwner(tr, badKey, walletAddr, signerAddr); err == nil {
		t.Fatal("expected error for untagged key")
	} else {
		assertNoSecretLeak(t, err, badKey)
	}

	// Non-checksummed mixed-case and zero addresses must be rejected.
	badChecksum := "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAee"
	zeroAddr := "0x0000000000000000000000000000000000000000"
	for _, tc := range []struct {
		name   string
		wallet string
		signer string
	}{
		{name: "bad-wallet-checksum", wallet: badChecksum, signer: signerAddr},
		{name: "zero-wallet", wallet: zeroAddr, signer: signerAddr},
		{name: "bad-signer-checksum", wallet: walletAddr, signer: badChecksum},
		{name: "zero-signer", wallet: walletAddr, signer: zeroAddr},
		{name: "owner-equals-wallet", wallet: ownerAddr, signer: signerAddr},
		{name: "owner-equals-signer", wallet: walletAddr, signer: ownerAddr},
		{name: "wallet-equals-signer", wallet: walletAddr, signer: walletAddr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewSessionOwner(tr, ownerKey, tc.wallet, tc.signer); err == nil {
				t.Fatalf("NewSessionOwner(%s) succeeded, want error", tc.name)
			}
		})
	}

	owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
	if err != nil {
		t.Fatalf("NewSessionOwner valid: %v", err)
	}
	if owner.ownerAddr != ownerAddr {
		t.Fatalf("ownerAddr = %q, want %q", owner.ownerAddr, ownerAddr)
	}
}

func TestSessionOwnerVerifyAndCredentialCaching(t *testing.T) {
	ownerKey, ownerAddr, walletAddr, signerAddr := testSessionOwnerIdentities(t)
	apiKey, secretB64, passphrase, secretRaw := testSessionOwnerCreds(0x2a)

	baseTime := time.Unix(1700000000, 0).UTC()
	expiry := baseTime.Add(SessionDuration).Unix()
	var currentUnix atomic.Int64
	currentUnix.Store(baseTime.Unix())

	var deriveCalls, listCalls int
	var seenTimestamps []string

	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "clob.polymarket.com" || r.URL.RawQuery != "" {
			t.Fatalf("unexpected URL: %s", r.URL.String())
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/auth/derive-api-key":
			deriveCalls++
			if r.Header.Get("POLY_ADDRESS") != ownerAddr {
				t.Errorf("derive POLY_ADDRESS = %q, want %q", r.Header.Get("POLY_ADDRESS"), ownerAddr)
			}
			return jsonResponse(http.StatusOK, fmt.Sprintf(`{"apiKey":%q,"secret":%q,"passphrase":%q}`, apiKey, secretB64, passphrase)), nil

		case r.Method == http.MethodGet && r.URL.Path == "/v1/user/session-signers":
			listCalls++
			ts := r.Header.Get("POLY_TIMESTAMP")
			seenTimestamps = append(seenTimestamps, ts)
			wantSig := computeL2HMAC(secretRaw, ts, http.MethodGet, "/v1/user/session-signers", nil)
			if r.Header.Get("POLY_SIGNATURE") != wantSig {
				t.Errorf("POLY_SIGNATURE = %q, want %q", r.Header.Get("POLY_SIGNATURE"), wantSig)
			}
			if r.Header.Get("POLY_ADDRESS") != ownerAddr ||
				r.Header.Get("POLY_API_KEY") != apiKey ||
				r.Header.Get("POLY_PASSPHRASE") != passphrase {
				t.Errorf("unexpected L2 headers: %+v", r.Header)
			}
			// Include another unrelated signer and test lowercase wallet/signer normalization on call 2.
			respWallet := walletAddr
			respSigner := signerAddr
			if listCalls == 2 {
				respWallet = strings.ToLower(walletAddr)
				respSigner = strings.ToLower(signerAddr)
			}
			body := fmt.Sprintf(`{"wallet":%q,"signers":[{"address":"0x4444444444444444444444444444444444444444","scopes":["ALL"],"valid_until":%d},{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`,
				respWallet, expiry+100, respSigner, expiry)
			return jsonResponse(http.StatusOK, body), nil

		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
			return nil, nil
		}
	})

	owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
	if err != nil {
		t.Fatalf("NewSessionOwner: %v", err)
	}
	owner.now = func() time.Time { return time.Unix(currentUnix.Load(), 0).UTC() }

	if err := owner.Verify(context.Background(), expiry); err != nil {
		t.Fatalf("Verify #1 failed: %v", err)
	}
	currentUnix.Store(baseTime.Unix() + 15)
	if err := owner.Verify(context.Background(), expiry); err != nil {
		t.Fatalf("Verify #2 failed: %v", err)
	}

	if deriveCalls != 1 {
		t.Fatalf("deriveCalls = %d, want 1 (cached credentials)", deriveCalls)
	}
	if listCalls != 2 {
		t.Fatalf("listCalls = %d, want 2", listCalls)
	}
	if len(seenTimestamps) != 2 || seenTimestamps[0] == seenTimestamps[1] {
		t.Fatalf("expected fresh L2 timestamps per Verify call, got %v", seenTimestamps)
	}
}

func TestSessionOwnerVerifyRejections(t *testing.T) {
	ownerKey, _, walletAddr, signerAddr := testSessionOwnerIdentities(t)
	apiKey, secretB64, passphrase, _ := testSessionOwnerCreds(0x3b)
	baseTime := time.Unix(1700000000, 0).UTC()
	expiry := baseTime.Add(SessionDuration).Unix()

	cases := []struct {
		name       string
		reqExpiry  int64
		respStatus int
		respBody   string
		redirect   bool
	}{
		{
			name:       "wrong-wallet",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":"0x5555555555555555555555555555555555555555","signers":[{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`, signerAddr, expiry),
		},
		{
			name:       "omitted-signers",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q}`, walletAddr),
		},
		{
			name:       "null-signers",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":null}`, walletAddr),
		},
		{
			name:       "empty-signers",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[]}`, walletAddr),
		},
		{
			name:       "duplicate-signer",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB"],"valid_until":%d},{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`, walletAddr, signerAddr, expiry, signerAddr, expiry),
		},
		{
			name:       "scope-ALL",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["ALL"],"valid_until":%d}]}`, walletAddr, signerAddr, expiry),
		},
		{
			name:       "scope-CLOB-and-COMBOSRFQ",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB","COMBOSRFQ"],"valid_until":%d}]}`, walletAddr, signerAddr, expiry),
		},
		{
			name:       "scope-empty",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":[],"valid_until":%d}]}`, walletAddr, signerAddr, expiry),
		},
		{
			name:       "scope-lowercase",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["clob"],"valid_until":%d}]}`, walletAddr, signerAddr, expiry),
		},
		{
			name:       "expiry-mismatch",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`, walletAddr, signerAddr, expiry+1),
		},
		{
			name:       "missing-valid-until",
			reqExpiry:  expiry,
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB"]}]}`, walletAddr, signerAddr),
		},
		{
			name:       "past-expiry-argument",
			reqExpiry:  baseTime.Unix(),
			respStatus: http.StatusOK,
			respBody:   fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`, walletAddr, signerAddr, baseTime.Unix()),
		},
		{
			name:       "http-500",
			reqExpiry:  expiry,
			respStatus: http.StatusInternalServerError,
			respBody:   `{"error":"internal"}`,
		},
		{
			name:      "redirect-refused",
			reqExpiry: expiry,
			redirect:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/auth/derive-api-key" {
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"apiKey":%q,"secret":%q,"passphrase":%q}`, apiKey, secretB64, passphrase)), nil
				}
				if tc.redirect {
					return redirectResponse(http.StatusFound, "https://evil.example/session-signers"), nil
				}
				return jsonResponse(tc.respStatus, tc.respBody), nil
			})
			owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
			if err != nil {
				t.Fatalf("NewSessionOwner: %v", err)
			}
			owner.now = func() time.Time { return baseTime }

			err = owner.Verify(context.Background(), tc.reqExpiry)
			if err == nil {
				t.Fatalf("Verify(%s) succeeded, want error", tc.name)
			}
			assertNoSecretLeak(t, err, ownerKey, apiKey, secretB64, passphrase)
		})
	}
}

func TestSessionOwnerChangeAuthorizeWireAndSignature(t *testing.T) {
	ownerKey, ownerAddr, walletAddr, signerAddr := testSessionOwnerIdentities(t)
	apiKey, secretB64, passphrase, _ := testSessionOwnerCreds(0x4c)
	relayerKey := "relayer-secret-key-synthetic"

	baseTime := time.Unix(1700000000, 0).UTC()
	expiry := baseTime.Add(SessionDuration).Unix()

	const (
		nonceStr = "7"
		txID     = "tx-auth-001"
	)

	var (
		deriveCalls int
		listCalls   int
		paramsCalls int
		postCalls   int
		txPollCalls int
	)

	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "clob.polymarket.com":
			if r.URL.Scheme != "https" || r.URL.RawQuery != "" {
				t.Fatalf("unexpected CLOB URL: %s", r.URL.String())
			}
			switch r.URL.Path {
			case "/auth/api-key":
				if r.Method != "POST" {
					t.Fatal("wrong enrollment verb")
				}
				return jsonResponse(400, `{"error":"already exists"}`), nil
			case "/auth/derive-api-key":
				deriveCalls++
				return jsonResponse(http.StatusOK, fmt.Sprintf(`{"apiKey":%q,"secret":%q,"passphrase":%q}`, apiKey, secretB64, passphrase)), nil
			case "/v1/user/session-signers":
				listCalls++
				if listCalls == 1 {
					// Pre-check: wallet matches, signer absent.
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"wallet":%q,"signers":[]}`, walletAddr)), nil
				}
				if listCalls == 2 {
					// First post-confirm poll: propagation lag, signer not yet visible.
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"wallet":%q,"signers":[]}`, walletAddr)), nil
				}
				// Second post-confirm poll: exact CLOB signer present.
				return jsonResponse(http.StatusOK, fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`, walletAddr, signerAddr, expiry)), nil
			default:
				t.Fatalf("unexpected CLOB path: %s", r.URL.Path)
			}

		case "relayer-v2.polymarket.com":
			if r.URL.Scheme != "https" {
				t.Fatalf("unexpected relayer scheme: %s", r.URL.String())
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/account/transactions/params":
				paramsCalls++
				if got := r.URL.Query().Get("address"); got != ownerAddr {
					t.Errorf("params address = %q, want %q", got, ownerAddr)
				}
				if got := r.URL.Query().Get("type"); got != "WALLET" {
					t.Errorf("params type = %q, want WALLET", got)
				}
				return jsonResponse(http.StatusOK, fmt.Sprintf(`{"address":"0x9999999999999999999999999999999999999999","nonce":%q}`, nonceStr)), nil

			case r.Method == http.MethodPost && r.URL.Path == "/v1/session-signers/authorizations":
				postCalls++
				if r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
				}
				if r.Header.Get("RELAYER_API_KEY") != relayerKey {
					t.Errorf("RELAYER_API_KEY mismatch")
				}
				if r.Header.Get("RELAYER_API_KEY_ADDRESS") != ownerAddr {
					t.Errorf("RELAYER_API_KEY_ADDRESS = %q, want %q", r.Header.Get("RELAYER_API_KEY_ADDRESS"), ownerAddr)
				}
				if r.Header.Get("Idempotency-Key") == "" {
					t.Errorf("missing Idempotency-Key header")
				}
				if r.Header.Get("POLY_BUILDER_API_KEY") != "" {
					t.Errorf("unexpected builder auth header")
				}

				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("read POST body: %v", err)
				}
				var req relayerAuthorizeRequest
				if err := json.Unmarshal(body, &req); err != nil {
					t.Fatalf("unmarshal POST body: %v", err)
				}
				if req.WalletAddress != walletAddr {
					t.Errorf("walletAddress = %q, want %q", req.WalletAddress, walletAddr)
				}
				if req.SessionSignerAddress != signerAddr {
					t.Errorf("sessionSignerAddress = %q, want %q", req.SessionSignerAddress, signerAddr)
				}
				if len(req.Scopes) != 1 || req.Scopes[0] != "CLOB" {
					t.Errorf("scopes = %v, want [CLOB]", req.Scopes)
				}
				if req.ValidUntil != strconv.FormatInt(expiry, 10) {
					t.Errorf("validUntil = %q, want %d", req.ValidUntil, expiry)
				}
				if req.Nonce != nonceStr {
					t.Errorf("nonce = %q, want %q", req.Nonce, nonceStr)
				}
				dl, err := strconv.ParseInt(req.Deadline, 10, 64)
				if err != nil || dl < baseTime.Unix()+10 {
					t.Errorf("deadline = %q, want >= %d", req.Deadline, baseTime.Unix()+10)
				}

				// Cryptographically verify EIP-712 DepositWallet Batch signature.
				signerBytes, _ := parseAddress(signerAddr)
				calldata := encodeAuthorizeSessionSigner(signerBytes, uint64(expiry))
				digest := independentBatchDigest(t, walletAddr, req.Nonce, req.Deadline, calldata)
				recovered := recoverEOA(t, req.Signature, digest)
				if recovered != ownerAddr {
					t.Fatalf("recovered Batch signer = %q, want %q", recovered, ownerAddr)
				}

				return jsonResponse(http.StatusAccepted, fmt.Sprintf(`{"operationId":"op-1","status":"SUBMITTED","transactionHash":"0xabc","transactionId":%q}`, txID)), nil

			case r.Method == http.MethodGet && r.URL.Path == "/v1/account/transactions/"+txID:
				txPollCalls++
				if txPollCalls == 1 {
					return jsonResponse(http.StatusBadGateway, `{}`), nil
				}
				if txPollCalls == 2 {
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"transaction_id":%q,"transaction_hash":"0xabc","state":"STATE_MINED","error_msg":null}`, txID)), nil
				}
				return jsonResponse(http.StatusOK, fmt.Sprintf(`{"transaction_id":%q,"transaction_hash":"0xabc","state":"STATE_CONFIRMED","error_msg":null}`, txID)), nil

			default:
				t.Fatalf("unexpected relayer request: %s %s", r.Method, r.URL.String())
			}

		default:
			t.Fatalf("unexpected host: %s", r.URL.Host)
		}
		return nil, nil
	})

	owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
	if err != nil {
		t.Fatalf("NewSessionOwner: %v", err)
	}
	owner.now = func() time.Time { return baseTime }
	owner.pollInterval = time.Millisecond

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := owner.Change(ctx, relayerKey, false, expiry); err != nil {
		t.Fatalf("Change(authorize) failed: %v", err)
	}
	if deriveCalls != 1 || paramsCalls != 1 || postCalls != 1 || txPollCalls != 3 || listCalls != 3 {
		t.Fatalf("call counts derive=%d params=%d post=%d txPoll=%d list=%d, want 1,1,1,3,3",
			deriveCalls, paramsCalls, postCalls, txPollCalls, listCalls)
	}
}

func TestSessionOwnerChangeAuthorizePreconditionsAndFailures(t *testing.T) {
	ownerKey, _, walletAddr, signerAddr := testSessionOwnerIdentities(t)
	apiKey, secretB64, passphrase, _ := testSessionOwnerCreds(0x5d)
	relayerKey := "relayer-secret-key-synthetic"
	baseTime := time.Unix(1700000000, 0).UTC()
	validExpiry := baseTime.Add(SessionDuration).Unix()

	t.Run("expiry-outside-window", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			t.Fatalf("unexpected network call: %s %s", r.Method, r.URL.String())
			return nil, nil
		})
		owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
		if err != nil {
			t.Fatalf("NewSessionOwner: %v", err)
		}
		owner.now = func() time.Time { return baseTime }

		for _, badExp := range []int64{
			0,
			baseTime.Unix() + 3600,
			validExpiry - int64((10 * time.Minute).Seconds()),
			validExpiry + int64((10 * time.Minute).Seconds()),
		} {
			if err := owner.Change(context.Background(), relayerKey, false, badExp); err == nil {
				t.Errorf("Change with expiry=%d succeeded, want error", badExp)
			}
		}
	})

	t.Run("invalid-relayer-key", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			t.Fatalf("unexpected network call")
			return nil, nil
		})
		owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
		if err != nil {
			t.Fatalf("NewSessionOwner: %v", err)
		}
		owner.now = func() time.Time { return baseTime }
		badRelayerKey := "bad relayer\nkey"
		err = owner.Change(context.Background(), badRelayerKey, false, validExpiry)
		if err == nil {
			t.Fatal("expected error for invalid relayer key")
		}
		assertNoSecretLeak(t, err, badRelayerKey, ownerKey)
	})

	for _, tc := range []struct {
		name     string
		listBody string
	}{
		{
			name:     "precheck-wrong-wallet",
			listBody: `{"wallet":"0x6666666666666666666666666666666666666666","signers":[]}`,
		},
		{
			name:     "precheck-omitted-signers",
			listBody: fmt.Sprintf(`{"wallet":%q}`, walletAddr),
		},
		{
			name:     "precheck-signer-already-active",
			listBody: fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`, walletAddr, signerAddr, validExpiry),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var relayerTouched bool
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "relayer-v2.polymarket.com" {
					relayerTouched = true
					t.Fatalf("relayer must not be called when pre-check fails")
				}
				if r.URL.Path == "/auth/api-key" {
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"apiKey":%q,"secret":%q,"passphrase":%q}`, apiKey, secretB64, passphrase)), nil
				}
				return jsonResponse(http.StatusOK, tc.listBody), nil
			})
			owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
			if err != nil {
				t.Fatalf("NewSessionOwner: %v", err)
			}
			owner.now = func() time.Time { return baseTime }
			if err := owner.Change(context.Background(), relayerKey, false, validExpiry); err == nil {
				t.Fatalf("Change(%s) succeeded, want error", tc.name)
			}
			if relayerTouched {
				t.Fatal("relayer was called despite failed pre-check")
			}
		})
	}

	for _, tc := range []struct {
		name      string
		txResp    string
		postCLOB  string
		txStatus  int
		cancelCtx bool
	}{
		{
			name:     "relayer-state-failed",
			txStatus: http.StatusOK,
			txResp:   `{"transaction_id":"tx-1","transaction_hash":"0x1","state":"STATE_FAILED","error_msg":"reverted"}`,
		},
		{
			name:     "relayer-state-invalid",
			txStatus: http.StatusOK,
			txResp:   `{"transaction_id":"tx-1","transaction_hash":"0x1","state":"STATE_INVALID","error_msg":null}`,
		},
		{
			name:     "relayer-tx-id-mismatch",
			txStatus: http.StatusOK,
			txResp:   `{"transaction_id":"tx-other","transaction_hash":"0x1","state":"STATE_CONFIRMED","error_msg":null}`,
		},
		{
			name:     "relayer-confirmed-with-error-msg",
			txStatus: http.StatusOK,
			txResp:   `{"transaction_id":"tx-1","transaction_hash":"0x1","state":"STATE_CONFIRMED","error_msg":"execution reverted"}`,
		},
		{
			name:     "relayer-http-500",
			txStatus: http.StatusInternalServerError,
			txResp:   `{"error":"upstream"}`,
		},
		{
			name:     "post-confirm-scope-ALL-rejected",
			txStatus: http.StatusOK,
			txResp:   `{"transaction_id":"tx-1","transaction_hash":"0x1","state":"STATE_CONFIRMED","error_msg":null}`,
			postCLOB: fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["ALL"],"valid_until":%d}]}`, walletAddr, signerAddr, validExpiry),
		},
		{
			name:      "ctx-timeout-during-relayer-poll",
			txStatus:  http.StatusOK,
			txResp:    `{"transaction_id":"tx-1","transaction_hash":"0x1","state":"STATE_NEW","error_msg":null}`,
			cancelCtx: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var listCalls int
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/auth/api-key":
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"apiKey":%q,"secret":%q,"passphrase":%q}`, apiKey, secretB64, passphrase)), nil
				case "/v1/user/session-signers":
					listCalls++
					if listCalls == 1 {
						return jsonResponse(http.StatusOK, fmt.Sprintf(`{"wallet":%q,"signers":[]}`, walletAddr)), nil
					}
					return jsonResponse(http.StatusOK, tc.postCLOB), nil
				case "/v1/account/transactions/params":
					return jsonResponse(http.StatusOK, `{"address":"0x9999999999999999999999999999999999999999","nonce":"1"}`), nil
				case "/v1/session-signers/authorizations":
					return jsonResponse(http.StatusOK, `{"operationId":"op-1","status":"SUBMITTED","transactionId":"tx-1"}`), nil
				case "/v1/account/transactions/tx-1":
					return jsonResponse(tc.txStatus, tc.txResp), nil
				default:
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
					return nil, nil
				}
			})

			owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
			if err != nil {
				t.Fatalf("NewSessionOwner: %v", err)
			}
			owner.now = func() time.Time { return baseTime }
			owner.pollInterval = time.Millisecond

			ctx := context.Background()
			if tc.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 15*time.Millisecond)
				defer cancel()
			}

			err = owner.Change(ctx, relayerKey, false, validExpiry)
			if err == nil {
				t.Fatalf("Change(%s) succeeded, want error", tc.name)
			}
			if tc.cancelCtx && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected DeadlineExceeded, got %v", err)
			}
			assertNoSecretLeak(t, err, ownerKey, relayerKey, apiKey, secretB64, passphrase)
		})
	}
}

func TestSessionOwnerChangeRevokeFlowAndFailClosed(t *testing.T) {
	ownerKey, ownerAddr, walletAddr, signerAddr := testSessionOwnerIdentities(t)
	apiKey, secretB64, passphrase, _ := testSessionOwnerCreds(0x6e)
	relayerKey := "relayer-secret-key-revoke"
	baseTime := time.Unix(1700000000, 0).UTC()

	t.Run("nonzero-expiry-rejected", func(t *testing.T) {
		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			t.Fatalf("unexpected network call")
			return nil, nil
		})
		owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
		if err != nil {
			t.Fatalf("NewSessionOwner: %v", err)
		}
		if err := owner.Change(context.Background(), relayerKey, true, baseTime.Add(SessionDuration).Unix()); err == nil {
			t.Fatal("expected error for non-zero revocation expiry")
		}
	})

	t.Run("happy-path-no-creds-before-relayer", func(t *testing.T) {
		var (
			relayerConfirmed bool
			deriveCalls      int
			listCalls        int
			txPollCalls      int
		)
		const txID = "tx-revoke-001"

		tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Host {
			case "clob.polymarket.com":
				if !relayerConfirmed {
					t.Fatalf("CLOB %s called before relayer revocation confirmed", r.URL.Path)
				}
				switch r.URL.Path {
				case "/auth/derive-api-key":
					deriveCalls++
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"apiKey":%q,"secret":%q,"passphrase":%q}`, apiKey, secretB64, passphrase)), nil
				case "/v1/user/session-signers":
					listCalls++
					if listCalls == 1 {
						return jsonResponse(http.StatusTooManyRequests, `{}`), nil
					}
					if listCalls == 2 {
						// Still visible after recovery -> keep polling.
						return jsonResponse(http.StatusOK, fmt.Sprintf(`{"wallet":%q,"signers":[{"address":%q,"scopes":["CLOB"],"valid_until":%d}]}`, walletAddr, signerAddr, baseTime.Unix()+1000)), nil
					}
					// Absent on final poll (explicit empty array).
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"wallet":%q,"signers":[]}`, walletAddr)), nil
				default:
					t.Fatalf("unexpected CLOB path: %s", r.URL.Path)
				}

			case "relayer-v2.polymarket.com":
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/v1/account/transactions/params":
					return jsonResponse(http.StatusOK, `{"address":"0x9999999999999999999999999999999999999999","nonce":"0"}`), nil

				case r.Method == http.MethodPost && r.URL.Path == "/v1/session-signers/revocations":
					if r.Header.Get("RELAYER_API_KEY") != relayerKey ||
						r.Header.Get("RELAYER_API_KEY_ADDRESS") != ownerAddr ||
						r.Header.Get("Idempotency-Key") == "" {
						t.Errorf("missing expected relayer headers")
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Fatalf("read body: %v", err)
					}
					var raw map[string]any
					if err := json.Unmarshal(body, &raw); err != nil {
						t.Fatalf("unmarshal raw body: %v", err)
					}
					if _, hasScopes := raw["scopes"]; hasScopes {
						t.Errorf("revocation body must not include scopes")
					}
					if _, hasValidUntil := raw["validUntil"]; hasValidUntil {
						t.Errorf("revocation body must not include validUntil")
					}

					var req relayerRevokeRequest
					if err := json.Unmarshal(body, &req); err != nil {
						t.Fatalf("unmarshal revoke body: %v", err)
					}
					if req.WalletAddress != walletAddr || req.SessionSignerAddress != signerAddr || req.Nonce != "0" {
						t.Errorf("unexpected revoke body: %+v", req)
					}

					signerBytes, _ := parseAddress(signerAddr)
					calldata := encodeRevokeSessionSigner(signerBytes)
					digest := independentBatchDigest(t, walletAddr, req.Nonce, req.Deadline, calldata)
					if got := recoverEOA(t, req.Signature, digest); got != ownerAddr {
						t.Fatalf("recovered revoke Batch signer = %q, want %q", got, ownerAddr)
					}

					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"fenced":true,"operationId":"op-r1","status":"SUBMITTED","transactionId":%q}`, txID)), nil

				case r.Method == http.MethodGet && r.URL.Path == "/v1/account/transactions/"+txID:
					txPollCalls++
					if txPollCalls == 1 {
						return jsonResponse(http.StatusOK, fmt.Sprintf(`{"transaction_id":%q,"transaction_hash":"0xdef","state":"STATE_NEW","error_msg":null}`, txID)), nil
					}
					relayerConfirmed = true
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"transaction_id":%q,"transaction_hash":"0xdef","state":"STATE_CONFIRMED","error_msg":null}`, txID)), nil

				default:
					t.Fatalf("unexpected relayer request: %s %s", r.Method, r.URL.String())
				}
			default:
				t.Fatalf("unexpected host: %s", r.URL.Host)
			}
			return nil, nil
		})

		owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
		if err != nil {
			t.Fatalf("NewSessionOwner: %v", err)
		}
		owner.now = func() time.Time { return baseTime }
		owner.pollInterval = time.Millisecond

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if err := owner.Change(ctx, relayerKey, true, 0); err != nil {
			t.Fatalf("Change(revoke) failed: %v", err)
		}
		if deriveCalls != 1 || listCalls != 3 || txPollCalls != 2 {
			t.Fatalf("counts derive=%d list=%d txPoll=%d, want 1,3,2", deriveCalls, listCalls, txPollCalls)
		}
	})

	for _, tc := range []struct {
		name         string
		deriveStatus int
		listBody     string
	}{
		{
			name:         "creds-fail-after-relayer-confirmed-no-false-revoked",
			deriveStatus: http.StatusInternalServerError,
		},
		{
			name:         "omitted-signers-no-false-revoked",
			deriveStatus: http.StatusOK,
			listBody:     fmt.Sprintf(`{"wallet":%q}`, walletAddr),
		},
		{
			name:         "null-signers-no-false-revoked",
			deriveStatus: http.StatusOK,
			listBody:     fmt.Sprintf(`{"wallet":%q,"signers":null}`, walletAddr),
		},
		{
			name:         "wrong-wallet-no-false-revoked",
			deriveStatus: http.StatusOK,
			listBody:     `{"wallet":"0x7777777777777777777777777777777777777777","signers":[]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var relayerSubmitted bool
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/v1/account/transactions/params":
					return jsonResponse(http.StatusOK, `{"address":"0x9999999999999999999999999999999999999999","nonce":"2"}`), nil
				case "/v1/session-signers/revocations":
					relayerSubmitted = true
					return jsonResponse(http.StatusOK, `{"fenced":true,"operationId":"op-r2","status":"SUBMITTED","transactionId":"tx-r2"}`), nil
				case "/v1/account/transactions/tx-r2":
					return jsonResponse(http.StatusOK, `{"transaction_id":"tx-r2","transaction_hash":"0x2","state":"STATE_CONFIRMED","error_msg":null}`), nil
				case "/auth/derive-api-key":
					if tc.deriveStatus != http.StatusOK {
						return jsonResponse(tc.deriveStatus, `{"error":"unavailable"}`), nil
					}
					return jsonResponse(http.StatusOK, fmt.Sprintf(`{"apiKey":%q,"secret":%q,"passphrase":%q}`, apiKey, secretB64, passphrase)), nil
				case "/v1/user/session-signers":
					return jsonResponse(http.StatusOK, tc.listBody), nil
				default:
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
					return nil, nil
				}
			})

			owner, err := NewSessionOwner(tr, ownerKey, walletAddr, signerAddr)
			if err != nil {
				t.Fatalf("NewSessionOwner: %v", err)
			}
			owner.now = func() time.Time { return baseTime }
			owner.pollInterval = time.Millisecond

			err = owner.Change(context.Background(), relayerKey, true, 0)
			if err == nil {
				t.Fatalf("Change(revoke, %s) returned nil, must fail closed", tc.name)
			}
			if !relayerSubmitted {
				t.Fatalf("relayer revocation was not submitted before CLOB confirmation")
			}
			assertNoSecretLeak(t, err, ownerKey, relayerKey, apiKey, secretB64, passphrase)
		})
	}
}
