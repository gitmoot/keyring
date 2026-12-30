package evm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

var erc6492Magic = [32]byte{
	0x64, 0x92, 0x64, 0x92, 0x64, 0x92, 0x64, 0x92,
	0x64, 0x92, 0x64, 0x92, 0x64, 0x92, 0x64, 0x92,
	0x64, 0x92, 0x64, 0x92, 0x64, 0x92, 0x64, 0x92,
	0x64, 0x92, 0x64, 0x92, 0x64, 0x92, 0x64, 0x92,
}

// wrapSessionSignature wraps a POLY_1271 Deposit Wallet signature in the
// Polymarket session signer ERC-6492 envelope:
//
//	abi.encode(bytes32(uint256(uint160(sessionEOA))), bytes32(0), depositSig) || erc6492Magic
func wrapSessionSignature(sessionEOA [20]byte, depositSig []byte) []byte {
	signerWord := encodeAddress(sessionEOA)
	var zeroWord [32]byte
	offsetWord := encodeUint64(96)
	lenWord := encodeUint64(uint64(len(depositSig)))

	pad := (32 - len(depositSig)%32) % 32
	out := make([]byte, 0, 32*4+len(depositSig)+pad+len(erc6492Magic))
	out = append(out, signerWord[:]...)
	out = append(out, zeroWord[:]...)
	out = append(out, offsetWord[:]...)
	out = append(out, lenWord[:]...)
	out = append(out, depositSig...)
	for i := 0; i < pad; i++ {
		out = append(out, 0)
	}
	out = append(out, erc6492Magic[:]...)
	return out
}

func signedSessionOrder(key string, order Grant, now time.Time, bind func(string) bool) (json.RawMessage, string, error) {
	if now.IsZero() || now.Unix() <= 0 {
		return nil, "", errInvalidTime
	}
	if !ValidAddress(order.Signer) {
		return nil, "", errors.New("signer must be a nonzero checksummed EVM address")
	}
	priv, err := parsePrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	defer priv.Zero()

	eoa := pubKeyAddress(priv.PubKey())
	if eoa == ([20]byte{}) {
		return nil, "", errInvalidKey
	}
	sessionAddr := checksumAddress(eoa)
	if sessionAddr != order.Signer {
		return nil, "", errSignerMatch
	}

	salt, err := randomSafeSalt()
	if err != nil {
		return nil, "", err
	}
	raw, err := signedSessionOrderWithSalt(priv, eoa, order, now, salt, bind)
	if err != nil {
		return nil, "", err
	}
	return raw, sessionAddr, nil
}

func signedSessionOrderWithSalt(priv *btcec.PrivateKey, eoa [20]byte, order Grant, now time.Time, salt int64, bind func(string) bool) (json.RawMessage, error) {
	return buildSignedOrder(priv, eoa, order, now, salt, "0", true, bind)
}

var errDefiniteRefusal = errors.New("evm: session order refused")

// A refusal unlocks the next order, so only accept an exact negative
// envelope and a known no-placement reason. Extra fields (even an empty
// order ID), duplicate keys and unknown errors require reconciliation.
func sessionOrderResult(status int, body []byte) (placeOrderResponse, error) {
	var result placeOrderResponse
	unknown := errors.New("evm: unconfirmed session order")
	if status != http.StatusOK && status != http.StatusCreated && status != http.StatusBadRequest {
		return result, unknown
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return result, unknown
	}
	seen := make(map[string]bool)
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok || seen[name] {
			return result, unknown
		}
		seen[name] = true
		switch name {
		case "success":
			err = d.Decode(&result.Success)
		case "error", "errorMsg":
			if seen["error"] && seen["errorMsg"] {
				return result, unknown
			}
			err = d.Decode(&result.ErrorMsg)
		case "orderID":
			err = d.Decode(&result.OrderID)
		default:
			if strings.EqualFold(name, "success") || strings.EqualFold(name, "error") || strings.EqualFold(name, "errorMsg") || strings.EqualFold(name, "orderID") {
				return result, unknown
			}
			var extra json.RawMessage
			err = d.Decode(&extra)
		}
		if err != nil {
			return result, unknown
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return result, unknown
	}
	if status != http.StatusBadRequest && result.Success != nil && *result.Success && result.ErrorMsg == "" && !seen["error"] {
		return result, nil
	}
	if status == http.StatusBadRequest && len(seen) == 1 && seen["error"] ||
		status == http.StatusOK && len(seen) == 2 && seen["errorMsg"] && result.Success != nil && !*result.Success {
		switch result.ErrorMsg {
		case "invalid post-only order: order crosses book", "not enough balance / allowance",
			"account is frozen", "account is paused", "account is not registered",
			"open order limit reached", "invalid expiration":
			return result, errDefiniteRefusal
		}
	}
	return result, unknown
}

// submitSession signs order under the session EOA key with a Deposit Wallet
// POLY_1271 + ERC-6492 session envelope, submits POST /order as a fixed
// post-only GTC order (deferExec=false, expiration="0") authenticated with
// auth's L2 HMAC headers under POLY_ADDRESS=session EOA, and returns only the
// validated canonical 0x order ID.
func submitSession(ctx context.Context, client *http.Client, key string, auth sessionCredentials, order Grant, now time.Time, bind func(string) bool) (string, error) {
	if ctx == nil {
		return "", errors.New("evm: context required")
	}
	if client == nil || client.Transport == nil {
		return "", errors.New("evm: transport required")
	}
	if now.IsZero() || now.Unix() <= 0 {
		return "", errors.New("evm: timestamp required")
	}
	if !validHeaderToken(auth.creds.APIKey, maxHeaderValue) ||
		!validHeaderToken(auth.creds.Passphrase, maxHeaderValue) ||
		len(auth.secret) == 0 {
		return "", errors.New("evm: invalid session credentials")
	}

	var candidate string
	orderJSON, sessionAddr, err := signedSessionOrder(key, order, now, func(id string) bool {
		candidate = id
		return bind != nil && bind(id) && ctx.Err() == nil
	})
	if err != nil {
		return "", err
	}

	payload := placeOrderRequest{
		Order:     orderJSON,
		Owner:     auth.creds.APIKey,
		OrderType: "GTC",
		PostOnly:  true,
		DeferExec: false,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", errors.New("evm: failed to encode order request")
	}

	// The order timestamp is committed to its hash. L2 authentication
	// instead dates the request after the monitor and durable write.
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	l2Sig := computeL2HMAC(auth.secret, ts, http.MethodPost, orderPath, bodyBytes)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, clobOrigin+orderPath, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", errors.New("evm: failed to build order request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	setL2Headers(req.Header, sessionAddr, ts, l2Sig, auth.creds)

	httpClient := newHTTPClient(client.Transport)
	httpClient.Timeout = client.Timeout

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", errors.New("evm: session order unconfirmed")
	}
	defer resp.Body.Close()
	respBody, err := readBoundedBody(resp.Body)
	if err != nil {
		return "", err
	}
	parsed, err := sessionOrderResult(resp.StatusCode, respBody)
	if err != nil {
		return "", err
	}
	if !ValidOrderID(parsed.OrderID) || parsed.OrderID != candidate {
		return "", errors.New("evm: invalid order ID in response")
	}
	if reflectsCredential(parsed.OrderID, auth.creds, auth.secret, key, auth.l1, l2Sig, orderJSON) {
		return "", errors.New("evm: invalid order ID in response")
	}
	if l2Raw, err := base64.URLEncoding.DecodeString(l2Sig); err == nil && len(l2Raw) > 0 {
		if strings.Contains(hex.EncodeToString(l2Raw), parsed.OrderID[2:]) {
			return "", errors.New("evm: invalid order ID in response")
		}
	}
	return parsed.OrderID, nil
}
