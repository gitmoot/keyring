package evm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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

func signedSessionOrder(key string, order Grant, now time.Time) (json.RawMessage, string, error) {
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
	raw, err := signedSessionOrderWithSalt(priv, eoa, order, now, salt)
	if err != nil {
		return nil, "", err
	}
	return raw, sessionAddr, nil
}

func signedSessionOrderWithSalt(priv *btcec.PrivateKey, eoa [20]byte, order Grant, now time.Time, salt int64) (json.RawMessage, error) {
	return buildSignedOrder(priv, eoa, order, now, salt, "0", true)
}

// submitSession signs order under the session EOA key with a Deposit Wallet
// POLY_1271 + ERC-6492 session envelope, submits POST /order as a fixed
// post-only GTC order (deferExec=false, expiration="0") authenticated with
// auth's L2 HMAC headers under POLY_ADDRESS=session EOA, and returns only the
// validated canonical 0x order ID.
func submitSession(ctx context.Context, client *http.Client, key string, auth sessionCredentials, order Grant, now time.Time) (string, error) {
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

	orderJSON, sessionAddr, err := signedSessionOrder(key, order, now)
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

	ts := strconv.FormatInt(now.Unix(), 10)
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

	respBody, err := doRequest(ctx, httpClient, req, "place order", http.StatusOK, http.StatusCreated)
	if err != nil {
		return "", err
	}

	var parsed placeOrderResponse
	if err := decodeSingleJSONObject(respBody, &parsed); err != nil {
		return "", errors.New("evm: invalid order response")
	}
	if parsed.Success == nil || !*parsed.Success || parsed.ErrorMsg != "" {
		return "", errors.New("evm: order rejected")
	}
	if !ValidOrderID(parsed.OrderID) {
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
