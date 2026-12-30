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
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	clobOrigin      = "https://clob.polymarket.com"
	derivePath      = "/auth/derive-api-key"
	orderPath       = "/order"
	ordersPath      = "/orders"
	orderLookupBase = "/data/order/"

	maxResponseBytes = 16 << 10
	maxHeaderValue   = 256
	maxSecretValue   = 512
)

type apiCreds struct {
	APIKey     string `json:"apiKey"`
	Secret     string `json:"secret"`
	Passphrase string `json:"passphrase"`
}

type placeOrderRequest struct {
	Order     json.RawMessage `json:"order"`
	Owner     string          `json:"owner"`
	OrderType string          `json:"orderType"`
	PostOnly  bool            `json:"postOnly"`
	DeferExec bool            `json:"deferExec"`
}

type placeOrderResponse struct {
	Success  *bool  `json:"success"`
	ErrorMsg string `json:"errorMsg"`
	OrderID  string `json:"orderID"`
}

type cancelOrdersResponse struct {
	Canceled    []string          `json:"canceled"`
	NotCanceled map[string]string `json:"not_canceled"`
}

type lookupOrderResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// ValidOrderID reports whether id is a canonical nonzero 32-byte lowercase hex
// order identifier (0x followed by 64 lowercase hex digits).
func ValidOrderID(id string) bool {
	if len(id) != 66 || id[0] != '0' || id[1] != 'x' {
		return false
	}
	nonZero := false
	for i := 2; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			nonZero = true
		}
	}
	return nonZero
}

// Place derives short-lived Polymarket CLOB L2 credentials using key, signs
// grant as a passive post-only GTD order, submits it to the fixed Polymarket
// CLOB origin, and returns only the validated canonical 0x order ID.
func Place(ctx context.Context, tr http.RoundTripper, key string, grant Grant, now time.Time) (string, error) {
	if err := validateCallArgs(ctx, tr, now); err != nil {
		return "", err
	}
	addr, err := Address(key)
	if err != nil {
		return "", errors.New("evm: invalid signing key")
	}
	orderJSON, err := signedOrder(key, grant, now)
	if err != nil {
		return "", err
	}

	client := newHTTPClient(tr)
	creds, secretBytes, l1Sig, err := deriveCredentials(ctx, client, key, addr, now)
	if err != nil {
		return "", err
	}
	defer clear(secretBytes)

	payload := placeOrderRequest{
		Order:     orderJSON,
		Owner:     creds.APIKey,
		OrderType: "GTD",
		PostOnly:  true,
		DeferExec: false,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", errors.New("evm: failed to encode order request")
	}

	ts := strconv.FormatInt(now.Unix(), 10)
	l2Sig := computeL2HMAC(secretBytes, ts, http.MethodPost, orderPath, bodyBytes)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, clobOrigin+orderPath, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", errors.New("evm: failed to build order request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	setL2Headers(req.Header, addr, ts, l2Sig, creds)

	respBody, err := doRequest(ctx, client, req, "place order", http.StatusOK, http.StatusCreated)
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
	if reflectsCredential(parsed.OrderID, creds, secretBytes, key, l1Sig, l2Sig, orderJSON) {
		return "", errors.New("evm: invalid order ID in response")
	}
	return parsed.OrderID, nil
}

// Cancel derives short-lived Polymarket CLOB L2 credentials using key and
// cancels the single validated orderID at the fixed Polymarket CLOB origin.
func Cancel(ctx context.Context, tr http.RoundTripper, key, orderID string, now time.Time) error {
	if err := validateCallArgs(ctx, tr, now); err != nil {
		return err
	}
	if !ValidOrderID(orderID) {
		return errors.New("evm: invalid order ID")
	}
	addr, err := Address(key)
	if err != nil {
		return errors.New("evm: invalid signing key")
	}

	client := newHTTPClient(tr)
	creds, secretBytes, _, err := deriveCredentials(ctx, client, key, addr, now)
	if err != nil {
		return err
	}
	defer clear(secretBytes)

	bodyBytes, err := json.Marshal([]string{orderID})
	if err != nil {
		return errors.New("evm: failed to encode cancel request")
	}

	ts := strconv.FormatInt(now.Unix(), 10)
	l2Sig := computeL2HMAC(secretBytes, ts, http.MethodDelete, ordersPath, bodyBytes)

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, clobOrigin+ordersPath, bytes.NewReader(bodyBytes))
	if err != nil {
		return errors.New("evm: failed to build cancel request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	setL2Headers(req.Header, addr, ts, l2Sig, creds)

	respBody, err := doRequest(ctx, client, req, "cancel order", http.StatusOK)
	if err != nil {
		return err
	}

	var parsed cancelOrdersResponse
	if err := decodeSingleJSONObject(respBody, &parsed); err != nil {
		return errors.New("evm: invalid cancel response")
	}
	if len(parsed.NotCanceled) > 0 || len(parsed.Canceled) != 1 || parsed.Canceled[0] != orderID {
		return errors.New("evm: order cancel rejected")
	}
	return nil
}

// Lookup derives short-lived Polymarket CLOB L2 credentials using key, fetches
// GET /data/order/{id} for a single validated orderID at the fixed Polymarket
// CLOB origin, verifies the returned ID matches orderID, and returns only a
// known canonical order status enum value.
func Lookup(ctx context.Context, tr http.RoundTripper, key, orderID string, now time.Time) (string, error) {
	if err := validateCallArgs(ctx, tr, now); err != nil {
		return "", err
	}
	if !ValidOrderID(orderID) {
		return "", errors.New("evm: invalid order ID")
	}
	addr, err := Address(key)
	if err != nil {
		return "", errors.New("evm: invalid signing key")
	}

	client := newHTTPClient(tr)
	creds, secretBytes, _, err := deriveCredentials(ctx, client, key, addr, now)
	if err != nil {
		return "", err
	}
	defer clear(secretBytes)

	path := orderLookupBase + orderID
	ts := strconv.FormatInt(now.Unix(), 10)
	l2Sig := computeL2HMAC(secretBytes, ts, http.MethodGet, path, nil)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clobOrigin+path, nil)
	if err != nil {
		return "", errors.New("evm: failed to build lookup request")
	}
	req.Header.Set("Accept", "application/json")
	setL2Headers(req.Header, addr, ts, l2Sig, creds)

	respBody, err := doRequest(ctx, client, req, "lookup order", http.StatusOK)
	if err != nil {
		return "", err
	}

	var parsed lookupOrderResponse
	if err := decodeSingleJSONObject(respBody, &parsed); err != nil {
		return "", errors.New("evm: invalid lookup response")
	}
	if parsed.ID != orderID {
		return "", errors.New("evm: order ID mismatch in lookup response")
	}
	status, ok := normalizeOrderStatus(parsed.Status)
	if !ok {
		return "", errors.New("evm: unknown order status")
	}
	return status, nil
}

func normalizeOrderStatus(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "live":
		return "live", true
	case "matched":
		return "matched", true
	case "invalid":
		return "invalid", true
	case "canceled", "cancelled":
		return "canceled", true
	case "delayed":
		return "delayed", true
	case "unmatched":
		return "unmatched", true
	case "expired":
		return "expired", true
	case "canceled_market_resolved", "cancelled_market_resolved":
		return "canceled_market_resolved", true
	default:
		return "", false
	}
}

func validateCallArgs(ctx context.Context, tr http.RoundTripper, now time.Time) error {
	if ctx == nil {
		return errors.New("evm: context required")
	}
	if tr == nil {
		return errors.New("evm: transport required")
	}
	if now.Unix() <= 0 {
		return errors.New("evm: timestamp required")
	}
	return nil
}

func newHTTPClient(tr http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func deriveCredentials(ctx context.Context, client *http.Client, key, addr string, now time.Time) (apiCreds, []byte, string, error) {
	return credentials(ctx, client, key, addr, now, false)
}

func credentials(ctx context.Context, client *http.Client, key, addr string, now time.Time, allowCreate bool) (apiCreds, []byte, string, error) {
	sig, err := authSignature(key, now)
	if err != nil {
		return apiCreds{}, nil, "", errors.New("evm: failed to sign auth request")
	}
	ts := strconv.FormatInt(now.Unix(), 10)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clobOrigin+derivePath, nil)
	if err != nil {
		return apiCreds{}, nil, "", errors.New("evm: failed to build derive request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("POLY_ADDRESS", addr)
	req.Header.Set("POLY_TIMESTAMP", ts)
	req.Header.Set("POLY_NONCE", "0")
	req.Header.Set("POLY_SIGNATURE", sig)

	var respBody []byte
	if allowCreate {
		respBody, err = provisionResponse(ctx, client, req)
	} else {
		respBody, err = doRequest(ctx, client, req, "derive api key", http.StatusOK)
	}
	if err != nil {
		return apiCreds{}, nil, "", err
	}

	var creds apiCreds
	if err := decodeSingleJSONObject(respBody, &creds); err != nil {
		return apiCreds{}, nil, "", errors.New("evm: invalid derive response")
	}
	if !validHeaderToken(creds.APIKey, maxHeaderValue) || !validHeaderToken(creds.Passphrase, maxHeaderValue) {
		return apiCreds{}, nil, "", errors.New("evm: invalid derived credentials")
	}
	secretBytes, err := decodeAPISecret(creds.Secret)
	if err != nil {
		return apiCreds{}, nil, "", errors.New("evm: invalid derived credentials")
	}
	return creds, secretBytes, sig, nil
}

func doRequest(ctx context.Context, client *http.Client, req *http.Request, op string, okStatuses ...int) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("evm: %s: %w", op, ctxErr)
		}
		return nil, fmt.Errorf("evm: %s request failed", op)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("evm: %s redirect refused", op)
	}
	if !slices.Contains(okStatuses, resp.StatusCode) {
		return nil, fmt.Errorf("evm: %s failed: status %d", op, resp.StatusCode)
	}
	return readBoundedBody(resp.Body)
}

func readBoundedBody(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	if err != nil {
		return nil, errors.New("evm: failed to read upstream response")
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("evm: upstream response too large")
	}
	return data, nil
}

func decodeSingleJSONObject(data []byte, dst any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func setL2Headers(h http.Header, addr, ts, sig string, creds apiCreds) {
	h.Set("POLY_ADDRESS", addr)
	h.Set("POLY_TIMESTAMP", ts)
	h.Set("POLY_SIGNATURE", sig)
	h.Set("POLY_API_KEY", creds.APIKey)
	h.Set("POLY_PASSPHRASE", creds.Passphrase)
}

func validHeaderToken(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func decodeAPISecret(s string) ([]byte, error) {
	if !validHeaderToken(s, maxSecretValue) {
		return nil, errors.New("invalid secret")
	}
	hasURL := strings.ContainsAny(s, "-_")
	hasStd := strings.ContainsAny(s, "+/")
	if hasURL && hasStd {
		return nil, errors.New("mixed base64 alphabet")
	}
	padded := strings.ContainsRune(s, '=')
	var (
		decoded []byte
		err     error
	)
	switch {
	case hasStd && padded:
		decoded, err = base64.StdEncoding.DecodeString(s)
	case hasStd && !padded:
		decoded, err = base64.RawStdEncoding.DecodeString(s)
	case padded:
		decoded, err = base64.URLEncoding.DecodeString(s)
	default:
		decoded, err = base64.RawURLEncoding.DecodeString(s)
	}
	if err != nil || len(decoded) == 0 {
		return nil, errors.New("invalid base64 secret")
	}
	return decoded, nil
}

func computeL2HMAC(secret []byte, timestamp, method, path string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte(method))
	mac.Write([]byte(path))
	mac.Write(body)
	return base64.URLEncoding.EncodeToString(mac.Sum(nil))
}

func reflectsCredential(orderID string, creds apiCreds, secretBytes []byte, key, l1Sig, l2Sig string, orderJSON json.RawMessage) bool {
	rawHex := orderID[2:]
	secretHex := hex.EncodeToString(secretBytes)
	for _, candidate := range []string{
		creds.APIKey,
		creds.Secret,
		creds.Passphrase,
		secretHex,
		key,
		l1Sig,
		l2Sig,
		string(orderJSON),
	} {
		if candidate == "" {
			continue
		}
		if strings.Contains(strings.ToLower(candidate), rawHex) {
			return true
		}
	}
	return false
}
