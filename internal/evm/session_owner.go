package evm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	relayerOrigin             = "https://relayer-v2.polymarket.com"
	sessionSignersPath        = "/v1/user/session-signers"
	relayerParamsPath         = "/v1/account/transactions/params"
	relayerAuthorizationsPath = "/v1/session-signers/authorizations"
	relayerRevocationsPath    = "/v1/session-signers/revocations"
	relayerTransactionBase    = "/v1/account/transactions/"

	sessionScopeCLOB = "CLOB"
	// SessionDuration matches @polymarket/client's SESSION_KEY_LIFETIME_SECONDS,
	// not the rounded "180 days" in the API overview.
	SessionDuration          = 4315 * time.Hour
	authorizeExpiryTolerance = 5 * time.Minute
	batchDeadlineDuration    = 5 * time.Minute
	defaultPollInterval      = 2 * time.Second

	callTypeString  = "Call(address target,uint256 value,bytes data)"
	batchTypeString = "Batch(address wallet,uint256 nonce,uint256 deadline,Call[] calls)" + callTypeString
)

var (
	callTypeHash                   = keccak256([]byte(callTypeString))
	batchTypeHash                  = keccak256([]byte(batchTypeString))
	authorizeSessionSignerSelector = functionSelector("authorizeSessionSigner(address,uint256)")
	revokeSessionSignerSelector    = functionSelector("revokeSessionSigner(address)")

	errSessionSignerAbsent = errors.New("evm: session signer not active")
)

// SessionOwner manages Polymarket Deposit Wallet session-signer authorization,
// revocation, and CLOB confirmation using the Deposit Wallet Owner's key.
type SessionOwner struct {
	client      *http.Client
	key         string
	ownerAddr   string
	walletAddr  string
	walletBytes [20]byte
	signerAddr  string
	signerBytes [20]byte

	now          func() time.Time
	pollInterval time.Duration

	mu    sync.Mutex
	creds sessionCredentials
}

type sessionSignersResponse struct {
	Wallet  string               `json:"wallet"`
	Signers []sessionSignerEntry `json:"signers"`
}

type sessionSignerEntry struct {
	Address    string   `json:"address"`
	Scopes     []string `json:"scopes"`
	ValidUntil *int64   `json:"valid_until"`
}

type relayerParamsResponse struct {
	Address string `json:"address"`
	Nonce   string `json:"nonce"`
}

type relayerAuthorizeRequest struct {
	WalletAddress        string   `json:"walletAddress"`
	SessionSignerAddress string   `json:"sessionSignerAddress"`
	Scopes               []string `json:"scopes"`
	ValidUntil           string   `json:"validUntil"`
	Nonce                string   `json:"nonce"`
	Deadline             string   `json:"deadline"`
	Signature            string   `json:"signature"`
}

type relayerRevokeRequest struct {
	WalletAddress        string `json:"walletAddress"`
	SessionSignerAddress string `json:"sessionSignerAddress"`
	Nonce                string `json:"nonce"`
	Deadline             string `json:"deadline"`
	Signature            string `json:"signature"`
}

type relayerSubmitResponse struct {
	Fenced          bool   `json:"fenced"`
	OperationID     string `json:"operationId"`
	Status          string `json:"status"`
	TransactionHash string `json:"transactionHash"`
	TransactionID   string `json:"transactionId"`
}

type relayerTransactionResponse struct {
	TransactionID   string  `json:"transaction_id"`
	TransactionHash string  `json:"transaction_hash"`
	State           string  `json:"state"`
	ErrorMsg        *string `json:"error_msg"`
}

// NewSessionOwner validates the tagged owner signing key and EIP-55 deposit
// wallet and session signer addresses, requiring all three identities to be
// distinct.
func NewSessionOwner(tr http.RoundTripper, key, wallet, signer string) (*SessionOwner, error) {
	if tr == nil {
		return nil, errors.New("evm: transport required")
	}
	ownerAddr, err := Address(key)
	if err != nil {
		return nil, errors.New("evm: invalid signing key")
	}
	ownerBytes, err := parseAddress(ownerAddr)
	if err != nil {
		return nil, errors.New("evm: invalid signing key")
	}
	walletBytes, err := parseAddress(wallet)
	if err != nil {
		return nil, errors.New("evm: invalid deposit wallet address")
	}
	signerBytes, err := parseAddress(signer)
	if err != nil {
		return nil, errors.New("evm: invalid session signer address")
	}
	if ownerBytes == walletBytes || ownerBytes == signerBytes || walletBytes == signerBytes {
		return nil, errors.New("evm: owner, deposit wallet, and session signer addresses must be distinct")
	}

	return &SessionOwner{
		client:       newHTTPClient(tr),
		key:          key,
		ownerAddr:    ownerAddr,
		walletAddr:   wallet,
		walletBytes:  walletBytes,
		signerAddr:   signer,
		signerBytes:  signerBytes,
		now:          time.Now,
		pollInterval: defaultPollInterval,
	}, nil
}

// Verify checks via a fresh owner L2 GET /v1/user/session-signers call (using
// in-memory cached owner CLOB credentials) that the CLOB reports the exact
// Deposit Wallet with the session signer uniquely present, scoped only to
// CLOB, and with a future valid_until equal to expiry.
func (o *SessionOwner) Verify(ctx context.Context, expiry int64) error {
	if o == nil {
		return errors.New("evm: session owner required")
	}
	if ctx == nil {
		return errors.New("evm: context required")
	}
	if expiry <= o.currentTime().Unix() {
		return errors.New("evm: session expiry must be in the future")
	}

	resp, err := o.fetchSessionSigners(ctx, false)
	if err != nil {
		return err
	}
	return o.checkAuthorized(resp, expiry, o.currentTime().Unix())
}

// ValidateRelayerKey checks the header format locally, not venue acceptance.
func ValidateRelayerKey(key string) error {
	if !validHeaderToken(key, maxSecretValue) {
		return errors.New("evm: invalid relayer API key")
	}
	return nil
}

// Change authorizes (revoke=false) or revokes (revoke=true) the session signer
// through the fixed Polymarket Relayer API using a Relayer API key and a typed
// EIP-712 DepositWallet Batch signature, then polls until the matching relayer
// transaction is confirmed and CLOB state reflects the change.
func (o *SessionOwner) Change(ctx context.Context, relayerKey string, revoke bool, expiry int64) error {
	if o == nil {
		return errors.New("evm: session owner required")
	}
	if ctx == nil {
		return errors.New("evm: context required")
	}
	if err := ValidateRelayerKey(relayerKey); err != nil {
		return err
	}

	now := o.currentTime()
	if revoke {
		if expiry != 0 {
			return errors.New("evm: revocation expiry must be zero")
		}
	} else {
		if err := validateAuthorizeExpiry(now, expiry); err != nil {
			return err
		}
		resp, err := o.fetchSessionSigners(ctx, true)
		if err != nil {
			return err
		}
		if err := o.checkAbsent(resp); err != nil {
			return err
		}
	}

	nonce, err := o.fetchWalletNonce(ctx)
	if err != nil {
		return err
	}

	var calldata []byte
	if revoke {
		calldata = encodeRevokeSessionSigner(o.signerBytes)
	} else {
		calldata = encodeAuthorizeSessionSigner(o.signerBytes, uint64(expiry))
	}

	deadline := o.currentTime().Add(batchDeadlineDuration).Unix()
	if deadline <= 0 {
		return errors.New("evm: invalid batch deadline")
	}

	sigHex, err := signDepositWalletBatch(o.key, o.walletBytes, nonce, uint64(deadline), calldata)
	if err != nil {
		return errors.New("evm: failed to sign session signer batch")
	}

	idempotencyKey, err := newIdempotencyKey()
	if err != nil {
		return errors.New("evm: failed to generate idempotency key")
	}

	txID, err := o.submitRelayerChange(ctx, relayerKey, revoke, expiry, nonce, deadline, sigHex, idempotencyKey)
	if err != nil {
		return err
	}

	if err := o.waitRelayerConfirmed(ctx, txID); err != nil {
		return err
	}

	if revoke {
		return o.waitCLOBRevoked(ctx)
	}
	return o.waitCLOBAuthorized(ctx, expiry)
}

func (o *SessionOwner) currentTime() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

func (o *SessionOwner) getPollInterval() time.Duration {
	if o.pollInterval > 0 {
		return o.pollInterval
	}
	return defaultPollInterval
}

func (o *SessionOwner) ownerCreds(ctx context.Context, enroll bool) (sessionCredentials, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.creds.secret) == 0 {
		creds, secret, sig, err := credentials(ctx, o.client, o.key, o.ownerAddr, o.currentTime(), enroll)
		if err != nil {
			return sessionCredentials{}, errors.New("owner session credentials unavailable")
		}
		o.creds = sessionCredentials{creds, secret, sig}
	}
	return o.creds, nil
}

func (o *SessionOwner) fetchSessionSigners(ctx context.Context, enroll bool) (sessionSignersResponse, error) {
	sc, err := o.ownerCreds(ctx, enroll)
	if err != nil {
		return sessionSignersResponse{}, err
	}

	respBody, err := o.statusGET(ctx, clobOrigin+sessionSignersPath, &sc)
	if err != nil {
		return sessionSignersResponse{}, err
	}

	var parsed sessionSignersResponse
	if err := decodeSingleJSONObject(respBody, &parsed); err != nil {
		return sessionSignersResponse{}, errors.New("evm: invalid session signers response")
	}
	if err := o.validateWalletResponse(parsed); err != nil {
		return sessionSignersResponse{}, err
	}
	return parsed, nil
}

func (o *SessionOwner) validateWalletResponse(resp sessionSignersResponse) error {
	walletBytes, err := parseResponseAddress(resp.Wallet)
	if err != nil || walletBytes != o.walletBytes {
		return errors.New("evm: session signers wallet mismatch")
	}
	if resp.Signers == nil {
		return errors.New("evm: invalid session signers response")
	}
	return nil
}

func (o *SessionOwner) checkAuthorized(resp sessionSignersResponse, expiry int64, nowUnix int64) error {
	if err := o.validateWalletResponse(resp); err != nil {
		return err
	}

	var (
		matched *sessionSignerEntry
		matches int
	)
	for i := range resp.Signers {
		entry := &resp.Signers[i]
		addrBytes, err := parseResponseAddress(entry.Address)
		if err != nil {
			return errors.New("evm: invalid session signer address in response")
		}
		if addrBytes == o.signerBytes {
			matches++
			matched = entry
		}
	}
	if matches == 0 {
		return errSessionSignerAbsent
	}
	if matches > 1 {
		return errors.New("evm: duplicate session signer in response")
	}
	if len(matched.Scopes) != 1 || matched.Scopes[0] != sessionScopeCLOB {
		return errors.New("evm: session signer scope must be CLOB only")
	}
	if matched.ValidUntil == nil || *matched.ValidUntil <= nowUnix || *matched.ValidUntil != expiry {
		return errors.New("evm: session signer expiry mismatch")
	}
	return nil
}

func (o *SessionOwner) checkAbsent(resp sessionSignersResponse) error {
	if err := o.validateWalletResponse(resp); err != nil {
		return err
	}
	for i := range resp.Signers {
		addrBytes, err := parseResponseAddress(resp.Signers[i].Address)
		if err != nil {
			return errors.New("evm: invalid session signer address in response")
		}
		if addrBytes == o.signerBytes {
			return errors.New("evm: session signer already active")
		}
	}
	return nil
}

func (o *SessionOwner) fetchWalletNonce(ctx context.Context) (*big.Int, error) {
	urlStr := relayerOrigin + relayerParamsPath + "?address=" + o.ownerAddr + "&type=WALLET"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, errors.New("evm: failed to build relayer params request")
	}
	req.Header.Set("Accept", "application/json")

	respBody, err := doRequest(ctx, o.client, req, "relayer wallet nonce", http.StatusOK)
	if err != nil {
		return nil, err
	}

	var parsed relayerParamsResponse
	if err := decodeSingleJSONObject(respBody, &parsed); err != nil {
		return nil, errors.New("evm: invalid relayer params response")
	}
	nonce, err := parseNonNegativeUint256(parsed.Nonce)
	if err != nil {
		return nil, errors.New("evm: invalid relayer wallet nonce")
	}
	return nonce, nil
}

func (o *SessionOwner) submitRelayerChange(
	ctx context.Context,
	relayerKey string,
	revoke bool,
	expiry int64,
	nonce *big.Int,
	deadline int64,
	sigHex string,
	idempotencyKey string,
) (string, error) {
	var (
		path      string
		op        string
		bodyBytes []byte
		err       error
	)
	if revoke {
		path = relayerRevocationsPath
		op = "revoke session signer"
		payload := relayerRevokeRequest{
			WalletAddress:        o.walletAddr,
			SessionSignerAddress: o.signerAddr,
			Nonce:                nonce.String(),
			Deadline:             strconv.FormatInt(deadline, 10),
			Signature:            sigHex,
		}
		bodyBytes, err = json.Marshal(payload)
	} else {
		path = relayerAuthorizationsPath
		op = "authorize session signer"
		payload := relayerAuthorizeRequest{
			WalletAddress:        o.walletAddr,
			SessionSignerAddress: o.signerAddr,
			Scopes:               []string{sessionScopeCLOB},
			ValidUntil:           strconv.FormatInt(expiry, 10),
			Nonce:                nonce.String(),
			Deadline:             strconv.FormatInt(deadline, 10),
			Signature:            sigHex,
		}
		bodyBytes, err = json.Marshal(payload)
	}
	if err != nil {
		return "", errors.New("evm: failed to encode relayer request")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, relayerOrigin+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", errors.New("evm: failed to build relayer request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("RELAYER_API_KEY", relayerKey)
	req.Header.Set("RELAYER_API_KEY_ADDRESS", o.ownerAddr)
	req.Header.Set("Idempotency-Key", idempotencyKey)

	respBody, err := doRequest(ctx, o.client, req, op, http.StatusOK, http.StatusCreated, http.StatusAccepted)
	if err != nil {
		return "", err
	}

	var parsed relayerSubmitResponse
	if err := decodeSingleJSONObject(respBody, &parsed); err != nil {
		return "", errors.New("evm: invalid relayer submit response")
	}
	if parsed.Status != "SUBMITTED" {
		return "", errors.New("evm: relayer did not acknowledge submission")
	}
	if !validTransactionID(parsed.TransactionID) {
		return "", errors.New("evm: invalid transaction ID in relayer response")
	}
	if strings.Contains(parsed.TransactionID, relayerKey) || strings.Contains(parsed.TransactionID, o.key) {
		return "", errors.New("evm: invalid transaction ID in relayer response")
	}
	return parsed.TransactionID, nil
}

// Only confirmation GETs are replayable. Refresh L2 authentication on each
// read. A malformed reply, wrong identity, or permanent failure never retries.
func (o *SessionOwner) statusGET(ctx context.Context, url string, auth *sessionCredentials) ([]byte, error) {
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, errors.New("evm: invalid status request")
		}
		req.Header.Set("Accept", "application/json")
		if auth != nil {
			ts := strconv.FormatInt(o.currentTime().Unix(), 10)
			sig := computeL2HMAC(auth.secret, ts, http.MethodGet, req.URL.Path, nil)
			setL2Headers(req.Header, o.ownerAddr, ts, sig, auth.creds)
		}
		resp, err := o.client.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusOK {
				defer resp.Body.Close()
				return readBoundedBody(resp.Body)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return nil, errors.New("evm: status lookup refused")
			}
		}
		// A caller without a deadline requests a single read, not an
		// unbounded retry loop. CLI confirmation and renewal are bounded.
		if _, bounded := ctx.Deadline(); !bounded {
			return nil, errors.New("evm: status unavailable")
		}
		if err := sleepContext(ctx, o.pollInterval); err != nil {
			return nil, err
		}
	}
}

func (o *SessionOwner) waitRelayerConfirmed(ctx context.Context, txID string) error {
	urlStr := relayerOrigin + relayerTransactionBase + txID
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("evm: relayer transaction confirmation: %w", err)
		}

		respBody, err := o.statusGET(ctx, urlStr, nil)
		if err != nil {
			return err
		}

		var parsed relayerTransactionResponse
		if err := decodeSingleJSONObject(respBody, &parsed); err != nil {
			return errors.New("evm: invalid relayer transaction response")
		}
		if parsed.TransactionID != txID {
			return errors.New("evm: relayer transaction ID mismatch")
		}

		switch parsed.State {
		case "STATE_CONFIRMED":
			if parsed.ErrorMsg != nil && strings.TrimSpace(*parsed.ErrorMsg) != "" {
				return errors.New("evm: relayer transaction reported error")
			}
			return nil
		case "STATE_FAILED", "STATE_INVALID":
			return fmt.Errorf("evm: relayer transaction failed: %s", parsed.State)
		default:
			if !strings.HasPrefix(parsed.State, "STATE_") {
				return errors.New("evm: invalid relayer transaction state")
			}
		}

		if err := sleepContext(ctx, o.getPollInterval()); err != nil {
			return fmt.Errorf("evm: relayer transaction confirmation: %w", err)
		}
	}
}

func (o *SessionOwner) waitCLOBAuthorized(ctx context.Context, expiry int64) error {
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("evm: clob session confirmation: %w", err)
		}
		err := o.Verify(ctx, expiry)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errSessionSignerAbsent) {
			return err
		}
		if err := sleepContext(ctx, o.getPollInterval()); err != nil {
			return fmt.Errorf("evm: clob session confirmation: %w", err)
		}
	}
}

func (o *SessionOwner) waitCLOBRevoked(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("evm: clob revocation confirmation: %w", err)
		}
		resp, err := o.fetchSessionSigners(ctx, false)
		if err != nil {
			return err
		}
		present := false
		for i := range resp.Signers {
			addrBytes, err := parseResponseAddress(resp.Signers[i].Address)
			if err != nil {
				return errors.New("evm: invalid session signer address in response")
			}
			if addrBytes == o.signerBytes {
				present = true
				break
			}
		}
		if !present {
			return nil
		}
		if err := sleepContext(ctx, o.getPollInterval()); err != nil {
			return fmt.Errorf("evm: clob revocation confirmation: %w", err)
		}
	}
}

func validateAuthorizeExpiry(now time.Time, expiry int64) error {
	if now.Unix() <= 0 {
		return errors.New("evm: timestamp required")
	}
	if expiry <= now.Unix() {
		return errors.New("evm: session expiry must be in the future")
	}
	expected := now.Add(SessionDuration).Unix()
	diff := expiry - expected
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(authorizeExpiryTolerance/time.Second) {
		return errors.New("evm: unexpected session lifetime")
	}
	return nil
}

func functionSelector(sig string) [4]byte {
	sum := keccak256([]byte(sig))
	var sel [4]byte
	copy(sel[:], sum[:4])
	return sel
}

func encodeAuthorizeSessionSigner(signer [20]byte, validUntil uint64) []byte {
	signerWord := encodeAddress(signer)
	expiryWord := encodeUint64(validUntil)
	out := make([]byte, 0, 4+32+32)
	out = append(out, authorizeSessionSignerSelector[:]...)
	out = append(out, signerWord[:]...)
	out = append(out, expiryWord[:]...)
	return out
}

func encodeRevokeSessionSigner(signer [20]byte) []byte {
	signerWord := encodeAddress(signer)
	out := make([]byte, 0, 4+32)
	out = append(out, revokeSessionSignerSelector[:]...)
	out = append(out, signerWord[:]...)
	return out
}

func depositWalletDomainSeparator(wallet [20]byte) [32]byte {
	chainWord := encodeUint64(polygonChainID)
	walletWord := encodeAddress(wallet)
	return keccak256(
		exchangeDomainTypeHash[:],
		depositWalletNameHash[:],
		depositWalletVersionHash[:],
		chainWord[:],
		walletWord[:],
	)
}

func depositWalletBatchDigest(wallet [20]byte, nonce *big.Int, deadline uint64, calldata []byte) ([32]byte, error) {
	nonceWord, err := encodeUint256(nonce)
	if err != nil {
		return [32]byte{}, err
	}
	walletWord := encodeAddress(wallet)
	var valueZero [32]byte
	dataHash := keccak256(calldata)
	callHash := keccak256(
		callTypeHash[:],
		walletWord[:],
		valueZero[:],
		dataHash[:],
	)
	callsHash := keccak256(callHash[:])
	deadlineWord := encodeUint64(deadline)
	structHash := keccak256(
		batchTypeHash[:],
		walletWord[:],
		nonceWord[:],
		deadlineWord[:],
		callsHash[:],
	)
	return eip712Digest(depositWalletDomainSeparator(wallet), structHash), nil
}

func signDepositWalletBatch(key string, wallet [20]byte, nonce *big.Int, deadline uint64, calldata []byte) (string, error) {
	priv, err := parsePrivateKey(key)
	if err != nil {
		return "", err
	}
	defer priv.Zero()

	digest, err := depositWalletBatchDigest(wallet, nonce, deadline, calldata)
	if err != nil {
		return "", err
	}
	sig, err := signDigest(priv, digest)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(sig[:]), nil
}

func parseNonNegativeUint256(s string) (*big.Int, error) {
	if s == "0" {
		return big.NewInt(0), nil
	}
	return parsePositiveUint256(s)
}

func parseResponseAddress(s string) ([20]byte, error) {
	var addr [20]byte
	if len(s) != 42 || s[0] != '0' || s[1] != 'x' {
		return addr, errInvalidAddr
	}
	hasUpper := false
	for i := 2; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'F' {
			hasUpper = true
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return addr, errInvalidAddr
		}
	}
	raw, err := hex.DecodeString(s[2:])
	if err != nil || len(raw) != 20 {
		return addr, errInvalidAddr
	}
	copy(addr[:], raw)
	if addr == ([20]byte{}) {
		return [20]byte{}, errInvalidAddr
	}
	if hasUpper && checksumAddress(addr) != s {
		return [20]byte{}, errInvalidAddr
	}
	return addr, nil
}

func validTransactionID(id string) bool {
	if len(id) == 0 || len(id) > 128 || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func newIdempotencyKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
