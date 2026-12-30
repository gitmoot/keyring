package evm

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

const (
	polygonChainID uint64 = 137

	clobAuthDomainName    = "ClobAuthDomain"
	clobAuthDomainVersion = "1"
	clobAuthMessage       = "This message attests that I control the given wallet"

	ctfExchangeDomainName      = "Polymarket CTF Exchange"
	depositWalletDomainName    = "DepositWallet"
	depositWalletDomainVersion = "1"

	bytes32ZeroHex = "0x0000000000000000000000000000000000000000000000000000000000000000"

	sigTypeEOA      uint8 = 0
	sigTypePoly1271 uint8 = 3

	// maxSafeSalt is JavaScript's Number.MAX_SAFE_INTEGER (2^53 - 1) so salt
	// serializes losslessly as a JSON number.
	maxSafeSalt int64 = (1 << 53) - 1

	clobAuthDomainType = "EIP712Domain(string name,string version,uint256 chainId)"
	clobAuthType       = "ClobAuth(address address,string timestamp,uint256 nonce,string message)"

	exchangeDomainType = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
	orderTypeString    = "Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)"
	typedDataSignType  = "TypedDataSign(Order contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)" + orderTypeString
)

type exchangeDomain struct {
	version  string
	contract string
}

var polygonExchanges = map[string]exchangeDomain{
	"position": {version: "3", contract: "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa"},
	"standard": {version: "2", contract: "0xE111180000d2663C0091e4f400237545B87B996B"},
	"neg-risk": {version: "2", contract: "0xe2222d279d744050d28e00520010520000310F59"},
}

var (
	clobAuthDomainTypeHash = keccak256([]byte(clobAuthDomainType))
	clobAuthTypeHash       = keccak256([]byte(clobAuthType))
	clobAuthDomainSep      = keccak256(
		clobAuthDomainTypeHash[:],
		keccak256Bytes([]byte(clobAuthDomainName)),
		keccak256Bytes([]byte(clobAuthDomainVersion)),
		encodeUint64Bytes(polygonChainID),
	)
	clobAuthMessageHash = keccak256([]byte(clobAuthMessage))

	exchangeDomainTypeHash    = keccak256([]byte(exchangeDomainType))
	ctfExchangeDomainNameHash = keccak256([]byte(ctfExchangeDomainName))
	orderTypeHash             = keccak256([]byte(orderTypeString))
	typedDataSignTypeHash     = keccak256([]byte(typedDataSignType))
	depositWalletNameHash     = keccak256([]byte(depositWalletDomainName))
	depositWalletVersionHash  = keccak256([]byte(depositWalletDomainVersion))
)

type orderFields struct {
	salt          uint64
	maker         [20]byte
	signer        [20]byte
	tokenID       *big.Int
	makerAmount   uint64
	takerAmount   uint64
	side          uint8
	signatureType uint8
	timestampMs   uint64
	metadata      [32]byte
	builder       [32]byte
}

type wireOrder struct {
	Salt          int64  `json:"salt"`
	Maker         string `json:"maker"`
	Signer        string `json:"signer"`
	TokenID       string `json:"tokenId"`
	MakerAmount   string `json:"makerAmount"`
	TakerAmount   string `json:"takerAmount"`
	Side          string `json:"side"`
	SignatureType uint8  `json:"signatureType"`
	Timestamp     string `json:"timestamp"`
	Expiration    string `json:"expiration"`
	Metadata      string `json:"metadata"`
	Builder       string `json:"builder"`
	Signature     string `json:"signature"`
}

// authSignature signs the Polygon (137) Polymarket CLOB L1 ClobAuth EIP-712
// message for key's EOA at now (Unix seconds) with nonce 0.
func authSignature(key string, now time.Time) (string, error) {
	if now.IsZero() || now.Unix() <= 0 {
		return "", errInvalidTime
	}
	priv, err := parsePrivateKey(key)
	if err != nil {
		return "", err
	}
	defer priv.Zero()

	addr := pubKeyAddress(priv.PubKey())
	if addr == ([20]byte{}) {
		return "", errInvalidKey
	}
	digest := clobAuthDigest(addr, strconv.FormatInt(now.Unix(), 10), 0)
	sig, err := signDigest(priv, digest)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(sig[:]), nil
}

// signedOrder builds and signs a complete inner Polymarket V2 order JSON
// object for grant under key at now, generating a fresh random safe JSON salt
// and setting GTD expiration to now + OrderLifetime.
func signedOrder(key string, grant Grant, now time.Time) (json.RawMessage, error) {
	if err := grant.Validate(); err != nil {
		return nil, err
	}
	if now.IsZero() || now.Unix() <= 0 {
		return nil, errInvalidTime
	}
	priv, err := parsePrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer priv.Zero()

	eoa := pubKeyAddress(priv.PubKey())
	if eoa == ([20]byte{}) {
		return nil, errInvalidKey
	}
	if checksumAddress(eoa) != grant.Signer {
		return nil, errSignerMatch
	}

	salt, err := randomSafeSalt()
	if err != nil {
		return nil, err
	}
	return signedOrderWithSalt(priv, eoa, grant, now, salt)
}

func signedOrderWithSalt(priv *btcec.PrivateKey, eoa [20]byte, grant Grant, now time.Time, salt int64) (json.RawMessage, error) {
	if now.IsZero() || now.Unix() <= 0 {
		return nil, errInvalidTime
	}
	expSec := now.Add(OrderLifetime).Unix()
	if expSec <= 0 {
		return nil, errInvalidTime
	}
	return buildSignedOrder(priv, eoa, grant, now, salt, strconv.FormatInt(expSec, 10), false, nil)
}

func buildSignedOrder(priv *btcec.PrivateKey, eoa [20]byte, grant Grant, now time.Time, salt int64, expiration string, sessionEnvelope bool, bindSession func(string) bool) (json.RawMessage, error) {
	if salt <= 0 || salt > maxSafeSalt {
		return nil, errors.New("salt must be a positive safe JSON integer")
	}
	dom, ok := polygonExchanges[grant.Exchange]
	if !ok {
		return nil, errors.New("unsupported exchange")
	}
	verifyingContract, err := parseAddress(dom.contract)
	if err != nil {
		return nil, err
	}

	var (
		sigType     uint8
		orderAddr   [20]byte
		orderAddrCS string
	)
	if grant.Deposit == "EOA" {
		if sessionEnvelope {
			return nil, errors.New("session orders require a distinct checksummed deposit wallet")
		}
		sigType = sigTypeEOA
		orderAddr = eoa
		orderAddrCS = checksumAddress(eoa)
	} else {
		dep, err := parseAddress(grant.Deposit)
		if err != nil || dep == eoa {
			return nil, errors.New("deposit wallet must be a distinct checksummed address")
		}
		sigType = sigTypePoly1271
		orderAddr = dep
		orderAddrCS = grant.Deposit
	}

	var sideNum uint8
	switch grant.Side {
	case "BUY":
		sideNum = 0
	case "SELL":
		sideNum = 1
	default:
		return nil, errors.New("side must be BUY or SELL")
	}

	tokenID, err := parsePositiveUint256(grant.TokenID)
	if err != nil {
		return nil, err
	}
	if sessionEnvelope {
		if grant.MakerAmount <= 0 || grant.TakerAmount <= 0 {
			return nil, errors.New("order amounts must be positive")
		}
	} else if grant.MakerAmount < 0 || grant.TakerAmount < 0 {
		return nil, errors.New("order amounts must be non-negative")
	}

	if now.IsZero() || now.Unix() <= 0 {
		return nil, errInvalidTime
	}
	tsMs := now.UnixMilli()
	if tsMs <= 0 {
		return nil, errInvalidTime
	}

	fields := orderFields{
		salt:          uint64(salt),
		maker:         orderAddr,
		signer:        orderAddr,
		tokenID:       tokenID,
		makerAmount:   uint64(grant.MakerAmount),
		takerAmount:   uint64(grant.TakerAmount),
		side:          sideNum,
		signatureType: sigType,
		timestampMs:   uint64(tsMs),
	}

	digest, domainSep, structHash, err := orderSigningDigest(fields, dom.version, verifyingContract)
	if err != nil {
		return nil, err
	}
	if sessionEnvelope {
		// Exchange.hashOrder uses the plain Order struct, not the nested
		// POLY_1271 signing digest or the ERC-6492 signature envelope.
		hash := eip712Digest(domainSep, structHash)
		if bindSession == nil || !bindSession(hexData(hash[:])) {
			return nil, errors.New("session order binding unconfirmed")
		}
	}
	rawSig, err := signDigest(priv, digest)
	if err != nil {
		return nil, err
	}

	var finalSigHex string
	if sigType == sigTypePoly1271 {
		suffix := poly1271WrapperSuffix(domainSep, structHash)
		wrapped := make([]byte, 0, len(rawSig)+len(suffix))
		wrapped = append(wrapped, rawSig[:]...)
		wrapped = append(wrapped, suffix...)
		if sessionEnvelope {
			wrapped = wrapSessionSignature(eoa, wrapped)
		}
		finalSigHex = "0x" + hex.EncodeToString(wrapped)
	} else {
		finalSigHex = "0x" + hex.EncodeToString(rawSig[:])
	}

	out := wireOrder{
		Salt:          salt,
		Maker:         orderAddrCS,
		Signer:        orderAddrCS,
		TokenID:       grant.TokenID,
		MakerAmount:   strconv.FormatInt(grant.MakerAmount, 10),
		TakerAmount:   strconv.FormatInt(grant.TakerAmount, 10),
		Side:          grant.Side,
		SignatureType: sigType,
		Timestamp:     strconv.FormatInt(tsMs, 10),
		Expiration:    expiration,
		Metadata:      bytes32ZeroHex,
		Builder:       bytes32ZeroHex,
		Signature:     finalSigHex,
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

func randomSafeSalt() (int64, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(maxSafeSalt))
	if err != nil {
		return 0, err
	}
	return n.Int64() + 1, nil
}

func parsePositiveUint256(s string) (*big.Int, error) {
	if len(s) == 0 || len(s) > 78 || s[0] < '1' || s[0] > '9' {
		return nil, errors.New("token ID must be a positive uint256 in canonical decimal")
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil, errors.New("token ID must be a positive uint256 in canonical decimal")
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() <= 0 || n.BitLen() > 256 {
		return nil, errors.New("token ID must be a positive uint256 in canonical decimal")
	}
	return n, nil
}

func clobAuthDigest(addr [20]byte, timestamp string, nonce uint64) [32]byte {
	tsHash := keccak256([]byte(timestamp))
	addrWord := encodeAddress(addr)
	nonceWord := encodeUint64(nonce)
	structHash := keccak256(
		clobAuthTypeHash[:],
		addrWord[:],
		tsHash[:],
		nonceWord[:],
		clobAuthMessageHash[:],
	)
	return eip712Digest(clobAuthDomainSep, structHash)
}

func exchangeDomainSeparator(version string, verifyingContract [20]byte) [32]byte {
	verHash := keccak256([]byte(version))
	chainWord := encodeUint64(polygonChainID)
	addrWord := encodeAddress(verifyingContract)
	return keccak256(
		exchangeDomainTypeHash[:],
		ctfExchangeDomainNameHash[:],
		verHash[:],
		chainWord[:],
		addrWord[:],
	)
}

func orderStructHash(o orderFields) ([32]byte, error) {
	tokenWord, err := encodeUint256(o.tokenID)
	if err != nil {
		return [32]byte{}, err
	}
	saltWord := encodeUint64(o.salt)
	makerWord := encodeAddress(o.maker)
	signerWord := encodeAddress(o.signer)
	makerAmtWord := encodeUint64(o.makerAmount)
	takerAmtWord := encodeUint64(o.takerAmount)
	sideWord := encodeUint64(uint64(o.side))
	sigTypeWord := encodeUint64(uint64(o.signatureType))
	tsWord := encodeUint64(o.timestampMs)
	return keccak256(
		orderTypeHash[:],
		saltWord[:],
		makerWord[:],
		signerWord[:],
		tokenWord[:],
		makerAmtWord[:],
		takerAmtWord[:],
		sideWord[:],
		sigTypeWord[:],
		tsWord[:],
		o.metadata[:],
		o.builder[:],
	), nil
}

func typedDataSignStructHash(contentsHash [32]byte, verifyingContract [20]byte) [32]byte {
	chainWord := encodeUint64(polygonChainID)
	addrWord := encodeAddress(verifyingContract)
	var saltZero [32]byte
	return keccak256(
		typedDataSignTypeHash[:],
		contentsHash[:],
		depositWalletNameHash[:],
		depositWalletVersionHash[:],
		chainWord[:],
		addrWord[:],
		saltZero[:],
	)
}

func orderSigningDigest(o orderFields, version string, verifyingContract [20]byte) (digest, domainSep, structHash [32]byte, err error) {
	domainSep = exchangeDomainSeparator(version, verifyingContract)
	structHash, err = orderStructHash(o)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	switch o.signatureType {
	case sigTypeEOA:
		digest = eip712Digest(domainSep, structHash)
	case sigTypePoly1271:
		typedHash := typedDataSignStructHash(structHash, o.signer)
		digest = eip712Digest(domainSep, typedHash)
	default:
		return [32]byte{}, [32]byte{}, [32]byte{}, errors.New("unsupported signature type")
	}
	return digest, domainSep, structHash, nil
}

func poly1271WrapperSuffix(domainSep, structHash [32]byte) []byte {
	out := make([]byte, 0, 32+32+len(orderTypeString)+2)
	out = append(out, domainSep[:]...)
	out = append(out, structHash[:]...)
	out = append(out, orderTypeString...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(orderTypeString)))
	out = append(out, lenBuf[:]...)
	return out
}

func eip712Digest(domainSep, structHash [32]byte) [32]byte {
	return keccak256([]byte{0x19, 0x01}, domainSep[:], structHash[:])
}

func keccak256Bytes(b []byte) []byte {
	sum := keccak256(b)
	return sum[:]
}

func encodeUint64(v uint64) [32]byte {
	var out [32]byte
	binary.BigEndian.PutUint64(out[24:], v)
	return out
}

func encodeUint64Bytes(v uint64) []byte {
	w := encodeUint64(v)
	return w[:]
}

func encodeUint256(n *big.Int) ([32]byte, error) {
	var out [32]byte
	if n == nil || n.Sign() < 0 || n.BitLen() > 256 {
		return out, errors.New("value out of uint256 range")
	}
	n.FillBytes(out[:])
	return out, nil
}

func encodeAddress(a [20]byte) [32]byte {
	var out [32]byte
	copy(out[12:], a[:])
	return out
}
