package bitcoin

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
)

//go:embed bip39_english.txt
var bip39WordlistRaw string

var bip39WordIndex map[string]uint16

func init() {
	lines := strings.Split(strings.TrimSpace(bip39WordlistRaw), "\n")
	if len(lines) != 2048 {
		panic(fmt.Sprintf("bip39: expected 2048 English words, got %d", len(lines)))
	}
	bip39WordIndex = make(map[string]uint16, 2048)
	for i, line := range lines {
		w := strings.TrimSpace(line)
		bip39WordIndex[w] = uint16(i)
	}
}

// UnknownMnemonicWordError reports a word not in the BIP39 English wordlist by
// its 1-based position, never including the word itself.
type UnknownMnemonicWordError struct {
	Position int
}

func (e *UnknownMnemonicWordError) Error() string {
	return fmt.Sprintf("not a valid seed phrase (word %d unknown)", e.Position)
}

// BIP39 mnemonic errors. They never include any word, phrase or passphrase.
var (
	ErrMnemonicWordCount     = errors.New("not a valid seed phrase (expected 12, 15, 18, 21 or 24 words)")
	ErrMnemonicChecksum      = errors.New("checksum doesn't match: check the words and their order")
	ErrPassphraseNotMnemonic = errors.New("a BIP39 passphrase applies only to a seed phrase, not a tprv/xprv or WIF key")
	ErrPassphraseNonASCII    = errors.New("BIP39 passphrase must use ASCII characters only (non-ASCII Unicode passphrases require NFKD normalization and are not supported)")
)

// LooksLikeMnemonic reports whether s has whitespace separating multiple
// words, so callers that expect a Bitcoin key treat it as a seed phrase
// (giving word/checksum errors) rather than a malformed tprv/xprv or WIF.
func LooksLikeMnemonic(s string) bool {
	s = strings.TrimSpace(s)
	return strings.ContainsFunc(s, unicode.IsSpace)
}

// validateMnemonic checks a BIP39 English mnemonic (12/15/18/21/24 words,
// wordlist membership, and SHA-256 checksum) and returns the normalised
// lowercase single-space-separated phrase. Errors never contain any word.
func validateMnemonic(phrase string) (string, error) {
	words := strings.FieldsFunc(phrase, unicode.IsSpace)
	n := len(words)
	switch n {
	case 12, 15, 18, 21, 24:
	default:
		return "", ErrMnemonicWordCount
	}
	csBits := n / 3
	entBytes := (n*11 - csBits) / 8
	buf := make([]byte, entBytes+1)
	defer clear(buf)

	lowered := make([]string, n)
	defer clear(lowered)

	bitPos := 0
	for i, w := range words {
		w = strings.ToLower(w)
		idx, ok := bip39WordIndex[w]
		if !ok {
			return "", &UnknownMnemonicWordError{Position: i + 1}
		}
		lowered[i] = w
		for b := 10; b >= 0; b-- {
			if (idx>>uint(b))&1 != 0 {
				buf[bitPos/8] |= 1 << uint(7-(bitPos%8))
			}
			bitPos++
		}
	}

	h := sha256.Sum256(buf[:entBytes])
	defer clear(h[:])

	gotCS := buf[entBytes] >> uint(8-csBits)
	wantCS := h[0] >> uint(8-csBits)
	if gotCS != wantCS {
		return "", ErrMnemonicChecksum
	}
	return strings.Join(lowered, " "), nil
}

// IsMnemonic reports whether value validates as a full BIP39 English mnemonic
// (valid word count, all words in the English wordlist, and valid checksum).
// It does not run PBKDF2.
func IsMnemonic(value string) bool {
	if !LooksLikeMnemonic(value) {
		return false
	}
	_, err := validateMnemonic(value)
	return err == nil
}

// MnemonicToSeed validates phrase as a BIP39 English mnemonic and derives the
// 64-byte BIP39 seed via PBKDF2-HMAC-SHA512 (2048 rounds, salt "mnemonic"+passphrase).
// Passphrases must be ASCII (where NFKD is identity) so equivalent Unicode
// spellings can never silently derive different wallets.
// Callers should clear the returned slice when done.
func MnemonicToSeed(phrase, passphrase string) ([]byte, error) {
	norm, err := validateMnemonic(phrase)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(passphrase); i++ {
		if passphrase[i] >= 0x80 {
			return nil, ErrPassphraseNonASCII
		}
	}
	salt := make([]byte, len("mnemonic")+len(passphrase))
	copy(salt, "mnemonic")
	copy(salt[len("mnemonic"):], passphrase)
	defer clear(salt)

	seed, err := pbkdf2.Key(sha512.New, norm, salt, 2048, 64)
	if err != nil {
		return nil, errors.New("could not derive seed from seed phrase")
	}
	return seed, nil
}

// MnemonicToMasterKey validates phrase as a BIP39 English mnemonic, derives
// the 64-byte seed with the optional passphrase, and returns the BIP32 master
// extended private key (xprv for mainnet, tprv for test networks).
func MnemonicToMasterKey(phrase, passphrase, network string) (string, error) {
	p, err := params(network)
	if err != nil {
		return "", err
	}
	seed, err := MnemonicToSeed(phrase, passphrase)
	if err != nil {
		return "", err
	}
	defer clear(seed)

	master, err := hdkeychain.NewMaster(seed, p)
	if err != nil {
		return "", errors.New("could not derive master key from seed phrase")
	}
	defer master.Zero()
	return master.String(), nil
}

// ResolveImport converts a BIP39 seed phrase (with optional passphrase) into
// the master extended private key for network, or returns value trimmed when
// it is not a seed phrase (e.g. a tprv/xprv or WIF key). It is used where a
// Bitcoin key is expected.
func ResolveImport(value, passphrase, network string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if LooksLikeMnemonic(trimmed) {
		return MnemonicToMasterKey(trimmed, passphrase, network)
	}
	if passphrase != "" {
		return "", ErrPassphraseNotMnemonic
	}
	return trimmed, nil
}
