// Package seal is the "aes-gcm-seal" service kind (gitmoot/keyring#221):
// AES-256-GCM with keys the keyring generates and never lets out. Callers
// send plaintext to be sealed, or a ciphertext and a candidate to compare
// inside; the plaintext of a ciphertext never goes back to a caller.
//
// A key value is Prefix followed by the standard base64 of 32 random bytes.
// Values are only ever made by Generate: a pasted value with the prefix is
// refused everywhere (HasPrefix), so every seal key is one the keyring made.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Prefix starts every seal key value.
const Prefix = "keyring-seal-v1:"

// keySize is AES-256's key size.
const keySize = 32

// ErrCannotOpen is every failure to open a ciphertext: wrong key, service,
// aad, nonce or a changed ciphertext. It never says which.
var ErrCannotOpen = errors.New("cannot open")

// HasPrefix reports whether v starts like a seal key value. Such a value is
// refused wherever a value is typed or pasted: only Generate makes one.
func HasPrefix(v string) bool { return strings.HasPrefix(strings.TrimSpace(v), Prefix) }

// IsKey reports whether v is a seal key value: Prefix and the standard
// base64 of exactly 32 bytes.
func IsKey(v string) bool {
	_, ok := keyBytes(v)
	return ok
}

func keyBytes(v string) ([]byte, bool) {
	rest, found := strings.CutPrefix(v, Prefix)
	if !found || len(rest) != base64.StdEncoding.EncodedLen(keySize) {
		return nil, false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(rest)
	if err != nil || len(key) != keySize {
		return nil, false
	}
	return key, true
}

// Generate makes a new seal key value from crypto/rand.
func Generate() (string, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return Prefix + base64.StdEncoding.EncodeToString(key), nil
}

// KeyIDSuffixLen is how much KeyID adds to a value's store name: "~" and
// 16 hex digits.
const KeyIDSuffixLen = 1 + 16

// KeyID is the key_id ciphertexts under value carry: its store name, "~"
// and the first 8 bytes, in hex, of SHA-256("keyring-seal-id-v1" || key
// bytes). A value made again under the same name gets another key_id, so a
// ciphertext's key_id never names a newer key. "" when value is not a seal
// key.
func KeyID(name, value string) string {
	key, ok := keyBytes(value)
	if !ok {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("keyring-seal-id-v1"))
	h.Write(key)
	clear(key)
	return name + "~" + hex.EncodeToString(h.Sum(nil)[:8])
}

// NonceSize is the size of the random GCM nonce of every ciphertext.
const NonceSize = 12

func aead(value string) (cipher.AEAD, error) {
	key, ok := keyBytes(value)
	if !ok {
		return nil, errors.New("not a seal key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// additionalData binds a ciphertext to the service and the caller's aad, so
// it opens on no other seal service and under no other aad.
func additionalData(service, aad string) []byte {
	return []byte("keyring-seal-v1\x00" + service + "\x00" + aad)
}

// Encrypt seals plaintext under the key value for service and aad, with a
// fresh random nonce.
func Encrypt(value, service, aad string, plaintext []byte) (ct, nonce []byte, err error) {
	g, err := aead(value)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return g.Seal(nil, nonce, plaintext, additionalData(service, aad)), nonce, nil
}

// Open opens a ciphertext made by Encrypt with the same key value, service
// and aad; any other input gives ErrCannotOpen.
func Open(value, service, aad string, ct, nonce []byte) ([]byte, error) {
	g, err := aead(value)
	if err != nil || len(nonce) != NonceSize {
		return nil, ErrCannotOpen
	}
	plain, err := g.Open(nil, nonce, ct, additionalData(service, aad))
	if err != nil {
		return nil, ErrCannotOpen
	}
	return plain, nil
}

// Normalize is what match compares: canonical decomposition with the
// nonspacing (Mn) and enclosing (Me) marks dropped (accents; spacing marks,
// Mc, carry meaning in some scripts and stay), case folded, every run of
// white space one space, no space at either end. Invalid UTF-8 counts as
// U+FFFD.
func Normalize(s string) string {
	s = stripMarks(s)
	s = cases.Fold().String(s)
	// Folding can bring marks back (U+0130 folds to i and a combining dot).
	s = stripMarks(s)
	var out strings.Builder
	out.Grow(len(s))
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			space = out.Len() > 0
			continue
		}
		if space {
			out.WriteByte(' ')
			space = false
		}
		out.WriteRune(r)
	}
	return out.String()
}

func stripMarks(s string) string {
	s = norm.NFD.String(strings.ToValidUTF8(s, string(utf8.RuneError)))
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Mn, unicode.Me) {
			return -1
		}
		return r
	}, s)
}

// Match reports whether a and b are the same name once normalised
// (Normalize), comparing in constant time for equal lengths.
func Match(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(Normalize(a)), []byte(Normalize(b))) == 1
}
