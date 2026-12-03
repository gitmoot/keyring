package seal

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode"
)

func TestGenerateIsKey(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two generated keys are the same")
	}
	for _, v := range []string{a, b} {
		if !IsKey(v) || !HasPrefix(v) || !HasPrefix("  "+v+"\n") {
			t.Fatal("a generated key is not recognised")
		}
	}
	for _, v := range []string{"", Prefix, Prefix + "abc", strings.TrimPrefix(a, Prefix), a + "A", a[:len(a)-1], " " + a} {
		if IsKey(v) {
			t.Fatalf("IsKey accepted a malformed value of %d bytes", len(v))
		}
	}
	if HasPrefix("sk-" + Prefix) {
		t.Fatal("HasPrefix matched the prefix in the middle")
	}
}

func TestEncryptOpen(t *testing.T) {
	key, _ := Generate()
	other, _ := Generate()
	plain := []byte("Zoë Ångström")
	ct, nonce, err := Encrypt(key, "names", "case-1", plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(nonce) != NonceSize || bytes.Contains(ct, plain) {
		t.Fatal("bad nonce or plaintext in the ciphertext")
	}
	got, err := Open(key, "names", "case-1", ct, nonce)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: %q, %v", got, err)
	}
	ct2, nonce2, _ := Encrypt(key, "names", "case-1", plain)
	if bytes.Equal(ct, ct2) || bytes.Equal(nonce, nonce2) {
		t.Fatal("two encryptions are the same: nonces must be random")
	}
	tampered := bytes.Clone(ct)
	tampered[0] ^= 1
	for name, open := range map[string]func() ([]byte, error){
		"wrong aad":     func() ([]byte, error) { return Open(key, "names", "case-2", ct, nonce) },
		"wrong service": func() ([]byte, error) { return Open(key, "other", "case-1", ct, nonce) },
		"wrong key":     func() ([]byte, error) { return Open(other, "names", "case-1", ct, nonce) },
		"not a key":     func() ([]byte, error) { return Open("sk-plain", "names", "case-1", ct, nonce) },
		"tampered":      func() ([]byte, error) { return Open(key, "names", "case-1", tampered, nonce) },
		"short nonce":   func() ([]byte, error) { return Open(key, "names", "case-1", ct, nonce[:8]) },
		"empty":         func() ([]byte, error) { return Open(key, "names", "case-1", nil, nonce) },
		// The separator keeps service and aad apart.
		"shifted": func() ([]byte, error) { return Open(key, "names\x00case-1", "", ct, nonce) },
	} {
		if got, err := open(); !errors.Is(err, ErrCannotOpen) || got != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := Encrypt("sk-plain", "names", "", plain); err == nil {
		t.Fatal("encrypted with a value that is not a seal key")
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"  Zoë   Ångström ": "zoe angstrom",
		"ZOE\tANGSTROM":     "zoe angstrom",
		"Zoe\u0308\u00a0X":  "zoe x",
		"İstanbul":          "istanbul",
		"Straße":            "strasse",
		"":                  "",
		"\xff":              "\ufffd",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	if !Match("José Núñez", "JOSE   NUNEZ") || Match("José Núñez", "Jose Nunes") {
		t.Fatal("Match")
	}
	// Enclosing marks (Me) go; spacing marks (Mc) carry meaning and stay:
	// Devanagari का (ka + aa sign) is not क (ka).
	if !Match("A\u20dd\u0488b", "ab") || Match("\u0915\u093e", "\u0915") {
		t.Fatal("Match with Me or Mc marks")
	}
}

// accented are letters with a precomposed accent, each normalising to its
// ASCII base.
var accented = []rune("éèêëáàâäåãíìîïóòôöõúùûüñçýÉÈÁÀÅÖÜÑÇ")

// marks are nonspacing (Mn) and enclosing (Me) marks, which Normalize drops.
var marks = []rune{'\u0301', '\u0300', '\u0308', '\u0303', '\u0327', '\u030a', '\u20dd', '\u20de', '\u0488', '\u0489'}

var spaces = []string{" ", "  ", "\t", "\u00a0", "\u2003", "\n", " \u3000 "}

// randomName is a few words of ASCII and accented letters, with at least
// one ASCII letter.
func randomName(r *rand.Rand) []rune {
	var name []rune
	words := 1 + r.IntN(4)
	for w := range words {
		if w > 0 {
			name = append(name, ' ')
		}
		for range 1 + r.IntN(9) {
			if r.IntN(5) == 0 {
				name = append(name, accented[r.IntN(len(accented))])
			} else {
				name = append(name, rune('a'+r.IntN(26)))
			}
		}
	}
	name = append(name, rune('a'+r.IntN(26)))
	return name
}

// variant writes name as a person might type it again: other case, other
// white space, accents dropped or added as combining marks.
func variant(r *rand.Rand, name []rune) string {
	var b strings.Builder
	if r.IntN(2) == 0 {
		b.WriteString(spaces[r.IntN(len(spaces))])
	}
	for _, c := range name {
		switch {
		case c == ' ':
			b.WriteString(spaces[r.IntN(len(spaces))])
			continue
		case r.IntN(3) == 0:
			c = unicode.ToUpper(c)
		case r.IntN(3) == 0:
			c = unicode.ToLower(c)
		}
		b.WriteRune(c)
		if r.IntN(4) == 0 {
			b.WriteRune(marks[r.IntN(len(marks))])
		}
	}
	if r.IntN(2) == 0 {
		b.WriteString(spaces[r.IntN(len(spaces))])
	}
	return b.String()
}

// TestMatchProperty: a seeded property test over 400 names. Every variant
// of a name matches it; a name with one ASCII letter changed does not.
func TestMatchProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(221, 2026))
	for i := range 400 {
		name := randomName(r)
		a, b := variant(r, name), variant(r, name)
		if !Match(a, b) || !Match(string(name), a) {
			t.Fatalf("case %d: %q and %q do not match (%q vs %q)", i, a, b, Normalize(a), Normalize(b))
		}
		var ascii []int
		for j, c := range name {
			if c >= 'a' && c <= 'z' {
				ascii = append(ascii, j)
			}
		}
		changed := append([]rune(nil), name...)
		j := ascii[r.IntN(len(ascii))]
		changed[j] = rune('a' + (int(changed[j]-'a')+1+r.IntN(25))%26)
		if c := variant(r, changed); Match(a, c) {
			t.Fatalf("case %d: %q matches %q", i, a, c)
		}
	}
}

// TestNormalizeArbitrary: random bytes and runes never panic and normalise
// to valid UTF-8 without space at either end.
func TestNormalizeArbitrary(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 221))
	for range 500 {
		raw := make([]byte, r.IntN(64))
		for i := range raw {
			raw[i] = byte(r.UintN(256))
		}
		var runes strings.Builder
		for range r.IntN(32) {
			runes.WriteRune(rune(r.IntN(0x30000)))
		}
		for _, s := range []string{string(raw), runes.String()} {
			n := Normalize(s)
			if !strings.EqualFold(n, strings.TrimSpace(n)) || !utf8Valid(n) {
				t.Fatalf("Normalize(%q) = %q", s, n)
			}
			_ = Match(s, n)
		}
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "") == s }
