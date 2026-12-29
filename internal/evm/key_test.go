package evm

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func syntheticKeyFromHex(t *testing.T, hexPriv string) string {
	t.Helper()
	raw, err := hex.DecodeString(hexPriv)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return Prefix + base64.StdEncoding.EncodeToString(raw)
}

func TestGenerateAndPrefix(t *testing.T) {
	k1, err := Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}
	k2, err := Generate()
	if err != nil {
		t.Fatalf("Generate() second error: %v", err)
	}
	if k1 == k2 {
		t.Fatal("Generate() produced duplicate keys")
	}
	if !strings.HasPrefix(k1, Prefix) || !HasPrefix(k1) || !HasPrefix("  "+k1+"\n") {
		t.Fatalf("generated key missing Prefix %q", Prefix)
	}
	if HasPrefix("sk-"+Prefix) || HasPrefix("") || HasPrefix("keyring-seal-v1:abc") {
		t.Fatal("HasPrefix matched non-EVM prefix")
	}

	addr1, err := Address(k1)
	if err != nil {
		t.Fatalf("Address(k1) error: %v", err)
	}
	addr2, err := Address(k2)
	if err != nil {
		t.Fatalf("Address(k2) error: %v", err)
	}
	if !ValidAddress(addr1) || !ValidAddress(addr2) || addr1 == addr2 {
		t.Fatalf("unexpected generated addresses: %q, %q", addr1, addr2)
	}
}

func TestAddressKnownSyntheticVectors(t *testing.T) {
	tests := []struct {
		name    string
		privHex string
		want    string
	}{
		{
			name:    "scalar-1",
			privHex: "0000000000000000000000000000000000000000000000000000000000000001",
			want:    "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
		},
		{
			name:    "foundry-anvil-0",
			privHex: "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
			want:    "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key := syntheticKeyFromHex(t, tc.privHex)
			got, err := Address(key)
			if err != nil {
				t.Fatalf("Address() error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Address() = %s, want %s", got, tc.want)
			}
			if !ValidAddress(got) {
				t.Fatalf("ValidAddress(%s) = false, want true", got)
			}
		})
	}
}

func TestAddressRejectsInvalidKeysWithoutLeak(t *testing.T) {
	zero32 := syntheticKeyFromHex(t, strings.Repeat("00", 32))
	// secp256k1 curve order N (invalid scalar: must be < N).
	curveN := syntheticKeyFromHex(t, "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	short := Prefix + base64.StdEncoding.EncodeToString(make([]byte, 31))
	untagged := base64.StdEncoding.EncodeToString(make([]byte, 32))
	// Valid 32-byte key with trailing whitespace must be rejected by strict parsing.
	validKey := syntheticKeyFromHex(t, strings.Repeat("00", 31)+"01")

	bad := []string{
		"",
		Prefix,
		zero32,
		curveN,
		short,
		untagged,
		validKey + " ",
		" " + validKey,
		Prefix + strings.Repeat("!", 44),
	}
	for _, k := range bad {
		if addr, err := Address(k); err == nil {
			t.Fatalf("Address(%q) succeeded with %s, want error", k, addr)
		} else if len(k) > 8 && strings.Contains(err.Error(), k) {
			t.Fatalf("Address error leaked key material: %v", err)
		}
	}
}

func TestValidAddress(t *testing.T) {
	valid := []string{
		// Official EIP-55 vectors
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
		// Polymarket Polygon contracts
		"0xe3333700cA9d93003F00f0F71f8515005F6c00Aa",
		"0xE111180000d2663C0091e4f400237545B87B996B",
		"0xe2222d279d744050d28e00520010520000310F59",
		// Digits-only nonzero address has identical checksum
		"0x1111111111111111111111111111111111111111",
	}
	for _, a := range valid {
		if !ValidAddress(a) {
			t.Errorf("ValidAddress(%q) = false, want true", a)
		}
	}

	invalid := []string{
		"",
		"0x0000000000000000000000000000000000000000", // zero address
		"0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", // all lowercase
		"0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED", // all uppercase
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAee", // wrong checksum (last char)
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", // single flipped case bit
		"5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",   // missing 0x
		"0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", // uppercase 0X
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe",  // too short
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed0",
		" 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG",
	}
	for _, a := range invalid {
		if ValidAddress(a) {
			t.Errorf("ValidAddress(%q) = true, want false", a)
		}
	}
}
