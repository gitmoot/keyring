package bitcoin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/bitcoin/bitcointest"
)

// Official BIP39 English test vectors from trezor/python-mnemonic vectors.json
// (all 24 vectors, passphrase "TREZOR").
var bip39Vectors = []struct {
	mnemonic string
	seedHex  string
	xprv     string
}{
	{"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04", "xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF"},
	{"legal winner thank year wave sausage worth useful legal winner thank yellow", "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607", "xprv9s21ZrQH143K2gA81bYFHqU68xz1cX2APaSq5tt6MFSLeXnCKV1RVUJt9FWNTbrrryem4ZckN8k4Ls1H6nwdvDTvnV7zEXs2HgPezuVccsq"},
	{"letter advice cage absurd amount doctor acoustic avoid letter advice cage above", "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8", "xprv9s21ZrQH143K2shfP28KM3nr5Ap1SXjz8gc2rAqqMEynmjt6o1qboCDpxckqXavCwdnYds6yBHZGKHv7ef2eTXy461PXUjBFQg6PrwY4Gzq"},
	{"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069", "xprv9s21ZrQH143K2V4oox4M8Zmhi2Fjx5XK4Lf7GKRvPSgydU3mjZuKGCTg7UPiBUD7ydVPvSLtg9hjp7MQTYsW67rZHAXeccqYqrsx8LcXnyd"},
	{"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent", "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa", "xprv9s21ZrQH143K3mEDrypcZ2usWqFgzKB6jBBx9B6GfC7fu26X6hPRzVjzkqkPvDqp6g5eypdk6cyhGnBngbjeHTe4LsuLG1cCmKJka5SMkmU"},
	{"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will", "f2b94508732bcbacbcc020faefecfc89feafa6649a5491b8c952cede496c214a0c7b3c392d168748f2d4a612bada0753b52a1c7ac53c1e93abd5c6320b9e95dd", "xprv9s21ZrQH143K3Lv9MZLj16np5GzLe7tDKQfVusBni7toqJGcnKRtHSxUwbKUyUWiwpK55g1DUSsw76TF1T93VT4gz4wt5RM23pkaQLnvBh7"},
	{"letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always", "107d7c02a5aa6f38c58083ff74f04c607c2d2c0ecc55501dadd72d025b751bc27fe913ffb796f841c49b1d33b610cf0e91d3aa239027f5e99fe4ce9e5088cd65", "xprv9s21ZrQH143K3VPCbxbUtpkh9pRG371UCLDz3BjceqP1jz7XZsQ5EnNkYAEkfeZp62cDNj13ZTEVG1TEro9sZ9grfRmcYWLBhCocViKEJae"},
	{"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when", "0cd6e5d827bb62eb8fc1e262254223817fd068a74b5b449cc2f667c3f1f985a76379b43348d952e2265b4cd129090758b3e3c2c49103b5051aac2eaeb890a528", "xprv9s21ZrQH143K36Ao5jHRVhFGDbLP6FCx8BEEmpru77ef3bmA928BxsqvVM27WnvvyfWywiFN8K6yToqMaGYfzS6Db1EHAXT5TuyCLBXUfdm"},
	{"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art", "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8", "xprv9s21ZrQH143K32qBagUJAMU2LsHg3ka7jqMcV98Y7gVeVyNStwYS3U7yVVoDZ4btbRNf4h6ibWpY22iRmXq35qgLs79f312g2kj5539ebPM"},
	{"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title", "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87", "xprv9s21ZrQH143K3Y1sd2XVu9wtqxJRvybCfAetjUrMMco6r3v9qZTBeXiBZkS8JxWbcGJZyio8TrZtm6pkbzG8SYt1sxwNLh3Wx7to5pgiVFU"},
	{"letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless", "c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f", "xprv9s21ZrQH143K3CSnQNYC3MqAAqHwxeTLhDbhF43A4ss4ciWNmCY9zQGvAKUSqVUf2vPHBTSE1rB2pg4avopqSiLVzXEU8KziNnVPauTqLRo"},
	{"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote", "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad", "xprv9s21ZrQH143K2WFF16X85T2QCpndrGwx6GueB72Zf3AHwHJaknRXNF37ZmDrtHrrLSHvbuRejXcnYxoZKvRquTPyp2JiNG3XcjQyzSEgqCB"},
	{"ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic", "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028", "xprv9s21ZrQH143K2oZ9stBYpoaZ2ktHj7jLz7iMqpgg1En8kKFTXJHsjxry1JbKH19YrDTicVwKPehFKTbmaxgVEc5TpHdS1aYhB2s9aFJBeJH"},
	{"gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog", "628c3827a8823298ee685db84f55caa34b5cc195a778e52d45f59bcf75aba68e4d7590e101dc414bc1bbd5737666fbbef35d1f1903953b66624f910feef245ac", "xprv9s21ZrQH143K3uT8eQowUjsxrmsA9YUuQQK1RLqFufzybxD6DH6gPY7NjJ5G3EPHjsWDrs9iivSbmvjc9DQJbJGatfa9pv4MZ3wjr8qWPAK"},
	{"hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length", "64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d20b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440", "xprv9s21ZrQH143K2XTAhys3pMNcGn261Fi5Ta2Pw8PwaVPhg3D8DWkzWQwjTJfskj8ofb81i9NP2cUNKxwjueJHHMQAnxtivTA75uUFqPFeWzk"},
	{"scheme spot photo card baby mountain device kick cradle pact join borrow", "ea725895aaae8d4c1cf682c1bfd2d358d52ed9f0f0591131b559e2724bb234fca05aa9c02c57407e04ee9dc3b454aa63fbff483a8b11de949624b9f1831a9612", "xprv9s21ZrQH143K3FperxDp8vFsFycKCRcJGAFmcV7umQmcnMZaLtZRt13QJDsoS5F6oYT6BB4sS6zmTmyQAEkJKxJ7yByDNtRe5asP2jFGhT6"},
	{"horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave", "fd579828af3da1d32544ce4db5c73d53fc8acc4ddb1e3b251a31179cdb71e853c56d2fcb11aed39898ce6c34b10b5382772db8796e52837b54468aeb312cfc3d", "xprv9s21ZrQH143K3R1SfVZZLtVbXEB9ryVxmVtVMsMwmEyEvgXN6Q84LKkLRmf4ST6QrLeBm3jQsb9gx1uo23TS7vo3vAkZGZz71uuLCcywUkt"},
	{"panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside", "72be8e052fc4919d2adf28d5306b5474b0069df35b02303de8c1729c9538dbb6fc2d731d5f832193cd9fb6aeecbc469594a70e3dd50811b5067f3b88b28c3e8d", "xprv9s21ZrQH143K2WNnKmssvZYM96VAr47iHUQUTUyUXH3sAGNjhJANddnhw3i3y3pBbRAVk5M5qUGFr4rHbEWwXgX4qrvrceifCYQJbbFDems"},
	{"cat swing flag economy stadium alone churn speed unique patch report train", "deb5f45449e615feff5640f2e49f933ff51895de3b4381832b3139941c57b59205a42480c52175b6efcffaa58a2503887c1e8b363a707256bdd2b587b46541f5", "xprv9s21ZrQH143K4G28omGMogEoYgDQuigBo8AFHAGDaJdqQ99QKMQ5J6fYTMfANTJy6xBmhvsNZ1CJzRZ64PWbnTFUn6CDV2FxoMDLXdk95DQ"},
	{"light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack supply proud access", "4cbdff1ca2db800fd61cae72a57475fdc6bab03e441fd63f96dabd1f183ef5b782925f00105f318309a7e9c3ea6967c7801e46c8a58082674c860a37b93eda02", "xprv9s21ZrQH143K3wtsvY8L2aZyxkiWULZH4vyQE5XkHTXkmx8gHo6RUEfH3Jyr6NwkJhvano7Xb2o6UqFKWHVo5scE31SGDCAUsgVhiUuUDyh"},
	{"all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform", "26e975ec644423f4a4c4f4215ef09b4bd7ef924e85d1d17c4cf3f136c2863cf6df0a475045652c57eb5fb41513ca2a2d67722b77e954b4b3fc11f7590449191d", "xprv9s21ZrQH143K3rEfqSM4QZRVmiMuSWY9wugscmaCjYja3SbUD3KPEB1a7QXJoajyR2T1SiXU7rFVRXMV9XdYVSZe7JoUXdP4SRHTxsT1nzm"},
	{"vessel ladder alter error federal sibling chat ability sun glass valve picture", "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090bf9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f", "xprv9s21ZrQH143K2QWV9Wn8Vvs6jbqfF1YbTCdURQW9dLFKDovpKaKrqS3SEWsXCu6ZNky9PSAENg6c9AQYHcg4PjopRGGKmdD313ZHszymnps"},
	{"scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump", "7b4a10be9d98e6cba265566db7f136718e1398c71cb581e1b2f464cac1ceedf4f3e274dc270003c670ad8d02c4558b2f8e39edea2775c9e232c7cb798b069e88", "xprv9s21ZrQH143K4aERa2bq7559eMCCEs2QmmqVjUuzfy5eAeDX4mqZffkYwpzGQRE2YEEeLVRoH4CSHxianrFaVnMN2RYaPUZJhJx8S5j6puX"},
	{"void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold", "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998", "xprv9s21ZrQH143K39rnQJknpH1WEPFJrzmAqqasiDcVrNuk926oizzJDDQkdiTvNPr2FYDYzWgiMiC63YmfPAa2oPyNB23r2g7d1yiK6WpqaQS"},
}

func TestBIP39Vectors(t *testing.T) {
	for i, v := range bip39Vectors {
		if !IsMnemonic(v.mnemonic) {
			t.Fatalf("vector %d: IsMnemonic = false", i)
		}
		if !IsKey(v.mnemonic) {
			t.Fatalf("vector %d: IsKey = false", i)
		}
		seed, err := MnemonicToSeed(v.mnemonic, "TREZOR")
		if err != nil {
			t.Fatalf("vector %d: MnemonicToSeed: %v", i, err)
		}
		if got := hex.EncodeToString(seed); got != v.seedHex {
			t.Fatalf("vector %d: seed = %s, want %s", i, got, v.seedHex)
		}
		clear(seed)
		xprv, err := MnemonicToMasterKey(v.mnemonic, "TREZOR", Mainnet)
		if err != nil {
			t.Fatalf("vector %d: MnemonicToMasterKey: %v", i, err)
		}
		if xprv != v.xprv {
			t.Fatalf("vector %d: xprv = %s, want %s", i, xprv, v.xprv)
		}
	}
}

// End-to-end: BIP86/BIP84 reference mnemonic imported for mainnet derives
// the exact master xprv, fingerprint, and m/86'/0'/0'/0/0 taproot address.
func TestBIP39MainnetTaprootEndToEnd(t *testing.T) {
	phrase := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	xprv, err := MnemonicToMasterKey(phrase, "", Mainnet)
	if err != nil {
		t.Fatalf("MnemonicToMasterKey: %v", err)
	}
	if xprv != bitcointest.MasterMainnet {
		t.Fatalf("xprv = %s, want %s", xprv, bitcointest.MasterMainnet)
	}
	d, err := Describe(xprv, Mainnet)
	if err != nil {
		t.Fatalf("Describe: %v", err)
	}
	if d.Fingerprint != bitcointest.MasterFingerprint {
		t.Fatalf("fingerprint = %s, want %s", d.Fingerprint, bitcointest.MasterFingerprint)
	}
	// Official BIP86 m/86'/0'/0'/0/0 and BIP84 m/84'/0'/0'/0/0 addresses.
	wantP2TR := "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
	wantP2WPKH := "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
	if len(d.Addresses) != 2 || d.Addresses[0].Address != wantP2TR || d.Addresses[1].Address != wantP2WPKH {
		t.Fatalf("addresses = %+v, want p2tr=%s p2wpkh=%s", d.Addresses, wantP2TR, wantP2WPKH)
	}
	// Same phrase for regtest produces bitcointest.Master (tprv).
	tprv, err := MnemonicToMasterKey(phrase, "", Regtest)
	if err != nil {
		t.Fatalf("MnemonicToMasterKey regtest: %v", err)
	}
	if tprv != bitcointest.Master {
		t.Fatalf("tprv = %s, want %s", tprv, bitcointest.Master)
	}
}

func TestBIP39NormalisationAndErrors(t *testing.T) {
	// Mixed case, extra spaces, tabs, newlines, Unicode ideographic space.
	messy := "  ABANDON\tAbandon\n  abandon　abandon abandon abandon   abandon abandon abandon abandon abandon ABOUT  "
	xprv, err := MnemonicToMasterKey(messy, "", Mainnet)
	if err != nil {
		t.Fatalf("messy mnemonic failed: %v", err)
	}
	if xprv != bitcointest.MasterMainnet {
		t.Fatalf("normalised xprv = %s, want %s", xprv, bitcointest.MasterMainnet)
	}

	// Unknown word at position 3: typed error names position, never the word.
	badWord := "abandon abandon notaword abandon abandon abandon abandon abandon abandon abandon abandon about"
	_, err = MnemonicToMasterKey(badWord, "", Mainnet)
	var unknownWord *UnknownMnemonicWordError
	if !errors.As(err, &unknownWord) || unknownWord.Position != 3 || err.Error() != "not a valid seed phrase (word 3 unknown)" {
		t.Fatalf("bad word err = %v, want UnknownMnemonicWordError(3)", err)
	}
	if strings.Contains(err.Error(), "notaword") {
		t.Fatalf("error echoed word: %v", err)
	}

	// Non-ASCII Unicode passphrases (composed and decomposed) are both refused
	// so equivalent spellings can never silently derive different wallets.
	for _, pass := range []string{"caf\u00e9", "cafe\u0301"} {
		_, err = MnemonicToMasterKey("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", pass, Mainnet)
		if !errors.Is(err, ErrPassphraseNonASCII) {
			t.Fatalf("non-ASCII passphrase %q: err = %v, want ErrPassphraseNonASCII", pass, err)
		}
	}

	// Valid words, bad checksum.
	badCS := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	_, err = MnemonicToMasterKey(badCS, "", Mainnet)
	if !errors.Is(err, ErrMnemonicChecksum) || err.Error() != "checksum doesn't match: check the words and their order" {
		t.Fatalf("bad checksum err = %v", err)
	}

	// Wrong word count.
	_, err = MnemonicToMasterKey("abandon abandon about", "", Mainnet)
	if !errors.Is(err, ErrMnemonicWordCount) {
		t.Fatalf("wrong count err = %v", err)
	}

	// Passphrase with xprv is refused.
	_, err = ResolveImport(bitcointest.MasterMainnet, "secret", Mainnet)
	if !errors.Is(err, ErrPassphraseNotMnemonic) {
		t.Fatalf("passphrase with xprv err = %v", err)
	}

	// ResolveImport passes xprv/WIF through when passphrase is empty.
	got, err := ResolveImport("  "+bitcointest.MasterMainnet+"\n", "", Mainnet)
	if err != nil || got != bitcointest.MasterMainnet {
		t.Fatalf("ResolveImport xprv = %q, %v", got, err)
	}
}

var testBIP39Words = func() [2048]string {
	var out [2048]string
	for i, line := range strings.Split(strings.TrimSpace(bip39WordlistRaw), "\n") {
		out[i] = strings.TrimSpace(line)
	}
	return out
}()

// buildValidMnemonic encodes entropy (16/20/24/28/32 bytes) into a valid BIP39 mnemonic.
func buildValidMnemonic(entropy []byte) []string {
	entBits := len(entropy) * 8
	csBits := entBits / 32
	nWords := (entBits + csBits) / 11
	h := sha256.Sum256(entropy)
	buf := make([]byte, len(entropy)+1)
	copy(buf, entropy)
	buf[len(entropy)] = h[0]
	words := make([]string, nWords)
	bitPos := 0
	for i := range nWords {
		var idx uint16
		for b := 10; b >= 0; b-- {
			if (buf[bitPos/8]>>uint(7-(bitPos%8)))&1 != 0 {
				idx |= 1 << uint(b)
			}
			bitPos++
		}
		words[i] = testBIP39Words[idx]
	}
	return words
}

// Seeded property pass: 300 random valid and invalid phrases and passphrases.
// Must never panic, never accept an invalid checksum, and never echo the phrase
// or passphrase in outputs or errors.
func TestBIP39PropertyPass(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x5eed2026, 0xb1b39))
	entSizes := []int{16, 20, 24, 28, 32}
	seps := []string{" ", "  ", "\t", "\n", "　"}
	nets := []string{Mainnet, Regtest, Testnet, Signet}

	randPass := func() string {
		n := rng.IntN(20)
		if n == 0 {
			return ""
		}
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(33 + rng.IntN(90))
		}
		return string(b)
	}

	for i := range 300 {
		entLen := entSizes[rng.IntN(len(entSizes))]
		ent := make([]byte, entLen)
		for j := range ent {
			ent[j] = byte(rng.IntN(256))
		}
		words := buildValidMnemonic(ent)
		pass := randPass()
		net := nets[rng.IntN(len(nets))]

		switch i % 4 {
		case 0: // valid mnemonic with random spacing/casing
			var b strings.Builder
			for j, w := range words {
				if j > 0 {
					b.WriteString(seps[rng.IntN(len(seps))])
				}
				if rng.IntN(3) == 0 {
					w = strings.ToUpper(w)
				}
				b.WriteString(w)
			}
			phrase := b.String()
			if !IsMnemonic(phrase) {
				t.Fatalf("case %d: valid mnemonic rejected by IsMnemonic", i)
			}
			key, err := MnemonicToMasterKey(phrase, pass, net)
			if err != nil {
				t.Fatalf("case %d: valid mnemonic failed: %v", i, err)
			}
			if strings.Contains(key, words[0]) && len(words[0]) > 3 {
				t.Fatalf("case %d: master key echoed mnemonic word", i)
			}
			if len(pass) > 4 && strings.Contains(key, pass) {
				t.Fatalf("case %d: master key echoed passphrase", i)
			}
			wantPrefix := "tprv"
			if net == Mainnet {
				wantPrefix = "xprv"
			}
			if !strings.HasPrefix(key, wantPrefix) {
				t.Fatalf("case %d: net %s produced %s", i, net, key[:4])
			}
			if _, err := Describe(key, net); err != nil {
				t.Fatalf("case %d: Describe(%s): %v", i, net, err)
			}

		case 1: // corrupted checksum: flip bit 0 of the last word (always a checksum bit since csBits >= 4)
			lastIdx := bip39WordIndex[words[len(words)-1]]
			words[len(words)-1] = testBIP39Words[lastIdx^1]
			phrase := strings.Join(words, " ")
			if IsMnemonic(phrase) {
				t.Fatalf("case %d: corrupted checksum accepted by IsMnemonic", i)
			}
			_, err := MnemonicToMasterKey(phrase, pass, net)
			if !errors.Is(err, ErrMnemonicChecksum) {
				t.Fatalf("case %d: corrupted checksum err = %v, want ErrMnemonicChecksum", i, err)
			}
			if strings.Contains(err.Error(), words[0]) || (len(pass) > 3 && strings.Contains(err.Error(), pass)) {
				t.Fatalf("case %d: error leaked secret: %v", i, err)
			}

		case 2: // unknown word at random position
			pos := rng.IntN(len(words))
			bad := "zznotbip39word"
			words[pos] = bad
			phrase := strings.Join(words, " ")
			if IsMnemonic(phrase) {
				t.Fatalf("case %d: unknown word accepted by IsMnemonic", i)
			}
			_, err := MnemonicToMasterKey(phrase, pass, net)
			if err == nil || !strings.Contains(err.Error(), "unknown") {
				t.Fatalf("case %d: unknown word err = %v", i, err)
			}
			if strings.Contains(err.Error(), bad) || (len(pass) > 3 && strings.Contains(err.Error(), pass)) {
				t.Fatalf("case %d: error leaked secret: %v", i, err)
			}

		case 3: // invalid word count (truncate or duplicate)
			if rng.IntN(2) == 0 {
				words = words[:len(words)-1]
			} else {
				words = append(words, words[0])
			}
			phrase := strings.Join(words, " ")
			if IsMnemonic(phrase) {
				t.Fatalf("case %d: invalid word count accepted by IsMnemonic", i)
			}
			_, err := MnemonicToMasterKey(phrase, pass, net)
			if !errors.Is(err, ErrMnemonicWordCount) {
				t.Fatalf("case %d: invalid count err = %v, want ErrMnemonicWordCount", i, err)
			}
		}
	}
}
