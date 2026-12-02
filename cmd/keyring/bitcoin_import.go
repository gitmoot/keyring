package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gitmoot/keyring/internal/bitcoin"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/store"
)

// bitcoinImport stores a Bitcoin private key (a master tprv/xprv, a WIF key,
// or a BIP39 seed phrase converted on the spot to a master xprv/tprv) read
// from stdin, never from arguments, so it is not in the shell history or the
// process list (#187, #209). For a seed phrase, an optional BIP39 passphrase
// is read on a second line (or prompt on a terminal). Only the resulting
// master extended key is stored; the phrase and passphrase are never stored,
// logged or shown. It prints what the owner can check against the wallet:
// fingerprint, network and first receive addresses. An existing name is never
// replaced, and a name a service other than a Bitcoin signing service would
// use is refused (checkBitcoinValue).
func bitcoinImport(configPath, storePath, network, name string, stdin io.Reader, stdout, stderr io.Writer) error {
	if network == "" {
		return errors.New("pass --network mainnet, regtest, testnet or signet")
	}
	if !store.ValidName(name) {
		return fmt.Errorf("invalid key name %q: use letters, digits and _", name)
	}
	keys, err := store.Load(storePath)
	if err != nil {
		return err
	}
	if _, exists := keys[name]; exists {
		return fmt.Errorf("%s already exists; import under a new name", name)
	}
	in := bufio.NewReader(stdin)
	value, err := readHidden(in, stdin, stderr, "Bitcoin key for "+name+" (tprv/xprv, WIF or BIP39 seed phrase, not shown): ")
	if err != nil {
		return err
	}
	value = strings.TrimSpace(value)
	if bitcoin.LooksLikeMnemonic(value) {
		passphrase, err := readHiddenOptional(in, stdin, stderr, "BIP39 passphrase (optional, press Enter for none, not shown): ")
		if err != nil {
			return err
		}
		value, err = bitcoin.MnemonicToMasterKey(value, passphrase, network)
		if err != nil {
			return err
		}
	}
	d, err := bitcoin.Describe(value, network)
	if err != nil {
		// Describe's errors are fixed texts; never the value.
		return err
	}
	if err := checkBitcoinValue(configPath, storePath, name, value); err != nil {
		return err
	}
	if err := store.Set(storePath, name, value); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "stored %s\nfingerprint: %s\nnetwork:     %s\nkind:        %s\nfirst receive addresses (check them in your wallet):\n", name, d.Fingerprint, d.Network, d.Kind)
	for _, a := range d.Addresses {
		fmt.Fprintf(stdout, "  %-17s %-7s %s\n", a.Path, a.Script, a.Address)
	}
	return nil
}

// checkBitcoinValue refuses to store value as name when it is a Bitcoin key
// that a service other than a Bitcoin signing service in the settings of
// configPath would then use (policy.CheckAddedBitcoinKeys): a proxy service
// would send it upstream, and the keyring could only refuse those calls.
// Without the settings that cannot be checked, so a Bitcoin key needs
// configPath. A raw BIP39 seed phrase is never stored directly, nor a value
// that looks like a seal key: only the keyring generates those (#221).
func checkBitcoinValue(configPath, storePath, name, value string) error {
	if bitcoin.IsMnemonic(value) {
		return errors.New("seed phrases are converted on import and never stored directly; use keyring bitcoin-import --network mainnet|regtest|testnet|signet")
	}
	if seal.HasPrefix(value) {
		return fmt.Errorf("%s: a seal key is never typed or pasted; the keyring generates seal keys (create the seal service, or rotate on its page, in the dashboard)", name)
	}
	if !bitcoin.IsKey(value) {
		return nil
	}
	if configPath == "" {
		return fmt.Errorf("%s is a Bitcoin key: pass --config so keyring can check that only a Bitcoin signing service uses it", name)
	}
	cfg, before, err := loadConfig(configPath, storePath, false, io.Discard)
	if err != nil {
		return err
	}
	keys := map[string]string{name: value}
	for k, v := range before {
		if k != name {
			keys[k] = v
		}
	}
	return cfg.CheckAddedBitcoinKeys(keys, cfg.AccessList, before)
}
