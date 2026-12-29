package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/store"
)

// Seal keys (gitmoot/keyring#221) are generated, rotated and removed only
// on the owner's dashboard: every ciphertext names its value, so a value
// typed, replaced or removed here could make them unreadable. Every CLI
// write of a store name goes through setKey or deleteKey, which check under
// the store's lock.

// refuseSealName refuses a change to name when its key (name's base) holds
// a seal value: name itself, or another value of the key.
func refuseSealName(keys map[string]string, name string) error {
	base, _ := store.SplitPart(name)
	for stored, value := range keys {
		if b, _ := store.SplitPart(stored); b == base && evm.HasPrefix(value) {
			return fmt.Errorf("%s: EVM keys change only on the dashboard", name)
		}
		if b, _ := store.SplitPart(stored); b == base && seal.HasPrefix(value) {
			return fmt.Errorf("%s: seal keys change only on the dashboard", name)
		}
	}
	return nil
}

// setKey stores value as name, as store.Set does, unless name's key holds
// seal values or value holds a seal key anywhere in it.
func setKey(path, name, value string) error {
	if !store.ValidName(name) {
		return fmt.Errorf("invalid key name %q: use letters, digits and _", name)
	}
	if value == "" {
		return errors.New("empty value")
	}
	if strings.Contains(value, evm.Prefix) {
		return errors.New("EVM keys are generated only on the dashboard")
	}
	if strings.Contains(value, seal.Prefix) {
		return errors.New("a seal key is never typed or pasted; the keyring generates seal keys on the dashboard")
	}
	_, err := store.Update(path, func(keys map[string]string) error {
		if err := refuseSealName(keys, name); err != nil {
			return err
		}
		keys[name] = value
		return nil
	})
	return err
}

// deleteKey removes name, as store.Delete does, unless name's key holds
// seal values.
func deleteKey(path, name string) error {
	_, err := store.Update(path, func(keys map[string]string) error {
		if _, ok := keys[name]; !ok {
			return fmt.Errorf("no key named %q", name)
		}
		if err := refuseSealName(keys, name); err != nil {
			return err
		}
		delete(keys, name)
		return nil
	})
	return err
}
