package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/store"
)

// keyring set never stores a seal key: the keyring generates them.
func TestSetRefusesASealKey(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "keys.json")
	key, _ := seal.Generate()
	for _, value := range []string{key, seal.Prefix + "anything"} {
		var out, errOut bytes.Buffer
		code := run([]string{"set", "--store", storePath, "NAMES.1"}, strings.NewReader(value+"\n"), &out, &errOut)
		if code == 0 || !strings.Contains(errOut.String(), "a seal key is never typed or pasted") {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), value) {
			t.Fatal("the refusal repeats the value")
		}
		if names, _ := store.Names(storePath); len(names) != 0 {
			t.Fatalf("stored %v", names)
		}
	}
}
