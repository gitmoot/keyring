package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/store"
)

func TestEVMStoreGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	const tagged = "keyring-evm-v1:synthetic"
	if err := store.Set(path, "WALLET", tagged); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op, name, input string
		allowed         bool
	}{
		{"set", "OTHER", "ordinary", true},
		{"set", "OTHER", "embedded:" + tagged, false},
		{"set", "WALLET", "replacement", false},
		{"set", "WALLET.2", "replacement", false},
		{"delete", "WALLET", "", false},
	} {
		var out bytes.Buffer
		code := run([]string{tc.op, "--store", path, tc.name}, strings.NewReader(tc.input+"\n"), &out, &out)
		if (code == 0) != tc.allowed || strings.Contains(out.String(), tagged) {
			t.Fatalf("%s %s: exit %d", tc.op, tc.name, code)
		}
	}
	keys, err := store.Load(path)
	if err != nil || keys["WALLET"] != tagged || keys["OTHER"] != "ordinary" {
		t.Fatal("stored values changed")
	}
}

// keyring set and set --file never store a seal key, wherever in the value
// it is: the keyring generates them.
func TestSetRefusesASealKey(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "keys.json")
	key, _ := seal.Generate()
	file := filepath.Join(dir, "value.txt")
	if err := os.WriteFile(file, []byte("Bearer "+key), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args  []string
		value string
	}{
		{[]string{"set", "--store", storePath, "NAMES.1"}, key},
		{[]string{"set", "--store", storePath, "NAMES.1"}, seal.Prefix + "anything"},
		{[]string{"set", "--store", storePath, "NAMES.1"}, "x" + key},
		{[]string{"set", "--store", storePath, "--file", file, "OTHER"}, key},
	} {
		var out, errOut bytes.Buffer
		code := run(c.args, strings.NewReader(c.value+"\n"), &out, &errOut)
		if code == 0 || !strings.Contains(errOut.String(), "a seal key is never typed or pasted") {
			t.Fatalf("%v: exit %d: %s", c.args, code, errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), c.value) || strings.Contains(out.String()+errOut.String(), key) {
			t.Fatal("the refusal repeats the value")
		}
		if names, _ := store.Names(storePath); len(names) != 0 {
			t.Fatalf("stored %v", names)
		}
	}
}

// keyring set, set --file and delete never change a name whose key holds
// seal values: seal keys change only on the dashboard.
func TestSetAndDeleteLeaveSealKeys(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "keys.json")
	key, _ := seal.Generate()
	if err := store.SetAll(storePath, map[string]string{"NAMES.1": key, "OTHER": "sk-other"}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "value.txt")
	if err := os.WriteFile(file, []byte("sk-new"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"set", "--store", storePath, "NAMES.1"},
		{"set", "--store", storePath, "NAMES.2"},
		{"set", "--store", storePath, "NAMES"},
		{"set", "--store", storePath, "--file", file, "NAMES.1"},
		{"delete", "--store", storePath, "NAMES.1"},
	} {
		var out, errOut bytes.Buffer
		code := run(args, strings.NewReader("sk-new\n"), &out, &errOut)
		if code == 0 || !strings.Contains(errOut.String(), "seal keys change only on the dashboard") || strings.Contains(out.String()+errOut.String(), key) {
			t.Fatalf("%v: exit %d: %s", args, code, errOut.String())
		}
	}
	if keys, _ := store.Load(storePath); len(keys) != 2 || keys["NAMES.1"] != key {
		t.Fatal("a refused change touched the store")
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"delete", "--store", storePath, "OTHER"}, nil, &out, &errOut); code != 0 {
		t.Fatalf("delete of another key: exit %d: %s", code, errOut.String())
	}
}
