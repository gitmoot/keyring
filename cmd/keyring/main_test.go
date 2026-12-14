package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/store"
)

func TestOpenAuditRefusesAFileOthersCanRead(t *testing.T) {
	dir := t.TempDir()
	fresh := filepath.Join(dir, "new.log")
	f, err := openAudit(fresh)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if info, _ := os.Stat(fresh); info.Mode().Perm() != 0o600 {
		t.Fatalf("new audit log mode %04o", info.Mode().Perm())
	}
	open := filepath.Join(dir, "open.log")
	if err := os.WriteFile(open, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Set the mode explicitly: WriteFile applies the umask.
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := openAudit(open); err == nil {
		f.Close()
		t.Fatal("audit log readable by others was accepted")
	}
}

func TestCheckWarnsOnMissingKeyAndFailsOnInvalidRule(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "keys.json")
	if err := store.SetAll(storePath, map[string]string{"PRESENT_KEY": "secret"}); err != nil {
		t.Fatal(err)
	}
	accessPath := filepath.Join(dir, "access.json")
	if err := os.WriteFile(accessPath, []byte(`{
		"services": {
			"present": {"base": "https://present.example", "key": "PRESENT_KEY", "auth": "bearer"},
			"missing": {"base": "https://missing.example", "key": "MISSING_KEY", "auth": "bearer"}
		},
		"roles": {}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.log")
	validRules := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(validRules, []byte(`{
		"listen": "127.0.0.1:7701",
		"allow_sources": ["127.0.0.1/32"],
		"audit_log": "`+auditPath+`",
		"access_file": "`+accessPath+`"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"check", "--config", validRules, "--store", storePath}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("check with missing key exited %d (stdout=%q stderr=%q), want 0", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "warning: keys not in the store") || !strings.Contains(out.String(), "MISSING_KEY") {
		t.Fatalf("check stdout = %q, want warning naming MISSING_KEY", out.String())
	}

	badAccessPath := filepath.Join(dir, "bad-access.json")
	if err := os.WriteFile(badAccessPath, []byte(`{
		"services": {
			"bad": {"base": "http://not-https.example", "key": "PRESENT_KEY", "auth": "bearer"}
		},
		"roles": {}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidRules := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(invalidRules, []byte(`{
		"listen": "127.0.0.1:7701",
		"allow_sources": ["127.0.0.1/32"],
		"audit_log": "`+auditPath+`",
		"access_file": "`+badAccessPath+`"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{"check", "--config", invalidRules, "--store", storePath}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("check with invalid rule exited 0 (stdout=%q stderr=%q), want non-zero", out.String(), errOut.String())
	}
}
