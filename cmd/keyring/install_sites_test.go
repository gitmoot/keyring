package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// caddyfileBlock is the part of deploy/mac/install.sh that rewrites the
// keyring-web Caddyfile, between its BEGIN/END caddyfile markers.
func caddyfileBlock(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "mac", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "\t# BEGIN caddyfile")
	end := strings.Index(s, "\t# END caddyfile")
	if start < 0 || end < start {
		t.Fatal("install.sh lacks the BEGIN/END caddyfile markers")
	}
	return s[start:end]
}

// runCaddyfileBlock runs the block with web as $WEB, a validator that exits
// with validateExit (or 1 when the config imports anything, if
// refuseImports), and root replaced by the test's own uid.
func runCaddyfileBlock(t *testing.T, web string, validateExit int, refuseImports bool) (string, error) {
	t.Helper()
	dir := t.TempDir()
	validator := "#!/bin/sh\nexit " + strconv.Itoa(validateExit) + "\n"
	if refuseImports {
		validator = "#!/bin/sh\nfor a; do case $a in *Caddyfile) f=$a;; esac; done\ngrep -q '^import' \"$f\" && exit 1\nexit 0\n"
	}
	bin := filepath.Join(dir, "keyring-caddy")
	if err := os.WriteFile(bin, []byte(validator), 0o700); err != nil {
		t.Fatal(err)
	}
	script := `set -eu
WEB=` + shellQuote(web) + `
WEB_HOST=keyring.example.com
ADMIN_LISTEN=127.0.0.1:7702
TOKEN_FILE="$WEB/cloudflare.token"
WEB_NAME=_keyringweb
WEB_BIN=` + shellQuote(bin) + `
sudo() { shift 4; "$@"; }
chown() { :; }
find() { for a; do shift; [ "$a" = 0 ] && a=` + strconv.Itoa(os.Geteuid()) + `; set -- "$@" "$a"; done; command find "$@"; }
` + caddyfileBlock(t)
	path := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", path).CombinedOutput()
	return string(out), err
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func importLines(t *testing.T, web string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(web, "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "import ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// An upgrade rewrites the Caddyfile but keeps another site's import line, as
// long as it names a regular file directly in keyring-web (#213).
func TestInstallKeepsOtherCaddySites(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	web := filepath.Join(t.TempDir(), "keyring web")
	if err := os.MkdirAll(web, 0o700); err != nil {
		t.Fatal(err)
	}
	llm := filepath.Join(web, "llm.themartian.app.caddy")
	if err := os.WriteFile(llm, []byte("https://llm.themartian.app {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(llm, filepath.Join(web, "link.caddy")); err != nil {
		t.Fatal(err)
	}
	keep := `import "` + llm + `"`
	old := "{\n}\nhttps://keyring.example.com {\n}\n\n" + keep + "\n" +
		`import "` + web + `/link.caddy"` + "\n" +
		`import "` + web + `/../outside.caddy"` + "\n" +
		`import "` + web + `/missing.caddy"` + "\n"
	if err := os.WriteFile(filepath.Join(web, "Caddyfile"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= 2; round++ {
		if out, err := runCaddyfileBlock(t, web, 0, false); err != nil {
			t.Fatalf("round %d: %v\n%s", round, err, out)
		}
		if got := importLines(t, web); len(got) != 1 || got[0] != keep {
			t.Fatalf("round %d: imports = %q, want only %q", round, got, keep)
		}
	}
	b, _ := os.ReadFile(filepath.Join(web, "Caddyfile"))
	if !strings.Contains(string(b), "https://keyring.example.com {") || !strings.Contains(string(b), "reverse_proxy 127.0.0.1:7702") {
		t.Fatalf("the dashboard site is missing:\n%s", b)
	}

	// Caddy refusing the other sites leaves the dashboard served alone.
	out, err := runCaddyfileBlock(t, web, 0, true)
	if err != nil || !strings.Contains(out, "WARNING") {
		t.Fatalf("refused sites: err %v, out %s", err, out)
	}
	if got := importLines(t, web); len(got) != 0 {
		t.Fatalf("imports after a refusal = %q, want none", got)
	}

	// Without other sites a refused config still stops the install.
	if err := os.Remove(filepath.Join(web, "Caddyfile")); err != nil {
		t.Fatal(err)
	}
	if out, err := runCaddyfileBlock(t, web, 1, false); err == nil {
		t.Fatalf("a refused config without other sites did not stop the install:\n%s", out)
	}
}
