package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// The fake caddy validate: "ok" accepts, "fail" refuses everything,
// "refuse-marked" refuses a config importing a file that contains REFUSE, and
// "term" kills the installer while it validates.
var validators = map[string]string{
	"ok":   "#!/bin/sh\nexit 0\n",
	"fail": "#!/bin/sh\nexit 1\n",
	"term": "#!/bin/sh\nkill -TERM $PPID\nsleep 1\nexit 0\n",
	"refuse-marked": `#!/bin/sh
for a; do case $a in */Caddyfile*) f=$a;; esac; done
sed -n 's/^import "\(.*\)"$/\1/p' "$f" | while IFS= read -r p; do
	if grep -q REFUSE "$p"; then exit 1; fi
done || exit 1
exit 0
`,
}

// runCaddyfileBlock runs the block with web as $WEB and the given validator,
// root replaced by the test's own uid, then the shell code in after.
func runCaddyfileBlock(t *testing.T, web, validator string, after ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "keyring-caddy")
	if err := os.WriteFile(bin, []byte(validators[validator]), 0o700); err != nil {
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
` + caddyfileBlock(t) + strings.Join(after, "\n")
	path := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", path).CombinedOutput()
	return string(out), err
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// caddyImports returns the active and the disabled import lines.
func caddyImports(t *testing.T, web string) (active, disabled []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(web, "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "https://keyring.example.com {") || !strings.Contains(string(b), "reverse_proxy 127.0.0.1:7702") {
		t.Fatalf("the dashboard site is missing:\n%s", b)
	}
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "import "):
			active = append(active, l)
		case strings.HasPrefix(l, "# disabled by keyring install.sh"):
			disabled = append(disabled, l)
		}
	}
	return active, disabled
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// equalLines compares as sets: a re-enabled site comes back after the others.
func equalLines(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// An upgrade rewrites the Caddyfile but keeps the import line of each other
// site whose file is a regular file directly in keyring-web, however the line
// was formatted; a site Caddy refuses stays as a disabled line and comes back
// once fixed (#213).
func TestInstallKeepsOtherCaddySites(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	web := filepath.Join(t.TempDir(), "keyring web")
	if err := os.MkdirAll(web, 0o700); err != nil {
		t.Fatal(err)
	}
	llm := filepath.Join(web, "llm.themartian.app.caddy")
	other := filepath.Join(web, "other.caddy")
	writeFile(t, llm, "https://llm.themartian.app {\n}\n")
	writeFile(t, other, "https://other.example.com {\n}\n")
	tight := filepath.Join(web, "tight.caddy")
	crlf := filepath.Join(web, "crlf.caddy")
	hash := filepath.Join(web, "a #b.caddy")
	args := filepath.Join(web, "args.caddy")
	for _, f := range []string{tight, crlf, hash} {
		writeFile(t, f, "https://"+strings.TrimSuffix(filepath.Base(f), ".caddy")+".example.com {\n}\n")
	}
	writeFile(t, args, "https://{args[0]} {\n}\n")
	// A root-owned file literally named extra?.caddy passes the file check,
	// but Caddy globs the name and would also load the unchecked link.
	writeFile(t, filepath.Join(web, "extra?.caddy"), "https://extra.example.com {\n}\n")
	if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere.caddy"), filepath.Join(web, "extra1.caddy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(llm, filepath.Join(web, "link.caddy")); err != nil {
		t.Fatal(err)
	}
	imp := func(p string) string { return `import "` + p + `"` }
	writeFile(t, filepath.Join(web, "Caddyfile"), "{\n}\nhttps://keyring.example.com {\n}\n\n"+
		"  "+imp(llm)+"  # the local LLM API\n"+
		"\t"+imp(other)+"\n"+
		"# disabled by keyring install.sh (Caddy refused it): "+imp(other)+"\n"+
		imp(web+"/link.caddy")+"\n"+
		imp(web+"/../outside.caddy")+"\n"+
		imp(web+"/missing.caddy")+"\n"+
		imp(web+"/extra?.caddy")+"\n"+
		imp(web+"/{$HOME}.caddy")+"\n"+
		imp(tight)+"#comment right after the quote\n"+
		imp(crlf)+"\r\n"+
		imp(hash)+"\n"+
		imp(args)+"   arg.example.com  # the host\n")
	want := []string{imp(llm), imp(other), imp(tight), imp(crlf), imp(hash), imp(args) + " arg.example.com"}
	wantOn := []string{imp(llm), imp(tight), imp(crlf), imp(hash), imp(args) + " arg.example.com"}
	for round := 1; round <= 2; round++ {
		out, err := runCaddyfileBlock(t, web, "ok")
		if err != nil {
			t.Fatalf("round %d: %v\n%s", round, err, out)
		}
		if active, disabled := caddyImports(t, web); !equalLines(active, want) || len(disabled) != 0 {
			t.Fatalf("round %d: imports %q, disabled %q; want %q\n%s", round, active, disabled, want, out)
		}
	}

	// A site Caddy refuses is disabled alone; the others stay.
	writeFile(t, other, "REFUSE\n")
	out, err := runCaddyfileBlock(t, web, "refuse-marked")
	if err != nil || !strings.Contains(out, "Caddy refused "+other) {
		t.Fatalf("refused site: err %v\n%s", err, out)
	}
	if active, disabled := caddyImports(t, web); !equalLines(active, wantOn) || len(disabled) != 1 || !strings.HasSuffix(disabled[0], imp(other)) {
		t.Fatalf("after a refusal: imports %q, disabled %q", active, disabled)
	}

	// A refused dashboard, or the installer killed while validating, stops
	// the install and leaves the live file as it was: the refused site stays
	// disabled.
	before, _ := os.ReadFile(filepath.Join(web, "Caddyfile"))
	for _, v := range []string{"fail", "term"} {
		out, err = runCaddyfileBlock(t, web, v)
		if err == nil || strings.Contains(out, "Caddy refused") {
			t.Fatalf("%s with sites: err %v\n%s", v, err, out)
		}
		if after, _ := os.ReadFile(filepath.Join(web, "Caddyfile")); string(after) != string(before) {
			t.Fatalf("%s changed the live Caddyfile:\n%s\nwas:\n%s", v, after, before)
		}
	}

	// Fixed, it comes back on the next run.
	writeFile(t, other, "https://other.example.com {\n}\n")
	if out, err := runCaddyfileBlock(t, web, "refuse-marked"); err != nil {
		t.Fatalf("fixed site: %v\n%s", err, out)
	}
	if active, disabled := caddyImports(t, web); !equalLines(active, want) || len(disabled) != 0 {
		t.Fatalf("after the fix: imports %q, disabled %q; want %q", active, disabled, want)
	}

	// With no site actually kept, a refused config stops without blaming one.
	writeFile(t, filepath.Join(web, "Caddyfile"), imp(web+"/missing.caddy")+"\n")
	out, err = runCaddyfileBlock(t, web, "fail")
	if err == nil || strings.Contains(out, "Caddy refused") {
		t.Fatalf("refused dashboard without sites: err %v\n%s", err, out)
	}
	if after, _ := os.ReadFile(filepath.Join(web, "Caddyfile")); string(after) != imp(web+"/missing.caddy")+"\n" {
		t.Fatalf("a refused config changed the Caddyfile:\n%s", after)
	}
	if left, _ := filepath.Glob(filepath.Join(web, "Caddyfile.candidate.*")); len(left) != 0 {
		t.Fatalf("candidates left behind: %q", left)
	}
}

// After an upgrade the installer probes every HTTPS address of each kept
// site, on its own port (#213): the site is imported through the Caddyfile
// and probe_sites runs with curl recording what it is asked for.
func TestInstallProbesKeptSites(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	web := filepath.Join(t.TempDir(), "keyring web")
	if err := os.MkdirAll(web, 0o700); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(web, "sites.caddy")
	writeFile(t, site, `(common) {
	header X-A 1
}
llm.themartian.app {
	route {
		respond 200
	}
}
https://a.example.com, b.example.com {
}
first.example.com,
	second.example.com {
}
  https://c.example.com:8443/v1 {  # comment
}
http://plain.example.com {
}
plain80.example.com:80 {
}
*.wild.example.com {
}
:9000 {
}
`)
	writeFile(t, filepath.Join(web, "Caddyfile"), `import "`+site+`"`+"\n")
	log := filepath.Join(t.TempDir(), "curl.log")
	out, err := runCaddyfileBlock(t, web, "ok",
		`curl() { for a; do u=$a; done; echo "$u" >>`+shellQuote(log)+`; printf 403; }`, `probe_sites`)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, _ := os.ReadFile(log)
	want := "https://llm.themartian.app:443/\nhttps://a.example.com:443/\nhttps://b.example.com:443/\n" +
		"https://first.example.com:443/\nhttps://second.example.com:443/\nhttps://c.example.com:8443/\n"
	if string(got) != want {
		t.Fatalf("probed:\n%s\nwant:\n%s\n%s", got, want, out)
	}
	if !strings.Contains(out, "site https://c.example.com:8443 answers (HTTP 403)") {
		t.Fatalf("no result line:\n%s", out)
	}
}
