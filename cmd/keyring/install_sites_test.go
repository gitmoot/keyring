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

// fakeAdapt answers "keyring-caddy adapt" for the installer's probe: the
// probe site's host is in the output as a host matcher if the probe's
// second line still imports that site and its first line has no RUNSON
// marker (which stands for an import Caddy would carry onto the next line;
// the host then only shows up inside a response body, as when Caddy swallows
// the probe line into an argument). TestInstallImportLinesRealCaddy asks the
// real Caddy instead.
const fakeAdapt = `if [ "$1" = adapt ]; then
	for a; do case $a in */Caddyfile.probe.*) f=$a;; esac; done
	p=$(sed -n '2s/^import "\(.*\)"$/\1/p' "$f")
	h=$(sed -n 's/^https:\/\/\(.*\) {$/\1/p' "$p")
	if sed -n 1p "$f" | grep -q RUNSON; then printf '"body":"%s"' "$h"; else printf '"host":["%s"]' "$h"; fi
	exit 0
fi
`

// The fake keyring-caddy: "ok" accepts, "fail" refuses everything,
// "refuse-marked" refuses a config importing a file that contains REFUSE,
// and "term" kills the installer while it validates; "ok" and
// "refuse-marked" answer the probe with fakeAdapt. "real" is the binary
// named by $KEYRING_TEST_CADDY.
var validators = map[string]string{
	"ok":   "#!/bin/sh\n" + fakeAdapt + "exit 0\n",
	"fail": "#!/bin/sh\nexit 1\n",
	"term": "#!/bin/sh\nkill -TERM $PPID\nsleep 1\nexit 0\n",
	"refuse-marked": "#!/bin/sh\n" + fakeAdapt + `for a; do case $a in */Caddyfile*) f=$a;; esac; done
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
	return runCaddyfileBlockAfter(t, web, validator, "", after...)
}

// runCaddyfileBlockAfter is runCaddyfileBlock with shell code run first.
func runCaddyfileBlockAfter(t *testing.T, web, validator, before string, after ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "keyring-caddy")
	if validator == "real" {
		if err := os.Symlink(os.Getenv("KEYRING_TEST_CADDY"), bin); err != nil {
			t.Fatal(err)
		}
	} else if err := os.WriteFile(bin, []byte(validators[validator]), 0o700); err != nil {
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
` + before + "\n" + caddyfileBlock(t) + strings.Join(after, "\n")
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
	quoted := filepath.Join(web, "quoted.caddy")
	writeFile(t, quoted, "https://quoted.example.com {\n\trespond {args[0]}\n}\n")
	tick := filepath.Join(web, "tick.caddy")
	writeFile(t, tick, "https://tick.example.com {\n\trespond {args[0]}\n}\n")
	bare := filepath.Join(web, "bare.caddy")
	writeFile(t, bare, "https://bare.example.com {\n\trespond {args[0]}\n}\n")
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
	// Each import line and what the upgrade makes of it ("" = dropped): the
	// rest of the line after the path is kept byte for byte, so Caddy reads
	// the same arguments; only indentation and a CR go.
	lines := []struct{ in, want string }{
		{"  " + imp(llm) + "  # the local LLM API", imp(llm) + "  # the local LLM API"},
		{"\t" + imp(other), imp(other)},
		{"# disabled by keyring install.sh (Caddy refused it): " + imp(other), ""},
		{imp(web + "/link.caddy"), ""},
		{imp(web + "/../outside.caddy"), ""},
		{imp(web + "/missing.caddy"), ""},
		{imp(web + "/extra?.caddy"), ""},
		{imp(web + "/{$HOME}.caddy"), ""},
		{imp(tight) + "#comment right after the quote", imp(tight) + "#comment right after the quote"},
		{imp(crlf) + "\r", imp(crlf)},
		{imp(hash) + "\t# a tab before the comment\t", imp(hash) + "\t# a tab before the comment\t"},
		// Unquoted, the path ends at the space in "keyring web", as for Caddy.
		{"import " + bare + "\tbare-path", ""},
		// Quotes, backticks, backslashes or << that Caddy confirms end on the
		// line are kept byte for byte too.
		{imp(quoted) + ` "hello world" # owner calls this "local LLM"`, imp(quoted) + ` "hello world" # owner calls this "local LLM"`},
		{imp(bare) + "  # marker is <<EXAMPLE", imp(bare) + "  # marker is <<EXAMPLE"},
		{imp(tick) + " lit` <<a`\\\" # note", imp(tick) + " lit` <<a`\\\" # note"},
		{imp(args) + "   arg.example.com  # the host", imp(args) + "   arg.example.com  # the host"},
		{"import `" + tick + "` hello #world", imp(tick) + " hello #world"},
	}
	caddyfile := "{\n}\nhttps://keyring.example.com {\n}\n\n"
	var want, wantOn []string
	for _, l := range lines {
		caddyfile += l.in + "\n"
		if l.want != "" {
			want = append(want, l.want)
			if l.want != imp(other) {
				wantOn = append(wantOn, l.want)
			}
		}
	}
	writeFile(t, filepath.Join(web, "Caddyfile"), caddyfile)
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

	// The candidate's dashboard part failing to write stops the install too.
	out, err = runCaddyfileBlockAfter(t, web, "ok", "cat() { return 1; }")
	if err == nil {
		t.Fatalf("a failed write did not stop the install:\n%s", out)
	}
	if after, _ := os.ReadFile(filepath.Join(web, "Caddyfile")); !strings.Contains(string(after), "https://keyring.example.com {") {
		t.Fatalf("a failed write replaced the live Caddyfile:\n%s", after)
	}

	// A path that is not plain, or an import Caddy does not confirm ends on
	// its line (RUNSON for the fake; adapt failing), stops the install with
	// the Caddyfile untouched: half of the import would be kept otherwise.
	// A good import after it is not rewritten either.
	for _, c := range []struct{ line, validator, msg string }{
		{"import `" + tick + "\n`", "ok", "cannot keep this import"},
		{imp(web + `/a\`), "ok", "cannot keep this import"},
		{"import <<EOF\n" + tick + "\nEOF", "ok", "cannot keep this import"},
		{imp(tick) + " \"RUNSON\n world\"", "ok", "did not confirm"},
		{imp(tick) + " <<RUNSON\nhello\nRUNSON", "ok", "did not confirm"},
		{imp(tick) + " \"hello\"", "fail", "did not confirm"},
	} {
		caddyfile := c.line + "\n" + imp(llm) + "\n"
		writeFile(t, filepath.Join(web, "Caddyfile"), caddyfile)
		out, err = runCaddyfileBlock(t, web, c.validator)
		if err == nil || !strings.Contains(out, c.msg) || strings.Contains(out, "Caddy refused") {
			t.Fatalf("import %q: err %v\n%s", c.line, err, out)
		}
		if after, _ := os.ReadFile(filepath.Join(web, "Caddyfile")); string(after) != caddyfile {
			t.Fatalf("import %q changed the Caddyfile:\n%s", c.line, after)
		}
	}

	// With no site actually kept, a refused config stops without blaming
	// one; a run leaves no candidate of its own and another run's alone.
	foreign := filepath.Join(web, "Caddyfile.candidate.other-run")
	writeFile(t, foreign, "another run's\n")
	writeFile(t, filepath.Join(web, "Caddyfile"), imp(web+"/missing.caddy")+"\n")
	out, err = runCaddyfileBlock(t, web, "fail")
	if err == nil || strings.Contains(out, "Caddy refused") {
		t.Fatalf("refused dashboard without sites: err %v\n%s", err, out)
	}
	if after, _ := os.ReadFile(filepath.Join(web, "Caddyfile")); string(after) != imp(web+"/missing.caddy")+"\n" {
		t.Fatalf("a refused config changed the Caddyfile:\n%s", after)
	}
	if left, _ := filepath.Glob(filepath.Join(web, "Caddyfile.candidate.*")); len(left) != 1 || left[0] != foreign {
		t.Fatalf("candidates after the run: %q, want only %q", left, foreign)
	}

	// Probe files are created lazily: a plain import never allocates them, so
	// probe mktemp failure does not stop an upgrade with plain imports.
	writeFile(t, filepath.Join(web, "Caddyfile"), imp(llm)+"\n")
	if out, err = runCaddyfileBlockAfter(t, web, "ok", `mktemp() { case $1 in */Caddyfile.probe.*|*/probe-site.*|*/probe-empty.*) return 1 ;; esac; command mktemp "$@"; }`); err != nil {
		t.Fatalf("plain import depended on probe allocation: %v\n%s", err, out)
	}

	// When an import needs Caddy's probe, a probe file that cannot be made
	// stops the install and leaves none of this run's temporary files behind.
	writeFile(t, filepath.Join(web, "Caddyfile"), imp(llm)+" \"arg\"\n")
	for _, failing := range []string{"Caddyfile.probe", "probe-site", "probe-empty"} {
		out, err = runCaddyfileBlockAfter(t, web, "ok", `mktemp() { case $1 in */`+failing+`.*) return 1 ;; esac; command mktemp "$@"; }`)
		if err == nil {
			t.Fatalf("mktemp %s failing did not stop the install:\n%s", failing, out)
		}
		if !strings.Contains(out, "failed to create temporary files for Caddy import probe") {
			t.Fatalf("mktemp %s failing did not report setup error:\n%s", failing, out)
		}
		if strings.Contains(out, "put it on one line") {
			t.Fatalf("mktemp %s failing misleadingly told operator to rewrite import:\n%s", failing, out)
		}
		for _, pattern := range []string{"Caddyfile.candidate.*", "Caddyfile.probe.*", "probe-site.*", "probe-empty.*"} {
			left, _ := filepath.Glob(filepath.Join(web, pattern))
			for _, f := range left {
				if f != foreign {
					t.Fatalf("mktemp %s failing left %s", failing, f)
				}
			}
		}
	}

	// A probe that fails to run (sudo exiting 126, or 1 with its own
	// message) stops the install showing what it said, never as an import
	// to put on one line (#247).
	for _, sudo := range []string{"sudo() { return 126; }", "sudo() { echo 'sudo: a password is required' >&2; return 1; }"} {
		out, err = runCaddyfileBlockAfter(t, web, "ok", sudo)
		if err == nil || !strings.Contains(out, "probe failed") || strings.Contains(out, "put it on one line") {
			t.Fatalf("%s: err %v\n%s", sudo, err, out)
		}
	}
	if !strings.Contains(out, "a password is required") {
		t.Fatalf("sudo's message is not shown:\n%s", out)
	}
}

func TestInstallProbeHostFailureStops(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	web := filepath.Join(t.TempDir(), "keyring web")
	if err := os.MkdirAll(web, 0o700); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(web, "site.caddy")
	writeFile(t, site, "https://site.example.com {\n}\n")
	orig := "import \"" + site + "\" \"quoted\"\n"
	writeFile(t, filepath.Join(web, "Caddyfile"), orig)
	out, err := runCaddyfileBlockAfter(t, web, "ok", "tr() { return 7; }")
	if err == nil {
		t.Fatalf("failing tr in probe host generation did not stop install:\n%s", out)
	}
	if !strings.Contains(out, "failed to generate probe host suffix") {
		t.Fatalf("probe host failure did not report its own error:\n%s", out)
	}
	if strings.Contains(out, "put it on one line") {
		t.Fatalf("probe host failure misleadingly told operator to rewrite import:\n%s", out)
	}
	if after, _ := os.ReadFile(filepath.Join(web, "Caddyfile")); string(after) != orig {
		t.Fatalf("Caddyfile changed after probe host failure:\n%s", after)
	}
	for _, pattern := range []string{"Caddyfile.candidate.*", "Caddyfile.probe.*", "probe-site.*", "probe-empty.*"} {
		if left, _ := filepath.Glob(filepath.Join(web, pattern)); len(left) != 0 {
			t.Fatalf("probe host failure left temp files: %v", left)
		}
	}
}

// With the real keyring-caddy ($KEYRING_TEST_CADDY), an import line Caddy
// reads as ending on its line is kept byte for byte, and one whose quote or
// heredoc Caddy carries onto the next line stops the install unchanged.
func TestInstallImportLinesRealCaddy(t *testing.T) {
	if os.Getenv("KEYRING_TEST_CADDY") == "" {
		t.Skip("KEYRING_TEST_CADDY not set")
	}
	web := filepath.Join(t.TempDir(), "keyring web")
	if err := os.MkdirAll(web, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(web, "cloudflare.token"), strings.Repeat("abcdefghij", 4))
	site := filepath.Join(web, "site.caddy")
	writeFile(t, site, "https://site.example.com {\n\trespond \"{args[0]}|{args[1]}\"\n}\n")
	good := filepath.Join(web, "good.caddy")
	writeFile(t, good, "https://good.example.com {\n\trespond ok\n}\n")
	imp := func(p string) string { return `import "` + p + `"` }
	// Where an import line ends doesn't depend on its site: one using a
	// snippet from another kept file, and one Caddy refuses (disabled, not
	// a stop), keep their quoted rest too.
	snippets := filepath.Join(web, "snippets.caddy")
	writeFile(t, snippets, "(common) {\n\trespond snippet\n}\n")
	snipSite := filepath.Join(web, "snip.caddy")
	writeFile(t, snipSite, "https://snip.example.com {\n\timport common\n}\n")
	broken := filepath.Join(web, "broken.caddy")
	writeFile(t, broken, "https://broken.example.com {\n\tnotadirective\n}\n")
	writeFile(t, filepath.Join(web, "Caddyfile"), imp(snippets)+"\n"+imp(snipSite)+` # uses "common"`+"\n"+
		imp(broken)+` "arg"`+"\n"+imp(good)+"\n")
	if out, err := runCaddyfileBlock(t, web, "real"); err != nil || !strings.Contains(out, "Caddy refused "+broken) {
		t.Fatalf("snippet and broken site: %v\n%s", err, out)
	}
	if active, disabled := caddyImports(t, web); !equalLines(active, []string{imp(snippets), imp(snipSite) + ` # uses "common"`, imp(good)}) ||
		len(disabled) != 1 || !strings.HasSuffix(disabled[0], imp(broken)+` "arg"`) {
		t.Fatalf("snippet and broken site: imports %q, disabled %q", active, disabled)
	}
	for _, rest := range []string{
		` "hello world" x`,
		` x # owner calls this "local LLM"`,
		"  x # marker is <<EXAMPLE",
		" <<EOF x",
		" <<EOF\t#tag # note",
		" lit` <<a`\\\" # note",
		" \\ <<EOF\t# comment <<MARKER",
	} {
		line := imp(site) + rest
		writeFile(t, filepath.Join(web, "Caddyfile"), line+"\n"+imp(good)+"\n")
		if out, err := runCaddyfileBlock(t, web, "real"); err != nil {
			t.Fatalf("kept %q: %v\n%s", line, err, out)
		}
		if active, _ := caddyImports(t, web); !equalLines(active, []string{line, imp(good)}) {
			t.Fatalf("kept %q: imports %q", line, active)
		}
	}
	for _, rest := range []string{
		" <<EOF\nhello\nEOF",
		" \"hello\nworld\"",
		" `hello\nworld`",
		" <<EOF\t#fake <<MARKER\nhello\nMARKER",
		" \\ <<EOF\t\"hello world\nnext\"",
	} {
		caddyfile := imp(site) + rest + "\n" + imp(good) + "\n"
		writeFile(t, filepath.Join(web, "Caddyfile"), caddyfile)
		out, err := runCaddyfileBlock(t, web, "real")
		if err == nil || !strings.Contains(out, "did not confirm") {
			t.Fatalf("multi-line %q: err %v\n%s", rest, err, out)
		}
		if after, _ := os.ReadFile(filepath.Join(web, "Caddyfile")); string(after) != caddyfile {
			t.Fatalf("multi-line %q changed the Caddyfile:\n%s", rest, after)
		}
	}
}
