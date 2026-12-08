package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// #255: only the string at the path becomes the key; a field sent twice
// reaches the service once, with the key, so a service that reads the first
// copy cannot be handed the caller's value; anything else is refused.
func TestSetKeyAt(t *testing.T) {
	const key = `k"ey<1>`
	out, ok := setKeyAt([]byte(`{"type":"init","data":{"auth":{"apiToken":"relay","apiToken":"mine","type":"apiToken"},"context":{"command":["ls"],"tty":false}}}`), "data.auth.apiToken", key)
	if !ok {
		t.Fatal("refused a valid message")
	}
	if strings.Count(string(out), "apiToken\":") != 1 || strings.Contains(string(out), "mine") || strings.Contains(string(out), "relay") {
		t.Fatalf("got %s", out)
	}
	var m struct {
		Type string
		Data struct {
			Auth    map[string]string
			Context struct {
				Command []string
				TTY     bool
			}
		}
	}
	if err := json.Unmarshal(out, &m); err != nil || m.Type != "init" || m.Data.Auth["apiToken"] != key || m.Data.Auth["type"] != "apiToken" || m.Data.Context.Command[0] != "ls" {
		t.Fatalf("got %s (%v)", out, err)
	}
	for _, msg := range []string{
		`{"data":{"auth":{}}}`,                          // missing
		`{"data":{"auth":{"apiToken":5}}}`,              // not a string
		`{"data":{"auth":{"apiToken":null}}}`,           // null
		`{"data":{"auth":null}}`,                        // not an object
		`{"data":["auth"]}`,                             // array
		`[{"data":{"auth":{"apiToken":"x"}}}]`,          // top-level array
		`{"data":{"auth":{"apiToken":"x"}}} extra`,      // trailing text
		"{\"data\":{\"auth\":{\"apiToken\":\"\xff\"}}}", // not UTF-8
		``,
	} {
		if _, ok := setKeyAt([]byte(msg), "data.auth.apiToken", key); ok {
			t.Errorf("accepted %q", msg)
		}
	}
}

// Reviews of PR 256/257: the caller never gets a byte of a key split across
// fragments of a message (control frames between them included), and output
// that only looks like the start of a short secret goes through unchanged.
func TestEchoGuard(t *testing.T) {
	const key = "nf-api-token-0123456789abcdef-0123"
	forms := secretForms(key, "us-east-1")
	type step struct {
		f    wsFrame
		send string // payload sent to the caller, "-" for nothing
		op   byte
		echo bool
	}
	frame := func(fin bool, op byte, p string) wsFrame { return wsFrame{fin: fin, op: op, payload: []byte(p)} }
	for name, steps := range map[string][]step{
		"looks like a short secret's start": {
			{f: frame(true, opText, "Build status"), send: "Build status", op: opText},
			{f: frame(false, opText, "region us"), send: "region ", op: opText},
			{f: frame(true, opContinuation, "-west-2"), send: "us-west-2", op: opContinuation},
		},
		"key split across fragments": {
			{f: frame(false, opText, `{"data":"token `+key[:10]), send: `{"data":"token `, op: opText},
			{f: frame(true, opContinuation, key[10:]+`"}`), echo: true},
		},
		"ping between fragments": {
			{f: frame(false, opText, "token "+key[:3]), send: "token ", op: opText},
			{f: frame(true, opPing, "p"), send: "p", op: opPing},
			{f: frame(false, opContinuation, key[3:20]), send: "-"},
			{f: frame(true, opContinuation, key[20:]), echo: true},
		},
		"key in a control frame": {
			{f: frame(true, opClose, "\x03\xe8"+key), echo: true},
		},
		"held start turns out harmless": {
			{f: frame(false, opBinary, "abc nf-api"), send: "abc ", op: opBinary},
			{f: frame(false, opContinuation, "-token-"), send: "-"},
			{f: frame(true, opContinuation, "zzz"), send: "nf-api-token-zzz", op: opContinuation},
			{f: frame(true, opText, "next"), send: "next", op: opText},
		},
	} {
		g := echoGuard{forms: forms}
		for i, s := range steps {
			out, send, echo := g.pass(s.f)
			if echo != s.echo || (!echo && send != (s.send != "-")) || (send && (string(out.payload) != s.send || out.op != s.op)) {
				t.Errorf("%s step %d: send %v %q op %d echo %v", name, i, send, out.payload, out.op, echo)
			}
		}
	}
}
