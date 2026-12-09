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
// fragments of a message (control frames between them included); a key
// spread over separate messages still closes; output that only looks like
// the start of a short secret goes through unchanged; frames stay within the
// limit; continuations outside a message are refused.
func TestEchoGuard(t *testing.T) {
	const key = "nf-api-token-0123456789abcdef-0123"
	forms := secretForms(key, "us-east-1")
	type step struct {
		f    wsFrame
		send []wsFrame // frames to the caller
		echo bool
		bad  bool // protocol error
	}
	fr := func(fin bool, op byte, p string) wsFrame { return wsFrame{fin: fin, op: op, payload: []byte(p)} }
	for name, c := range map[string]struct {
		limit int
		steps []step
	}{
		"looks like a short secret's start": {64, []step{
			{f: fr(true, opText, "Build status"), send: []wsFrame{fr(true, opText, "Build status")}},
			{f: fr(false, opText, "region us"), send: []wsFrame{fr(false, opText, "region ")}},
			{f: fr(true, opContinuation, "-west-2"), send: []wsFrame{fr(true, opContinuation, "us-west-2")}},
		}},
		"key split across fragments": {64, []step{
			{f: fr(false, opText, "token "+key[:10]), send: []wsFrame{fr(false, opText, "token ")}},
			{f: fr(true, opContinuation, key[10:]+" bad"), echo: true},
		}},
		"ping between fragments": {64, []step{
			{f: fr(false, opText, "token "+key[:3]), send: []wsFrame{fr(false, opText, "token ")}},
			{f: fr(true, opPing, "p"), send: []wsFrame{fr(true, opPing, "p")}},
			{f: fr(false, opContinuation, key[3:20])},
			{f: fr(true, opContinuation, key[20:]), echo: true},
		}},
		"key over separate messages": {64, []step{
			{f: fr(true, opText, "token "+key[:10]), send: []wsFrame{fr(true, opText, "token "+key[:10])}},
			{f: fr(true, opText, key[10:]), echo: true},
		}},
		"key in a control frame": {64, []step{
			{f: fr(true, opClose, "\x03\xe8"+key), echo: true},
		}},
		"key split by a control frame": {64, []step{
			{f: fr(true, opText, "token "+key[:10]), send: []wsFrame{fr(true, opText, "token "+key[:10])}},
			{f: fr(true, opPing, key[10:]), echo: true},
		}},
		"key split around a control frame": {64, []step{
			{f: fr(true, opPong, "x"+key[:10]), send: []wsFrame{fr(true, opPong, "x"+key[:10])}},
			{f: fr(true, opText, key[10:]), echo: true},
		}},
		"held bytes do not join a control frame": {64, []step{
			{f: fr(false, opText, "region us-"), send: []wsFrame{fr(false, opText, "region ")}},
			{f: fr(true, opPing, "east-1"), send: []wsFrame{fr(true, opPing, "east-1")}},
			{f: fr(true, opContinuation, "xyz"), send: []wsFrame{fr(true, opContinuation, "us-xyz")}},
		}},
		"held start turns out harmless": {64, []step{
			{f: fr(false, opBinary, "abc nf-api"), send: []wsFrame{fr(false, opBinary, "abc ")}},
			{f: fr(false, opContinuation, "-token-")},
			{f: fr(true, opContinuation, "zzz"), send: []wsFrame{fr(true, opContinuation, "nf-api-token-zzz")}},
			{f: fr(true, opText, ""), send: []wsFrame{fr(true, opText, "")}},
		}},
		"held bytes keep frames within the limit": {8, []step{
			{f: fr(false, opText, "abcd nf"), send: []wsFrame{fr(false, opText, "abcd ")}},
			{f: fr(true, opContinuation, "xxxxxxxx"), send: []wsFrame{fr(false, opContinuation, "nfxxxxxx"), fr(true, opContinuation, "xx")}},
		}},
		"continuation outside a message": {64, []step{
			{f: fr(true, opText, "done"), send: []wsFrame{fr(true, opText, "done")}},
			{f: fr(true, opContinuation, "late"), bad: true},
		}},
		"new message inside one": {64, []step{
			{f: fr(false, opText, "part"), send: []wsFrame{fr(false, opText, "part")}},
			{f: fr(true, opText, "other"), bad: true},
		}},
	} {
		g := newEchoGuard(forms, c.limit)
		for i, s := range c.steps {
			out, echo, err := g.pass(s.f)
			if echo != s.echo || (err != nil) != s.bad || len(out) != len(s.send) {
				t.Errorf("%s step %d: %d frames, echo %v, err %v", name, i, len(out), echo, err)
				continue
			}
			for j := range out {
				if out[j].fin != s.send[j].fin || out[j].op != s.send[j].op || string(out[j].payload) != string(s.send[j].payload) {
					t.Errorf("%s step %d frame %d: %+v, want %+v", name, i, j, out[j], s.send[j])
				}
			}
		}
	}
}

// Held bytes before a long fragment: the caller rebuilds the same message,
// with one opening frame, continuations after it, FIN on the last only, and
// every frame within the limit, however the guard splits it.
func TestEchoGuardLongFragment(t *testing.T) {
	forms := secretForms("nf-api-token-0123456789abcdef-0123")
	for _, limit := range []int{8, 64, 1 << 20} {
		g := newEchoGuard(forms, limit)
		var frames []wsFrame
		for _, in := range []wsFrame{
			{op: opText, payload: []byte("abc nf")},
			{fin: true, op: opContinuation, payload: []byte(strings.Repeat("x", 100))},
		} {
			out, echo, err := g.pass(in)
			if echo || err != nil {
				t.Fatalf("limit %d: echo %v, err %v", limit, echo, err)
			}
			frames = append(frames, out...)
		}
		var msg []byte
		for i, f := range frames {
			wantOp := byte(opContinuation)
			if i == 0 {
				wantOp = opText
			}
			if f.op != wantOp || f.fin != (i == len(frames)-1) || len(f.payload) > limit {
				t.Errorf("limit %d frame %d: op %d fin %v len %d", limit, i, f.op, f.fin, len(f.payload))
			}
			msg = append(msg, f.payload...)
		}
		if want := "abc nf" + strings.Repeat("x", 100); string(msg) != want {
			t.Errorf("limit %d: message %q", limit, msg)
		}
	}
}
