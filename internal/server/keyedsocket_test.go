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

// Review of PR 256: a frame is passed on before the next one arrives, so a
// frame that ends in the start of the key counts as sending it back once
// that start is long enough to matter; a frame that does not is passed.
func TestKeyEchoCatchesTheStartOfASplitKey(t *testing.T) {
	const key = "nf-api-token-0123456789abcdef-0123" // 34 bytes: the 8-byte limit applies
	forms := secretForms(key)
	for seen, want := range map[string]bool{
		"stdout: all fine":                    false,
		"error: token " + key + " rejected":   true,
		"error: token " + key[:len(key)-1]:    true,
		"error: token " + key[:8]:             true,
		"error: token " + key[:7]:             false,
		"nf-":                                 false,
		"error: token " + key[:12] + " later": false,
	} {
		if got := keyEcho([]byte(seen), forms); got != want {
			t.Errorf("%q: %v, want %v", seen, got, want)
		}
	}
}
