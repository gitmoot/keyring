package dashboard

import (
	"net/url"
	"strings"
	"testing"
)

// #255: the owner turns on the first-message key by pasting settings on the
// service's edit page; a form edit or a paste without the field keeps it, an
// empty value turns it off, and the page shows it.
func TestEditSetsAndKeepsWebSocketKeyPath(t *testing.T) {
	e := newEnv(t)
	settings := `"base":"https://api.northflank.com","auth":"bearer"`
	if _, w := e.addAndConnect("NORTHFLANK_KEY", "nf-token-0123456789", url.Values{"pasted": {`{"service":"northflank",` + settings + `}`}}); w.Header().Get("Location") != "/keys/NORTHFLANK_KEY?done=connected" {
		t.Fatalf("connect: %d %s", w.Code, w.Body.String())
	}
	path := func() string { return e.proxy.Config().Services["northflank"].WebSocketKeyPath }
	if w := e.edit("northflank", url.Values{"pasted": {`{` + settings + `,"websocket_key_path":"data.auth.apiToken"}`}}); w.Header().Get("Location") != "/services/northflank?done=saved" || path() != "data.auth.apiToken" {
		t.Fatalf("paste: %d %q %s", w.Code, path(), w.Body.String())
	}
	if !strings.Contains(e.audit.String(), `"changed":["websocket_key_path"]`) {
		t.Error("edit audit does not name websocket_key_path")
	}
	if page := e.request("GET", "/services/northflank", nil).Body.String(); !strings.Contains(page, "data.auth.apiToken") {
		t.Error("service page does not show the path")
	}
	if w := e.edit("northflank", url.Values{"key": {"NORTHFLANK_KEY"}, "base": {"https://api.northflank.com"}, "auth": {"bearer"}}); w.Code >= 400 || path() != "data.auth.apiToken" {
		t.Fatalf("form edit dropped it: %d %q", w.Code, path())
	}
	if w := e.edit("northflank", url.Values{"pasted": {`{` + settings + `}`}}); w.Code >= 400 || path() != "data.auth.apiToken" {
		t.Fatalf("paste without it dropped it: %d %q", w.Code, path())
	}
	if w := e.edit("northflank", url.Values{"pasted": {`{` + settings + `,"websocket_key_path":"data..x"}`}}); w.Code != 400 || path() != "data.auth.apiToken" {
		t.Fatalf("bad path: %d %q", w.Code, path())
	}
	if w := e.edit("northflank", url.Values{"pasted": {`{` + settings + `,"websocket_key_path":""}`}}); w.Code >= 400 || path() != "" {
		t.Fatalf("turn off: %d %q", w.Code, path())
	}
	// A paste of the one field (2026-12-09 on the Studio) is told the
	// paste replaces everything, not a refusal about authentication.
	w := e.edit("northflank", url.Values{"pasted": {`{"websocket_key_path":"data.auth.apiToken"}`}})
	if w.Code != 400 || path() != "" || !strings.Contains(w.Body.String(), "replace all of the service") {
		t.Fatalf("partial paste: %d %q %s", w.Code, path(), w.Body.String())
	}
}
