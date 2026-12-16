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
	// paste needs auth, not a refusal about websocket_key_path.
	w := e.edit("northflank", url.Values{"pasted": {`{"websocket_key_path":"data.auth.apiToken"}`}})
	if w.Code != 400 || path() != "" || !strings.Contains(w.Body.String(), "Pasted settings need") {
		t.Fatalf("partial paste: %d %q %s", w.Code, path(), w.Body.String())
	}
}

// #276: pasted settings turn websocket: true on and off; form edits and pastes
// without it keep it; the service page shows it and audit names it.
func TestEditSetsAndKeepsWebSocket(t *testing.T) {
	e := newEnv(t)
	settings := `"base":"https://pumpdata.fun","auth":"query","param":"key"`
	if _, w := e.addAndConnect("PUMPDATA_KEY", "pd-token-0123456789", url.Values{"pasted": {`{"service":"pumpdata",` + settings + `}`}}); w.Header().Get("Location") != "/keys/PUMPDATA_KEY?done=connected" {
		t.Fatalf("connect: %d %s", w.Code, w.Body.String())
	}
	ws := func() bool { return e.proxy.Config().Services["pumpdata"].WebSocket }
	if w := e.edit("pumpdata", url.Values{"pasted": {`{` + settings + `,"websocket":true}`}}); w.Header().Get("Location") != "/services/pumpdata?done=saved" || !ws() {
		t.Fatalf("paste on: %d %v %s", w.Code, ws(), w.Body.String())
	}
	if !strings.Contains(e.audit.String(), `"changed":["websocket"]`) {
		t.Error("edit audit does not name websocket")
	}
	if page := e.request("GET", "/services/pumpdata", nil).Body.String(); !strings.Contains(page, "passed on with the key in the handshake") {
		t.Error("service page does not show websocket")
	}
	if w := e.edit("pumpdata", url.Values{"key": {"PUMPDATA_KEY"}, "base": {"https://pumpdata.fun"}, "auth": {"query"}, "param": {"key"}}); w.Code >= 400 || !ws() {
		t.Fatalf("form edit dropped it: %d %v", w.Code, ws())
	}
	if w := e.edit("pumpdata", url.Values{"pasted": {`{` + settings + `}`}}); w.Code >= 400 || !ws() {
		t.Fatalf("paste without it dropped it: %d %v", w.Code, ws())
	}
	if w := e.edit("pumpdata", url.Values{"pasted": {`{` + settings + `,"websocket":false}`}}); w.Code >= 400 || ws() {
		t.Fatalf("turn off: %d %v", w.Code, ws())
	}
}
