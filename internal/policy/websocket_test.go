package policy

import (
	"strings"
	"testing"
)

// #255: websocket_key_path is a dotted JSON path on a service that already
// sends its key upstream, and never with a key pool.
func TestValidateWebSocketKeyPath(t *testing.T) {
	for path, ok := range map[string]bool{
		"token":                 true,
		"data.auth.apiToken":    true,
		"a.b.c.d":               true,
		"a.b.c.d.e":             false,
		"data..apiToken":        false,
		".token":                false,
		"data.auth.":            false,
		"1token":                false,
		"data.auth[0]":          false,
		"data.auth.api-token":   false,
		strings.Repeat("a", 65): false,
	} {
		c := validConfig()
		svc := c.Services["openrouter"]
		svc.WebSocketKeyPath = path
		c.Services["openrouter"] = svc
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%q: err %v, want ok=%v", path, err, ok)
		}
	}
	for name, svc := range map[string]Service{
		"key pool":  {Base: "https://api.example", Key: "K", Auth: AuthBearer, KeyPool: true, WebSocketKeyPath: "token"},
		"signing":   {Key: "K", Auth: AuthEd25519Sign, WebSocketKeyPath: "token"},
		"oauth":     {Base: "https://api.example", Key: "K", Auth: AuthOAuth2, OAuth2: &OAuth2{TokenURL: "https://oauth2.example/token", ClientID: "c"}, WebSocketKeyPath: "token"},
		"no_scheme": {Base: "https://api.example", Key: "K", Auth: AuthBitfinex, WebSocketKeyPath: "token"},
	} {
		c := validConfig()
		c.Services["ws"] = svc
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "websocket_key_path") {
			t.Errorf("%s: err %v, want a websocket_key_path refusal", name, err)
		}
	}
}

// #276: websocket: true passes upgrades with the key in the handshake only;
// needs bearer, header or query auth and never a key pool.
func TestValidateWebSocket(t *testing.T) {
	for name, svc := range map[string]Service{
		"bearer":    {Base: "https://api.example", Key: "K", Auth: AuthBearer, WebSocket: true},
		"header":    {Base: "https://api.example", Key: "K", Auth: AuthHeader, Header: "X-API-Key", WebSocket: true},
		"query":     {Base: "https://api.example", Key: "K", Auth: AuthQuery, Param: "api-key", WebSocket: true},
		"with_path": {Base: "https://api.example", Key: "K", Auth: AuthBearer, WebSocket: true, WebSocketKeyPath: "token"},
	} {
		c := validConfig()
		c.Services["ws"] = svc
		if err := c.Validate(); err != nil {
			t.Errorf("%s: unexpected err %v", name, err)
		}
	}
	for name, svc := range map[string]Service{
		"key pool": {Base: "https://api.example", Key: "K", Auth: AuthBearer, KeyPool: true, WebSocket: true},
		"seal":     {Key: "K", Auth: AuthAESGCMSeal, WebSocket: true},
		"oauth":    {Base: "https://api.example", Key: "K", Auth: AuthOAuth2, OAuth2: &OAuth2{TokenURL: "https://oauth2.example/token", ClientID: "c"}, WebSocket: true},
		"signing":  {Key: "K", Auth: AuthEd25519Sign, WebSocket: true},
		"bitfinex": {Base: "https://api.example", Key: "K", Auth: AuthBitfinex, WebSocket: true},
	} {
		c := validConfig()
		c.Services["ws"] = svc
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "websocket") {
			t.Errorf("%s: err %v, want a websocket refusal", name, err)
		}
	}
}
