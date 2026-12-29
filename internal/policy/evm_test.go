package policy

import (
	"errors"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/evm"
)

func TestEVMExplicitGrant(t *testing.T) {
	c := validConfig()
	c.Notify = &Notify{Channel: NotifyGram, URL: "http://127.0.0.1:7777/notify", TokenKey: "NOTICE"}
	c.Services["wallet"] = Service{Key: "WALLET", Auth: AuthEVM, Project: "trade"}
	r := c.Roles["phobos"]
	r.Projects = map[string]Access{"trade": {Paths: []string{"/"}}}
	c.Roles["phobos"] = r
	if _, ok := c.AccessFor(r, "wallet"); ok {
		t.Fatal("inherited wallet access")
	}
	end := time.Now().Add(10 * time.Minute)
	g := evm.Grant{Signer: "0x1111111111111111111111111111111111111111", Deposit: "EOA", Exchange: "position", TokenID: "10", Side: "BUY", MakerAmount: 500000, TakerAmount: 5000000, MaxDaily: 1000000}
	grant := Access{Paths: []string{"/"}, Methods: []string{"GET", "POST", "DELETE"}, Expires: &end, EVM: &g}
	r.Access["wallet"] = grant
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Access){
		"uncapped":   func(a *Access) { a.EVM.MaxDaily = 0 },
		"over daily": func(a *Access) { a.EVM.MaxDaily = 499999 },
		"oversize":   func(a *Access) { a.EVM.MakerAmount = 1000500; a.EVM.MaxDaily = 1000500 },
		"off tick":   func(a *Access) { a.EVM.MakerAmount = 499999 },
		"quantity":   func(a *Access) { a.EVM.TakerAmount++ },
		"negative":   func(a *Access) { a.EVM.TokenID = "-1" },
		"overflow": func(a *Access) {
			a.EVM.TokenID = "115792089237316195423570985008687907853269984665640564039457584007913129639936"
		},
		"unbounded":        func(a *Access) { a.Expires = nil },
		"stranded":         func(a *Access) { a.DailyRequests = 1 },
		"no cancel":        func(a *Access) { a.Methods = nil },
		"same deposit":     func(a *Access) { a.EVM.Deposit = a.EVM.Signer },
		"unknown exchange": func(a *Access) { a.EVM.Exchange = "legacy" },
		"sell":             func(a *Access) { a.EVM.Side = "SELL" },
	} {
		bad, g2 := grant, g
		bad.EVM = &g2
		change(&bad)
		r.Access["wallet"] = bad
		if c.Validate() == nil {
			t.Errorf("accepted %s", name)
		}
	}
	r.Access["wallet"] = grant
	r.Projects["trade"] = grant
	if c.Validate() == nil {
		t.Fatal("project order grant accepted")
	}
	delete(r.Projects, "trade")
	c.Notify = nil
	if c.Validate() == nil {
		t.Fatal("orders without owner notification")
	}
	r.Access["wallet"] = Access{Paths: []string{"/"}}
	if err := c.Validate(); err != nil {
		t.Fatal("address-only grant rejected:", err)
	}
}

func TestEVMKeyCannotLeave(t *testing.T) {
	key, err := evm.Generate()
	if err != nil {
		t.Fatal(err)
	}
	c := validConfig()
	c.Services["wallet"] = Service{Key: "WALLET", Auth: AuthEVM}
	keys := map[string]string{"WALLET": key}
	if err := c.CheckStoredKeys(keys, ""); err != nil {
		t.Fatal(err)
	}
	keys["OPENROUTER_API_KEY"] = key
	if c.CheckStoredKeys(keys, "") == nil || !errors.Is(RefuseStoredKeys("x", key), ErrEVMKeyRefused) {
		t.Fatal("aliased EVM key allowed in proxy")
	}
	delete(keys, "OPENROUTER_API_KEY")
	keys["NOTICE"] = key
	if c.CheckStoredKeys(keys, "NOTICE") == nil || c.RefuseNoticeToken(keys, "NOTICE", nil) == nil {
		t.Fatal("wallet allowed as a notification token")
	}
	for _, s := range []Service{{Auth: AuthEVM, Key: "WALLET", Base: "https://example.com"}, {Auth: AuthEVM, Key: "WALLET.1"}, {Auth: AuthEVM, Key: "WALLET", KeyPool: true}, {Auth: AuthEVM, Key: "WALLET", FixedHeaders: map[string]string{"X-Test": "foo"}}} {
		c.Services["wallet"] = s
		if c.Validate() == nil {
			t.Fatal("proxy/part setting accepted")
		}
	}
}
