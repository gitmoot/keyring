package dashboard

import (
	"bytes"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/store"
)

func (e *env) newEVM(service, key, project string) string {
	e.t.Helper()
	form := url.Values{"service": {service}, "password": {password}}
	if key != "" {
		form.Set("key", key)
	}
	if project != "" {
		form.Set("project", project)
	}
	w := e.request("POST", "/new/evm", form)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/services/"+service+"?done=evm-created" {
		e.t.Fatalf("create evm service %s: %d %s", service, w.Code, w.Body.String())
	}
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		e.t.Fatal(err)
	}
	svc := e.proxy.Config().Services[service]
	addr, err := evm.Address(keys[svc.Key])
	if err != nil {
		e.t.Fatalf("derive evm address for %s: %v", svc.Key, err)
	}
	return addr
}

func (e *env) setEVMNotify(notify *policy.Notify) {
	e.t.Helper()
	cfg := *e.proxy.Config()
	cfg.Notify = notify
	keys, err := store.Load(e.backend.StorePath)
	if err != nil {
		e.t.Fatal(err)
	}
	e.proxy.Swap(&cfg, keys)
}

func (e *env) uploadEVMFile(name, filename, content string, replace bool) int {
	e.t.Helper()
	fields := map[string]string{"name": name, "password": password}
	if replace {
		fields["replace"] = "yes"
	}
	return e.upload(fields, filename, []byte(content), e.csrf).Code
}

func evmOrderForm(deposit, exchange, tokenID, side, maker, taker, maxDaily, ttl, confirm string) url.Values {
	form := url.Values{
		"on":               {"yes"},
		"mode":             {"custom"},
		"method":           {"GET", "POST", "DELETE"},
		"paths":            {"/address\n/order\n/orders"},
		"daily":            {""},
		"evm_order":        {"yes"},
		"evm_deposit":      {deposit},
		"evm_exchange":     {exchange},
		"evm_token_id":     {tokenID},
		"evm_side":         {side},
		"evm_maker_amount": {maker},
		"evm_taker_amount": {taker},
		"evm_max_daily":    {maxDaily},
		"evm_ttl_minutes":  {ttl},
	}
	if confirm != "" {
		form.Set("confirm_service", confirm)
	}
	return form
}

func TestEVMServiceCreationAndDetails(t *testing.T) {
	e := newEnv(t)

	// New key page offers the EVM creation form with unrecoverable precaution.
	newPage := e.request("GET", "/new/key", nil).Body.String()
	if !strings.Contains(newPage, `action="/new/evm"`) || !strings.Contains(newPage, "no backup") {
		t.Fatal("/new/key missing EVM creation form or precaution")
	}

	// Wrong password refused.
	if w := e.request("POST", "/new/evm", url.Values{"service": {"polymarket"}, "password": {"wrong"}}); w.Code != http.StatusForbidden {
		t.Fatalf("create without password: %d", w.Code)
	}

	// Pasting an EVM-prefixed value in any field is refused and never echoed.
	fakeKey, err := evm.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if w := e.request("POST", "/new/evm", url.Values{"service": {fakeKey}, "password": {password}}); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), fakeKey) {
		t.Fatalf("pasted evm key in service name: %d, leaked=%v", w.Code, strings.Contains(w.Body.String(), fakeKey))
	}

	// Owner creates EVM service; single store key, no grants by default.
	addr := e.newEVM("polymarket", "", "")
	svc := e.proxy.Config().Services["polymarket"]
	if svc.Auth != policy.AuthEVM || svc.Key != "EVM_POLYMARKET" {
		t.Fatalf("unexpected service: %+v", svc)
	}
	keys, _ := store.Load(e.backend.StorePath)
	rawKey := keys["EVM_POLYMARKET"]
	if !evm.HasPrefix(rawKey) {
		t.Fatalf("stored key missing EVM prefix")
	}
	for role, rl := range e.proxy.Config().Roles {
		if _, granted := rl.Access["polymarket"]; granted {
			t.Fatalf("role %s unexpectedly granted polymarket on creation", role)
		}
	}

	// Duplicate service or key name refused.
	if w := e.request("POST", "/new/evm", url.Values{"service": {"polymarket"}, "password": {password}}); w.Code != http.StatusConflict {
		t.Fatalf("duplicate service: %d", w.Code)
	}
	if w := e.request("POST", "/new/evm", url.Values{"service": {"polymarket2"}, "key": {"EVM_POLYMARKET"}, "password": {password}}); w.Code != http.StatusConflict {
		t.Fatalf("duplicate key: %d", w.Code)
	}

	// Service page shows checksummed EOA, precaution, calls, and never leaks key.
	svcPage := e.request("GET", "/services/polymarket?done=evm-created", nil).Body.String()
	for _, want := range []string{addr, "Polygon (137)", "no export and no backup", "/_keyring/evm/polymarket/address", "/_keyring/evm/polymarket/order", "/_keyring/evm/polymarket/orders", "No agents have access yet"} {
		if !strings.Contains(svcPage, want) {
			t.Errorf("service page missing %q", want)
		}
	}
	if strings.Contains(svcPage, rawKey) {
		t.Fatal("service page leaked EVM private key")
	}
	if strings.Contains(e.audit.String(), rawKey) {
		t.Fatal("audit log leaked EVM private key")
	}
	if !strings.Contains(e.audit.String(), addr) {
		t.Fatal("audit log missing public EOA on creation")
	}

	// Key page shows checksummed EOA and precaution, hides reveal/connect/replace/rename.
	keyPage := e.request("GET", "/keys/EVM_POLYMARKET", nil).Body.String()
	if !strings.Contains(keyPage, addr) || !strings.Contains(keyPage, "unrecoverable") {
		t.Fatal("key page missing EOA or unrecoverable warning")
	}
	for _, forbidden := range []string{rawKey, "/keys/EVM_POLYMARKET/reveal", "/keys/EVM_POLYMARKET/connect", "/keys/EVM_POLYMARKET/replace", "/keys/EVM_POLYMARKET/rename", "/keys/EVM_POLYMARKET/add-value"} {
		if strings.Contains(keyPage, forbidden) {
			t.Errorf("key page unexpectedly contains %q", forbidden)
		}
	}

	// EVM service is not editable in generic service edit form; other services cannot become EVM.
	if w := e.request("POST", "/services/polymarket", url.Values{"key": {"EVM_POLYMARKET"}, "auth": {policy.AuthEVM}, "password": {password}}); w.Code != http.StatusConflict {
		t.Fatalf("edit evm service: %d", w.Code)
	}
	if w := e.request("POST", "/services/api", url.Values{"key": {"API_KEY"}, "auth": {policy.AuthEVM}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("convert api to evm: %d", w.Code)
	}
}

func TestEVMCustodyGuards(t *testing.T) {
	e := newEnv(t)
	e.newEVM("polymarket", "", "polyproj")
	keys, _ := store.Load(e.backend.StorePath)
	rawKey := keys["EVM_POLYMARKET"]

	// 1. Reveal refused.
	w := e.request("POST", "/keys/EVM_POLYMARKET/reveal", url.Values{"password": {password}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/keys/EVM_POLYMARKET?error=never-shown" || strings.Contains(w.Body.String(), rawKey) {
		t.Fatalf("reveal evm key: %d loc=%s", w.Code, w.Header().Get("Location"))
	}

	// 2. Pasting an EVM key value is refused everywhere.
	if w := e.request("POST", "/keys", url.Values{"name": {"PASTED_EVM"}, "value": {rawKey}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("paste evm key in add key: %d", w.Code)
	}
	if w := e.request("POST", "/keys/API_KEY/replace", url.Values{"value": {rawKey}, "password": {password}}); w.Header().Get("Location") != "/keys/API_KEY?error=evm-pasted" {
		t.Fatalf("paste evm key in replace: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/API_KEY/add-value", url.Values{"value": {rawKey}, "password": {password}}); w.Header().Get("Location") != "/keys/API_KEY?error=evm-pasted" {
		t.Fatalf("paste evm key in add-value: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if code := e.uploadEVMFile("UP_EVM", "key.txt", rawKey, false); code != http.StatusBadRequest {
		t.Fatalf("upload evm key file: %d", code)
	}
	if w := e.request("POST", "/new/seal", url.Values{"service": {rawKey}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("paste evm key in seal form: %d", w.Code)
	}

	// 3. Replace, add-value, rename, connect, upload-overwrite all refused on EVM key.
	if w := e.request("POST", "/keys/EVM_POLYMARKET/replace", url.Values{"value": {"sk-not-evm"}, "password": {password}}); w.Header().Get("Location") != "/keys/EVM_POLYMARKET?error=evm-edit" {
		t.Fatalf("replace evm key: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/EVM_POLYMARKET/add-value", url.Values{"value": {"sk-extra"}, "password": {password}}); w.Header().Get("Location") != "/keys/EVM_POLYMARKET?error=evm-edit" {
		t.Fatalf("add-value on evm key: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/EVM_POLYMARKET/rename", url.Values{"new_name": {"EVM_MOVED"}, "password": {password}}); w.Header().Get("Location") != "/keys/EVM_POLYMARKET?error=evm-rename" {
		t.Fatalf("rename evm key: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/EVM_POLYMARKET/connect", url.Values{"service": {"evil"}, "base": {"https://api.example.com"}, "auth": {"bearer"}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("connect bearer service to evm key: %d", w.Code)
	}
	if w := e.request("POST", "/keys/API_KEY/connect", url.Values{"service": {"evil-evm"}, "auth": {policy.AuthEVM}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("connect evm auth to normal key: %d", w.Code)
	}
	if code := e.uploadEVMFile("EVM_POLYMARKET", "key.txt", "plain-text-secret", true); code != http.StatusConflict {
		t.Fatalf("upload overwrite evm key: %d", code)
	}
	if w := e.request("POST", "/services/api", url.Values{"key": {"EVM_POLYMARKET"}, "base": {"https://api.example.com"}, "auth": {"bearer"}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("reassign api service to evm key: %d", w.Code)
	}

	// 4. Orphan EVM key (and part) is still protected everywhere.
	orphanVal, err := evm.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(e.backend.StorePath, "ORPHAN_EVM.1", orphanVal); err != nil {
		t.Fatal(err)
	}
	keys, _ = store.Load(e.backend.StorePath)
	e.proxy.Swap(e.proxy.Config(), keys)

	if w := e.request("POST", "/keys/ORPHAN_EVM/reveal", url.Values{"password": {password}}); w.Header().Get("Location") != "/keys/ORPHAN_EVM?error=never-shown" {
		t.Fatalf("reveal orphan evm part: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/ORPHAN_EVM/replace", url.Values{"part": {"1"}, "value": {"sk-x"}, "password": {password}}); w.Header().Get("Location") != "/keys/ORPHAN_EVM?error=evm-edit" {
		t.Fatalf("replace orphan evm part: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/ORPHAN_EVM/add-value", url.Values{"value": {"sk-x"}, "password": {password}}); w.Header().Get("Location") != "/keys/ORPHAN_EVM?error=evm-edit" {
		t.Fatalf("add-value orphan evm part: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/ORPHAN_EVM/rename", url.Values{"new_name": {"ORPHAN_MOVED"}, "password": {password}}); w.Header().Get("Location") != "/keys/ORPHAN_EVM?error=evm-rename" {
		t.Fatalf("rename orphan evm part: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/ORPHAN_EVM/remove-value", url.Values{"part": {"1"}, "password": {password}}); w.Header().Get("Location") != "/keys/ORPHAN_EVM?error=evm-remove-value" {
		t.Fatalf("remove-value orphan evm part: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/ORPHAN_EVM/connect", url.Values{"service": {"evil2"}, "base": {"https://api.example.com"}, "auth": {"bearer"}, "key_part": {"1"}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("connect orphan evm part: %d", w.Code)
	}
	if keyFits(e.proxy.Config().AccessList, "", keys, &requests.NewService{Name: "s", Base: "https://api.example.com", Auth: "bearer"}, "ORPHAN_EVM.1") {
		t.Fatal("keyFits offered orphan EVM key")
	}

	// 5. Project bulk grant refuses EVM-only project (no bulk/project order grants).
	if w := e.request("POST", "/projects/polyproj/grant", url.Values{"role": {"phobos"}, "mode": {"full"}, "paths": {"/"}, "password": {password}}); w.Code != http.StatusBadRequest {
		t.Fatalf("project bulk grant on evm-only project: %d", w.Code)
	}
	if _, granted := e.proxy.Config().Roles["phobos"].Access["polymarket"]; granted {
		t.Fatal("project grant unexpectedly granted polymarket")
	}

	// 6. Access request skips EVM services.
	e.backend.Requests = requests.Open(filepath.Join(t.TempDir(), "requests.json"))
	req, err := e.backend.Requests.File(requests.Request{Role: "phobos", Services: []string{"api", "polymarket"}, Note: "want evm"}, e.proxy.Config().AccessList, "x", *e.now)
	if err != nil {
		t.Fatal(err)
	}
	approval := e.request("POST", "/requests/"+req.ID, url.Values{"answer": {"approve"}, "password": {password}})
	if approval.Code != http.StatusSeeOther {
		t.Fatalf("answer request: %d", approval.Code)
	}
	notice := e.request("GET", approval.Header().Get("Location"), nil).Body.String()
	if !strings.Contains(notice, "EVM wallet access was not granted") || !strings.Contains(e.audit.String(), `"evm_not_granted":["polymarket"]`) {
		t.Fatal("skipped wallet was not identified in owner notice and audit")
	}
	if _, granted := e.proxy.Config().Roles["phobos"].Access["polymarket"]; granted {
		t.Fatal("access request unexpectedly granted polymarket")
	}

	// 7. Delete requires explicit confirm_evm=yes.
	if w := e.request("POST", "/keys/EVM_POLYMARKET/delete", url.Values{"remove_services": {"yes"}, "password": {password}}); w.Header().Get("Location") != "/keys/EVM_POLYMARKET?error=evm-delete-confirm" {
		t.Fatalf("delete evm key without confirm: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
	if w := e.request("POST", "/keys/EVM_POLYMARKET/delete", url.Values{"remove_services": {"yes"}, "confirm_evm": {"yes"}, "password": {password}}); w.Header().Get("Location") != "/keys?done=deleted" {
		t.Fatalf("delete evm key with confirm: %d loc=%s", w.Code, w.Header().Get("Location"))
	}
}

func TestEVMGrantsAddressOnlyAndOrder(t *testing.T) {
	e := newEnv(t)
	notify := e.proxy.Config().Notify
	e.setEVMNotify(nil)
	addr := e.newEVM("polymarket", "", "")

	// Opening the cell shows the owner-bound EOA, notify warning, and safety copy.
	cellPage := e.request("GET", "/access/phobos/polymarket", nil).Body.String()
	for _, want := range []string{addr, "public address only", "GTD 190s post-only", "notification channel", `name="confirm_service"`} {
		if !strings.Contains(cellPage, want) {
			t.Errorf("cell page missing %q", want)
		}
	}

	// 1. Address-only grant (evm_order unchecked) succeeds without Notify or typed confirm.
	w := e.saveCell("phobos", "polymarket", url.Values{"on": {"yes"}, "mode": {"read"}, "paths": {"/address"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/access?done=saved" {
		t.Fatalf("address-only grant: %d %s", w.Code, w.Body.String())
	}
	acc := e.proxy.Config().Roles["phobos"].Access["polymarket"]
	if acc.EVM != nil {
		t.Fatalf("address-only grant unexpectedly set EVM=%+v", acc.EVM)
	}
	// Summary shown on /access, /agents/phobos, and /services/polymarket.
	for _, route := range []string{"/access", "/agents/phobos", "/services/polymarket"} {
		if body := e.request("GET", route, nil).Body.String(); !strings.Contains(body, "Address only") {
			t.Errorf("%s missing Address only grant summary", route)
		}
	}

	// 2. Order grant refused when Notify is not configured.
	validOrder := evmOrderForm("EOA", "position", "123456789", "BUY", "500000", "5000000", "1000000", "10", "polymarket")
	if w := e.saveCell("phobos", "polymarket", validOrder); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "notification channel") {
		t.Fatalf("order grant without notify: %d %s", w.Code, w.Body.String())
	}

	// Restore the fixture's own listener. The server tests exercise actual
	// notice delivery; this test changes only the grant configuration.
	e.setEVMNotify(notify)

	// Create a distinct checksummed deposit wallet address (synthetic fixture).
	otherKey, err := evm.Generate()
	if err != nil {
		t.Fatal(err)
	}
	depositAddr, err := evm.Address(otherKey)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Invalid order grant cases are all refused without modifying access.json.
	before := e.accessBytes()
	cases := []struct {
		name string
		form url.Values
		want string
	}{
		{"ttl too short", evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000000", "3", "polymarket"), "from 4 to 15"},
		{"ttl too long", evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000000", "16", "polymarket"), "from 4 to 15"},
		{"wrong methods", func() url.Values {
			f := evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000000", "10", "polymarket")
			f.Set("mode", "full")
			return f
		}(), "GET, POST and DELETE"},
		{"bad paths", func() url.Values {
			f := evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000000", "10", "polymarket")
			f.Set("paths", "/address\n/order")
			return f
		}(), "/address, /order and /orders"},
		{"nonzero daily requests", func() url.Values {
			f := evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000000", "10", "polymarket")
			f.Set("daily", "5")
			return f
		}(), "Daily limit empty (0)"},
		{"sell side refused", evmOrderForm("EOA", "position", "12345", "SELL", "500000", "5000000", "1000000", "10", "polymarket"), "Only BUY"},
		{"bad exchange", evmOrderForm("EOA", "legacy", "12345", "BUY", "500000", "5000000", "1000000", "10", "polymarket"), "position, standard or neg-risk"},
		{"deposit equals signer", evmOrderForm(addr, "position", "12345", "BUY", "500000", "5000000", "1000000", "10", "polymarket"), "distinct checksummed Deposit Wallet"},
		{"bad token id", evmOrderForm("EOA", "position", "0", "BUY", "500000", "5000000", "1000000", "10", "polymarket"), "positive uint256"},
		{"maker not multiple of 500", evmOrderForm("EOA", "position", "12345", "BUY", "501", "5000000", "1000000", "10", "polymarket"), "steps of 500"},
		{"maker above cap", evmOrderForm("EOA", "position", "12345", "BUY", "1000500", "5000000", "1000000", "10", "polymarket"), "steps of 500"},
		{"taker not exact 5000000", evmOrderForm("EOA", "position", "12345", "BUY", "500000", "4000000", "1000000", "10", "polymarket"), "exactly 5000000"},
		{"max daily below maker", evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "400000", "10", "polymarket"), "Max daily collateral"},
		{"max daily above cap", evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000001", "10", "polymarket"), "Max daily collateral"},
		{"missing confirm_service", evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000000", "10", ""), "type the service name (polymarket)"},
		{"wrong confirm_service", evmOrderForm("EOA", "position", "12345", "BUY", "500000", "5000000", "1000000", "10", "other"), "type the service name (polymarket)"},
	}
	for _, tc := range cases {
		if w := e.saveCell("phobos", "polymarket", tc.form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s: got %d, want 400 containing %q (body=%s)", tc.name, w.Code, tc.want, w.Body.String())
		}
		if !bytes.Equal(e.accessBytes(), before) {
			t.Fatalf("%s: refused order grant modified access.json", tc.name)
		}
	}

	// 4. Valid order grant with EOA + position succeeds and binds Signer from actual key.
	if w := e.saveCell("phobos", "polymarket", validOrder); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/access?done=saved" {
		t.Fatalf("valid order grant: %d %s", w.Code, w.Body.String())
	}
	got := e.proxy.Config().Roles["phobos"].Access["polymarket"]
	if got.EVM == nil {
		t.Fatal("order grant did not save EVM tuple")
	}
	if got.EVM.Signer != addr || got.EVM.Deposit != "EOA" || got.EVM.Exchange != "position" ||
		got.EVM.TokenID != "123456789" || got.EVM.Side != "BUY" ||
		got.EVM.MakerAmount != 500000 || got.EVM.TakerAmount != 5000000 || got.EVM.MaxDaily != 1000000 {
		t.Fatalf("unexpected saved EVM grant: %+v", got.EVM)
	}
	if got.DailyRequests != 0 {
		t.Fatalf("expected DailyRequests=0, got %d", got.DailyRequests)
	}
	if got.Expires == nil {
		t.Fatal("expected non-nil Expires")
	}
	wantExp := e.now.UTC().Add(10 * time.Minute)
	if !got.Expires.Equal(wantExp) {
		t.Fatalf("Expires = %v, want %v", got.Expires, wantExp)
	}

	// Summary shown on /access, /agents/phobos, and /services/polymarket.
	for _, route := range []string{"/access", "/agents/phobos", "/services/polymarket"} {
		body := e.request("GET", route, nil).Body.String()
		if !strings.Contains(body, "Order: BUY position") {
			t.Errorf("%s missing order grant summary", route)
		}
	}

	// 5. Re-opening and updating with distinct Deposit Wallet + neg-risk + paths=/ works.
	reopen := e.request("GET", "/access/phobos/polymarket", nil).Body.String()
	if !strings.Contains(reopen, `value="123456789"`) || !strings.Contains(reopen, "Current order grant expires") {
		t.Fatal("reopened cell page missing saved order fields or current expiry")
	}
	form2 := evmOrderForm(depositAddr, "neg-risk", "987654321", "BUY", "1000000", "5000000", "1000000", "15", "polymarket")
	form2.Set("paths", "/")
	if w := e.saveCell("phobos", "polymarket", form2); w.Code != http.StatusSeeOther {
		t.Fatalf("update order grant with deposit wallet: %d %s", w.Code, w.Body.String())
	}
	got2 := e.proxy.Config().Roles["phobos"].Access["polymarket"]
	if got2.EVM == nil || got2.EVM.Deposit != depositAddr || got2.EVM.Exchange != "neg-risk" {
		t.Fatalf("unexpected updated grant: %+v", got2.EVM)
	}

	// 6. Downgrading to address-only clears acc.EVM with password only (no typed confirm needed).
	if w := e.saveCell("phobos", "polymarket", url.Values{"on": {"yes"}, "mode": {"read"}, "paths": {"/address"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("downgrade to address-only: %d %s", w.Code, w.Body.String())
	}
	if e.proxy.Config().Roles["phobos"].Access["polymarket"].EVM != nil {
		t.Fatal("downgrade did not clear EVM order grant")
	}
}
