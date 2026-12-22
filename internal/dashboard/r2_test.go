package dashboard

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	r2TestAccount = "0123456789abcdef0123456789abcdef"
	r2TestID      = "aabbccddeeff00112233445566778899"
	r2TestSecret  = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	r2TestKeyVal  = r2TestID + ":" + r2TestSecret
)

func TestR2DashboardConnectEditReplaceAndLocalTest(t *testing.T) {
	e := newEnv(t)

	// 1. Add key, then connect with pasted settings JSON.
	if w := e.request("POST", "/keys", url.Values{
		"name":     {"R2_WORKSPACE"},
		"value":    {r2TestKeyVal},
		"password": {password},
	}); w.Code != http.StatusSeeOther {
		t.Fatalf("add key: %d %s", w.Code, w.Body.String())
	}

	pasted := `{"service":"r2-workspace","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"workspace/","permission":"object-read-write","ttl_seconds":900,"jurisdiction":"eu"}}`
	if w := e.request("POST", "/keys/R2_WORKSPACE/connect", url.Values{
		"pasted":   {pasted},
		"password": {password},
	}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "done=connected") {
		t.Fatalf("connect r2: %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}

	// 2. Service page shows bucket, prefix, permission and lifetime plainly.
	svcPage := e.request("GET", "/services/r2-workspace", nil)
	if svcPage.Code != http.StatusOK {
		t.Fatalf("service page: %d", svcPage.Code)
	}
	body := svcPage.Body.String()
	for _, want := range []string{"my-bucket", "workspace/", "object-read-write", "900 seconds", "eu", "/_keyring/r2/r2-workspace/credentials"} {
		if !strings.Contains(body, want) {
			t.Errorf("service page missing %q", want)
		}
	}
	if strings.Contains(body, r2TestSecret) || strings.Contains(body, r2TestID) {
		t.Fatal("service page leaked R2 parent key")
	}

	// 3. Edit service via pasted settings JSON.
	updatedPasted := `{"auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"agent-a/","permission":"object-read-only","ttl_seconds":300}}`
	if w := e.request("POST", "/services/r2-workspace", url.Values{
		"key":      {"R2_WORKSPACE"},
		"auth":     {policy.AuthR2TempCredentials},
		"pasted":   {updatedPasted},
		"password": {password},
	}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "done=saved") {
		t.Fatalf("edit r2: %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	svc := e.proxy.Config().Services["r2-workspace"]
	if svc.R2 == nil || svc.R2.Prefix != "agent-a/" || svc.R2.Permission != "object-read-only" || svc.R2.TTLSeconds != 300 {
		t.Fatalf("unexpected edited R2 service: %+v", svc.R2)
	}

	// 4. Replace key refuses badly formed value and never echoes it.
	badVal := "not-a-valid-r2-secret-value-12345"
	if w := e.request("POST", "/keys/R2_WORKSPACE/replace", url.Values{
		"value":    {badVal},
		"password": {password},
	}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "error=r2-format") {
		t.Fatalf("replace malformed r2 key: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	if strings.Contains(e.audit.String(), badVal) {
		t.Fatal("malformed key leaked in audit")
	}

	// 5. Dashboard Test button: mints locally, reports only format validity,
	// does not claim Cloudflare accepted it, and never shows credentials.
	w := e.request("POST", "/keys/R2_WORKSPACE/test", url.Values{})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "done=r2-tested") {
		t.Fatalf("test r2 key: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	keyPage := e.request("GET", "/keys/R2_WORKSPACE?done=r2-tested", nil).Body.String()
	if !strings.Contains(keyPage, "well formed") || !strings.Contains(keyPage, "Cloudflare was not contacted") || !strings.Contains(keyPage, "not checked with Cloudflare") {
		t.Fatalf("key page test message unclear: %s", keyPage)
	}
	if strings.Contains(keyPage, r2TestSecret) || strings.Contains(keyPage, r2TestID) || strings.Contains(keyPage, "jwt/") {
		t.Fatal("key page leaked R2 credentials")
	}
	if strings.Contains(e.audit.String(), r2TestSecret) || strings.Contains(e.audit.String(), "jwt/") {
		t.Fatal("audit leaked R2 credentials on test")
	}

	// 6. Malformed key already in store: Test button reports failing without leaking value.
	badStored := "bad-stored-r2-token-value-99999"
	if err := store.Set(e.backend.StorePath, "R2_WORKSPACE", badStored); err != nil {
		t.Fatal(err)
	}
	w = e.request("POST", "/keys/R2_WORKSPACE/test", url.Values{})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "done=tested") {
		t.Fatalf("test malformed r2 key: %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	keyPage = e.request("GET", "/keys/R2_WORKSPACE?done=tested", nil).Body.String()
	if !strings.Contains(keyPage, "Failing:") || !strings.Contains(keyPage, "ACCESS_KEY_ID:SECRET_ACCESS_KEY") {
		t.Fatalf("expected failing format message on key page")
	}
	if strings.Contains(keyPage, badStored) {
		t.Fatal("malformed stored key leaked on key page")
	}
}

func TestR2ConnectMalformedAndEmptyKey(t *testing.T) {
	e := newEnv(t)

	// 1. Connecting an already stored malformed value to an R2 service is refused
	// with the shared format message and never echoes the value.
	badVal := "bad-stored-r2-connect-secret-123"
	if err := store.Set(e.backend.StorePath, "R2_BAD_STORED", badVal); err != nil {
		t.Fatal(err)
	}
	pasted := `{"service":"r2-bad-connect","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"workspace/","permission":"object-read-only"}}`
	w := e.request("POST", "/keys/R2_BAD_STORED/connect", url.Values{
		"pasted":   {pasted},
		"password": {password},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("connect malformed key: got %d, want 400 (loc=%q)", w.Code, w.Header().Get("Location"))
	}
	body := w.Body.String()
	if !strings.Contains(body, "The value is not ACCESS_KEY_ID:SECRET_ACCESS_KEY") || !strings.Contains(body, "so it was not saved.") {
		t.Fatalf("connect refusal missing shared R2 format message: %s", body)
	}
	if strings.Contains(body, badVal) || strings.Contains(e.audit.String(), badVal) {
		t.Fatal("malformed key value echoed in response or audit")
	}
	if _, exists := e.proxy.Config().Services["r2-bad-connect"]; exists {
		t.Fatal("refused connect added service")
	}

	// 2. An empty (not-yet-stored) key stays allowed on R2 service save/edit.
	if got := r2KeyFormatProblem(""); got != "" {
		t.Fatalf("r2KeyFormatProblem(\"\") = %q, want empty", got)
	}
	payload := `{"role":"phobos","services":[],"new_service":{"name":"r2-empty-key","auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"empty/","permission":"object-read-only"}}}`
	if fw := e.fileRequestHTTP(payload); fw.Code != http.StatusAccepted {
		t.Fatalf("file R2 request: %d %s", fw.Code, fw.Body.String())
	}
	pending, err := e.backend.Requests.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %+v, err = %v", pending, err)
	}
	if aw := e.approve(pending[0], url.Values{"key": {newKeyChoice}, "new_key": {"R2_EMPTY_KEY"}}); aw.Code != http.StatusSeeOther {
		t.Fatalf("approve empty R2 key: %d %s", aw.Code, aw.Body.String())
	}
	editPasted := `{"auth":"r2-temp-credentials","r2":{"account_id":"` + r2TestAccount + `","bucket":"my-bucket","prefix":"empty-edited/","permission":"object-read-only"}}`
	if ew := e.request("POST", "/services/r2-empty-key", url.Values{
		"key":      {"R2_EMPTY_KEY"},
		"auth":     {policy.AuthR2TempCredentials},
		"pasted":   {editPasted},
		"password": {password},
	}); ew.Code != http.StatusSeeOther || !strings.Contains(ew.Header().Get("Location"), "done=saved") {
		t.Fatalf("edit R2 service with empty key: %d loc=%q body=%s", ew.Code, ew.Header().Get("Location"), ew.Body.String())
	}
}
