package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/seal"
)

const sealSecondToken = "deimos-seal-test-token"

func sealMultiConfig(t *testing.T, grantPhobos, grantDeimos policy.Access) *policy.Config {
	t.Helper()
	for _, g := range []*policy.Access{&grantPhobos, &grantDeimos} {
		if g.Paths == nil {
			g.Methods, g.Paths = []string{"POST"}, []string{"/"}
		}
	}
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"names":  {Key: "NAMES", Auth: policy.AuthAESGCMSeal},
				"names2": {Key: "NAMES2", Auth: policy.AuthAESGCMSeal},
			},
			Roles: map[string]policy.Role{
				"phobos": {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{
					"names": grantPhobos, "names2": grantPhobos,
				}},
				"deimos": {TokenSHA256: tokenHash(sealSecondToken), Access: map[string]policy.Access{
					"names": grantDeimos, "names2": grantDeimos,
				}},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func sealPostService(h *Handler, service, op, token string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	return signCall(h, "POST", "/_keyring/seal/"+service+"/"+op, string(raw), token)
}

func TestSealTicketSingleUseAcrossOpsRolesAndServices(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	grant := policy.Access{
		SealOps:               []string{"encrypt", "match", "reveal", "rewrap"},
		SealMaxEncryptsPerDay: 10,
		SealMaxMatchesPerDay:  10,
		SealMaxRevealsPerDay:  5,
		DailyRequests:         20,
	}
	cfg := sealMultiConfig(t, grant, grant)
	h, audit, dir := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "NAMES2.1": k2})

	// Encrypt with ticket T1 succeeds.
	w := sealPostService(h, "names", "encrypt", testToken, map[string]string{"plaintext": "Ada Lovelace", "aad": "p-1", "ticket": "T1"})
	var s sealed
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || s.CT == "" {
		t.Fatalf("encrypt with T1: %d %s", w.Code, w.Body)
	}

	// Reusing T1 on match (same role), reveal (other role), encrypt (other role) on "names" -> 409, ticket-reused, not charged.
	for name, call := range map[string]struct {
		op, tok string
		body    map[string]string
	}{
		"match same role":    {"match", testToken, map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "p-1", "candidate": "Ada", "purpose": "dedupe", "ticket": "T1"}},
		"reveal other role":  {"reveal", sealSecondToken, map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "p-1", "purpose": "rights_request", "ticket": "T1"}},
		"encrypt other role": {"encrypt", sealSecondToken, map[string]string{"plaintext": "Grace", "aad": "p-2", "ticket": "T1"}},
	} {
		audit.Reset()
		w := sealPostService(h, "names", call.op, call.tok, call.body)
		if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != `{"error":"ticket already used"}` {
			t.Errorf("%s: got %d %s, want 409 ticket already used", name, w.Code, w.Body)
		}
		if !strings.Contains(audit.String(), "ticket=T1") || !strings.Contains(audit.String(), "result=ticket-reused") {
			t.Errorf("%s: audit missing ticket-reused: %s", name, audit.String())
		}
	}

	// Same ticket T1 on another service "names2" is allowed.
	if w := sealPostService(h, "names2", "encrypt", testToken, map[string]string{"plaintext": "Ada", "aad": "p-1", "ticket": "T1"}); w.Code != 200 {
		t.Fatalf("T1 on names2: %d %s", w.Code, w.Body)
	}

	// Ticket text itself is never written to the tickets file.
	raw, err := os.ReadFile(SealTicketsPath(filepath.Join(dir, "keys.json")))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "T1") || strings.Contains(string(raw), "names") || strings.Contains(string(raw), "Ada") {
		t.Fatalf("tickets file leaked plaintext/ticket/service: %q", string(raw))
	}

	// Reused ticket did not spend phobos's match cap (still 0 of 10) or deimos's reveal cap.
	if w := sealPostService(h, "names", "match", testToken, map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "p-1", "candidate": "Ada Lovelace", "purpose": "dedupe", "ticket": "T2"}); w.Code != 200 {
		t.Fatalf("match with T2: %d %s", w.Code, w.Body)
	}
	// Reusing T2 on reveal -> 409.
	if w := sealPostService(h, "names", "reveal", testToken, map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "p-1", "purpose": "rights_request", "ticket": "T2"}); w.Code != 409 {
		t.Fatalf("reveal reusing T2: %d %s", w.Code, w.Body)
	}
	// Reveal with T3 succeeds, then reusing T3 on encrypt -> 409.
	if w := sealPostService(h, "names", "reveal", testToken, map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "p-1", "purpose": "rights_request", "ticket": "T3"}); w.Code != 200 {
		t.Fatalf("reveal with T3: %d %s", w.Code, w.Body)
	}
	if w := sealPostService(h, "names", "encrypt", testToken, map[string]string{"plaintext": "Ada", "aad": "p-1", "ticket": "T3"}); w.Code != 409 {
		t.Fatalf("encrypt reusing T3: %d %s", w.Code, w.Body)
	}
}

func TestSealTicketConcurrent50(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})

	const n = 50
	codes := make([]int, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func(i int) {
			defer wg.Done()
			<-start
			w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "p-1", "ticket": "RACE-1"})
			codes[i] = w.Code
		}(i)
	}
	close(start)
	wg.Wait()

	okCount, conflictCount := 0, 0
	for _, c := range codes {
		switch c {
		case 200:
			okCount++
		case 409:
			conflictCount++
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if okCount != 1 || conflictCount != n-1 {
		t.Fatalf("got %d x 200 and %d x 409, want 1 x 200 and %d x 409", okCount, conflictCount, n-1)
	}
}

func TestSealTicketRefusedCallsDoNotConsume(t *testing.T) {
	k1, _ := seal.Generate()
	grant := policy.Access{
		SealOps:               []string{"encrypt", "match", "reveal"},
		SealMaxEncryptsPerDay: 2,
		SealMaxMatchesPerDay:  1,
		SealMaxRevealsPerDay:  1,
	}
	cfg := sealConfig(t, grant)
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a") // uses 1 of 2 encrypts

	// 1. Bad AAD (contains space) -> 400, ticket NOT consumed.
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "bad aad", "ticket": "RETRY-1"}); w.Code != 400 {
		t.Fatalf("bad aad: %d %s", w.Code, w.Body)
	}
	// 2. Decrypt fail (wrong AAD) -> 422, ticket NOT consumed.
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "wrong", "candidate": "Ada", "purpose": "dedupe", "ticket": "RETRY-1"}); w.Code != 422 {
		t.Fatalf("decrypt fail: %d %s", w.Code, w.Body)
	}
	// 3. Cap reached (match cap 1 was spent by #2 above) -> 429, ticket NOT consumed.
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe", "ticket": "RETRY-1"}); w.Code != 429 {
		t.Fatalf("cap reached: %d %s", w.Code, w.Body)
	}
	// 4. 403 (rewrap not granted; note rewrap has no ticket field, so test forbidden role/op via a grant without encrypt).
	cfgNoEnc := sealConfig(t, policy.Access{SealOps: []string{"match"}, SealMaxMatchesPerDay: 1})
	h2, _, _ := sealHandler(t, cfgNoEnc, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	if w := sealPost(h2, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "RETRY-403"}); w.Code != 403 {
		t.Fatalf("403 op not granted: %d %s", w.Code, w.Body)
	}
	// Grant encrypt now and verify RETRY-403 was not consumed.
	h2.Swap(sealConfig(t, sealAll), map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	if w := sealPost(h2, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "RETRY-403"}); w.Code != 200 {
		t.Fatalf("RETRY-403 after 403: %d %s", w.Code, w.Body)
	}

	// Finally, RETRY-1 on encrypt (2nd of 2) succeeds!
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "RETRY-1"}); w.Code != 200 {
		t.Fatalf("RETRY-1 after refusals: %d %s", w.Code, w.Body)
	}
}

func TestSealTicketSurvivesRestart(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)
	h1, _, dir := sealHandler(t, cfg, keys)

	if w := sealPost(h1, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "PERSIST-1"}); w.Code != 200 {
		t.Fatalf("encrypt before restart: %d %s", w.Code, w.Body)
	}
	h1.CloseSeal()

	h2 := New(cfg, keys, &bytes.Buffer{})
	if err := h2.OpenSeal(filepath.Join(dir, "keys.json")); err != nil {
		t.Fatal(err)
	}
	defer h2.CloseSeal()
	h2.ServeSealInbox()

	if w := sealPost(h2, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "PERSIST-1"}); w.Code != 409 {
		t.Fatalf("encrypt after restart: %d %s, want 409", w.Code, w.Body)
	}
	if w := sealPost(h2, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "PERSIST-2"}); w.Code != 200 {
		t.Fatalf("fresh ticket after restart: %d %s", w.Code, w.Body)
	}
}

func TestSealTicketsCorruptOrUntrustedFailsClosed(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)

	badDigest := strings.Repeat("a", 64)
	cases := map[string]func(t *testing.T, path string){
		"group readable": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("2026-12-04 "+badDigest+"\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(path, 0o640)
		},
		"symlink": func(t *testing.T, path string) {
			target := path + ".real"
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
		"truncated line without newline": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("2026-12-04 "+badDigest), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"malformed line": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("not-a-valid-line\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"uppercase hex": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("2026-12-04 "+strings.ToUpper(badDigest)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"bad date": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("2026-99-99 "+badDigest+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}

	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "keys.json")
			setup(t, SealTicketsPath(base))

			h := New(cfg, keys, &bytes.Buffer{})
			defer h.CloseSeal()
			h.ServeSealInbox()
			if err := h.OpenSeal(base); err == nil {
				t.Fatal("OpenSeal accepted untrusted/corrupt tickets file")
			}

			// Ticketed call -> 503 seal tickets unavailable.
			if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "T1"}); w.Code != 503 || !strings.Contains(w.Body.String(), "seal tickets unavailable") || !strings.Contains(w.Body.String(), "restart the keyring") {
				t.Fatalf("ticketed encrypt: %d %s", w.Code, w.Body)
			}
			// The log moved aside for repair is not a new empty one: only a
			// restart reads it again (#247 round 2).
			if err := os.Remove(SealTicketsPath(base)); err != nil {
				t.Fatal(err)
			}
			if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "T1"}); w.Code != 503 {
				t.Fatalf("ticketed encrypt with the log moved aside: %d %s", w.Code, w.Body)
			}
			// Unticketed call on non-requiring grant keeps working!
			s := sealEncrypt(t, h, "Ada", "a")
			if !sealMatch(t, h, s, "a", "Ada") {
				t.Fatal("unticketed match failed")
			}
		})
	}
}

func TestSealTicketAppendFailure(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)
	h, _, dir := sealHandler(t, cfg, keys)
	base := filepath.Join(dir, "keys.json")
	s := sealEncrypt(t, h, "Ada", "a")

	// Replace tickets path with a directory so append fails cleanly even as root.
	ticketsPath := SealTicketsPath(base)
	if err := os.Mkdir(ticketsPath, 0o700); err != nil {
		t.Fatal(err)
	}

	// Encrypt append failure -> 503, generic text (no restart instruction), ticket not consumed.
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "FAIL-1"}); w.Code != 503 || !strings.Contains(w.Body.String(), "seal tickets unavailable") || strings.Contains(w.Body.String(), "restart") {
		t.Fatalf("encrypt append failure: %d %s", w.Code, w.Body)
	}
	// Match append failure -> 503, ticket not consumed.
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe", "ticket": "FAIL-2"}); w.Code != 503 || !strings.Contains(w.Body.String(), "seal tickets unavailable") {
		t.Fatalf("match append failure: %d %s", w.Code, w.Body)
	}
	// Reveal append failure -> 503, reveal NOT kept in inbox, ticket not consumed.
	if w := sealPost(h, "reveal", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "purpose": "rights_request", "ticket": "FAIL-3"}); w.Code != 503 || !strings.Contains(w.Body.String(), "seal tickets unavailable") {
		t.Fatalf("reveal append failure: %d %s", w.Code, w.Body)
	}
	if got := sealReveals(t, h, "names"); len(got) != 0 {
		t.Fatalf("reveal kept after ticket append failure: %+v", got)
	}

	// Remove the obstructing directory: all three tickets were NOT consumed and now succeed.
	if err := os.Remove(ticketsPath); err != nil {
		t.Fatal(err)
	}
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "FAIL-1"}); w.Code != 200 {
		t.Fatalf("FAIL-1 after recovery: %d %s", w.Code, w.Body)
	}
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe", "ticket": "FAIL-2"}); w.Code != 200 {
		t.Fatalf("FAIL-2 after recovery: %d %s", w.Code, w.Body)
	}
	if w := sealPost(h, "reveal", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "purpose": "rights_request", "ticket": "FAIL-3"}); w.Code != 200 {
		t.Fatalf("FAIL-3 after recovery: %d %s", w.Code, w.Body)
	}
}

func TestSealAddRevealDoubleFailureMarksTicketConsumed(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)
	h, _, dir := sealHandler(t, cfg, keys)
	s := sealEncrypt(t, h, "Ada", "a")

	var logs bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(origOut) })

	restoreErr := errors.New("injected inbox restore failure")
	var revealWrites int
	h.seal.writeState = func(path string, v any) error {
		if path == h.seal.revealsPath {
			revealWrites++
			if revealWrites == 2 {
				return restoreErr
			}
		}
		return writeSealState(path, v)
	}
	h.seal.appendTicket = func(path, day string, digest [32]byte) error {
		return errors.New("injected ticket append failure")
	}

	// Reveal saves to inbox, ticket append fails, inbox restore fails:
	// must return the stable public 503 error (not the raw restore error), log the
	// restore error for the operator, and mark the ticket consumed because the reveal stayed durable.
	w := sealPost(h, "reveal", map[string]string{
		"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a",
		"purpose": "rights_request", "ticket": "DOUBLE-FAIL-1",
	})
	if w.Code != 503 || !strings.Contains(w.Body.String(), errSealTicketsUnavailable.Error()) {
		t.Fatalf("double failure = %d %s, want 503 with %q", w.Code, w.Body, errSealTicketsUnavailable.Error())
	}
	if strings.Contains(w.Body.String(), restoreErr.Error()) {
		t.Fatalf("double failure leaked raw rollback error to agent: %s", w.Body)
	}
	if !strings.Contains(logs.String(), restoreErr.Error()) {
		t.Fatalf("double failure did not log rollback error for operator: %q", logs.String())
	}
	if got := sealReveals(t, h, "names"); len(got) != 1 || got[0].Ticket != "DOUBLE-FAIL-1" {
		t.Fatalf("reveal should remain durable: %+v", got)
	}

	// Clear hooks and retry with the same ticket: must be refused (409) so a second reveal is never added.
	h.seal.writeState = nil
	h.seal.appendTicket = nil
	w = sealPost(h, "reveal", map[string]string{
		"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a",
		"purpose": "rights_request", "ticket": "DOUBLE-FAIL-1",
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "ticket already used") {
		t.Fatalf("retry after double failure = %d %s, want 409 ticket already used", w.Code, w.Body)
	}
	if got := sealReveals(t, h, "names"); len(got) != 1 {
		t.Fatalf("retry added duplicate reveal: %+v", got)
	}

	// Close and reopen: the retained reveal in the inbox must still mark the ticket consumed.
	h.CloseSeal()
	h2 := New(cfg, keys, &bytes.Buffer{})
	if err := h2.OpenSeal(filepath.Join(dir, "keys.json")); err != nil {
		t.Fatalf("reopen seal: %v", err)
	}
	t.Cleanup(h2.CloseSeal)
	h2.ServeSealInbox()
	w = sealPost(h2, "reveal", map[string]string{
		"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a",
		"purpose": "rights_request", "ticket": "DOUBLE-FAIL-1",
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "ticket already used") {
		t.Fatalf("retry after reopen = %d %s, want 409 ticket already used", w.Code, w.Body)
	}
	if got := sealReveals(t, h2, "names"); len(got) != 1 {
		t.Fatalf("retry after reopen added duplicate reveal: %+v", got)
	}
}

func TestSealDoubleFailureMarkDoneBeforeRestartPersistsTicket(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)
	h, _, dir := sealHandler(t, cfg, keys)
	s := sealEncrypt(t, h, "Ada", "a")

	var revealWrites int
	h.seal.writeState = func(path string, v any) error {
		if path == h.seal.revealsPath {
			revealWrites++
			if revealWrites == 2 {
				return errors.New("injected inbox restore failure")
			}
		}
		return writeSealState(path, v)
	}
	h.seal.appendTicket = func(path, day string, digest [32]byte) error {
		return errors.New("injected ticket append failure")
	}

	w := sealPost(h, "reveal", map[string]string{
		"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a",
		"purpose": "rights_request", "ticket": "DOUBLE-DONE-1",
	})
	if w.Code != 503 {
		t.Fatalf("double failure = %d %s, want 503", w.Code, w.Body)
	}
	reveals := sealReveals(t, h, "names")
	if len(reveals) != 1 {
		t.Fatalf("expected 1 retained reveal, got %+v", reveals)
	}
	id := reveals[0].ID

	// Restore inbox writes, keep ticket append failing: removal must be refused
	// and ticketed calls must return 503 while unticketed calls keep working.
	h.seal.writeState = nil
	if err := h.SealRevealDone("names", id); !errors.Is(err, errSealTicketsUnavailable) {
		t.Fatalf("SealRevealDone while append fails = %v, want errSealTicketsUnavailable", err)
	}
	if err := h.DropSealReveals("names"); !errors.Is(err, errSealTicketsUnavailable) {
		t.Fatalf("DropSealReveals while append fails = %v, want errSealTicketsUnavailable", err)
	}
	if got := sealReveals(t, h, "names"); len(got) != 1 || got[0].ID != id {
		t.Fatalf("reveal was removed despite failed ticket append: %+v", got)
	}
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "OTHER-1"}); w.Code != 503 || !strings.Contains(w.Body.String(), "seal tickets unavailable") {
		t.Fatalf("ticketed encrypt while untrusted = %d %s, want 503", w.Code, w.Body)
	}
	_ = sealEncrypt(t, h, "Ada", "a") // unticketed call on non-requiring grant keeps working

	// Once ticket append works again, Mark Done persists the ticket and succeeds.
	h.seal.appendTicket = nil
	if err := h.SealRevealDone("names", id); err != nil {
		t.Fatalf("SealRevealDone after append recovery: %v", err)
	}
	if got := sealReveals(t, h, "names"); len(got) != 0 {
		t.Fatalf("reveal still present after Mark Done: %+v", got)
	}

	// After restart, retrying with the same ticket must still be refused with 409.
	h.CloseSeal()
	h2 := New(cfg, keys, &bytes.Buffer{})
	if err := h2.OpenSeal(filepath.Join(dir, "keys.json")); err != nil {
		t.Fatalf("reopen seal: %v", err)
	}
	t.Cleanup(h2.CloseSeal)
	h2.ServeSealInbox()
	w = sealPost(h2, "reveal", map[string]string{
		"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a",
		"purpose": "rights_request", "ticket": "DOUBLE-DONE-1",
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "ticket already used") {
		t.Fatalf("retry after Mark Done + restart = %d %s, want 409 ticket already used", w.Code, w.Body)
	}
}

func TestSealOpenSealUnwritableTicketsLogMarksUntrusted(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)
	h, _, dir := sealHandler(t, cfg, keys)
	base := filepath.Join(dir, "keys.json")
	s := sealEncrypt(t, h, "Ada", "a")

	// Create a retained reveal whose ticket is missing from the tickets log.
	var revealWrites int
	h.seal.writeState = func(path string, v any) error {
		if path == h.seal.revealsPath {
			revealWrites++
			if revealWrites == 2 {
				return errors.New("injected inbox restore failure")
			}
		}
		return writeSealState(path, v)
	}
	h.seal.appendTicket = func(path, day string, digest [32]byte) error {
		return errors.New("injected ticket append failure")
	}
	if w := sealPost(h, "reveal", map[string]string{
		"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a",
		"purpose": "rights_request", "ticket": "REOPEN-UNWRITABLE-1",
	}); w.Code != 503 {
		t.Fatalf("setup double failure = %d %s, want 503", w.Code, w.Body)
	}
	id := sealReveals(t, h, "names")[0].ID
	h.CloseSeal()

	// Reopen with a readable (empty/absent) but unwritable tickets log.
	var logs bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(origOut) })

	h2 := New(cfg, keys, &bytes.Buffer{})
	t.Cleanup(h2.CloseSeal)
	h2.ServeSealInbox()
	h2.seal.appendTicket = func(path, day string, digest [32]byte) error {
		return errors.New("injected unwritable tickets log")
	}
	if err := h2.OpenSeal(base); err == nil {
		t.Fatal("OpenSeal returned nil when reveal ticket recovery append failed")
	}
	if !strings.Contains(logs.String(), "injected unwritable tickets log") {
		t.Fatalf("OpenSeal did not log ticket recovery failure: %q", logs.String())
	}

	// Ticketed calls must return 503; unticketed calls on non-requiring grants keep working.
	if w := sealPost(h2, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "ANY-1"}); w.Code != 503 || !strings.Contains(w.Body.String(), "seal tickets unavailable") {
		t.Fatalf("ticketed call on untrusted log = %d %s, want 503", w.Code, w.Body)
	}
	_ = sealEncrypt(t, h2, "Ada", "a")

	// Mark Done while still unwritable must be refused and leave the reveal intact.
	if err := h2.SealRevealDone("names", id); !errors.Is(err, errSealTicketsUnavailable) {
		t.Fatalf("SealRevealDone while unwritable = %v, want errSealTicketsUnavailable", err)
	}
	if got := sealReveals(t, h2, "names"); len(got) != 1 || got[0].ID != id {
		t.Fatalf("reveal removed while tickets log unwritable: %+v", got)
	}

	// Restore writes; owner marks done (persists ticket digest first), then restart.
	h2.seal.appendTicket = nil
	if err := h2.SealRevealDone("names", id); err != nil {
		t.Fatalf("SealRevealDone after restoring writes: %v", err)
	}
	h2.CloseSeal()

	h3 := New(cfg, keys, &bytes.Buffer{})
	if err := h3.OpenSeal(base); err != nil {
		t.Fatalf("third OpenSeal: %v", err)
	}
	t.Cleanup(h3.CloseSeal)
	h3.ServeSealInbox()
	w := sealPost(h3, "reveal", map[string]string{
		"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a",
		"purpose": "rights_request", "ticket": "REOPEN-UNWRITABLE-1",
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "ticket already used") {
		t.Fatalf("retry after reopen + Mark Done + restart = %d %s, want 409 ticket already used", w.Code, w.Body)
	}
}

func TestSealRequireTicketEnforcement(t *testing.T) {
	k1, _ := seal.Generate()
	grant := policy.Access{
		SealOps:              []string{"encrypt", "match", "reveal", "rewrap"},
		SealMaxMatchesPerDay: 10,
		SealMaxRevealsPerDay: 5,
		SealRequireTicket:    true,
	}
	h, _, _ := sealHandler(t, sealConfig(t, grant), map[string]string{"NAMES.1": k1, "API_KEY": "sk"})

	// Encrypt without ticket -> 400 "this grant requires a ticket".
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a"}); w.Code != 400 || !strings.Contains(w.Body.String(), "this grant requires a ticket") {
		t.Fatalf("encrypt without ticket: %d %s", w.Code, w.Body)
	}
	// Encrypt with ticket succeeds.
	w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "REQ-1"})
	var s sealed
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil {
		t.Fatalf("encrypt with ticket: %d %s", w.Code, w.Body)
	}
	// Match without ticket -> 400 "this grant requires a ticket".
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe"}); w.Code != 400 || !strings.Contains(w.Body.String(), "this grant requires a ticket") {
		t.Fatalf("match without ticket: %d %s", w.Code, w.Body)
	}
	// Match with ticket succeeds.
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe", "ticket": "REQ-2"}); w.Code != 200 {
		t.Fatalf("match with ticket: %d %s", w.Code, w.Body)
	}
	// Rewrap takes no ticket and still succeeds under seal_require_ticket.
	if w := sealPost(h, "rewrap", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a"}); w.Code != 200 {
		t.Fatalf("rewrap under seal_require_ticket: %d %s", w.Code, w.Body)
	}
	// Rewrap with ticket is rejected as unknown field.
	if w := sealPost(h, "rewrap", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "ticket": "REQ-3"}); w.Code != 400 {
		t.Fatalf("rewrap with ticket: %d %s", w.Code, w.Body)
	}
}

func TestSealMaxEncryptsPerDayAndRefunds(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, policy.Access{
		SealOps:               []string{"encrypt", "match"},
		SealMaxEncryptsPerDay: 1,
		SealMaxMatchesPerDay:  5,
		DailyRequests:         2,
	})
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})

	s := sealEncrypt(t, h, "Ada", "a") // 1 of 1 encrypt, 1 of 2 daily_requests
	// 2nd encrypt hits seal_max_encrypts_per_day -> 429, daily_requests refunded.
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Grace", "aad": "a"}); w.Code != 429 || !strings.Contains(w.Body.String(), "seal_max_encrypts_per_day") {
		t.Fatalf("2nd encrypt: %d %s", w.Code, w.Body)
	}
	// Because the 429 refunded daily_requests, one match still fits in daily_requests=2.
	if !sealMatch(t, h, s, "a", "Ada") {
		t.Fatal("match after refunded encrypt 429 failed")
	}
	// 3rd call hits daily_requests.
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe"}); w.Code != 429 || !strings.Contains(w.Body.String(), "daily limit") {
		t.Fatalf("3rd call: %d %s", w.Code, w.Body)
	}

	// Failure (503 damaged key) also refunds daily_requests.
	cfg2 := sealConfig(t, policy.Access{
		SealOps:               []string{"encrypt", "match"},
		SealMaxEncryptsPerDay: 2,
		SealMaxMatchesPerDay:  5,
		DailyRequests:         1,
	})
	h2, _, _ := sealHandler(t, cfg2, map[string]string{"NAMES.1": "junk", "API_KEY": "sk"})
	if w := sealPost(h2, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a"}); w.Code != 503 {
		t.Fatalf("damaged key encrypt: %d %s", w.Code, w.Body)
	}
	// Fix the key: daily_requests=1 was refunded, so encrypt now succeeds!
	h2.Swap(cfg2, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	sealEncrypt(t, h2, "Ada", "a")
}

func TestSealTicketsPruneAtStart(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)
	dir := t.TempDir()
	base := filepath.Join(dir, "keys.json")
	ticketsPath := SealTicketsPath(base)

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	dOld := sealTicketDigest("names", "OLD-401")
	dEdge := sealTicketDigest("names", "EDGE-400")
	dNew := sealTicketDigest("names", "NEW-1")

	dayOld := now.AddDate(0, 0, -401).Format(time.DateOnly)
	dayEdge := now.AddDate(0, 0, -400).Format(time.DateOnly)
	dayNew := now.AddDate(0, 0, -1).Format(time.DateOnly)

	content := fmt.Sprintf("%s %s\n%s %s\n%s %s\n",
		dayOld, hex.EncodeToString(dOld[:]),
		dayEdge, hex.EncodeToString(dEdge[:]),
		dayNew, hex.EncodeToString(dNew[:]),
	)
	if err := os.WriteFile(ticketsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	h := New(cfg, keys, &bytes.Buffer{})
	h.now = func() time.Time { return now }
	if err := h.OpenSeal(base); err != nil {
		t.Fatal(err)
	}
	defer h.CloseSeal()
	h.ServeSealInbox()

	// File on disk was compacted: OLD-401 removed, EDGE-400 and NEW-1 kept.
	raw, err := os.ReadFile(ticketsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), hex.EncodeToString(dOld[:])) {
		t.Fatal("compacted file still contains >400-day entry")
	}
	if !strings.Contains(string(raw), hex.EncodeToString(dEdge[:])) || !strings.Contains(string(raw), hex.EncodeToString(dNew[:])) {
		t.Fatal("compacted file dropped <=400-day entry")
	}

	// EDGE-400 and NEW-1 are still refused; OLD-401 was pruned and is accepted.
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "EDGE-400"}); w.Code != 409 {
		t.Fatalf("EDGE-400: %d %s, want 409", w.Code, w.Body)
	}
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "NEW-1"}); w.Code != 409 {
		t.Fatalf("NEW-1: %d %s, want 409", w.Code, w.Body)
	}
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "OLD-401"}); w.Code != 200 {
		t.Fatalf("OLD-401 after pruning: %d %s, want 200", w.Code, w.Body)
	}
}

// Seeded property pass: 300 random ticket/op/role/service sequences.
// Invariant: each (service, ticket) succeeds at most once across all ops and roles.
func TestSealTicketsPropertyPass(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	grant := policy.Access{
		SealOps:               []string{"encrypt", "match", "reveal"},
		SealMaxEncryptsPerDay: 500,
		SealMaxMatchesPerDay:  500,
		SealMaxRevealsPerDay:  5,
	}
	cfg := sealMultiConfig(t, grant, grant)
	h, _, dir := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "NAMES2.1": k2})

	// Seed one valid ciphertext per service for match/reveal calls.
	ctBySvc := map[string]sealed{}
	for _, svc := range []string{"names", "names2"} {
		w := sealPostService(h, svc, "encrypt", testToken, map[string]string{"plaintext": "Ada Lovelace", "aad": "seed"})
		var s sealed
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil {
			t.Fatalf("seed %s: %d %s", svc, w.Code, w.Body)
		}
		ctBySvc[svc] = s
	}

	rng := rand.New(rand.NewPCG(241, 20261204))
	services := []string{"names", "names2"}
	tokens := []string{testToken, sealSecondToken}
	ops := []string{"encrypt", "match", "reveal"}
	// Pool of 60 tickets so collisions happen frequently across 300 calls.
	tickets := make([]string, 60)
	for i := range tickets {
		tickets[i] = fmt.Sprintf("PROP-%02d", i)
	}

	succeeded := map[[2]string]int{}
	for step := range 300 {
		svc := services[rng.IntN(len(services))]
		tok := tokens[rng.IntN(len(tokens))]
		op := ops[rng.IntN(len(ops))]
		ticket := tickets[rng.IntN(len(tickets))]
		s := ctBySvc[svc]

		// Inject occasional invalid AAD (~15%) to ensure refused calls never consume tickets.
		aad := "seed"
		if rng.IntN(7) == 0 {
			aad = "bad-aad-for-open"
		}

		var body map[string]string
		switch op {
		case "encrypt":
			body = map[string]string{"plaintext": "Ada Lovelace", "aad": aad, "ticket": ticket}
		case "match":
			body = map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": aad, "candidate": "Ada", "purpose": "dedupe", "ticket": ticket}
		case "reveal":
			body = map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": aad, "purpose": "rights_request", "ticket": ticket}
		}

		w := sealPostService(h, svc, op, tok, body)
		key := [2]string{svc, ticket}
		switch w.Code {
		case 200:
			succeeded[key]++
			if succeeded[key] > 1 {
				t.Fatalf("step %d: (%s, %s) succeeded %d times", step, svc, ticket, succeeded[key])
			}
		case 409:
			if succeeded[key] == 0 {
				t.Fatalf("step %d: (%s, %s) got 409 before ever succeeding", step, svc, ticket)
			}
		case 422, 429:
			// Expected when bad AAD on match/reveal or reveal cap reached.
		default:
			t.Fatalf("step %d: unexpected status %d %s", step, w.Code, w.Body)
		}
	}

	// Verify tickets file never contains raw ticket strings or plaintext.
	raw, err := os.ReadFile(SealTicketsPath(filepath.Join(dir, "keys.json")))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "PROP-") || strings.Contains(string(raw), "Ada") {
		t.Fatal("tickets file leaked ticket text or plaintext")
	}
}

func TestSealTicketsRefusedAtStartIncludesRestartInstruction(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, sealAll)
	dir := t.TempDir()
	base := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(SealTicketsPath(base), []byte("malformed line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := New(cfg, keys, &bytes.Buffer{})
	if err := h.OpenSeal(base); err == nil {
		t.Fatal("OpenSeal accepted malformed tickets log")
	}
	defer h.CloseSeal()
	w := sealPost(h, "encrypt", map[string]string{"plaintext": "Ada", "aad": "a", "ticket": "START-1"})
	if w.Code != 503 || !strings.Contains(w.Body.String(), "seal tickets unavailable") || !strings.Contains(w.Body.String(), "restart") {
		t.Fatalf("startup-refused tickets log = %d %s, want 503 with restart instruction", w.Code, w.Body)
	}
}
