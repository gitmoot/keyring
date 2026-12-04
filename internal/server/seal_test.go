package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"math/rand/v2"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/seal"
)

// sealConfig is a seal service names with phobos's grant, and a bearer
// service api.
func sealConfig(t *testing.T, grant policy.Access) *policy.Config {
	t.Helper()
	if grant.Paths == nil {
		grant.Methods, grant.Paths = []string{"POST"}, []string{"/"}
	}
	cfg := &policy.Config{
		Rules: policy.Rules{Listen: "127.0.0.1:7701", AllowSources: []string{caller}, AuditLog: "audit.log"},
		AccessList: policy.AccessList{
			Services: map[string]policy.Service{
				"names": {Key: "NAMES", Auth: policy.AuthAESGCMSeal},
				"api":   {Base: "https://api.example", Key: "API_KEY", Auth: policy.AuthBearer},
			},
			Roles: map[string]policy.Role{"phobos": {TokenSHA256: tokenHash(testToken), Access: map[string]policy.Access{
				"names": grant, "api": allowAll,
			}}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

var sealAll = policy.Access{SealOps: []string{"encrypt", "match", "reveal", "rewrap"}, SealMaxMatchesPerDay: 100, SealMaxRevealsPerDay: 5}

// sealHandler serves cfg with keys and its seal state in a new directory,
// with a dashboard showing the reveals.
func sealHandler(t *testing.T, cfg *policy.Config, keys map[string]string) (*Handler, *bytes.Buffer, string) {
	t.Helper()
	dir := t.TempDir()
	audit := &bytes.Buffer{}
	h := New(cfg, keys, audit)
	if err := h.OpenSeal(filepath.Join(dir, "keys.json")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.CloseSeal)
	h.ServeSealInbox()
	return h, audit, dir
}

func sealPost(h *Handler, op string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	return signCall(h, "POST", "/_keyring/seal/names/"+op, string(raw), testToken)
}

type sealed struct {
	CT    string `json:"ct"`
	Nonce string `json:"nonce"`
	KeyID string `json:"key_id"`
}

func sealEncrypt(t *testing.T, h *Handler, plaintext, aad string) sealed {
	t.Helper()
	w := sealPost(h, "encrypt", map[string]string{"plaintext": plaintext, "aad": aad})
	var s sealed
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || s.CT == "" || s.Nonce == "" {
		t.Fatalf("encrypt = %d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("seal answer headers")
	}
	return s
}

func sealMatch(t *testing.T, h *Handler, s sealed, aad, candidate string) bool {
	t.Helper()
	w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": aad, "candidate": candidate, "purpose": "dedupe"})
	var got struct {
		Match *bool `json:"match"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Match == nil {
		t.Fatalf("match = %d %s", w.Code, w.Body)
	}
	return *got.Match
}

func TestSealEncryptMatchRewrap(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, audit, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Zoë Ångström", "case-1")
	if s.KeyID != seal.KeyID("NAMES.1", k1) || !strings.HasPrefix(s.KeyID, "NAMES.1~") || len(s.KeyID) != len("NAMES.1~")+16 {
		t.Fatalf("key_id = %q", s.KeyID)
	}
	if !sealMatch(t, h, s, "case-1", "  zoe   ANGSTROM ") || sealMatch(t, h, s, "case-1", "Zoe Angstrem") {
		t.Fatal("match")
	}
	if !strings.Contains(audit.String(), "seal:match purpose=dedupe ticket=- aad=case-1 key_id="+s.KeyID+" result=true") {
		t.Fatalf("audit note: %s", audit)
	}

	// Rotation: a new current key; rewrap moves a ciphertext to it.
	h.SwapWithOrder(cfg, map[string]string{"NAMES.1": k1, "NAMES.2": k2, "API_KEY": "sk"}, map[string][]string{"NAMES": {"2", "1"}})
	if !sealMatch(t, h, s, "case-1", "Zoë Ångström") {
		t.Fatal("an older key no longer opens its ciphertexts")
	}
	w := sealPost(h, "rewrap", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "case-1"})
	var re sealed
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &re) != nil || re.KeyID != seal.KeyID("NAMES.2", k2) || re.CT == s.CT {
		t.Fatalf("rewrap = %d %s", w.Code, w.Body)
	}
	if !sealMatch(t, h, re, "case-1", "zoe angstrom") {
		t.Fatal("no match after rewrap")
	}
	if s := sealEncrypt(t, h, "x", "case-2"); s.KeyID != re.KeyID {
		t.Fatalf("encrypt after rotation used %s", s.KeyID)
	}

	// The old key removed: its ciphertexts name an unknown key_id.
	h.SwapWithOrder(cfg, map[string]string{"NAMES.2": k2, "API_KEY": "sk"}, map[string][]string{"NAMES": {"2"}})
	for name, c := range map[string]struct {
		body map[string]string
		want string
	}{
		"unknown key_id": {map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "case-1", "candidate": "x", "purpose": "dedupe"}, `{"error":"unknown key_id"}`},
		"bare name":      {map[string]string{"ct": re.CT, "nonce": re.Nonce, "key_id": "NAMES.2", "aad": "case-1", "candidate": "x", "purpose": "dedupe"}, `{"error":"unknown key_id"}`},
		"wrong aad":      {map[string]string{"ct": re.CT, "nonce": re.Nonce, "key_id": re.KeyID, "aad": "case-9", "candidate": "x", "purpose": "dedupe"}, `{"error":"cannot open"}`},
		"other nonce":    {map[string]string{"ct": re.CT, "nonce": s.Nonce, "key_id": re.KeyID, "aad": "case-1", "candidate": "x", "purpose": "dedupe"}, `{"error":"cannot open"}`},
	} {
		w := sealPost(h, "match", c.body)
		if w.Code != 422 || strings.TrimSpace(w.Body.String()) != c.want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

func TestSealGrantsAndCaps(t *testing.T) {
	k1, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	cfg := sealConfig(t, policy.Access{SealOps: []string{"encrypt", "match", "reveal"}, SealMaxMatchesPerDay: 2, SealMaxRevealsPerDay: 1})
	h, _, dir := sealHandler(t, cfg, keys)
	s := sealEncrypt(t, h, "Ada Lovelace", "person-7")
	if w := sealPost(h, "rewrap", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "person-7"}); w.Code != 403 || !strings.Contains(w.Body.String(), "not granted") {
		t.Fatalf("rewrap not granted = %d %s", w.Code, w.Body)
	}
	if w := signCall(h, "POST", "/_keyring/seal/names/decrypt", "{}", testToken); w.Code == 200 {
		t.Fatal("an unknown seal operation was answered")
	}
	sealMatch(t, h, s, "person-7", "ada lovelace")
	sealMatch(t, h, s, "person-7", "x")
	match := map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "person-7", "candidate": "x", "purpose": "public_act_match"}
	if w := sealPost(h, "match", match); w.Code != 429 || !strings.Contains(w.Body.String(), "seal_max_matches_per_day") {
		t.Fatalf("third match = %d %s", w.Code, w.Body)
	}
	reveal := map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "person-7", "purpose": "rights_request", "ticket": "RR-12"}
	if w := sealPost(h, "reveal", reveal); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"revealed_to_owner":true}` {
		t.Fatalf("reveal = %d %s", w.Code, w.Body)
	}
	reveal2 := map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "person-7", "purpose": "rights_request", "ticket": "RR-13"}
	if w := sealPost(h, "reveal", reveal2); w.Code != 429 {
		t.Fatalf("second reveal = %d %s", w.Code, w.Body)
	}

	// The counts and the reveal outlive a restart.
	h2, _, _ := sealHandler(t, cfg, keys)
	if err := h2.OpenSeal(filepath.Join(dir, "keys.json")); err != nil {
		t.Fatal(err)
	}
	if w := sealPost(h2, "match", match); w.Code != 429 {
		t.Fatalf("match after restart = %d %s", w.Code, w.Body)
	}
	reveals := sealReveals(t, h2, "names")
	if len(reveals) != 1 || reveals[0].Plaintext != "Ada Lovelace" || reveals[0].Ticket != "RR-12" || reveals[0].Role != "phobos" {
		t.Fatalf("reveals = %+v", reveals)
	}
	if err := h2.SealRevealDone("names", reveals[0].ID); err != nil {
		t.Fatal(err)
	}
	if len(sealReveals(t, h2, "names")) != 0 || !errors.Is(h2.SealRevealDone("names", reveals[0].ID), ErrNoSealReveal) {
		t.Fatal("a reveal marked done is still waiting")
	}

	// Without its state on disk a capped operation is refused; encrypt is
	// not capped.
	h3 := New(cfg, keys, &bytes.Buffer{})
	if w := sealPost(h3, "match", match); w.Code != 503 {
		t.Fatalf("match without counts = %d %s", w.Code, w.Body)
	}
	sealEncrypt(t, h3, "x", "a")
}

func TestSealKeysUnavailable(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	body := map[string]string{"plaintext": "x", "aad": "a"}
	for name, keys := range map[string]map[string]string{
		"no value":         {"API_KEY": "sk"},
		"pasted value":     {"NAMES.1": "sk-not-a-seal-key", "API_KEY": "sk"},
		"pasted plain key": {"NAMES": "sk-not-a-seal-key", "API_KEY": "sk"},
	} {
		h, _, _ := sealHandler(t, cfg, keys)
		if w := sealPost(h, "encrypt", body); w.Code != 503 || strings.Contains(w.Body.String(), "sk-not") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// A seal key under another service's key is never sent.
	h, audit, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": k1})
	w := call(h, "GET", "/api/v1/models", testToken, nil)
	if w.Code != 503 || !strings.Contains(audit.String(), policy.ErrSealKeyRefused.Error()) || strings.Contains(w.Body.String(), k1) {
		t.Fatalf("bearer with a seal key = %d %s", w.Code, w.Body)
	}
}

func TestSealDecodeRefuses(t *testing.T) {
	ct := strings.Repeat("A", 24)
	nonce := "AAAAAAAAAAAAAAAA"
	for name, c := range map[string]struct{ op, body string }{
		"not json":         {"encrypt", "plaintext=x"},
		"array":            {"encrypt", `[{"plaintext":"x","aad":"a"}]`},
		"unknown field":    {"encrypt", `{"plaintext":"x","aad":"a","extra":1}`},
		"two objects":      {"encrypt", `{"plaintext":"x","aad":"a"}{}`},
		"empty plaintext":  {"encrypt", `{"plaintext":"","aad":"a"}`},
		"long plaintext":   {"encrypt", `{"plaintext":"` + strings.Repeat("x", 1025) + `","aad":"a"}`},
		"no aad":           {"encrypt", `{"plaintext":"x"}`},
		"aad with space":   {"encrypt", `{"plaintext":"x","aad":"a b"}`},
		"long aad":         {"encrypt", `{"plaintext":"x","aad":"` + strings.Repeat("a", 257) + `"}`},
		"invalid utf-8":    {"encrypt", "{\"plaintext\":\"\xff\",\"aad\":\"a\"}"},
		"too big":          {"encrypt", `{"plaintext":"x","aad":"a","pad":"` + strings.Repeat(" ", 17<<10) + `"}`},
		"bad purpose":      {"match", `{"ct":"` + ct + `","nonce":"` + nonce + `","key_id":"K","aad":"a","candidate":"x","purpose":"curiosity"}`},
		"no candidate":     {"match", `{"ct":"` + ct + `","nonce":"` + nonce + `","key_id":"K","aad":"a","purpose":"dedupe"}`},
		"short ct":         {"rewrap", `{"ct":"AAAA","nonce":"` + nonce + `","key_id":"K","aad":"a"}`},
		"url base64":       {"rewrap", `{"ct":"` + strings.Repeat("_", 24) + `","nonce":"` + nonce + `","key_id":"K","aad":"a"}`},
		"short nonce":      {"rewrap", `{"ct":"` + ct + `","nonce":"AAAA","key_id":"K","aad":"a"}`},
		"no key_id":        {"rewrap", `{"ct":"` + ct + `","nonce":"` + nonce + `","aad":"a"}`},
		"no ticket":        {"reveal", `{"ct":"` + ct + `","nonce":"` + nonce + `","key_id":"K","aad":"a","purpose":"rights_request"}`},
		"reveal for dedup": {"reveal", `{"ct":"` + ct + `","nonce":"` + nonce + `","key_id":"K","aad":"a","purpose":"dedupe","ticket":"T"}`},
	} {
		if _, err := decodeSeal(c.op, strings.NewReader(c.body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if c, err := decodeSeal("match", strings.NewReader(`{"ct":"`+ct+`","nonce":"`+nonce+`","key_id":"NAMES.1","aad":"a","candidate":"x","purpose":"dedupe"}`)); err != nil || c.keyID != "NAMES.1" || len(c.nonce) != seal.NonceSize {
		t.Fatalf("a valid match: %v", err)
	}
}

// TestSealDecodeRandom: seeded random bodies, mutated from valid ones,
// never panic and an error never repeats the body.
func TestSealDecodeRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(221, 16))
	valid := []string{
		`{"plaintext":"Zoë Quill","aad":"a"}`,
		`{"ct":"AAAAAAAAAAAAAAAAAAAAAAAA","nonce":"AAAAAAAAAAAAAAAA","key_id":"K","aad":"a","candidate":"Zoë Quill","purpose":"dedupe"}`,
		`{"ct":"AAAAAAAAAAAAAAAAAAAAAAAA","nonce":"AAAAAAAAAAAAAAAA","key_id":"K","aad":"a","purpose":"rights_request","ticket":"T"}`,
	}
	for range 2000 {
		body := []byte(valid[r.IntN(len(valid))])
		for range 1 + r.IntN(6) {
			i := r.IntN(len(body))
			switch r.IntN(3) {
			case 0:
				body[i] = byte(r.UintN(256))
			case 1:
				body = append(body[:i], body[i+1:]...)
			default:
				body = append(body[:i], append([]byte{byte(r.UintN(256))}, body[i:]...)...)
			}
			if len(body) == 0 {
				body = []byte("{")
			}
		}
		for _, op := range policy.SealOps {
			if _, err := decodeSeal(op, bytes.NewReader(body)); err != nil && strings.Contains(err.Error(), "Quill") {
				t.Fatalf("%s error repeats the body: %v", op, err)
			}
		}
	}
}

func FuzzDecodeSeal(f *testing.F) {
	f.Add("encrypt", []byte(`{"plaintext":"x","aad":"a"}`))
	f.Add("match", []byte(`{"ct":"AAAAAAAAAAAAAAAAAAAAAAAA","nonce":"AAAAAAAAAAAAAAAA","key_id":"K","aad":"a","candidate":"x","purpose":"dedupe"}`))
	f.Add("reveal", []byte(`{"ct":"AAAAAAAAAAAAAAAAAAAAAAAA","nonce":"AAAAAAAAAAAAAAAA","key_id":"K","aad":"a","purpose":"rights_request","ticket":"T"}`))
	f.Add("rewrap", []byte(`{"ct":"AAAAAAAAAAAAAAAAAAAAAAAA","nonce":"AAAAAAAAAAAAAAAA","key_id":"K","aad":"a"}`))
	f.Fuzz(func(t *testing.T, op string, body []byte) {
		c, err := decodeSeal(op, bytes.NewReader(body))
		if err != nil {
			return
		}
		if !sealToken(c.aad, sealAADMax) || (op != policy.SealEncrypt && len(c.nonce) != seal.NonceSize) {
			t.Fatalf("accepted %q", body)
		}
	})
}

// TestSealNameNeverLeaks: a name sealed, matched, revealed, rewrapped and
// refused appears in no answer, audit line, log line or state file.
func TestSealNameNeverLeaks(t *testing.T) {
	const name = "Quintessa Vøllmerhausen"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	k1, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, audit, dir := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	var answers bytes.Buffer
	post := func(op string, body any) {
		w := sealPost(h, op, body)
		answers.Write(w.Body.Bytes())
	}
	s := sealEncrypt(t, h, name, "lead-1")
	post("match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "lead-1", "candidate": name, "purpose": "dedupe"})
	post("match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "lead-1", "candidate": "quintessa vollmerhausen", "purpose": "public_act_match"})
	post("reveal", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "lead-1", "purpose": "rights_request", "ticket": "RR-1"})
	post("rewrap", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "lead-1"})
	// Refused calls holding the name.
	post("match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "lead-2", "candidate": name, "purpose": "dedupe"})
	post("match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": "NAMES.9", "aad": "lead-1", "candidate": name, "purpose": "dedupe"})
	post("match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "lead-1", "candidate": name, "purpose": name})
	post("encrypt", map[string]string{"plaintext": name, "aad": name})
	post("encrypt", map[string]string{"plaintext": name, "aad": "a", name: "x"})
	post("reveal", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "lead-1", "purpose": "rights_request", "ticket": name})
	answers.WriteString(signCall(h, "POST", "/_keyring/seal/names/encrypt", `{"plaintext":"`+name+`"`, testToken).Body.String())
	if !strings.Contains(audit.String(), "result=true") || !strings.Contains(audit.String(), "result=revealed") {
		t.Fatalf("the calls were not made: %s", audit)
	}
	counts, _ := os.ReadFile(SealCountsPath(filepath.Join(dir, "keys.json")))
	reveals, _ := os.ReadFile(SealRevealsPath(filepath.Join(dir, "keys.json")))
	if len(counts) == 0 || len(reveals) == 0 {
		t.Fatal("no seal state was written")
	}
	for where, text := range map[string]string{"answers": answers.String(), "audit": audit.String(), "log": logs.String(), "counts": string(counts), "reveals": string(reveals)} {
		lower := strings.ToLower(text)
		for _, part := range []string{"quintessa", "vøllmerhausen", "vollmerhausen", "llmerh"} {
			if strings.Contains(lower, part) {
				t.Errorf("%s holds the name: %s", where, text)
			}
		}
	}
}
