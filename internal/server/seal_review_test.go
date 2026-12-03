package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/seal"
	"github.com/gitmoot/keyring/internal/store"
)

func sealReveals(t *testing.T, h *Handler, service string) []SealRevealView {
	t.Helper()
	views, err := h.SealReveals(service)
	if err != nil {
		t.Fatal(err)
	}
	return views
}

func revealBody(s sealed, aad string) map[string]string {
	return map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": aad, "purpose": "rights_request", "ticket": "RR-1"}
}

// A key_id at the longest a seal key name allows is accepted by every op.
func TestSealKeyIDAtLimit(t *testing.T) {
	base := strings.Repeat("N", policy.SealKeyNameMax)
	name := base + "." + strings.Repeat("9", store.MaxPartLen)
	k1, _ := seal.Generate()
	id := seal.KeyID(name, k1)
	if len(id) != policy.SealKeyIDMax {
		t.Fatalf("len(id) = %d", len(id))
	}
	cfg := sealConfig(t, sealAll)
	svc := cfg.Services["names"]
	svc.Key = base
	cfg.Services["names"] = svc
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h, _, _ := sealHandler(t, cfg, map[string]string{name: k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	if s.KeyID != id {
		t.Fatalf("key_id = %q", s.KeyID)
	}
	if !sealMatch(t, h, s, "a", "ada") {
		t.Fatal("match at the key_id limit")
	}
	if w := sealPost(h, "rewrap", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a"}); w.Code != 200 {
		t.Fatalf("rewrap = %d %s", w.Code, w.Body)
	}
	if w := sealPost(h, "reveal", revealBody(s, "a")); w.Code != 200 {
		t.Fatalf("reveal = %d %s", w.Code, w.Body)
	}
}

// The current key follows every change of the value order, also one made
// by SetValueOrder alone (startup, dashboard Move up/down).
func TestSealCurrentFollowsSetValueOrder(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "NAMES.2": k2, "API_KEY": "sk"})
	if s := sealEncrypt(t, h, "x", "a"); s.KeyID != seal.KeyID("NAMES.1", k1) {
		t.Fatalf("encrypt used %s before the order", s.KeyID)
	}
	// As at startup: the saved order (rotated to NAMES.2) loaded after the keys.
	h.SetValueOrder(map[string][]string{"NAMES": {"2", "1"}})
	if s := sealEncrypt(t, h, "x", "a"); s.KeyID != seal.KeyID("NAMES.2", k2) {
		t.Fatalf("encrypt used %s after the order changed", s.KeyID)
	}
}

// A seal key made again under the same name has another key_id: ciphertexts
// of the old key are refused, never opened with the new one.
func TestSealKeyIDNamesTheKeyNotTheName(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	old := sealEncrypt(t, h, "Ada", "a")
	h.Swap(cfg, map[string]string{"NAMES.1": k2, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	if s.KeyID == old.KeyID || !strings.HasPrefix(s.KeyID, "NAMES.1~") {
		t.Fatalf("key_ids %s, %s", old.KeyID, s.KeyID)
	}
	w := sealPost(h, "match", map[string]string{"ct": old.CT, "nonce": old.Nonce, "key_id": old.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe"})
	if w.Code != 422 || !strings.Contains(w.Body.String(), "unknown key_id") {
		t.Fatalf("old ciphertext = %d %s", w.Code, w.Body)
	}
}

// A full inbox refuses a reveal, unacknowledged, and leaves the file as it
// was; the writer never writes a file the loader would refuse.
func TestSealRevealInboxFull(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, _, dir := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	h.seal.mu.Lock()
	for range sealRevealsMax {
		h.seal.reveals = append(h.seal.reveals, SealReveal{ID: "x", Time: time.Now().UTC(), Service: "other"})
	}
	if err := h.seal.saveReveals(); err != nil {
		t.Fatal(err)
	}
	h.seal.mu.Unlock()
	path := SealRevealsPath(filepath.Join(dir, "keys.json"))
	before, _ := os.ReadFile(path)
	w := sealPost(h, "reveal", revealBody(s, "a"))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "reveal inbox full") || strings.Contains(w.Body.String(), "revealed_to_owner") {
		t.Fatalf("reveal into a full inbox = %d %s", w.Code, w.Body)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a refused reveal changed the reveals file")
	}

	big := filepath.Join(dir, "big.json")
	if err := writeSealState(big, strings.Repeat("x", sealStateBytes)); !errors.Is(err, errSealStateFull) {
		t.Fatalf("oversized write = %v", err)
	}
	if _, err := os.Stat(big); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an oversized seal state file was written")
	}
}

// Without a dashboard showing reveals (instance mode, serve without one),
// reveal is refused before anything is counted or kept.
func TestSealRevealNeedsInbox(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	for name, open := range map[string]bool{"seal state, no dashboard": true, "no seal state": false} {
		h := New(cfg, keys, &bytes.Buffer{})
		if open {
			if err := h.OpenSeal(filepath.Join(t.TempDir(), "keys.json")); err != nil {
				t.Fatal(err)
			}
		}
		s := sealEncrypt(t, h, "Ada", "a")
		w := sealPost(h, "reveal", revealBody(s, "a"))
		if w.Code != 503 || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%s: reveal = %d %s", name, w.Code, w.Body)
		}
		if open && len(sealReveals(t, h, "names")) != 0 {
			t.Errorf("%s: a refused reveal was kept", name)
		}
	}
}

func TestSealTextRefusesControlCharacters(t *testing.T) {
	k1, _ := seal.Generate()
	h, _, _ := sealHandler(t, sealConfig(t, sealAll), map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	for _, text := range []string{"a\nb", "a\tb", "a\u0085b", "a\x7fb"} {
		if w := sealPost(h, "encrypt", map[string]string{"plaintext": text, "aad": "a"}); w.Code != 400 {
			t.Errorf("encrypt %q = %d", text, w.Code)
		}
	}
	s := sealEncrypt(t, h, "Ada", "a")
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ad\ra", "purpose": "dedupe"}); w.Code != 400 {
		t.Errorf("match with a control character = %d %s", w.Code, w.Body)
	}
}

// A call refused by its op's daily cap spends no daily request.
func TestSealCapRefusalRefunds(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, policy.Access{SealOps: []string{"encrypt", "match"}, SealMaxMatchesPerDay: 1, DailyRequests: 3})
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a") // 1
	sealMatch(t, h, s, "a", "ada")     // 2
	match := map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "x", "purpose": "dedupe"}
	if w := sealPost(h, "match", match); w.Code != 429 || !strings.Contains(w.Body.String(), "seal_max_matches_per_day") {
		t.Fatalf("match over its cap = %d %s", w.Code, w.Body)
	}
	sealEncrypt(t, h, "x", "a") // 3: the refused match spent nothing
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "x", "aad": "a"}); w.Code != 429 || !strings.Contains(w.Body.String(), "daily limit") {
		t.Fatalf("fourth call = %d %s", w.Code, w.Body)
	}
}

// Any value under a seal key that is not a numbered seal key stops every
// op, not only the ones that would use it.
func TestSealDamagedKeyStopsEveryOp(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	for name, keys := range map[string]map[string]string{
		"bad numbered value": {"NAMES.1": k1, "NAMES.2": "junk", "API_KEY": "sk"},
		"bare value":         {"NAMES.1": k1, "NAMES": k2, "API_KEY": "sk"},
		"named value":        {"NAMES.1": k1, "NAMES.old": k2, "API_KEY": "sk"},
	} {
		h.Swap(cfg, keys)
		for op, body := range map[string]map[string]string{
			"encrypt": {"plaintext": "x", "aad": "a"},
			"match":   {"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "ada", "purpose": "dedupe"},
			"rewrap":  {"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a"},
			"reveal":  revealBody(s, "a"),
		} {
			if w := sealPost(h, op, body); w.Code != 503 || strings.Contains(w.Body.String(), "junk") {
				t.Errorf("%s: %s = %d %s", name, op, w.Code, w.Body)
			}
		}
	}
}

// Expired reveals leave the file when it is loaded and when the dashboard
// reads it.
func TestSealExpiredRevealsPruned(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "keys.json")
	now := time.Now().UTC()
	file := sealRevealsFile{Version: 1, Reveals: []SealReveal{
		{ID: "old", Time: now.Add(-(sealRevealDays + 1) * 24 * time.Hour), Service: "names"},
		{ID: "new", Time: now.Add(-time.Hour), Service: "names"},
	}}
	if err := writeSealState(SealRevealsPath(base), file); err != nil {
		t.Fatal(err)
	}
	onDisk := func() []string {
		var f sealRevealsFile
		raw, _ := os.ReadFile(SealRevealsPath(base))
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range f.Reveals {
			ids = append(ids, r.ID)
		}
		return ids
	}
	h := New(sealConfig(t, sealAll), map[string]string{"API_KEY": "sk"}, &bytes.Buffer{})
	if err := h.OpenSeal(base); err != nil {
		t.Fatal(err)
	}
	if ids := onDisk(); len(ids) != 1 || ids[0] != "new" {
		t.Fatalf("after load: %v", ids)
	}
	if h.seal.stop == nil {
		t.Fatal("OpenSeal started no pruner")
	}
	h.now = func() time.Time { return now.Add(sealRevealDays * 24 * time.Hour) }
	// The pruner drops it while the keyring runs, with no dashboard read.
	stop := make(chan struct{})
	go h.pruneSealEvery(stop, time.Millisecond)
	for deadline := time.Now().Add(5 * time.Second); len(onDisk()) != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the pruner left %v", onDisk())
		}
	}
	close(stop)
	if views := sealReveals(t, h, "names"); len(views) != 0 {
		t.Fatalf("expired reveals shown: %+v", views)
	}
	h.CloseSeal()
	if h.seal.stop != nil {
		t.Fatal("CloseSeal left the pruner running")
	}
}

// After CloseSeal no seal state file is written: a capped call and a
// reveal fail, the files stay as they were.
func TestSealClosedWritesNothing(t *testing.T) {
	k1, _ := seal.Generate()
	h, _, dir := sealHandler(t, sealConfig(t, sealAll), map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	h.CloseSeal()
	if w := sealPost(h, "reveal", revealBody(s, "a")); w.Code != 503 {
		t.Fatalf("reveal after close = %d %s", w.Code, w.Body)
	}
	if w := sealPost(h, "match", map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "Ada", "purpose": "dedupe"}); w.Code != 503 {
		t.Fatalf("match after close = %d %s", w.Code, w.Body)
	}
	base := filepath.Join(dir, "keys.json")
	for _, path := range []string{SealCountsPath(base), SealRevealsPath(base)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s written after close: %v", path, err)
		}
	}
}

// A seal state file with anything after its JSON value is refused.
func TestSealStateRefusesTrailingData(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(SealRevealsPath(base), []byte(`{"version":1,"reveals":[]}`+"\n"+`{"version":1,"reveals":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := New(sealConfig(t, sealAll), map[string]string{"API_KEY": "sk"}, &bytes.Buffer{})
	defer h.CloseSeal()
	if err := h.OpenSeal(base); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Fatalf("trailing data: %v", err)
	}
}

// DropSealReveals removes the reveals of one service only, on disk too.
func TestDropSealReveals(t *testing.T) {
	k1, _ := seal.Generate()
	h, _, _ := sealHandler(t, sealConfig(t, sealAll), map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	if w := sealPost(h, "reveal", revealBody(s, "a")); w.Code != 200 {
		t.Fatalf("reveal = %d %s", w.Code, w.Body)
	}
	h.seal.mu.Lock()
	h.seal.reveals = append(h.seal.reveals, SealReveal{ID: "x", Service: "other", Time: time.Now()})
	h.seal.mu.Unlock()
	if err := h.DropSealReveals("names"); err != nil {
		t.Fatal(err)
	}
	if views := sealReveals(t, h, "names"); len(views) != 0 {
		t.Fatalf("reveals left: %+v", views)
	}
	if len(h.seal.reveals) != 1 || h.seal.reveals[0].Service != "other" {
		t.Fatalf("other service's reveals: %+v", h.seal.reveals)
	}
}

// A reveals file that cannot be read says why on the dashboard.
func TestSealRevealsUnavailableSaysWhy(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(SealRevealsPath(base), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := New(sealConfig(t, sealAll), map[string]string{"API_KEY": "sk"}, &bytes.Buffer{})
	if err := h.OpenSeal(base); err == nil {
		t.Fatal("a broken reveals file was accepted")
	}
	if _, err := h.SealReveals("names"); err == nil {
		t.Fatal("SealReveals without its file gave no reason")
	}
}

// Once a call is a seal op, every refusal is JSON, the ones before
// serveSeal too.
func TestSealRefusalsAreJSON(t *testing.T) {
	k1, _ := seal.Generate()
	past := time.Now().Add(-time.Hour)
	grant := sealAll
	grant.Expires = &past
	h, _, _ := sealHandler(t, sealConfig(t, grant), map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	w := sealPost(h, "encrypt", map[string]string{"plaintext": "x", "aad": "a"})
	var got struct {
		Error string `json:"error"`
	}
	if w.Code != 403 || w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &got) != nil || !strings.Contains(got.Error, "expired") {
		t.Fatalf("expired grant = %d %q %s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
}
