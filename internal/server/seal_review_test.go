package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	var full []SealReveal
	for range sealRevealsMax {
		full = append(full, SealReveal{ID: "x", Time: time.Now().UTC(), Service: "other"})
	}
	h.seal.mu.Lock()
	if err := h.seal.setReveals(full); err != nil {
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
	for _, path := range []string{SealCountsPath(base), SealRevealsPath(base), SealTicketsPath(base)} {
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

// A call charged across UTC midnight counts daily_requests and its seal cap
// on the same day: one time, taken when it is charged, for both.
func TestSealChargesOneUTCDay(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, policy.Access{SealOps: []string{"encrypt", "match"}, SealMaxMatchesPerDay: 5, DailyRequests: 10})
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	before := time.Date(2031, 3, 4, 23, 59, 59, 0, time.UTC)
	calls := 0
	// The request starts before midnight; everything after is the next day.
	h.now = func() time.Time {
		calls++
		if calls == 1 {
			return before
		}
		return before.Add(2 * time.Second)
	}
	sealMatch(t, h, s, "a", "ada")
	h.mu.Lock()
	day := h.day
	h.mu.Unlock()
	h.seal.mu.Lock()
	sealDay := h.seal.day
	h.seal.mu.Unlock()
	if day != "2031-03-05" || sealDay != day {
		t.Fatalf("daily_requests counted on %s, the seal cap on %s", day, sealDay)
	}
}

// A counts file this keyring would not write (a negative count, the same
// role, service and op twice) is refused, and capped calls with it.
func TestSealCountsLoaderFailsClosed(t *testing.T) {
	k1, _ := seal.Generate()
	today := time.Now().UTC().Format(time.DateOnly)
	for name, counts := range map[string][]sealCount{
		"negative":  {{Role: "phobos", Service: "names", Op: "match", Count: -100}},
		"duplicate": {{Role: "phobos", Service: "names", Op: "match", Count: 100}, {Role: "phobos", Service: "names", Op: "match", Count: 0}},
	} {
		dir := t.TempDir()
		base := filepath.Join(dir, "keys.json")
		if err := writeSealState(SealCountsPath(base), sealCountsFile{Version: 1, Day: today, Counts: counts}); err != nil {
			t.Fatal(err)
		}
		h := New(sealConfig(t, sealAll), map[string]string{"NAMES.1": k1, "API_KEY": "sk"}, &bytes.Buffer{})
		if err := h.OpenSeal(base); err == nil || !strings.Contains(err.Error(), "seal counts file is not valid") {
			t.Fatalf("%s: OpenSeal = %v", name, err)
		}
		h.ServeSealInbox()
		s := sealEncrypt(t, h, "Ada", "a")
		match := map[string]string{"ct": s.CT, "nonce": s.Nonce, "key_id": s.KeyID, "aad": "a", "candidate": "x", "purpose": "dedupe"}
		if w := sealPost(h, "match", match); w.Code != 503 || !strings.Contains(w.Body.String(), "unavailable") {
			t.Fatalf("%s: match with refused counts = %d %s", name, w.Code, w.Body)
		}
		h.CloseSeal()
	}
}

// Expired reveals leave memory only once the file without them is saved: a
// failed save keeps them for the next try, which drops them.
func TestSealPruneKeepsRowsUntilSaved(t *testing.T) {
	k1, _ := seal.Generate()
	h, _, dir := sealHandler(t, sealConfig(t, sealAll), map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	s := sealEncrypt(t, h, "Ada", "a")
	if w := sealPost(h, "reveal", revealBody(s, "a")); w.Code != 200 {
		t.Fatalf("reveal = %d %s", w.Code, w.Body)
	}
	later := time.Now().Add((sealRevealDays + 1) * 24 * time.Hour)
	h.now = func() time.Time { return later }
	path := SealRevealsPath(filepath.Join(dir, "keys.json"))
	// A directory where the file goes: no save succeeds.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "busy"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.pruneSeal()
	if n := len(h.seal.reveals); n != 1 {
		t.Fatalf("an unsaved prune dropped the reveal: %d left", n)
	}
	if views := sealReveals(t, h, "names"); len(views) != 0 {
		t.Fatalf("expired reveal shown: %+v", views)
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	h.pruneSeal()
	if n := len(h.seal.reveals); n != 0 {
		t.Fatalf("a saved prune kept %d reveals", n)
	}
	var f sealRevealsFile
	if raw, err := os.ReadFile(path); err != nil || json.Unmarshal(raw, &f) != nil || f.Reveals == nil || len(f.Reveals) != 0 {
		t.Fatalf("reveals file after the prune: %+v %v", f, err)
	}
}

// A reveal asked for while its service is being removed is refused once the
// running access no longer has it, so none waits for a service that is
// gone; one left over (an earlier purge failed) is listed as an orphan
// until the owner marks it done.
func TestSealRevealRefusedOnceServiceRemoved(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	h, _, _ := sealHandler(t, cfg, keys)
	gone := *cfg
	gone.Services = map[string]policy.Service{"api": cfg.Services["api"]}
	h.Swap(&gone, keys)
	now := time.Now()
	err := h.addReveal(SealReveal{Role: "phobos", Service: "names", Ticket: "t", KeyID: seal.KeyID("NAMES.1", k1)}, "NAMES", k1, sealTicketDigest("names", "t"), now.UTC().Format(time.DateOnly), now)
	if !errors.Is(err, errSealServiceRemoved) || len(h.seal.reveals) != 0 {
		t.Fatalf("reveal for a removed service = %v, kept %d", err, len(h.seal.reveals))
	}

	h.seal.mu.Lock()
	if err := h.seal.setReveals([]SealReveal{{ID: "left", Service: "names", Time: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	h.seal.mu.Unlock()
	if orphans := h.SealOrphanReveals(); len(orphans) != 1 || orphans[0].ID != "left" {
		t.Fatalf("orphans = %+v", orphans)
	}
	if err := h.SealRevealDone("names", "left"); err != nil {
		t.Fatal(err)
	}
	if orphans := h.SealOrphanReveals(); len(orphans) != 0 {
		t.Fatalf("orphans after done = %+v", orphans)
	}
	h.Swap(cfg, keys)
	if orphans := h.SealOrphanReveals(); len(orphans) != 0 {
		t.Fatalf("a live seal service's reveal listed as orphan: %+v", orphans)
	}
}

// A same-name seal service replacement (different key base or different key
// material) must be refused at reveal enqueue, not accepted just because the
// service name and auth kind still match.
func TestSealRevealRefusedOnSameNameReplacement(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	keys := map[string]string{"NAMES.1": k1, "API_KEY": "sk"}
	h, _, _ := sealHandler(t, cfg, keys)
	s := sealEncrypt(t, h, "Ada", "a")

	// Case 1: same service name, same auth kind, replaced with a new key base.
	replaced := *cfg
	replaced.Services = map[string]policy.Service{
		"api":   cfg.Services["api"],
		"names": {Key: "NAMES_V2", Auth: policy.AuthAESGCMSeal},
	}
	h.Swap(&replaced, map[string]string{"NAMES_V2.1": k2, "API_KEY": "sk"})

	now := time.Now()
	err := h.addReveal(
		SealReveal{Role: "phobos", Service: "names", Ticket: "t-replace-1", AAD: "a", KeyID: s.KeyID, CT: s.CT, Nonce: s.Nonce},
		"NAMES", k1, sealTicketDigest("names", "t-replace-1"), now.UTC().Format(time.DateOnly), now,
	)
	if !errors.Is(err, errSealServiceRemoved) || len(h.seal.reveals) != 0 {
		t.Fatalf("same-name replacement (new key base) = %v, kept %d", err, len(h.seal.reveals))
	}

	// Case 2: same service name and key base, but key value replaced.
	h.Swap(cfg, map[string]string{"NAMES.1": k2, "API_KEY": "sk"})
	err = h.addReveal(
		SealReveal{Role: "phobos", Service: "names", Ticket: "t-replace-2", AAD: "a", KeyID: s.KeyID, CT: s.CT, Nonce: s.Nonce},
		"NAMES", k1, sealTicketDigest("names", "t-replace-2"), now.UTC().Format(time.DateOnly), now,
	)
	if !errors.Is(err, errSealServiceRemoved) || len(h.seal.reveals) != 0 {
		t.Fatalf("same-name replacement (new key value) = %v, kept %d", err, len(h.seal.reveals))
	}

	// Case 3: original service and key restored -> enqueue succeeds.
	h.Swap(cfg, keys)
	err = h.addReveal(
		SealReveal{Role: "phobos", Service: "names", Ticket: "t-replace-ok", AAD: "a", KeyID: s.KeyID, CT: s.CT, Nonce: s.Nonce},
		"NAMES", k1, sealTicketDigest("names", "t-replace-ok"), now.UTC().Format(time.DateOnly), now,
	)
	if err != nil || len(h.seal.reveals) != 1 {
		t.Fatalf("matching service identity = %v, kept %d", err, len(h.seal.reveals))
	}
}

// When every value of the key is damaged, the refusal says to remove it,
// not to generate a value.
func TestSealAllValuesDamagedSaysRemove(t *testing.T) {
	h, _, _ := sealHandler(t, sealConfig(t, sealAll), map[string]string{"NAMES.1": "junk", "API_KEY": "sk"})
	w := sealPost(h, "encrypt", map[string]string{"plaintext": "x", "aad": "a"})
	if body := w.Body.String(); w.Code != 503 || !strings.Contains(body, "NAMES.1 is damaged") || !strings.Contains(body, "removes it") || strings.Contains(body, "generates one") || strings.Contains(body, "junk") {
		t.Fatalf("encrypt with only damaged values = %d %s", w.Code, body)
	}
}

// sealSlow encrypts "Ada" with a body that arrives in two halves, running
// meanwhile once the handler has read the first.
func sealSlow(t *testing.T, h *Handler, meanwhile func()) *httptest.ResponseRecorder {
	t.Helper()
	pr, pw := io.Pipe()
	r := httptest.NewRequest("POST", "/_keyring/seal/names/encrypt", pr)
	r.RemoteAddr = caller + ":51000"
	r.Header.Set(TokenHeader, testToken)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); h.ServeHTTP(w, r) }()
	// Write returns once the handler has read this half of the body.
	if _, err := pw.Write([]byte(`{"plaintext": "Ada",`)); err != nil {
		t.Fatal(err)
	}
	meanwhile()
	_, _ = pw.Write([]byte(` "aad": "a"}`))
	pw.Close()
	<-done
	return w
}

// A call whose body arrives slowly uses the keys in use once the body is
// read: the key rotated in meanwhile, the old one removed, encrypts; a
// service removed meanwhile is refused, as a name that is not a service.
func TestSealUsesKeysCurrentAfterBody(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	w := sealSlow(t, h, func() {
		h.Swap(cfg, map[string]string{"NAMES.1": k1, "NAMES.2": k2, "API_KEY": "sk"})
		h.SetValueOrder(map[string][]string{"NAMES": {"2", "1"}})
		h.SwapWithOrder(cfg, map[string]string{"NAMES.2": k2, "API_KEY": "sk"}, map[string][]string{"NAMES": {"2"}})
	})
	var s sealed
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || s.KeyID != seal.KeyID("NAMES.2", k2) {
		t.Fatalf("encrypt across a rotation = %d %s", w.Code, w.Body)
	}
	removed := sealConfig(t, sealAll)
	delete(removed.Services, "names")
	delete(removed.Roles["phobos"].Access, "names")
	w = sealSlow(t, h, func() { h.Swap(removed, map[string]string{"NAMES.2": k2, "API_KEY": "sk"}) })
	if w.Code != 403 || !strings.Contains(w.Body.String(), "no service named names") {
		t.Fatalf("encrypt across the service's removal = %d %s", w.Code, w.Body)
	}
}

// The caller, its grant and the service are decided on the snapshot in
// force once the body is read, not the one the call came in with: a grant
// removed meanwhile, the service replaced by one of the same name the
// caller has no grant on, or the op dropped from the grant refuses the
// call (403).
func TestSealGrantDecidedAfterBody(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	keys := map[string]string{"NAMES.1": k1, "OTHER.1": k2, "API_KEY": "sk"}
	for _, tc := range []struct {
		name   string
		change func(cfg *policy.Config)
		says   string
	}{
		{"grant removed", func(cfg *policy.Config) { delete(cfg.Roles["phobos"].Access, "names") }, "role may not use this service"},
		{"service replaced", func(cfg *policy.Config) {
			cfg.Services["names"] = policy.Service{Key: "OTHER", Auth: policy.AuthAESGCMSeal}
			delete(cfg.Roles["phobos"].Access, "names")
		}, "role may not use this service"},
		{"op dropped", func(cfg *policy.Config) {
			cfg.Roles["phobos"].Access["names"] = policy.Access{SealOps: []string{"match"}, SealMaxMatchesPerDay: 100, Methods: []string{"POST"}, Paths: []string{"/"}}
		}, "seal operation encrypt is not granted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _ := sealHandler(t, sealConfig(t, sealAll), keys)
			next := sealConfig(t, sealAll)
			tc.change(next)
			if err := next.Validate(); err != nil {
				t.Fatal(err)
			}
			w := sealSlow(t, h, func() { h.Swap(next, keys) })
			if w.Code != 403 || !strings.Contains(w.Body.String(), tc.says) {
				t.Fatalf("encrypt across the change = %d %s", w.Code, w.Body)
			}
		})
	}
}

// A change inside SealFence waits until a seal call that already decided
// has written its answer, and the calls after it use what it left: once a
// removal returns, no call answers with the removed key.
func TestSealFenceWaitsForTheAnswer(t *testing.T) {
	k1, _ := seal.Generate()
	k2, _ := seal.Generate()
	cfg := sealConfig(t, sealAll)
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "NAMES.2": k2, "API_KEY": "sk"})
	// The clock's second read is serveSeal's, inside the fence: the call
	// stops there until released.
	var reads atomic.Int32
	inside, release := make(chan struct{}), make(chan struct{})
	h.now = func() time.Time {
		if reads.Add(1) == 2 {
			close(inside)
			<-release
		}
		return time.Now()
	}
	r := httptest.NewRequest("POST", "/_keyring/seal/names/encrypt", strings.NewReader(`{"plaintext": "Ada", "aad": "a"}`))
	r.RemoteAddr = caller + ":51000"
	r.Header.Set(TokenHeader, testToken)
	w := httptest.NewRecorder()
	answered := make(chan struct{})
	go func() { defer close(answered); h.ServeHTTP(w, r) }()
	<-inside
	// written says whether the held call had answered when the removal ran.
	written := make(chan bool, 1)
	go func() {
		_ = h.SealFence(func() error {
			written <- w.Body.Len() > 0
			h.SwapWithOrder(cfg, map[string]string{"NAMES.2": k2, "API_KEY": "sk"}, map[string][]string{"NAMES": {"2"}})
			return nil
		})
	}()
	select {
	case <-written:
		close(release)
		t.Fatal("the removal ran while a seal call held the fence")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if !<-written {
		t.Fatal("the removal ran before the held call answered")
	}
	<-answered
	var s sealed
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || s.KeyID != seal.KeyID("NAMES.1", k1) {
		t.Fatalf("held encrypt = %d %s", w.Code, w.Body)
	}
	if s := sealEncrypt(t, h, "Ada", "a"); s.KeyID != seal.KeyID("NAMES.2", k2) {
		t.Fatalf("encrypt after the removal used %s", s.KeyID)
	}
}

// chargeSeal counts daily_requests and the seal cap on one day: the later
// of the clock's and the days either count is on.
func TestSealChargeFollowsTheLaterCount(t *testing.T) {
	h, _, _ := sealHandler(t, sealConfig(t, sealAll), map[string]string{"API_KEY": "sk"})
	h.now = func() time.Time { return time.Date(2031, 3, 4, 23, 59, 59, 0, time.UTC) }
	h.mu.Lock()
	h.moveDay("2031-03-04")
	h.mu.Unlock()
	h.seal.mu.Lock()
	h.seal.day = "2031-03-05"
	h.seal.mu.Unlock()
	day, status, why := h.chargeSeal("phobos", "names", "match", 10, 10)
	if status != 0 {
		t.Fatal(status, why)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seal.mu.Lock()
	defer h.seal.mu.Unlock()
	if day != "2031-03-05" || h.day != day || h.seal.day != day || h.counts[[2]string{"phobos", "names"}] != 1 {
		t.Fatalf("charged on %s: daily_requests on %s, the seal cap on %s", day, h.day, h.seal.day)
	}
}

// Calls charged while the clock crosses midnight count daily_requests and
// the seal cap on the same day each: the counts the last day ends with
// agree, and match the calls charged on it.
func TestSealChargeRacesOnOneDay(t *testing.T) {
	h, _, _ := sealHandler(t, sealConfig(t, sealAll), map[string]string{"API_KEY": "sk"})
	before := time.Date(2031, 3, 4, 23, 59, 59, 0, time.UTC)
	const n = 64
	var reads atomic.Int32
	h.now = func() time.Time {
		if reads.Add(1) > n/2 {
			return before.Add(2 * time.Second)
		}
		return before
	}
	days := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			day, status, why := h.chargeSeal("phobos", "names", "match", 1000, 1000)
			if status != 0 {
				t.Error(status, why)
			}
			days[i] = day
		}()
	}
	wg.Wait()
	last := 0
	for _, day := range days {
		if day == "2031-03-05" {
			last++
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seal.mu.Lock()
	defer h.seal.mu.Unlock()
	shared, capped := h.counts[[2]string{"phobos", "names"}], h.seal.counts[[3]string{"phobos", "names", "match"}]
	if h.day != "2031-03-05" || h.seal.day != h.day || shared != last || capped != last {
		t.Fatalf("days %s and %s: daily_requests %d, the seal cap %d, %d calls charged on the last day", h.day, h.seal.day, shared, capped, last)
	}
}

// A call that read the clock before midnight, charged after calls of the
// next day, counts on that day: it never takes the daily counts back a
// day, which would start them again.
func TestSealChargeNeverGoesBackADay(t *testing.T) {
	k1, _ := seal.Generate()
	cfg := sealConfig(t, policy.Access{SealOps: []string{"encrypt", "match"}, SealMaxMatchesPerDay: 2, DailyRequests: 3})
	h, _, _ := sealHandler(t, cfg, map[string]string{"NAMES.1": k1, "API_KEY": "sk"})
	today := time.Date(2031, 3, 5, 0, 0, 1, 0, time.UTC)
	h.now = func() time.Time { return today }
	s := sealEncrypt(t, h, "Ada", "a")
	sealMatch(t, h, s, "a", "ada")
	h.now = func() time.Time { return today.Add(-2 * time.Second) }
	sealMatch(t, h, s, "a", "ada")
	h.now = func() time.Time { return today }
	if w := sealPost(h, "encrypt", map[string]string{"plaintext": "x", "aad": "a"}); w.Code != 429 {
		t.Fatalf("fourth call of the day = %d %s", w.Code, w.Body)
	}
	h.mu.Lock()
	day := h.day
	h.mu.Unlock()
	h.seal.mu.Lock()
	sealDay := h.seal.day
	h.seal.mu.Unlock()
	if day != "2031-03-05" || sealDay != day {
		t.Fatalf("daily_requests on %s, the seal cap on %s", day, sealDay)
	}
}
