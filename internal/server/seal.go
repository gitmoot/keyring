package server

// Seal services (auth "aes-gcm-seal", #221): the keyring seals short texts
// (person names) with AES-256-GCM keys it generated and never lets out, and
// compares or reveals them inside. A plaintext never goes back to a caller:
// match answers a bool, reveal shows the plaintext on the owner's dashboard
// only (SealReveals), and no plaintext or candidate is written to the audit
// log, the reveals file or an error.
//
// Routes: POST "/_keyring/seal/<service>/<op>", one JSON object of at most
// 16 KiB, ct and nonce in standard base64.
//   encrypt {"plaintext", "aad"}                                   -> {"ct", "nonce", "key_id"}
//   match   {"ct", "nonce", "key_id", "aad", "candidate", "purpose"} -> {"match": bool}
//   reveal  {"ct", "nonce", "key_id", "aad", "purpose", "ticket"}    -> {"revealed_to_owner": true}
//   rewrap  {"ct", "nonce", "key_id", "aad"}                       -> {"ct", "nonce", "key_id"}

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gitmoot/keyring/internal/fileutil"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/seal"
)

const (
	sealPrefix = "/_keyring/seal/"
	// sealBodyLimit bounds a seal call's body.
	sealBodyLimit = 16 << 10
	// Limits of the fields of a seal call, in bytes.
	sealTextMax   = 1024
	sealAADMax    = 256
	sealTicketMax = 128
	// sealRevealsMax bounds the reveals waiting for the owner: past it the
	// inbox is full, and the reveals file stays within sealStateBytes.
	sealRevealsMax = 1000
	// sealRevealDays is how long a reveal waits on the owner's dashboard.
	sealRevealDays = 30
	// sealTicketDays is how long a seen ticket is remembered on disk before
	// pruning at start.
	sealTicketDays = 400
	// sealStateBytes bounds each JSON seal state file (counts, reveals).
	sealStateBytes = 4 << 20
	// sealTicketsMaxBytes bounds the append-only seen-tickets log at start
	// (256 MiB holds >3.5M tickets at 76 bytes/line).
	sealTicketsMaxBytes = 256 << 20
	// sealTicketLineLen is the exact length of one ticket log line without
	// its trailing newline: "YYYY-MM-DD <64-hex-sha256>".
	sealTicketLineLen = len(time.DateOnly) + 1 + 2*sha256.Size
)

// Purposes a match and a reveal name.
var (
	sealMatchPurposes  = []string{"dedupe", "public_act_match"}
	sealRevealPurposes = []string{"rights_request"}
)

// sealRoute resolves "/_keyring/seal/<service>/<op>" to the service and
// operation, or "".
func sealRoute(path string) (service, op string) {
	rest, found := strings.CutPrefix(path, sealPrefix)
	if !found {
		return "", ""
	}
	service, op, found = strings.Cut(rest, "/")
	if !found || service == "" || !slices.Contains(policy.SealOps, op) {
		return "", ""
	}
	for _, r := range service {
		if r == '%' || r == '?' || r < 33 || r > 126 {
			return "", ""
		}
	}
	return service, op
}

// SealCountsPath, SealRevealsPath and SealTicketsPath are where the daily
// seal counts, the reveals waiting for the owner, and the seen single-use
// tickets are kept for the keyring whose store (or instance state) is base,
// like BitcoinSpendPath.
func SealCountsPath(base string) string  { return base + ".seal-counts.json" }
func SealRevealsPath(base string) string { return base + ".seal-reveals.json" }
func SealTicketsPath(base string) string { return base + ".seal-tickets.log" }

// sealTicketDigest is the keyed-by-service SHA-256 of a ticket stored on
// disk: never the ticket text itself.
func sealTicketDigest(service, ticket string) [32]byte {
	return sha256.Sum256([]byte(service + "\x00" + ticket))
}

// sealIndex is a seal service's keys, found once per snapshot: ids are
// their key_ids (seal.KeyID) in the key's list order (policy.SealValues),
// the first the current one; names maps each key_id to its store name;
// broken is the first value of its key that is not a seal key it may use
// (policy.SealBroken), or "".
type sealIndex struct {
	ids    []string
	names  map[string]string
	broken string
}

// indexSeal indexes the keys of every seal service of config. It runs
// whenever the keys or their order change, so encrypt always uses the
// first key in the order in force.
func indexSeal(config *policy.Config, keys map[string]string, order map[string][]string) map[string]sealIndex {
	out := map[string]sealIndex{}
	for name, svc := range config.Services {
		if svc.Auth != policy.AuthAESGCMSeal {
			continue
		}
		idx := sealIndex{names: map[string]string{}}
		if broken := policy.SealBroken(svc, keys); len(broken) > 0 {
			idx.broken = broken[0]
		}
		for _, value := range policy.SealValues(svc, keys, order[svc.Key]) {
			id := seal.KeyID(value, keys[value])
			if id == "" {
				continue // listed in broken
			}
			idx.ids = append(idx.ids, id)
			idx.names[id] = value
		}
		out[name] = idx
	}
	return out
}

// sealCall is a decoded seal request.
type sealCall struct {
	plaintext, candidate string
	aad, keyID           string
	purpose, ticket      string
	ct, nonce            []byte
}

type sealEncryptBody struct {
	Plaintext string `json:"plaintext"`
	AAD       string `json:"aad"`
	Ticket    string `json:"ticket"`
}

type sealMatchBody struct {
	CT        string `json:"ct"`
	Nonce     string `json:"nonce"`
	KeyID     string `json:"key_id"`
	AAD       string `json:"aad"`
	Candidate string `json:"candidate"`
	Purpose   string `json:"purpose"`
	Ticket    string `json:"ticket"`
}

type sealRevealBody struct {
	CT      string `json:"ct"`
	Nonce   string `json:"nonce"`
	KeyID   string `json:"key_id"`
	AAD     string `json:"aad"`
	Purpose string `json:"purpose"`
	Ticket  string `json:"ticket"`
}

type sealRewrapBody struct {
	CT    string `json:"ct"`
	Nonce string `json:"nonce"`
	KeyID string `json:"key_id"`
	AAD   string `json:"aad"`
}

// sealShapes is each operation's body, for the error of one that is not.
var sealShapes = map[string]string{
	policy.SealEncrypt: `{"plaintext", "aad", "ticket"?}`,
	policy.SealMatch:   `{"ct", "nonce", "key_id", "aad", "candidate", "purpose", "ticket"?}`,
	policy.SealReveal:  `{"ct", "nonce", "key_id", "aad", "purpose", "ticket"}`,
	policy.SealRewrap:  `{"ct", "nonce", "key_id", "aad"}`,
}

// decodeSeal reads op's body. Its errors are fixed texts: none repeats any
// of the input, which may hold a name.
func decodeSeal(op string, body io.Reader) (sealCall, error) {
	shape, ok := sealShapes[op]
	if !ok {
		return sealCall{}, errors.New("unknown seal operation")
	}
	errBody := errors.New("body must be one JSON object " + shape + " of at most 16 KiB, in UTF-8")
	raw, err := io.ReadAll(io.LimitReader(body, sealBodyLimit+1))
	if err != nil || len(raw) > sealBodyLimit || !utf8.Valid(raw) {
		return sealCall{}, errBody
	}
	strict := func(v any) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(v) != nil {
			return errBody
		}
		if _, err := dec.Token(); err != io.EOF {
			return errBody
		}
		return nil
	}
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' {
		return sealCall{}, errBody
	}
	var c sealCall
	var ct, nonce string
	switch op {
	case policy.SealEncrypt:
		var b sealEncryptBody
		if err := strict(&b); err != nil {
			return sealCall{}, err
		}
		c.plaintext, c.aad, c.ticket = b.Plaintext, b.AAD, b.Ticket
		if err := sealText("plaintext", c.plaintext); err != nil {
			return sealCall{}, err
		}
		if c.ticket != "" && !sealToken(c.ticket, sealTicketMax) {
			return sealCall{}, fmt.Errorf("ticket must be 1-%d bytes of printable ASCII without spaces", sealTicketMax)
		}
	case policy.SealMatch:
		var b sealMatchBody
		if err := strict(&b); err != nil {
			return sealCall{}, err
		}
		ct, nonce, c.keyID, c.aad, c.candidate, c.purpose, c.ticket = b.CT, b.Nonce, b.KeyID, b.AAD, b.Candidate, b.Purpose, b.Ticket
		if err := sealText("candidate", c.candidate); err != nil {
			return sealCall{}, err
		}
		if !slices.Contains(sealMatchPurposes, c.purpose) {
			return sealCall{}, errors.New("purpose must be one of " + strings.Join(sealMatchPurposes, ", "))
		}
		if c.ticket != "" && !sealToken(c.ticket, sealTicketMax) {
			return sealCall{}, fmt.Errorf("ticket must be 1-%d bytes of printable ASCII without spaces", sealTicketMax)
		}
	case policy.SealReveal:
		var b sealRevealBody
		if err := strict(&b); err != nil {
			return sealCall{}, err
		}
		ct, nonce, c.keyID, c.aad, c.purpose, c.ticket = b.CT, b.Nonce, b.KeyID, b.AAD, b.Purpose, b.Ticket
		if !slices.Contains(sealRevealPurposes, c.purpose) {
			return sealCall{}, errors.New("purpose must be " + strings.Join(sealRevealPurposes, ", "))
		}
		if !sealToken(c.ticket, sealTicketMax) {
			return sealCall{}, fmt.Errorf("ticket must be 1-%d bytes of printable ASCII without spaces", sealTicketMax)
		}
	case policy.SealRewrap:
		var b sealRewrapBody
		if err := strict(&b); err != nil {
			return sealCall{}, err
		}
		ct, nonce, c.keyID, c.aad = b.CT, b.Nonce, b.KeyID, b.AAD
	}
	if !sealToken(c.aad, sealAADMax) {
		return sealCall{}, fmt.Errorf("aad must be 1-%d bytes of printable ASCII without spaces", sealAADMax)
	}
	if op == policy.SealEncrypt {
		return c, nil
	}
	if !sealToken(c.keyID, policy.SealKeyIDMax) {
		return sealCall{}, errors.New("key_id must be the key_id encrypt or rewrap answered")
	}
	c.ct, err = base64.StdEncoding.Strict().DecodeString(ct)
	if err != nil || len(c.ct) < 16 || len(c.ct) > sealTextMax+16 {
		return sealCall{}, errors.New("ct must be the standard base64 ct encrypt or rewrap answered")
	}
	c.nonce, err = base64.StdEncoding.Strict().DecodeString(nonce)
	if err != nil || len(c.nonce) != seal.NonceSize {
		return sealCall{}, errors.New("nonce must be the standard base64 nonce encrypt or rewrap answered")
	}
	return c, nil
}

// sealText checks a plaintext or candidate: 1-1024 bytes (UTF-8 was checked
// on the whole body) without control characters. A name never needs one,
// and a line break or tab would not show as sent on the owner's dashboard.
func sealText(field, s string) error {
	if s == "" || len(s) > sealTextMax || strings.ContainsFunc(s, unicode.IsControl) {
		return fmt.Errorf("%s must be 1-%d bytes of UTF-8 without control characters (line breaks, tabs)", field, sealTextMax)
	}
	return nil
}

// sealToken reports whether s is 1-max bytes of printable ASCII without
// spaces: an aad, ticket or key_id is written to the audit log as it is.
func sealToken(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := range len(s) {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}

// sealNote is the audit note of a seal call: never its plaintext or
// candidate.
func sealNote(op string, c sealCall, keyID, result string) string {
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	return fmt.Sprintf("seal:%s purpose=%s ticket=%s aad=%s key_id=%s result=%s", op, dash(c.purpose), dash(c.ticket), dash(c.aad), dash(keyID), result)
}

// serveSeal answers a seal call once role, service, method and path were
// checked: the operation must be granted (403), the body valid (400), the
// daily limits not reached (429) and the keys usable (503); a ciphertext
// that does not open, or names a key_id the service no longer has, is 422.
// access is the grant the call came in with, which only refuses an
// operation before the body is read: once it is, one snapshot decides
// everything (sealGrant).
func (h *Handler) serveSeal(w http.ResponseWriter, r *http.Request, service string, access policy.Access, op string, rec *auditRecord) {
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		rec.Status = status
		sink := &countingWriter{w: w}
		_ = json.NewEncoder(sink).Encode(v)
		rec.Bytes = sink.n
	}
	fail := func(status int, msg, note string) {
		rec.Note = note
		if note == "" {
			rec.Note = msg
		}
		reply(status, map[string]string{"error": msg})
	}
	if !access.AllowsSeal(op) {
		fail(http.StatusForbidden, sealNotGranted(op), "")
		return
	}
	c, err := decodeSeal(op, http.MaxBytesReader(w, r.Body, sealBodyLimit+1))
	if err != nil {
		fail(http.StatusBadRequest, err.Error(), "")
		return
	}
	// One snapshot, loaded once the body is read, decides the call: the
	// caller, its grant and the keys in force then, not when the call came
	// in, so a slow body is never answered under a grant revoked or with a
	// key retired meanwhile. The retirement fence (SealFence) is held from
	// that load until the answer is written: a change that retires a seal
	// value or service waits for it, and the call never sees half of one.
	h.seal.retire.RLock()
	defer h.seal.retire.RUnlock()
	snap := h.snap.Load()
	role, svc, access, status, note := snap.sealGrant(r, service, op, h.now())
	if role != "" {
		rec.Role = role
	}
	rec.Project = svc.Project
	if status != 0 {
		fail(status, note, "")
		return
	}
	if access.SealRequireTicket && op != policy.SealRewrap && c.ticket == "" {
		fail(http.StatusBadRequest, "this grant requires a ticket", sealNote(op, c, c.keyID, "missing-ticket"))
		return
	}
	if op == policy.SealReveal && !h.seal.inbox.Load() {
		fail(http.StatusServiceUnavailable, "reveal shows the plaintext on the owner's dashboard, and this keyring serves none", sealNote(op, c, c.keyID, "no-inbox"))
		return
	}
	var ticketDigest [32]byte
	if c.ticket != "" {
		ticketDigest = sealTicketDigest(service, c.ticket)
		release, status, msg, result := h.reserveSealTicket(ticketDigest)
		if status != 0 {
			fail(status, msg, sealNote(op, c, c.keyID, result))
			return
		}
		defer release()
	}
	day, status, why := h.chargeSeal(role, service, op, access.DailyRequests, access.SealCap(op))
	if status != 0 {
		fail(status, why, sealNote(op, c, c.keyID, "refused"))
		return
	}
	refund := func() { h.refund(role, service, access.DailyRequests, day) }
	idx := snap.seal[service]
	unavailable := func(name string) {
		refund()
		fail(http.StatusServiceUnavailable, "seal key unavailable: "+name+" is damaged (not a seal key the keyring generated under a number); the owner removes it on the service's page", sealNote(op, c, name, "unavailable"))
	}
	// A damaged key set fails closed: no op runs while any value of the
	// key is not a seal key it may use. Checked first: when every value
	// is damaged, removing them is the fix, not generating a value.
	if idx.broken != "" {
		unavailable(idx.broken)
		return
	}
	if len(idx.ids) == 0 {
		refund()
		fail(http.StatusServiceUnavailable, "seal key unavailable: "+svc.Key+" has no value; the owner generates one on the service's page", sealNote(op, c, "", "unavailable"))
		return
	}
	currentID := idx.ids[0]
	current := idx.names[currentID]
	var plain []byte
	var openKeyVal string
	defer func() { clear(plain) }()
	if op != policy.SealEncrypt {
		name, known := idx.names[c.keyID]
		if !known {
			fail(http.StatusUnprocessableEntity, "unknown key_id", sealNote(op, c, c.keyID, "unknown-key-id"))
			return
		}
		rec.Key = name
		openKeyVal = snap.keys[name]
		if plain, err = seal.Open(openKeyVal, service, c.aad, c.ct, c.nonce); err != nil {
			fail(http.StatusUnprocessableEntity, "cannot open", sealNote(op, c, c.keyID, "cannot-open"))
			return
		}
	}
	switch op {
	case policy.SealMatch:
		matched := seal.Match(string(plain), c.candidate)
		if c.ticket != "" {
			if err := h.commitSealTicket(ticketDigest, day); err != nil {
				refund()
				fail(http.StatusServiceUnavailable, err.Error(), sealNote(op, c, c.keyID, "tickets-unavailable"))
				return
			}
		}
		rec.Note = sealNote(op, c, c.keyID, fmt.Sprint(matched))
		reply(http.StatusOK, map[string]bool{"match": matched})
	case policy.SealReveal:
		if err := h.addReveal(SealReveal{Role: role, Service: service, Ticket: c.ticket, AAD: c.aad, KeyID: c.keyID,
			CT: base64.StdEncoding.EncodeToString(c.ct), Nonce: base64.StdEncoding.EncodeToString(c.nonce)}, svc.Key, openKeyVal, ticketDigest, day, h.now()); err != nil {
			refund()
			fail(http.StatusServiceUnavailable, err.Error(), sealNote(op, c, c.keyID, "unsaved"))
			return
		}
		rec.Note = sealNote(op, c, c.keyID, "revealed")
		reply(http.StatusOK, map[string]bool{"revealed_to_owner": true})
	default: // encrypt, rewrap
		value := snap.keys[current]
		text := plain
		if op == policy.SealEncrypt {
			text = []byte(c.plaintext)
			defer clear(text)
		}
		ct, nonce, err := seal.Encrypt(value, service, c.aad, text)
		if err != nil {
			refund()
			fail(http.StatusServiceUnavailable, "seal unavailable", sealNote(op, c, currentID, "failed"))
			return
		}
		if c.ticket != "" {
			if err := h.commitSealTicket(ticketDigest, day); err != nil {
				refund()
				fail(http.StatusServiceUnavailable, err.Error(), sealNote(op, c, currentID, "tickets-unavailable"))
				return
			}
		}
		rec.Key = current
		rec.Note = sealNote(op, c, currentID, "ok")
		reply(http.StatusOK, map[string]string{"ct": base64.StdEncoding.EncodeToString(ct), "nonce": base64.StdEncoding.EncodeToString(nonce), "key_id": currentID})
	}
}

// SealReveal is a reveal waiting for the owner: what the caller sent,
// never the plaintext, which the dashboard opens when it shows the reveal.
type SealReveal struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Role    string    `json:"role"`
	Service string    `json:"service"`
	Ticket  string    `json:"ticket"`
	AAD     string    `json:"aad"`
	KeyID   string    `json:"key_id"`
	CT      string    `json:"ct"`
	Nonce   string    `json:"nonce"`
}

// sealBook keeps the daily seal counts (per role, service and capped
// operation, per UTC day) and the reveals waiting for the owner, each in
// its own file (OpenSeal).
type sealBook struct {
	// retire is the retirement fence (SealFence): a seal call holds it to
	// read from deciding to answering, a change that retires a seal value
	// or service to write.
	retire sync.RWMutex
	// waiting counts the changes waiting in SealFence for retire
	// (SealFenceWaiting).
	waiting atomic.Int32
	// mu guards the rest; with Handler.mu, it is taken first.
	mu sync.Mutex
	// countsPath, revealsPath and ticketsPath are "" until OpenSeal; a file
	// that could not be read leaves its part unavailable: no capped
	// operation, no reveal, or no ticketed call, until it is fixed.
	// revealsWhy says why the reveals are.
	countsPath, revealsPath, ticketsPath                      string
	countsUnavailable, revealsUnavailable, ticketsUnavailable bool
	revealsWhy                                                error
	// ticketsRejected is the tickets log a load refused (nil: none, or no
	// file); retryTicketsLocked reads only another one.
	ticketsRejected    os.FileInfo
	day                string
	counts             map[[3]string]int
	reveals            []SealReveal
	seenTickets        map[[32]byte]string
	unpersistedTickets map[[32]byte]string
	pendingTickets     map[[32]byte]chan struct{}
	// closed is set by CloseSeal: no seal state file is written after it.
	// stop ends the pruner OpenSeal starts.
	closed bool
	stop   chan struct{}
	// inbox is set once the owner's dashboard shows the reveals
	// (ServeSealInbox); without it reveal is refused.
	inbox atomic.Bool
	// now is the handler's clock, set by OpenSeal, for reading the tickets
	// log again (retryTicketsLocked).
	now func() time.Time
	// Optional test hooks for injecting state write / ticket append failures.
	writeState   func(path string, v any) error
	appendTicket func(path, day string, digest [32]byte) error
}

// ServeSealInbox says the owner's dashboard shows this keyring's reveals.
// Until it is called, reveal is refused: no one would see the plaintext.
func (h *Handler) ServeSealInbox() { h.seal.inbox.Store(true) }

// SealFence runs change, a change that can retire a seal value or service
// (remove or reorder the values of a seal service's key, remove or replace
// a seal service, withdraw a grant or op on one), with seal calls fenced
// off: change starts once every seal call that already decided has written
// its answer, and no seal call decides until change returns. change writes
// the store and publishes it (Swap, SwapWithOrder, SetValueOrder) itself,
// so once SealFence returns no seal call answers with a retired key or
// grant, and every answer written used a key in force when it was written.
// change must not call SealFence.
func (h *Handler) SealFence(change func() error) error {
	h.seal.waiting.Add(1)
	h.seal.retire.Lock()
	h.seal.waiting.Add(-1)
	defer h.seal.retire.Unlock()
	return change()
}

// SealFenceWaiting is the number of changes waiting in SealFence for the
// fence: a test holding the fence knows a change reached it.
func (h *Handler) SealFenceWaiting() int { return int(h.seal.waiting.Load()) }

// sealGrant decides a seal call on snap at now, once its body is read: the
// checks ServeHTTP made on the snapshot the call came in with (the source,
// the caller's role, its grant on service, the project; caller, grant), the
// service still a seal service, and the grant still letting op through.
// It returns the role's name, the service and the grant, or the refusal
// and its note.
func (snap *snapshot) sealGrant(r *http.Request, service, op string, now time.Time) (string, policy.Service, policy.Access, int, string) {
	var svc policy.Service
	var access policy.Access
	if addr, ok := remoteAddr(r.RemoteAddr); !ok || !snap.config.SourceAllowed(addr) {
		return "", svc, access, http.StatusForbidden, "forbidden"
	}
	name, role, status, note := snap.caller(r.Header.Get(TokenHeader), now)
	if status != 0 {
		return name, svc, access, status, note
	}
	if svc, access, status, note = snap.grant(name, role, service, now); status != 0 {
		return name, svc, access, status, note
	}
	switch {
	case svc.Auth != policy.AuthAESGCMSeal:
		return name, svc, access, http.StatusForbidden, "service is not configured for signing"
	case !access.AllowsMethod(r.Method):
		return name, svc, access, http.StatusForbidden, "method not allowed for this role"
	case !access.AllowsPath("/" + op):
		return name, svc, access, http.StatusForbidden, "path not allowed for this role"
	case !access.AllowsSeal(op):
		return name, svc, access, http.StatusForbidden, sealNotGranted(op)
	}
	return name, svc, access, 0, ""
}

func sealNotGranted(op string) string {
	return "seal operation " + op + " is not granted to this role; the owner lists it in seal_ops"
}

// sealPruneEvery is how often a running keyring drops expired reveals.
const sealPruneEvery = time.Hour

// errSealClosed: CloseSeal was called; no seal state is written any more.
var errSealClosed = errors.New("seal state is closed")

// CloseSeal stops the reveal pruner and fences the seal state files: every
// later write of them fails (a count, a reveal, a done). Call it before the
// files are removed, so none is written again behind the removal.
func (h *Handler) CloseSeal() {
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
	}
}

// pruneSealEvery drops expired reveals every interval until stop closes,
// so none stays on disk past sealRevealDays while the keyring runs.
func (h *Handler) pruneSealEvery(stop <-chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			h.pruneSeal()
		}
	}
}

// pruneSeal drops the reveals older than sealRevealDays once the rest are
// saved: a failed save keeps them, in memory as on disk, for the next try.
func (h *Handler) pruneSeal() {
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revealsPath == "" || b.revealsUnavailable || b.closed {
		return
	}
	if kept, dropped := unexpired(b.reveals, h.now()); dropped {
		_ = b.setReveals(kept)
	}
}

// DropSealReveals removes every reveal of service, as when the service is
// removed: its reveals would otherwise wait for a service that is gone.
// Call it after the service left the running access: addReveal checks it
// under the same lock, so no reveal of the service is kept after this.
func (h *Handler) DropSealReveals(service string) error {
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	of := func(r SealReveal) bool { return r.Service == service }
	if !slices.ContainsFunc(b.reveals, of) {
		return nil
	}
	if err := b.setReveals(slices.DeleteFunc(slices.Clone(b.reveals), of)); err != nil {
		if errors.Is(err, errSealTicketsUnavailable) {
			return errSealTicketsUnavailable
		}
		return errors.New("the reveals file could not be saved")
	}
	return nil
}

// write writes a seal state file unless CloseSeal was called; callers hold
// b.mu.
func (b *sealBook) write(path string, v any) error {
	if b.closed {
		return errSealClosed
	}
	if b.writeState != nil {
		return b.writeState(path, v)
	}
	return writeSealState(path, v)
}

type sealCountsFile struct {
	Version int         `json:"version"`
	Day     string      `json:"day"`
	Counts  []sealCount `json:"counts"`
}

type sealCount struct {
	Role    string `json:"role"`
	Service string `json:"service"`
	Op      string `json:"op"`
	Count   int    `json:"count"`
}

type sealRevealsFile struct {
	Version int          `json:"version"`
	Reveals []SealReveal `json:"reveals"`
}

// OpenSeal keeps the daily seal counts and the reveals of the keyring whose
// store (or instance state) is base in SealCountsPath(base) and
// SealRevealsPath(base); call it once before serving. A file that cannot be
// trusted is left as it is, and every capped operation (or every reveal) is
// refused until it is fixed.
func (h *Handler) OpenSeal(base string) error {
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	b.countsPath, b.revealsPath, b.ticketsPath = SealCountsPath(base), SealRevealsPath(base), SealTicketsPath(base)
	b.now = h.now
	b.countsUnavailable, b.revealsUnavailable, b.ticketsUnavailable = true, true, true
	b.revealsWhy = errors.New("seal reveals file not opened")
	b.unpersistedTickets, b.ticketsRejected = nil, nil
	var errs []error
	var counts sealCountsFile
	if found, err := readSealState(b.countsPath, "seal counts", &counts); err != nil {
		errs = append(errs, err)
	} else {
		b.countsUnavailable = false
		if found {
			if loaded, err := countsOf(counts); err != nil {
				b.countsUnavailable = true
				errs = append(errs, err)
			} else {
				b.day, b.counts = counts.Day, loaded
			}
		}
	}
	var reveals sealRevealsFile
	if found, err := readSealState(b.revealsPath, "seal reveals", &reveals); err != nil {
		errs = append(errs, err)
		b.revealsWhy = err
	} else if found && reveals.Version != 1 {
		b.revealsWhy = errors.New("seal reveals file is not valid")
		errs = append(errs, b.revealsWhy)
	} else {
		b.revealsUnavailable, b.revealsWhy, b.reveals = false, nil, reveals.Reveals
	}
	if err := b.loadTicketsLocked(h.now()); err != nil {
		errs = append(errs, err)
		// What was rejected, so a retry reads only a file put in its place.
		b.ticketsRejected, _ = os.Lstat(b.ticketsPath)
	}
	if !b.revealsUnavailable {
		// Nothing older than sealRevealDays stays on disk once its ticket is durable.
		if kept, dropped := unexpired(b.reveals, h.now()); dropped {
			if err := b.setReveals(kept); err != nil {
				errs = append(errs, errors.New("seal reveals file: expired reveals could not be removed"))
			}
		}
	}
	if b.stop == nil && !b.closed {
		b.stop = make(chan struct{})
		go h.pruneSealEvery(b.stop, sealPruneEvery)
	}
	return errors.Join(errs...)
}

// loadTicketsLocked reads the tickets log, drops expired entries from it,
// and makes sure the ticket of every kept reveal is in it. OpenSeal calls
// it, and so does each ticket check while the log is unavailable, so a log
// the operator fixes is trusted again without a restart (#247). The
// tickets stay unavailable while the log cannot be read; the other errors
// leave them available. Callers hold b.mu.
func (b *sealBook) loadTicketsLocked(now time.Time) error {
	all, kept, pruned, err := loadSealTickets(b.ticketsPath, now)
	if err != nil {
		return err
	}
	var errs []error
	seen := all
	if pruned {
		if b.closed || writeSealTickets(b.ticketsPath, kept) != nil {
			errs = append(errs, errors.New("seal tickets file: expired tickets could not be removed"))
		} else {
			seen = kept
		}
	}
	// Tickets marked seen while the log was unavailable stay seen.
	for digest, day := range b.seenTickets {
		if _, ok := seen[digest]; !ok {
			if seen == nil {
				seen = map[[32]byte]string{}
			}
			seen[digest] = day
		}
	}
	b.seenTickets, b.ticketsUnavailable = seen, false
	if b.revealsUnavailable {
		return errors.Join(errs...)
	}
	var repairFailed bool
	for _, rev := range b.reveals {
		if rev.Service == "" || rev.Ticket == "" {
			continue
		}
		digest := sealTicketDigest(rev.Service, rev.Ticket)
		if _, ok := b.seenTickets[digest]; ok {
			continue
		}
		day := now.UTC().Format(time.DateOnly)
		if !rev.Time.IsZero() {
			day = rev.Time.UTC().Format(time.DateOnly)
		}
		if b.seenTickets == nil {
			b.seenTickets = map[[32]byte]string{}
		}
		b.seenTickets[digest] = day
		if b.closed {
			b.recordUnpersistedTicketLocked(digest, day)
			repairFailed = true
		} else if err := b.appendTicketFn()(b.ticketsPath, day, digest); err != nil {
			b.recordUnpersistedTicketLocked(digest, day)
			log.Printf("seal ticket recovery failed for %s: %v", rev.Service, err)
			repairFailed = true
		}
	}
	if repairFailed {
		errs = append(errs, errors.New("seal tickets file: consumed reveal tickets could not be persisted"))
	}
	return errors.Join(errs...)
}

// retryTicketsLocked reads the tickets log again while it is unavailable,
// once a file other than the rejected one is in its place (changed path,
// size, time or mode): not on every call against the same file, which may
// be large. A missing log is not trusted here as a new empty one: it may be
// moved aside for repair, and tickets used meanwhile would be lost when it
// comes back. Callers hold b.mu.
func (b *sealBook) retryTicketsLocked() {
	if !b.ticketsUnavailable || b.closed || b.ticketsPath == "" || b.now == nil {
		return
	}
	info, err := os.Lstat(b.ticketsPath)
	if err != nil {
		return
	}
	if old := b.ticketsRejected; old != nil && os.SameFile(old, info) && old.Size() == info.Size() && old.ModTime().Equal(info.ModTime()) && old.Mode() == info.Mode() {
		return
	}
	if b.loadTicketsLocked(b.now()) != nil && b.ticketsUnavailable {
		b.ticketsRejected = info
	}
}

// countsOf is the daily counts of a seal counts file. It fails closed: a
// file with a day that is not one, a negative count or the same role,
// service and op twice is not one this keyring wrote, and trusting any of
// its counts could let a caller past a cap.
func countsOf(file sealCountsFile) (map[[3]string]int, error) {
	errInvalid := errors.New("seal counts file is not valid")
	if _, err := time.Parse(time.DateOnly, file.Day); err != nil || file.Version != 1 {
		return nil, errInvalid
	}
	counts := make(map[[3]string]int, len(file.Counts))
	for _, c := range file.Counts {
		k := [3]string{c.Role, c.Service, c.Op}
		if _, dup := counts[k]; dup || c.Count < 0 {
			return nil, errInvalid
		}
		counts[k] = c.Count
	}
	return counts, nil
}

// readSealState reads a seal state file into v (readStateFile, within
// sealStateBytes, then decodeStateFile). A missing file is no error.
func readSealState(path, what string, v any) (bool, error) {
	raw, found, err := readStateFile(path, what, sealStateBytes)
	if err != nil || !found {
		return false, err
	}
	if err := decodeStateFile(raw, what, v); err != nil {
		return false, err
	}
	return true, nil
}

// readStateFile reads the keyring state file at path, as OpenBitcoinSpend
// does: its directory not writable by others, the file regular, 0600 at
// most and within limit bytes, read no further than that. A missing file is
// no error (found false); what names the file in errors.
func readStateFile(path, what string, limit int64) (raw []byte, found bool, err error) {
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0o022 != 0 {
		return nil, false, errors.New(what + " directory is unavailable or writable by other users")
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	oversized := errors.New(what + " file is unavailable, unsafe or oversized")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > limit {
		return nil, false, oversized
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, errors.New(what + " file cannot be read")
	}
	defer f.Close()
	raw, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, errors.New(what + " file cannot be read")
	}
	if int64(len(raw)) > limit {
		return nil, false, oversized
	}
	return raw, true, nil
}

// decodeStateFile decodes raw, the state file what, into v: strict JSON,
// one value and nothing after it (a file with more is not one this keyring
// wrote).
func decodeStateFile(raw []byte, what string, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return errors.New(what + " file is not valid")
	}
	return nil
}

// errSealStateFull: a seal state file would be larger than the loader takes
// (sealStateBytes). It is never written: the writer never commits a file
// that OpenSeal would refuse.
var errSealStateFull = errors.New("seal state file would be too large")

func writeSealState(path string, v any) error {
	return writeStateFile(path, sealStateBytes, v, errSealStateFull)
}

// writeStateFile writes v as one line of JSON at path, atomically and 0600,
// unless that is above limit bytes, which its reader (readStateFile with
// the same limit) would refuse: then nothing is written and the error is
// full.
func writeStateFile(path string, limit int, v any, full error) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw)+1 > limit {
		return full
	}
	return fileutil.WriteAtomic(path, append(raw, '\n'), 0o600)
}

// chargeSeal counts a seal call of op against daily_requests (daily) and,
// when op is capped (capped > 0), its seal cap, both on one UTC day decided
// once under both counts' locks (the seal book's, then the shared one's):
// the clock's, read under them, or the later day either count is on, so
// neither count goes back a day and the two never count the call on
// different days. The seal count is saved before the call goes on:
// attempts count, so a caller cannot try candidates past the cap. A call
// either count refuses spends neither. It returns the day, which the
// call's refund names, or the refusal: 429 at a limit, 503 when the seal
// counts cannot be kept.
func (h *Handler) chargeSeal(role, service, op string, daily, capped int) (string, int, string) {
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	h.mu.Lock()
	day := h.moveDay(max(h.now().UTC().Format(time.DateOnly), b.day))
	counted := daily <= 0 || h.countCall(role, service, daily)
	h.mu.Unlock()
	if !counted {
		return day, http.StatusTooManyRequests, "daily limit reached"
	}
	if capped <= 0 {
		return day, 0, ""
	}
	if status, why := b.count(role, service, op, capped, day); status != http.StatusOK {
		h.refund(role, service, daily, day)
		return day, status, why
	}
	return day, 0, ""
}

// count counts one capped call of op on UTC day ("2006-01-02"), no earlier
// than the one the counts are on, if the day's count stays within limit,
// and saves the counts. b.mu is held (chargeSeal).
func (b *sealBook) count(role, service, op string, limit int, day string) (int, string) {
	if b.countsPath == "" || b.countsUnavailable {
		return http.StatusServiceUnavailable, sealCapName(op) + " needs the daily seal counts on disk, which are unavailable"
	}
	if day != b.day {
		b.day, b.counts = day, nil
	}
	if b.counts == nil {
		b.counts = map[[3]string]int{}
	}
	k := [3]string{role, service, op}
	if b.counts[k] >= limit {
		return http.StatusTooManyRequests, fmt.Sprintf("%s: %d calls today, the daily limit", sealCapName(op), b.counts[k])
	}
	b.counts[k]++
	file := sealCountsFile{Version: 1, Day: b.day, Counts: []sealCount{}}
	for k, n := range b.counts {
		file.Counts = append(file.Counts, sealCount{Role: k[0], Service: k[1], Op: k[2], Count: n})
	}
	if err := b.write(b.countsPath, file); err != nil {
		b.counts[k]--
		return http.StatusServiceUnavailable, "the daily seal count could not be saved"
	}
	return http.StatusOK, ""
}

func sealCapName(op string) string {
	if op == policy.SealMatch {
		return "seal_max_matches_per_day"
	}
	return "seal_max_" + op + "s_per_day"
}

// unexpired is list without the reveals older than sealRevealDays, in a
// new slice when it drops any, so list stays as it was; dropped says
// whether it did.
func unexpired(list []SealReveal, now time.Time) (kept []SealReveal, dropped bool) {
	cutoff := now.Add(-sealRevealDays * 24 * time.Hour)
	expired := func(r SealReveal) bool { return r.Time.Before(cutoff) }
	if !slices.ContainsFunc(list, expired) {
		return list, false
	}
	return slices.DeleteFunc(slices.Clone(list), expired), true
}

// setReveals saves next as the reveals file, then keeps it as the
// reveals: a failed save changes nothing, so a reveal dropped from next
// (expired, done or of a removed service) stays until a save succeeds.
// Before any reveal entry is removed, its consumed-ticket digest must be
// durably in the ticket log; otherwise the removal is refused. Callers
// hold b.mu.
func (b *sealBook) setReveals(next []SealReveal) error {
	if b.revealsPath == "" || b.revealsUnavailable {
		return errors.New("reveals need the reveals file on disk, which is unavailable")
	}
	if err := b.ensureRemovedTicketsPersistedLocked(next); err != nil {
		return err
	}
	return b.writeRevealsLocked(next)
}

// writeRevealsLocked writes next to the reveals file and updates b.reveals on
// success without checking removed-reveal ticket persistence. Callers hold b.mu.
func (b *sealBook) writeRevealsLocked(next []SealReveal) error {
	if b.revealsPath == "" || b.revealsUnavailable {
		return errors.New("reveals need the reveals file on disk, which is unavailable")
	}
	if next == nil {
		next = []SealReveal{}
	}
	if err := b.write(b.revealsPath, sealRevealsFile{Version: 1, Reveals: next}); err != nil {
		return err
	}
	b.reveals = next
	return nil
}

// ensureRemovedTicketsPersistedLocked ensures every reveal removed between
// b.reveals and next has its consumed-ticket digest durably in the ticket log.
// Callers hold b.mu.
func (b *sealBook) ensureRemovedTicketsPersistedLocked(next []SealReveal) error {
	if len(b.reveals) == 0 {
		return nil
	}
	keptIDs := make(map[string]bool, len(next))
	for _, r := range next {
		if r.ID != "" {
			keptIDs[r.ID] = true
		}
	}
	for _, r := range b.reveals {
		if r.ID != "" && keptIDs[r.ID] {
			continue
		}
		if r.Service == "" || r.Ticket == "" {
			continue
		}
		if b.retryTicketsLocked(); b.closed || b.ticketsPath == "" || b.ticketsUnavailable {
			return errSealTicketsUnavailable
		}
		digest := sealTicketDigest(r.Service, r.Ticket)
		if day, pending := b.unpersistedTickets[digest]; pending {
			if err := b.appendTicketFn()(b.ticketsPath, day, digest); err != nil {
				log.Printf("seal ticket persist failed before reveal removal for %s: %v", r.Service, err)
				return errSealTicketsUnavailable
			}
			delete(b.unpersistedTickets, digest)
		}
	}
	return nil
}

// errRevealInboxFull: sealRevealsMax reveals wait already, or one more
// would not fit the reveals file.
var errRevealInboxFull = errors.New("reveal inbox full: the owner marks reveals done on the service's page")

// errSealServiceRemoved: the service left the running access while the
// reveal was asked for; its reveals were dropped (DropSealReveals).
var errSealServiceRemoved = errors.New("service removed")

// addReveal keeps reveal for the owner and records its ticket, both saved
// before the caller hears it was. The service's identity (name, kind, key
// base and the key value that opened the ciphertext) is checked under the
// reveals' lock against the running access, so a reveal is never kept for
// a service that DropSealReveals cleared or that was replaced under the
// same name.
func (h *Handler) addReveal(reveal SealReveal, svcKey, keyVal string, digest [32]byte, day string, now time.Time) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return errors.New("the reveal could not be saved")
	}
	reveal.ID, reveal.Time = hex.EncodeToString(id[:]), now.UTC()
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revealsPath == "" || b.revealsUnavailable {
		return errors.New("reveals need the reveals file on disk, which is unavailable")
	}
	if err := b.ensureTicketsTrustedLocked(); err != nil {
		return err
	}
	cur := h.snap.Load()
	svc, ok := cur.config.Services[reveal.Service]
	curKeyName, hasKey := cur.seal[reveal.Service].names[reveal.KeyID]
	if !ok || svc.Auth != policy.AuthAESGCMSeal || svc.Key != svcKey || !hasKey || cur.keys[curKeyName] != keyVal {
		return errSealServiceRemoved
	}
	kept, dropped := unexpired(b.reveals, now)
	if len(kept) >= sealRevealsMax {
		return errRevealInboxFull
	}
	prev := b.reveals
	// Only dropping expired reveals removes any, so only then does the save
	// need setReveals' check that their tickets are on disk.
	save := b.writeRevealsLocked
	if dropped {
		save = b.setReveals
	}
	if err := save(append(slices.Clip(kept), reveal)); err != nil {
		if errors.Is(err, errSealStateFull) {
			return errRevealInboxFull
		}
		if errors.Is(err, errSealTicketsUnavailable) {
			return errSealTicketsUnavailable
		}
		return errors.New("the reveal could not be saved")
	}
	if err := b.commitTicketLocked(digest, day); err != nil {
		if restoreErr := b.writeRevealsLocked(prev); restoreErr != nil {
			b.markTicketSeenLocked(digest, day)
			b.recordUnpersistedTicketLocked(digest, day)
			log.Printf("seal reveal rollback failed for %s: %v", reveal.Service, restoreErr)
			return err
		}
		return err
	}
	return nil
}

// errSealTicketsUnavailable is returned when the seal tickets log cannot be
// trusted or written.
var errSealTicketsUnavailable = errors.New("seal tickets unavailable")

// reserveSealTicket checks that digest has not been seen and reserves it
// against concurrent calls with the same ticket. If another call holds the
// reservation, it waits for that call to finish and re-checks.
func (h *Handler) reserveSealTicket(digest [32]byte) (release func(), status int, msg, result string) {
	b := &h.seal
	for {
		b.mu.Lock()
		if err := b.ensureTicketsTrustedLocked(); err != nil {
			b.mu.Unlock()
			return nil, http.StatusServiceUnavailable, err.Error(), "tickets-unavailable"
		}
		if _, used := b.seenTickets[digest]; used {
			b.mu.Unlock()
			return nil, http.StatusConflict, "ticket already used", "ticket-reused"
		}
		if wait, busy := b.pendingTickets[digest]; busy {
			b.mu.Unlock()
			<-wait
			continue
		}
		if b.pendingTickets == nil {
			b.pendingTickets = map[[32]byte]chan struct{}{}
		}
		ch := make(chan struct{})
		b.pendingTickets[digest] = ch
		b.mu.Unlock()
		var once sync.Once
		return func() {
			once.Do(func() {
				b.mu.Lock()
				if b.pendingTickets[digest] == ch {
					delete(b.pendingTickets, digest)
					close(ch)
				}
				b.mu.Unlock()
			})
		}, 0, "", ""
	}
}

// commitSealTicket durably appends digest to the tickets log, marks it seen
// in memory, and releases its pending reservation.
func (h *Handler) commitSealTicket(digest [32]byte, day string) error {
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.commitTicketLocked(digest, day)
}

// appendTicketFn returns the ticket-log append function (or test hook).
// Callers hold b.mu.
func (b *sealBook) appendTicketFn() func(path, day string, digest [32]byte) error {
	if b.appendTicket != nil {
		return b.appendTicket
	}
	return appendSealTicket
}

// recordUnpersistedTicketLocked marks digest as present in b.reveals but not
// yet durably appended to b.ticketsPath. Callers hold b.mu.
func (b *sealBook) recordUnpersistedTicketLocked(digest [32]byte, day string) {
	if b.unpersistedTickets == nil {
		b.unpersistedTickets = map[[32]byte]string{}
	}
	b.unpersistedTickets[digest] = day
}

// ensureTicketsTrustedLocked checks that the ticket log is available and tries
// to append any unpersisted reveal ticket digests. While any digest remains
// unpersisted, the ticket subsystem stays untrusted (503). Callers hold b.mu.
func (b *sealBook) ensureTicketsTrustedLocked() error {
	if b.retryTicketsLocked(); b.closed || b.ticketsPath == "" || b.ticketsUnavailable {
		return errSealTicketsUnavailable
	}
	if len(b.unpersistedTickets) == 0 {
		return nil
	}
	appendFn := b.appendTicketFn()
	for digest, day := range b.unpersistedTickets {
		if err := appendFn(b.ticketsPath, day, digest); err != nil {
			log.Printf("seal ticket repair failed: %v", err)
			return errSealTicketsUnavailable
		}
		delete(b.unpersistedTickets, digest)
	}
	return nil
}

// commitTicketLocked appends digest to the tickets log and marks it seen.
// Callers hold b.mu.
func (b *sealBook) commitTicketLocked(digest [32]byte, day string) error {
	if err := b.ensureTicketsTrustedLocked(); err != nil {
		return err
	}
	if err := b.appendTicketFn()(b.ticketsPath, day, digest); err != nil {
		return errSealTicketsUnavailable
	}
	b.markTicketSeenLocked(digest, day)
	return nil
}

// markTicketSeenLocked records digest as consumed in memory and wakes any
// goroutines waiting on its pending reservation. Callers hold b.mu.
func (b *sealBook) markTicketSeenLocked(digest [32]byte, day string) {
	if b.seenTickets == nil {
		b.seenTickets = map[[32]byte]string{}
	}
	b.seenTickets[digest] = day
	if ch, ok := b.pendingTickets[digest]; ok {
		delete(b.pendingTickets, digest)
		close(ch)
	}
}

// loadSealTickets reads the append-only seen-tickets log at path and checks
// its format and permissions. Entries older than sealTicketDays before now
// are omitted from kept (with pruned true). A missing file is empty and no
// error.
func loadSealTickets(path string, now time.Time) (all, kept map[[32]byte]string, pruned bool, err error) {
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0o022 != 0 {
		return nil, nil, false, errors.New("seal tickets directory is unavailable or writable by other users")
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		empty := map[[32]byte]string{}
		return empty, empty, false, nil
	}
	oversized := errors.New("seal tickets file is unavailable, unsafe or oversized")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > sealTicketsMaxBytes {
		return nil, nil, false, oversized
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, false, errors.New("seal tickets file cannot be read")
	}
	defer f.Close()
	all = map[[32]byte]string{}
	r := bufio.NewReaderSize(io.LimitReader(f, sealTicketsMaxBytes+1), 32<<10)
	var total int64
	errInvalid := errors.New("seal tickets file is not valid")
	for {
		line, readErr := r.ReadSlice('\n')
		if readErr == bufio.ErrBufferFull {
			return nil, nil, false, errInvalid
		}
		total += int64(len(line))
		if total > sealTicketsMaxBytes {
			return nil, nil, false, oversized
		}
		if len(line) == 0 && readErr == io.EOF {
			break
		}
		if readErr != nil {
			if readErr == io.EOF {
				return nil, nil, false, errInvalid
			}
			return nil, nil, false, errors.New("seal tickets file cannot be read")
		}
		line = line[:len(line)-1]
		if len(line) != sealTicketLineLen || line[10] != ' ' {
			return nil, nil, false, errInvalid
		}
		day := string(line[:10])
		if _, err := time.Parse(time.DateOnly, day); err != nil {
			return nil, nil, false, errInvalid
		}
		hexPart := line[11:]
		for _, c := range hexPart {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, nil, false, errInvalid
			}
		}
		var digest [32]byte
		if _, err := hex.Decode(digest[:], hexPart); err != nil {
			return nil, nil, false, errInvalid
		}
		if prev, ok := all[digest]; !ok || day > prev {
			all[digest] = day
		}
	}
	cutoff := now.UTC().AddDate(0, 0, -sealTicketDays).Format(time.DateOnly)
	for _, day := range all {
		if day < cutoff {
			pruned = true
			break
		}
	}
	if !pruned {
		return all, all, false, nil
	}
	kept = make(map[[32]byte]string, len(all))
	for digest, day := range all {
		if day >= cutoff {
			kept[digest] = day
		}
	}
	return all, kept, true, nil
}

// writeSealTickets atomically writes seen as a compacted tickets log.
func writeSealTickets(path string, seen map[[32]byte]string) error {
	lines := make([]string, 0, len(seen))
	for digest, day := range seen {
		lines = append(lines, day+" "+hex.EncodeToString(digest[:])+"\n")
	}
	slices.Sort(lines)
	var buf bytes.Buffer
	buf.Grow(len(lines) * (sealTicketLineLen + 1))
	for _, l := range lines {
		buf.WriteString(l)
	}
	return fileutil.WriteAtomic(path, buf.Bytes(), 0o600)
}

// appendSealTicket appends one fsync'd line ("YYYY-MM-DD <64-hex>\n") to path.
func appendSealTicket(path, day string, digest [32]byte) error {
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0o022 != 0 {
		return errors.New("seal tickets directory is unavailable or writable by other users")
	}
	existed := true
	if info, err := os.Lstat(path); os.IsNotExist(err) {
		existed = false
	} else if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("seal tickets file is unavailable or unsafe")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return errors.New("seal tickets file is unavailable or unsafe")
	}
	origSize := info.Size()
	var line [sealTicketLineLen + 1]byte
	copy(line[:10], day)
	line[10] = ' '
	hex.Encode(line[11:11+64], digest[:])
	line[sealTicketLineLen] = '\n'
	if _, err := f.Write(line[:]); err != nil {
		_ = f.Truncate(origSize)
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(origSize)
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if !existed {
		if d, err := os.Open(filepath.Dir(path)); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return nil
}

// SealRevealView is a waiting reveal as the owner's dashboard shows it,
// with its plaintext opened now; Problem says why it is empty.
type SealRevealView struct {
	SealReveal
	Plaintext string
	Problem   string
}

// SealReveals lists the reveals waiting for the owner on service, oldest
// first, each opened with the service's keys as they are now. Only the
// owner's dashboard calls it: it is the one place a plaintext goes. It
// drops expired reveals from the file too; when the reveals file was
// refused, it says why instead.
func (h *Handler) SealReveals(service string) ([]SealRevealView, error) {
	snap := h.snap.Load()
	svc, ok := snap.config.Services[service]
	b := &h.seal
	b.mu.Lock()
	if b.revealsPath == "" || b.revealsUnavailable {
		why := b.revealsWhy
		b.mu.Unlock()
		if why == nil {
			why = errors.New("this keyring keeps no reveals file")
		}
		return nil, why
	}
	kept, dropped := unexpired(b.reveals, h.now())
	if dropped {
		// Not shown even if the save fails; they stay in memory and on
		// disk until a later save drops them.
		_ = b.setReveals(kept)
	}
	var list []SealReveal
	for _, r := range kept {
		if r.Service == service {
			list = append(list, r)
		}
	}
	b.mu.Unlock()
	names := snap.seal[service].names
	views := make([]SealRevealView, 0, len(list))
	for _, r := range list {
		v := SealRevealView{SealReveal: r}
		ct, errCT := base64.StdEncoding.DecodeString(r.CT)
		nonce, errNonce := base64.StdEncoding.DecodeString(r.Nonce)
		name, known := names[r.KeyID]
		switch {
		case !ok || svc.Auth != policy.AuthAESGCMSeal:
			v.Problem = "the service is no longer a seal service"
		case !known:
			v.Problem = "its key " + r.KeyID + " was removed"
		case errCT != nil || errNonce != nil:
			v.Problem = "cannot open"
		default:
			plain, err := seal.Open(snap.keys[name], service, r.AAD, ct, nonce)
			if err != nil {
				v.Problem = "cannot open"
			} else {
				v.Plaintext = string(plain)
				clear(plain)
			}
		}
		views = append(views, v)
	}
	return views, nil
}

// ErrNoSealReveal is SealRevealDone's answer for an id it does not keep.
var ErrNoSealReveal = errors.New("no such reveal")

// SealRevealDone removes the reveal id of service once the owner dealt
// with it.
func (h *Handler) SealRevealDone(service, id string) error {
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.IndexFunc(b.reveals, func(r SealReveal) bool { return r.ID == id && r.Service == service })
	if i < 0 {
		return ErrNoSealReveal
	}
	next, _ := unexpired(slices.Delete(slices.Clone(b.reveals), i, i+1), h.now())
	if err := b.setReveals(next); err != nil {
		if errors.Is(err, errSealTicketsUnavailable) {
			return errSealTicketsUnavailable
		}
		return errors.New("the reveals file could not be saved")
	}
	return nil
}

// SealOrphanReveals lists the unexpired reveals waiting for a service that
// is no longer a seal service of the running access (its reveals could not
// be dropped when it was removed), oldest first. They are never opened:
// the owner can only mark them done (SealRevealDone).
func (h *Handler) SealOrphanReveals() []SealReveal {
	services := h.snap.Load().config.Services
	b := &h.seal
	b.mu.Lock()
	defer b.mu.Unlock()
	kept, _ := unexpired(b.reveals, h.now())
	var out []SealReveal
	for _, r := range kept {
		if svc, ok := services[r.Service]; !ok || svc.Auth != policy.AuthAESGCMSeal {
			out = append(out, r)
		}
	}
	return out
}
