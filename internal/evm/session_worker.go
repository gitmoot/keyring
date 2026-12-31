package evm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	// The Studio checks the owner-authenticated signer listing outside the
	// trading path. A disconnected controller cannot keep trading enabled.
	leaseLife       = 15 * time.Second
	refreshInterval = leaseLife / 3
	maxRequests     = 65536 // refuse instead of evicting any replay record
)

type SessionIdentity struct {
	ID     string `json:"session_id"`
	Owner  string `json:"owner"`
	Wallet string `json:"wallet"`
	Signer string `json:"signer"`
}

type sessionLease struct {
	SessionIdentity
	Policy  SessionPolicy `json:"policy"`
	Scope   string        `json:"scope"`
	Expiry  int64         `json:"expiry"`
	Checked int64         `json:"checked"`
}

type receipt struct {
	request string
	order   string
}

// One process, one ephemeral key and one immutable authorization. A worker
// restart invalidates every old reference and requires a new owner decision.
type SessionWorker struct {
	id         SessionIdentity
	key        string
	client     *http.Client
	mu         sync.Mutex
	watching   bool
	checks     chan readerCheck
	answers    chan readerAnswer
	done       chan struct{}
	renewing   sync.Mutex
	lease      sessionLease
	deadline   time.Time
	auth       sessionCredentials
	seen       map[string]bool
	polygon    *Polygon
	recovery   sync.Mutex
	accepted   map[string]*acceptedOrder
	byID       map[string]*acceptedOrder
	fenced     bool
	pending    receipt
	stopped    bool
	uncertain  bool
	cancel     context.CancelFunc
	dispatched bool
}

func NewSessionWorker(tr http.RoundTripper, owner, wallet string) (*SessionWorker, error) {
	if tr == nil || !ValidAddress(owner) || !ValidAddress(wallet) || owner == wallet {
		return nil, errors.New("invalid session owner or wallet")
	}
	key, err := Generate()
	if err != nil {
		return nil, err
	}
	signer, err := Address(key)
	if err != nil || signer == owner || signer == wallet {
		return nil, errInvalidKey
	}
	var id [16]byte
	rand.Read(id[:])
	return &SessionWorker{id: SessionIdentity{hex.EncodeToString(id[:]), owner, wallet, signer}, key: key, client: newHTTPClient(tr), seen: make(map[string]bool), checks: make(chan readerCheck), answers: make(chan readerAnswer), done: make(chan struct{})}, nil
}

func NewRecoveryWorker(tr http.RoundTripper, owner, wallet string, polygon *Polygon) (*SessionWorker, error) {
	s, err := NewSessionWorker(tr, owner, wallet)
	if err != nil {
		return nil, err
	}
	s.polygon = polygon
	return s, nil
}

func (s *SessionWorker) Identity() SessionIdentity { return s.id }

func (s *SessionWorker) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	// A dispatched POST may still deliver the only exact receipt. Let it
	// finish within its original deadline, but interrupt preflight now.
	if s.cancel != nil && !s.dispatched {
		s.cancel()
	}
}

// Only reachable on the owner-only control socket. Bind the first lease to
// the exact keypair, venue, expiry and order policy; never expand it in place.
func (s *SessionWorker) renew(ctx context.Context, l sessionLease) bool {
	if s.polygon != nil && s.polygon.quickNode && l.Policy.OneBuy == (BuyBudget{}) {
		return false
	}
	if !s.renewing.TryLock() {
		return false
	}
	defer s.renewing.Unlock()
	now := time.Now()
	until := time.Unix(l.Checked, 0).Add(leaseLife)
	if expiry := time.Unix(l.Expiry, 0); expiry.Before(until) {
		until = expiry
	}
	s.mu.Lock()
	initial := s.lease.Checked == 0
	eligible := func(t time.Time) bool {
		return !s.stopped && !s.uncertain && l.SessionIdentity == s.id && l.Scope == sessionScopeCLOB && l.Policy.Valid() &&
			l.Checked > s.lease.Checked && l.Checked <= t.Unix() && t.Before(until) && l.Expiry <= t.Add(SessionDuration).Unix() &&
			(initial || s.active(t) && l.Policy == s.lease.Policy && l.Expiry == s.lease.Expiry)
	}
	ok := eligible(now)
	deadline := now.Add(until.Sub(now))
	limit := deadline
	if !initial && s.deadline.Before(limit) {
		limit = s.deadline
	}
	s.mu.Unlock()
	if !ok {
		return false
	}
	ctx, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	if initial {
		s.polygon.BindSession(l.Policy)
	}
	if !s.readers(ctx) {
		return false
	}
	var auth sessionCredentials
	if initial {
		enroll, end := context.WithTimeout(ctx, 6*time.Second)
		var err error
		auth, err = provision(enroll, s.client, s.key, s.id.Signer, time.Now())
		end()
		if err != nil || !s.readers(ctx) {
			return false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || !eligible(time.Now()) {
		return false
	}
	if initial {
		s.auth = auth
	}
	s.lease, s.deadline = l, deadline
	return true
}

func (s *SessionWorker) active(now time.Time) bool {
	return !s.stopped && !s.uncertain && now.Before(s.deadline) && now.Unix() >= s.lease.Checked && now.Unix() < s.lease.Expiry && now.Unix() < s.lease.Checked+int64(leaseLife/time.Second)
}

// Control is served on a different, private socket, never on the maker listener.
func (s *SessionWorker) Control(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Method == "GET" && r.RequestURI == "/identity":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.id)
		return
	case r.Method == "GET" && r.RequestURI == "/watch/"+s.id.ID:
		s.watch(w, r)
		return
	case r.Method == "POST" && r.RequestURI == "/confirm/"+s.id.ID:
		s.confirm(w, r)
		return
	case r.Method == "POST" && r.RequestURI == "/v2/lease":
		var l sessionLease
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		d.DisallowUnknownFields()
		if d.Decode(&l) == nil && d.Decode(new(any)) == io.EOF && s.renew(r.Context(), l) {
			w.WriteHeader(204)
			return
		}
		s.stop()
	case r.Method == "DELETE" && r.RequestURI == "/lease/"+s.id.ID:
		s.stop()
		w.WriteHeader(204)
		return
	}
	w.WriteHeader(403)
}

type makerResult struct {
	Status  string `json:"status"`
	OrderID string `json:"order_id,omitempty"`
	Elapsed int64  `json:"elapsed_us"`
}

func (s *SessionWorker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	code, id := 403, ""
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "POST" && r.Header.Get("Content-Type") == "application/json" && r.Header.Get("Content-Encoding") == "" {
		switch r.RequestURI {
		case "/v1/recovery", "/v1/receipt", "/v1/cancel", "/v1/fence-cancel":
			s.recoverSession(w, r)
			return
		case "/v1/order":
			code, id = s.place(r.Context(), r.Body)
		case "/v1/order-once":
			ctx, cancel := context.WithDeadline(r.Context(), start.Add(3*time.Second))
			defer cancel()
			code, id = s.placeMode(ctx, r.Body, true)
		case "/v1/ack":
			if s.ack(r.Context(), r.Body) {
				w.WriteHeader(204)
				return
			}
		}
	}
	status := "refused"
	if code == 200 {
		status = "accepted"
	} else if code == 502 {
		status = "uncertain"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(makerResult{status, id, time.Since(start).Microseconds()})
}

func (s *SessionWorker) ack(ctx context.Context, body io.Reader) bool {
	var id string
	var got receipt
	if !makerFields(body, map[string]*string{"session_id": &id, "request_id": &got.request, "order_id": &got.order}) || id != s.id.ID || !ValidOrderID(got.order) {
		return false
	}
	s.mu.Lock()
	if s.lease.Policy.OneBuy != (BuyBudget{}) || got != s.pending || !s.active(time.Now()) {
		s.mu.Unlock()
		return false
	}
	ctx, cancel := context.WithDeadline(ctx, s.deadline)
	s.mu.Unlock()
	defer cancel()
	if !s.readers(ctx) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if got != s.pending || !s.active(time.Now()) || ctx.Err() != nil {
		return false
	}
	s.pending = receipt{}
	return true
}

func (s *SessionWorker) place(ctx context.Context, body io.Reader) (int, string) {
	return s.placeMode(ctx, body, false)
}

func (s *SessionWorker) placeMode(ctx context.Context, body io.Reader, once bool) (int, string) {
	var session, request, exchange, token, side, tick, price, size string
	if !makerFields(body, map[string]*string{"session_id": &session, "request_id": &request, "exchange": &exchange, "token_id": &token, "side": &side, "tick": &tick, "price": &price, "size": &size, "post_only": nil}) || session != s.id.ID || !validReference(request) {
		return 403, ""
	}
	s.mu.Lock()
	if s.stopped || s.uncertain || s.seen[request] || s.lease.Checked != 0 && !s.active(time.Now()) {
		s.mu.Unlock()
		return 502, ""
	}
	p := s.lease.Policy
	if p.OneBuy != (BuyBudget{}) && len(s.seen) != 0 {
		s.mu.Unlock()
		return 502, ""
	}
	if once != (p.OneBuy != (BuyBudget{})) {
		s.mu.Unlock()
		return 403, ""
	}
	maker, taker, ok := p.amounts(price, size)
	if ctx.Err() != nil || s.lease.Checked == 0 || !ok || p.Exchange != exchange || p.TokenID != token || p.Tick != tick || p.Side != side || len(s.seen) >= maxRequests || s.pending.request != "" {
		s.mu.Unlock()
		return 403, ""
	}
	// Consume before I/O. In one-buy mode even a definite venue refusal
	// leaves the worker spent; neither ACK nor lease refresh resets seen.
	s.seen[request] = true
	s.pending = receipt{request: request}
	out, cancel := context.WithDeadline(ctx, s.deadline)
	s.cancel = cancel
	auth := s.auth
	s.mu.Unlock()
	defer cancel()
	order := Grant{Signer: s.id.Signer, Deposit: s.id.Wallet, Exchange: exchange, TokenID: token, Side: side, MakerAmount: maker, TakerAmount: taker}
	terms := passiveTerms{exchange, token, side, price, size, tick, true}
	client := newHTTPClient(orderTransport{s})
	id, err := submitSession(out, client, s.key, auth, order, time.Now(), func(candidate string) bool {
		return s.checkReaders(out, &orderBinding{s.id, request, candidate, terms, maker, taker})
	})
	// Keep definitive receipts even if monitoring failed during the POST.
	verified := (err == nil || errors.Is(err, errDefiniteRefusal)) && s.readers(out)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancel = nil
	if !s.dispatched {
		s.stopped = true
		return 502, ""
	}
	s.dispatched = false
	if !verified || !s.active(time.Now()) || out.Err() != nil {
		s.stopped = true
	}
	if errors.Is(err, errDefiniteRefusal) {
		if s.stopped {
			return 502, ""
		}
		// The exchange positively refused this order. The request ID stays spent.
		s.pending = receipt{}
		return 403, ""
	}
	if err != nil {
		s.uncertain = true
		return 502, ""
	}
	if s.byID[id] != nil {
		s.uncertain = true
		return 502, ""
	}
	if s.accepted == nil {
		s.accepted = make(map[string]*acceptedOrder)
		s.byID = make(map[string]*acceptedOrder)
	}
	a := &acceptedOrder{id: id, terms: terms}
	s.accepted[request], s.byID[id] = a, a
	s.pending.order = id
	if s.stopped {
		return 502, ""
	}
	return 200, id
}

// Linearize dispatch against Stop and recovery after signing, without
// holding the worker lock during any network operation.
type orderTransport struct{ worker *SessionWorker }

func (t orderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s := t.worker
	s.mu.Lock()
	if req.Context().Err() != nil || !s.active(time.Now()) {
		s.mu.Unlock()
		req.Body.Close()
		return nil, errors.New("session authority expired before dispatch")
	}
	s.dispatched = true
	s.mu.Unlock()
	return s.client.Transport.RoundTrip(req)
}
