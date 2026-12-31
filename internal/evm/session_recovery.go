package evm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type passiveTerms struct {
	Exchange string `json:"exchange"`
	Token    string `json:"token_id"`
	Side     string `json:"side"`
	Price    string `json:"price"`
	Size     string `json:"size"`
	Tick     string `json:"tick"`
	PostOnly bool   `json:"post_only"`
}

type acceptedOrder struct {
	id         string
	terms      passiveTerms
	cancelSent bool
	previous   *orderEvidence
}

type orderEvidence struct {
	ID      string       `json:"orderId"`
	Terms   passiveTerms `json:"terms"`
	Status  string       `json:"status"`
	Matched int64        `json:"matchedMicros"`
	Fills   []finalFill  `json:"fills"`
}

type finalFill struct {
	ID     string `json:"id"`
	Shares int64  `json:"sharesMicros"`
	Quote  int64  `json:"quoteMicros"`
	Fee    int64  `json:"feeMicros"`
	Final  bool   `json:"final"`
}

type recoverySnapshot struct {
	Session  string          `json:"sessionId"`
	Wallet   bool            `json:"walletVerified"`
	Fenced   bool            `json:"placementsFenced"`
	Complete bool            `json:"complete"`
	Orders   []orderEvidence `json:"orders"`
}

// A valid recovery request stops placement forever. Do not interrupt an
// in-flight POST: it may still yield the only definitive acceptance proof.
func (s *SessionWorker) recoverSession(w http.ResponseWriter, r *http.Request) {
	var session, request, id string
	fields := map[string]*string{"session_id": &session}
	if r.RequestURI != "/v1/recovery" {
		fields["request_id"] = &request
	}
	terminal := r.RequestURI == "/v1/fence-cancel"
	withdraw := terminal || r.RequestURI == "/v1/cancel"
	if withdraw {
		fields["order_id"] = &id
	}
	if !makerFields(r.Body, fields) || session != s.id.ID || r.RequestURI != "/v1/recovery" && !validReference(request) || withdraw && !ValidOrderID(id) {
		w.WriteHeader(403)
		return
	}
	s.mu.Lock()
	// Never treat an owner-side candidate as an accepted order. Fence and
	// acquire recovery under the same lock, without unlocking another POST.
	oneBuy := s.lease.Policy.OneBuy != (BuyBudget{})
	if terminal {
		a := s.accepted[request]
		if !oneBuy || s.cancel != nil || s.uncertain || len(s.accepted) != 1 || a == nil || a.id != id || s.byID[id] != a {
			s.mu.Unlock()
			w.WriteHeader(403)
			return
		}
	}
	if (r.RequestURI == "/v1/recovery" || terminal) && s.lease.Checked != 0 {
		s.fenced = true
		s.stopped = true
	}
	if !s.fenced {
		s.mu.Unlock()
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	unknown := func() {
		w.WriteHeader(http.StatusBadGateway)
		io.WriteString(w, `{"status":"uncertain","placementsFenced":true}`)
	}
	if s.cancel != nil || s.polygon == nil || !s.recovery.TryLock() {
		s.mu.Unlock()
		unknown()
		return
	}
	defer s.recovery.Unlock()
	// No more writes to the receipt ledger or credentials are possible.
	a := s.accepted[request]
	s.mu.Unlock()
	if r.RequestURI == "/v1/receipt" {
		if a == nil {
			unknown()
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"session_id": session, "request_id": request, "order_id": a.id})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if id != "" && (a == nil || a.id != id || a.cancelSent || a.previous != nil && a.previous.Status != "open") {
		w.WriteHeader(403)
		return
	}
	// A one-buy withdrawal consumes the only attempt even if its proof
	// fails. Neither endpoint may try it again. Reads remain available.
	if withdraw && oneBuy {
		a.cancelSent = true
	}
	if s.polygon.Verify(ctx, s.id.Owner) != s.id.Wallet {
		unknown()
		return
	}
	if id != "" {
		// Even when some *other* POST remains uncertain we can still
		// withdraw this exact proven resting order. Never retry a DELETE.
		order, ok := s.lookup(ctx, a)
		if !ok || order.Status != "open" {
			unknown()
			return
		}
		a.cancelSent = true
		body, _ := json.Marshal(map[string]string{"orderID": id})
		// Neither an ACK nor a broken connection proves terminal state.
		s.authenticated(ctx, "DELETE", orderPath, "", body, nil)
	}
	if s.uncertain {
		unknown()
		return
	}
	snapshot, ok := s.snapshot(ctx)
	if !ok {
		unknown()
		return
	}
	data, err := json.Marshal(snapshot)
	if err != nil || len(data) > evidenceLimit {
		unknown()
		return
	}
	w.Write(data)
}

// Only fixed paths below, authenticated as the original session signer. The
// query is not part of the L2 signature. Never pass through provider JSON.
func (s *SessionWorker) authenticated(ctx context.Context, method, path, query string, body []byte, dst any) bool {
	return s.auth.request(ctx, s.client, s.id.Signer, method, path, query, body, dst)
}

func (auth sessionCredentials) request(ctx context.Context, client *http.Client, address, method, path, query string, body []byte, dst any) bool {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := computeL2HMAC(auth.secret, ts, method, path, body)
	req, err := http.NewRequestWithContext(ctx, method, clobOrigin+path+query, bytes.NewReader(body))
	if err != nil {
		return false
	}
	setL2Headers(req.Header, address, ts, sig, auth.creds)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if dst == nil || resp.StatusCode != 200 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, evidenceLimit+1))
	return err == nil && len(raw) <= evidenceLimit && evidenceJSON(raw, dst)
}

func pages[T any](ctx context.Context, s *SessionWorker, path string, visit func(T) bool) bool {
	seen := make(map[string]bool)
	query := ""
	for len(seen) < 128 {
		var page struct {
			Data  []T    `json:"data"`
			Next  string `json:"next_cursor"`
			Count *int   `json:"count"`
		}
		if !s.authenticated(ctx, "GET", path, query, nil, &page) || page.Data == nil || page.Count != nil && *page.Count != len(page.Data) {
			return false
		}
		for _, v := range page.Data {
			if !visit(v) {
				return false
			}
		}
		if page.Next == "LTE=" {
			return true
		}
		if len(page.Next) == 0 || len(page.Next) > 256 || seen[page.Next] {
			return false
		}
		seen[page.Next] = true
		query = "?next_cursor=" + url.QueryEscape(page.Next)
	}
	return false
}

// Exact venue decimals, including padded fractions. Never round a fill.
func micros(v string) int64 {
	whole, frac, dot := strings.Cut(v, ".")
	if len(whole) == 0 || len(whole) > 10 || dot && len(frac) == 0 || len(frac) > 6 {
		return -1
	}
	for _, c := range whole + frac {
		if c < '0' || c > '9' {
			return -1
		}
	}
	n, err := strconv.ParseInt(whole+frac+"000000"[len(frac):], 10, 64)
	if err != nil || n > maxSafeSalt {
		return -1
	}
	return n
}

type clobOrder struct {
	ID, Owner, Side, Price, Status string
	Token                          string `json:"asset_id"`
	Wallet                         string `json:"maker_address"`
	Size                           string `json:"original_size"`
	Matched                        string `json:"size_matched"`
	Kind                           string `json:"order_type"`
}

func (s *SessionWorker) bound(wallet, owner string) bool {
	a, err := parseResponseAddress(wallet)
	return err == nil && checksumAddress(a) == s.id.Wallet && owner == s.auth.creds.APIKey && owner != ""
}

func (s *SessionWorker) evidence(o clobOrder, a *acceptedOrder) (orderEvidence, bool) {
	t := a.terms
	n, size := micros(o.Matched), micros(o.Size)
	if o.ID != a.id || !s.bound(o.Wallet, o.Owner) || o.Kind != "GTC" || o.Token != t.Token || o.Side != t.Side || micros(o.Price) != micros(t.Price) || size <= 0 || size != micros(t.Size) || n < 0 || n > size {
		return orderEvidence{}, false
	}
	status := ""
	venue, _ := normalizeOrderStatus(o.Status)
	switch venue {
	case "live":
		if n < size {
			status = "open"
		}
	case "matched":
		// Reconciliation checks aggregate delivery or exhausted BUY quote.
		status = "filled"
	case "canceled", "canceled_market_resolved", "invalid":
		if n < size {
			status = "cancelled"
		}
	}
	if prev := a.previous; prev != nil && (prev.Matched > n || prev.Status != "open" && (prev.Status != status || prev.Matched != n)) {
		return orderEvidence{}, false
	}
	return orderEvidence{a.id, t, status, n, []finalFill{}}, status != ""
}

func (s *SessionWorker) lookup(ctx context.Context, a *acceptedOrder) (orderEvidence, bool) {
	var o clobOrder
	if !s.authenticated(ctx, "GET", orderLookupBase+a.id, "", nil, &o) {
		return orderEvidence{}, false
	}
	return s.evidence(o, a)
}

func (s *SessionWorker) snapshot(ctx context.Context) (recoverySnapshot, bool) {
	var unknown recoverySnapshot
	open := make(map[string]int64)
	if !pages(ctx, s, "/data/orders", func(o clobOrder) bool {
		a := s.byID[o.ID]
		if a == nil {
			return ValidOrderID(o.ID) && o.Owner != s.auth.creds.APIKey
		}
		e, ok := s.evidence(o, a)
		if prev, seen := open[o.ID]; seen && prev != e.Matched {
			return false
		}
		open[o.ID] = e.Matched
		return ok && e.Status == "open"
	}) {
		return unknown, false
	}
	trades, ok := s.trades(ctx)
	if !ok {
		return unknown, false
	}
	out := recoverySnapshot{s.id.ID, true, true, true, make([]orderEvidence, 0, len(s.byID))}
	for id, a := range s.byID {
		e, ok := s.lookup(ctx, a)
		n, live := open[id]
		if !ok || live != (e.Status == "open") || live && n != e.Matched || !s.reconcile(ctx, &e, trades[id], a.previous) {
			return unknown, false
		}
		out.Orders = append(out.Orders, e)
	}
	sort.Slice(out.Orders, func(i, j int) bool { return out.Orders[i].ID < out.Orders[j].ID })
	for i := range out.Orders {
		e := &out.Orders[i]
		s.byID[e.ID].previous = e
	}
	return out, true
}
