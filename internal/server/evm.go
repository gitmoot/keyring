package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/policy"
)

const evmPrefix = "/_keyring/evm/"

func evmRoute(path, method string) (service, operation, required string) {
	rest, ok := strings.CutPrefix(path, evmPrefix)
	if !ok {
		return "", "", ""
	}
	name, op, ok := strings.Cut(rest, "/")
	if !ok || name == "" {
		return "", "", ""
	}
	switch op {
	case "address":
		return name, "/address", http.MethodGet
	case "order":
		if method == http.MethodGet {
			return name, "/order", http.MethodGet
		}
		return name, "/order", http.MethodPost
	case "orders":
		return name, "/orders", http.MethodDelete
	}
	return "", "", ""
}

// Require exactly the authorized scalar values, not a caller-provided
// typed-data document. Token-by-token matching rejects duplicates and case
// aliases that decoding into a Go struct would silently accept.
func matchesEVMBody(body io.Reader, want map[string]any) bool {
	const limit = 2048
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || len(raw) > limit {
		return false
	}
	if want == nil {
		return len(raw) == 0
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		name, err := d.Token()
		key, ok := name.(string)
		if err != nil || !ok {
			return false
		}
		value, present := want[key]
		if !present {
			return false
		}
		if tok, err := d.Token(); err != nil || tok != value {
			return false
		}
		delete(want, key)
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}') && len(want) == 0 && d.Decode(new(any)) == io.EOF
}

func evmConfirmation(g *evm.Grant) map[string]any {
	return map[string]any{
		"chain_id": json.Number("137"), "signer": g.Signer, "deposit": g.Deposit,
		"exchange": g.Exchange, "token_id": g.TokenID, "side": g.Side,
		"maker_amount": json.Number(strconv.FormatInt(g.MakerAmount, 10)),
		"taker_amount": json.Number(strconv.FormatInt(g.TakerAmount, 10)),
	}
}

func (h *Handler) serveEVM(w http.ResponseWriter, r *http.Request, snap *snapshot, a policy.Access, rec *auditRecord, fail func(int, string)) {
	w.Header().Set("Cache-Control", "no-store")
	svc := snap.config.Services[rec.Service]
	key := snap.keys[svc.Key]
	address, err := evm.Address(key)
	if err != nil {
		fail(503, "EVM key unavailable")
		return
	}
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		rec.Status = status
		w.WriteHeader(status)
		sink := &countingWriter{w: w}
		_ = json.NewEncoder(sink).Encode(v)
		rec.Bytes = sink.n
	}
	if rec.Path == "/address" {
		if !matchesEVMBody(r.Body, nil) {
			fail(400, "address requires an empty body")
			return
		}
		if h.snap.Load() != snap || a.Expired(h.now()) || snap.config.Roles[rec.Role].Expired(h.now()) || snap.config.ProjectStopped(svc, h.now()) != "" {
			fail(403, "EVM authorization changed or expired")
			return
		}
		if _, ok := h.take(rec.Role, rec.Service, a.DailyRequests, h.now()); !ok {
			fail(429, "daily limit reached")
			return
		}
		reply(200, map[string]string{"address": address})
		return
	}
	g := a.EVM
	if g == nil || a.Expires == nil || g.Signer != address || g.Validate() != nil {
		fail(403, "no matching EVM order grant")
		return
	}
	ref := evmRef(rec.Role, rec.Service, a)
	if h.evmOrders.path == "" {
		fail(503, errEVMLedger.Error())
		return
	}
	if r.Method == http.MethodPost {
		if !matchesEVMBody(r.Body, evmConfirmation(g)) {
			fail(400, "expected the exact approved Polygon order")
			return
		}
	} else if r.Method == http.MethodGet && !matchesEVMBody(r.Body, nil) {
		fail(400, "lookup requires an empty body")
		return
	}
	var order evmReservation
	if r.Method != http.MethodPost {
		var spent bool
		order, spent = h.evmOrders.tracked(ref)
		if !spent {
			fail(404, "no order for this grant")
			return
		}
		if r.Method == http.MethodDelete {
			if order.ID == "" {
				fail(409, "no acknowledged order ID")
				return
			}
			if !matchesEVMBody(r.Body, map[string]any{"order_id": order.ID}) {
				fail(403, "expected this grant's acknowledged order ID")
				return
			}
		}
	}
	now := h.now()
	role := snap.config.Roles[rec.Role]
	if h.snap.Load() != snap || role.Expired(now) || a.Expired(now) || snap.config.ProjectStopped(svc, now) != "" {
		fail(403, "EVM authorization changed or expired")
		return
	}
	if r.Method == http.MethodPost {
		until := now.Add(evm.OrderLifetime)
		if a.Expires.Sub(now) > 15*time.Minute || a.Expired(until) || role.Expired(until) || snap.config.ProjectStopped(svc, until) != "" {
			fail(403, "order authorization must cover GTD and have at most 15 minutes remaining")
			return
		}
		notify := snap.config.Notify
		if notify == nil || snap.keys[notify.TokenKey] == "" || snap.config.RefuseNoticeToken(snap.keys, notify.TokenKey, nil) != nil {
			fail(503, "owner notification unavailable")
			return
		}
		if r.Context().Err() != nil {
			fail(http.StatusRequestTimeout, "caller disconnected before order reservation")
			return
		}
		if status, note := h.evmOrders.reserve(ref, a, now); status != 0 {
			fail(status, note)
			return
		}
		h.notifySignature(snap.config, snap.keys, rec.Role, rec.Service, rec.Path, "Keyring: one Polygon order attempt reserved. Check the owner audit for the outcome.")
		result := h.placeAndCancel(r.Context(), snap, key, *g, ref, now)
		rec.Note = "one-shot order: " + result.Status
		if result.Status == "unresolved" {
			reply(502, result)
			return
		}
		reply(200, result)
		return
	}
	if order.ID == "" {
		reply(200, evmResult{Status: "unresolved"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if r.Method == http.MethodDelete {
		if err := evm.Cancel(ctx, evmTransport{h, snap}, key, order.ID, now); err != nil {
			fail(502, "cancellation not confirmed")
			return
		}
		reply(200, evmResult{Status: "canceled", OrderID: order.ID})
		return
	}
	status, err := evm.Lookup(ctx, evmTransport{h, snap}, key, order.ID, now)
	if err != nil {
		fail(502, "order status not confirmed")
		return
	}
	reply(200, evmResult{Status: status, OrderID: order.ID})
}

type evmResult struct {
	Status         string `json:"status"`
	OrderID        string `json:"order_id,omitempty"`
	PlaceMS        int64  `json:"place_ms"`
	CancelMS       int64  `json:"cancel_ms"`
	ReceiptUnsaved bool   `json:"receipt_unsaved,omitempty"`
}

// A reload while credentials are being derived must not authorize a new
// order under the old grant. No later request can select the transport.
type evmTransport struct {
	h    *Handler
	snap *snapshot
}

func (t evmTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.h.snap.Load() != t.snap {
		return nil, errors.New("authorization changed")
	}
	return t.h.client.Transport.RoundTrip(r)
}

func (h *Handler) placeAndCancel(parent context.Context, snap *snapshot, key string, g evm.Grant, ref string, now time.Time) evmResult {
	// After reservation we own both legs. A caller disconnect must not
	// discard an accepted order's receipt before we can cancel it.
	parent = context.WithoutCancel(parent)
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	start := time.Now()
	id, err := evm.Place(ctx, evmTransport{h, snap}, key, g, now)
	res := evmResult{Status: "unresolved", PlaceMS: time.Since(start).Milliseconds()}
	if err != nil {
		return res
	}
	res.OrderID = id
	res.ReceiptUnsaved = h.evmOrders.acknowledge(ref, id) != nil
	// Cancellation is part of the one-shot operation. Losing the caller
	// connection or a failed receipt write must not leave the order live.
	cleanup, stop := context.WithTimeout(parent, 8*time.Second)
	defer stop()
	start = time.Now()
	if err := evm.Cancel(cleanup, h.client.Transport, key, id, h.now()); err != nil {
		res.Status = "cancel_unconfirmed"
	} else {
		res.Status = "canceled"
	}
	res.CancelMS = time.Since(start).Milliseconds()
	return res
}
