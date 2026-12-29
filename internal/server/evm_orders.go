package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/fileutil"
	"github.com/gitmoot/keyring/internal/policy"
)

// The host's single listener owns this file. Reserve before the first
// outbound call, even before deriving credentials. A missing receipt is an
// uncertain outcome, never permission to try again. No credentials, proofs,
// order bodies or private keys belong in this ledger.
type evmOrders struct {
	mu    sync.Mutex
	path  string
	state evmState
}

type evmState struct {
	Version int                       `json:"version"`
	Day     string                    `json:"day"`
	Orders  map[string]evmReservation `json:"orders"`
}

type evmReservation struct {
	Signer  string    `json:"signer"`
	At      time.Time `json:"at"`
	Expires time.Time `json:"expires"`
	Amount  int64     `json:"amount"`
	ID      string    `json:"id,omitempty"`
}

const evmStateLimit = 1 << 20

var errEVMLedger = errors.New("EVM order state unavailable")

// OpenEVMOrders is called before serving. Loss of an initialized ledger
// while a grant exists must not turn a consumed authorization into a new one.
func (h *Handler) OpenEVMOrders(store string) error {
	path := store + ".evm-orders.json"
	raw, found, err := readStateFile(path, "EVM orders", evmStateLimit)
	if err != nil {
		return err
	}
	var state evmState
	if !found {
		for _, role := range h.Config().Roles {
			for _, access := range role.Access {
				if access.EVM != nil && !access.Expired(h.now()) {
					return errEVMLedger
				}
			}
		}
		state = evmState{Version: 1, Day: h.now().UTC().Format(time.DateOnly), Orders: make(map[string]evmReservation)}
		if err := state.save(path); err != nil {
			return err
		}
	} else {
		if err := decodeStateFile(raw, "EVM orders", &state); err != nil {
			return err
		}
		if _, err := time.Parse(time.DateOnly, state.Day); err != nil || state.Version != 1 || state.Orders == nil {
			return errEVMLedger
		}
		for ref, order := range state.Orders {
			if digest, err := hex.DecodeString(ref); err != nil || len(digest) != sha256.Size || ref != hex.EncodeToString(digest) ||
				!evm.ValidAddress(order.Signer) || order.Amount <= 0 || order.Amount > 1_000_000 || order.At.IsZero() || !order.Expires.After(order.At) ||
				order.At.UTC().Format(time.DateOnly) > state.Day || order.ID != "" && !evm.ValidOrderID(order.ID) {
				return errEVMLedger
			}
		}
	}
	h.evmOrders.path, h.evmOrders.state = path, state
	return nil
}

func (s evmState) save(path string) error {
	b, err := json.Marshal(s)
	if err != nil || len(b) >= evmStateLimit {
		return errEVMLedger
	}
	return fileutil.WriteAtomic(path, append(b, '\n'), 0o600)
}

// The owner authorizes one attempt for this role, service, signer and
// expiry. Editing price or reloading the same grant cannot replenish it.
func evmRef(role, service string, a policy.Access) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(role+"\x00"+service+"\x00"+a.EVM.Signer+"\x00"+a.Expires.UTC().Format(time.RFC3339Nano))))
}

func (b *evmOrders) reserve(ref string, a policy.Access, now time.Time) (int, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	day := now.UTC().Format(time.DateOnly)
	if b.path == "" || day < b.state.Day {
		return 503, errEVMLedger.Error()
	}
	if _, spent := b.state.Orders[ref]; spent {
		return 409, "this one-shot grant has already been used"
	}
	g := a.EVM
	remaining := g.MaxDaily
	for id, order := range b.state.Orders {
		if order.At.UTC().Format(time.DateOnly) != day {
			// Retain live grants across midnight even though today's cap reset.
			if !now.Before(order.Expires) {
				delete(b.state.Orders, id)
			}
		} else if order.Signer == g.Signer {
			remaining -= order.Amount
		}
	}
	if g.Notional() > remaining {
		return 429, "daily EVM collateral limit reached"
	}
	b.state.Day = day
	b.state.Orders[ref] = evmReservation{Signer: g.Signer, At: now.UTC(), Expires: a.Expires.UTC(), Amount: g.Notional()}
	if b.state.save(b.path) != nil {
		return 503, errEVMLedger.Error()
	}
	return 0, ""
}

func (b *evmOrders) acknowledge(ref, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	order := b.state.Orders[ref]
	order.ID = id
	b.state.Orders[ref] = order
	return b.state.save(b.path)
}

func (b *evmOrders) tracked(ref string) (evmReservation, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	order, ok := b.state.Orders[ref]
	return order, ok
}
