package evm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// OpenSessionOrder is an owner-authenticated open-order observation. Matched
// is not final fill or fee evidence. Never expose API identifiers or raw JSON.
type OpenSessionOrder struct {
	ID, Token, Side, Size, Price, Matched string
}

var errOpenUnknown = errors.New("session open orders unknown; no withdrawal submitted")

// Polymarket/ts-sdk 4e6c3635 actions/account.ts: unlike /data/orders, this
// includes other signers, takes cursor, and ends only at an explicit "".
func (o *SessionOwner) openSessionOrders(ctx context.Context) ([]OpenSessionOrder, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, err := o.fetchSessionSigners(ctx, false); err != nil {
		return nil, errOpenUnknown
	}
	auth, err := o.ownerCreds(ctx, false)
	if err != nil {
		return nil, errOpenUnknown
	}
	base := "?session_keys=" + o.signerAddr
	query := base
	seen := make(map[string]bool)
	ids := make(map[string]bool)
	var orders []OpenSessionOrder
	for len(seen) < 128 {
		var page struct {
			Data []struct {
				clobOrder
				Signer string `json:"signer_address"`
			} `json:"data"`
			Next *string `json:"next_cursor"`
		}
		if !auth.request(ctx, o.client, o.ownerAddr, "GET", "/data/wallet-open-orders", query, nil, &page) || page.Data == nil || page.Next == nil {
			return nil, errOpenUnknown
		}
		for _, v := range page.Data {
			wallet, we := parseResponseAddress(v.Wallet)
			signer, se := parseResponseAddress(v.Signer)
			_, te := parsePositiveUint256(v.Token)
			status, _ := normalizeOrderStatus(v.Status)
			price, size, matched := micros(v.Price), micros(v.Size), micros(v.Matched)
			if we != nil || se != nil || wallet != o.walletBytes || signer != o.signerBytes || !ValidOrderID(v.ID) || ids[v.ID] || te != nil || v.Kind != "GTC" || status != "live" || v.Side != "BUY" && v.Side != "SELL" || price <= 0 || price >= 1000000 || matched < 0 || matched >= size {
				return nil, errOpenUnknown
			}
			ids[v.ID] = true
			orders = append(orders, OpenSessionOrder{v.ID, v.Token, v.Side, v.Size, v.Price, v.Matched})
		}
		cursor := *page.Next
		if cursor == "" {
			return orders, nil
		}
		if seen[cursor] || len(cursor) > 256 {
			return nil, errOpenUnknown
		}
		seen[cursor] = true
		query = base + "&cursor=" + url.QueryEscape(cursor)
	}
	return nil, errOpenUnknown
}

// ReviewOpen is local to the authenticated owner terminal. No session key,
// enrollment, reader, worker, or maker receipt is involved. No write retries.
func (o *SessionOwner) ReviewOpen(ctx context.Context, withdraw bool, review func([]OpenSessionOrder) (string, error)) error {
	orders, err := o.openSessionOrders(ctx)
	if err != nil {
		return err
	}
	id, err := review(orders)
	if err != nil || !withdraw {
		return err
	}
	find := func(rows []OpenSessionOrder) (OpenSessionOrder, bool) {
		for _, row := range rows {
			if row.ID == id {
				return row, true
			}
		}
		return OpenSessionOrder{}, false
	}
	before, ok := find(orders)
	if !ok || !ValidOrderID(id) {
		return errors.New("no exact open order confirmed; no withdrawal submitted")
	}
	current, err := o.openSessionOrders(ctx)
	if err != nil {
		return err
	}
	if now, ok := find(current); !ok || now != before {
		return errors.New("open order changed; review again before withdrawing")
	}
	auth, err := o.ownerCreds(ctx, false)
	if err != nil || ctx.Err() != nil {
		return errOpenUnknown
	}
	body, _ := json.Marshal(map[string][]string{"order_ids": {id}})
	write, end := context.WithTimeout(ctx, 8*time.Second)
	// SDK actions/orders/cancel.ts: owner-only, even for another signer.
	auth.request(write, o.client, o.ownerAddr, "DELETE", "/cancel-wallet-orders", "", body, nil)
	end()
	rows, err := o.openSessionOrders(ctx)
	if err == nil {
		if row, ok := find(rows); ok {
			return fmt.Errorf("withdrawal attempted once; still listed open, matched %s; keep exposure reserved", row.Matched)
		}
		return errors.New("withdrawal attempted once; no longer listed, fills and fees unresolved; keep exposure reserved")
	}
	return errors.New("withdrawal attempted once; open status unknown; do not retry, keep exposure reserved")
}
