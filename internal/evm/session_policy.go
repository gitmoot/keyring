package evm

import (
	"encoding/json"
	"io"
	"math"
	"strconv"
	"strings"
)

// SessionPolicy is set on the owner channel, never by the maker. OneBuy
// makes Limit and MaxSize exact and consumes the entire worker on admission.
type SessionPolicy struct {
	Exchange string    `json:"exchange"`
	TokenID  string    `json:"token_id"`
	Side     string    `json:"side"`
	Tick     string    `json:"tick"`
	Limit    string    `json:"limit"`
	MaxSize  string    `json:"max_size"`
	OneBuy   BuyBudget `json:"one_buy,omitzero"`
}

// BuyBudget uses canonical cent strings so an omitted cost cannot mean zero.
// The owner must bound fees across all fills, not just the first match.
type BuyBudget struct {
	LimitCents      string `json:"limit_cents"`
	FixedCostsCents string `json:"fixed_costs_cents"`
	MaxFeeCents     string `json:"max_fee_cents"`
}

func (b BuyBudget) allows(principalMicros int64) bool {
	cents := func(s string) int64 {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || strconv.FormatUint(n, 10) != s {
			return -1
		}
		return int64(n)
	}
	limit, fixed, fee := cents(b.LimitCents), cents(b.FixedCostsCents), cents(b.MaxFeeCents)
	// For a BUY the full capital at risk is also the worst loss; the
	// $5 ceiling is stricter than $20. Compare before rounding to cents.
	return limit > 0 && limit <= 500 && fixed >= 0 && fee >= 0 &&
		principalMicros <= (limit-fixed-fee)*10000
}

// Canonical positive decimals only. Convert directly to integer ticks or
// hundredths of a share; never round a caller's limit or order size.
func units(s string, places int) int64 {
	whole, frac, dot := strings.Cut(s, ".")
	if len(whole) == 0 || len(whole) > 13 || (len(whole) > 1 && whole[0] == '0') || len(frac) > places || (dot && (frac == "" || strings.HasSuffix(frac, "0"))) {
		return 0
	}
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return 0
		}
	}
	n, err := strconv.ParseInt(whole+frac, 10, 64)
	if err != nil {
		return 0
	}
	for i := len(frac); i < places; i++ {
		n *= 10
	}
	return n
}

func (p SessionPolicy) amounts(price, size string) (int64, int64, bool) {
	var step int64
	switch p.Tick {
	case "0.1":
		step = 1000
	case "0.01":
		step = 100
	case "0.001":
		step = 10
	case "0.0001":
		step = 1
	default:
		return 0, 0, false
	}
	limit, maxSize := units(p.Limit, 4), units(p.MaxSize, 2)
	px, qty := units(price, 4), units(size, 2)
	if limit <= 0 || limit >= 10000 || limit%step != 0 || maxSize > math.MaxInt64/10000 || px <= 0 || px >= 10000 || px%step != 0 || qty <= 0 || qty > maxSize {
		return 0, 0, false
	}
	// Price is in 1/10000 and quantity in 1/100. Both wire amounts are 1/1e6.
	if p.OneBuy != (BuyBudget{}) {
		return px * qty, qty * 10000, p.Side == "BUY" && px == limit && qty == maxSize && p.OneBuy.allows(px*qty)
	}
	switch p.Side {
	case "BUY":
		return px * qty, qty * 10000, px <= limit
	case "SELL":
		return qty * 10000, px * qty, px >= limit
	}
	return 0, 0, false
}

func (p SessionPolicy) Valid() bool {
	_, exchange := polygonExchanges[p.Exchange]
	_, err := parsePositiveUint256(p.TokenID)
	_, _, ok := p.amounts(p.Limit, p.MaxSize)
	return exchange && err == nil && ok
}

func validReference(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// The maker protocol consists solely of flat scalar objects. Reject aliases,
// duplicate fields, nulls and extra values instead of accepting last-wins JSON.
func makerFields(r io.Reader, fields map[string]*string) bool {
	limited := &io.LimitedReader{R: r, N: 2049}
	d := json.NewDecoder(limited)
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return false
		}
		target, present := fields[name]
		if !present {
			return false
		}
		v, err := d.Token()
		if err != nil {
			return false
		}
		if target == nil {
			if v != true {
				return false
			}
		} else {
			s, ok := v.(string)
			if !ok {
				return false
			}
			*target = s
		}
		delete(fields, name)
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}') && len(fields) == 0 && d.Decode(new(any)) == io.EOF && limited.N > 0
}
