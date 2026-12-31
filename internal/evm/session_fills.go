package evm

import (
	"context"
	"encoding/hex"
	"math/big"
	"sort"
	"strings"
)

type makerMatch struct {
	ID                 string `json:"order_id"`
	Owner, Side, Price string
	Wallet             string `json:"maker_address"`
	Shares             string `json:"matched_amount"`
	Token              string `json:"asset_id"`
}

type clobTrade struct {
	ID, Status string
	Role       string       `json:"trader_side"`
	Tx         string       `json:"transaction_hash"`
	Makers     []makerMatch `json:"maker_orders"`
	Taker      string       `json:"taker_order_id"`
}

type match struct {
	tx     string
	shares int64
}
type orderTrades map[string]match

func (s *SessionWorker) trades(ctx context.Context) (map[string]orderTrades, bool) {
	out := make(map[string]orderTrades)
	states := make(map[string]string)
	ok := pages(ctx, s, "/data/trades", func(t clobTrade) bool {
		if s.byID[t.Taker] != nil || t.ID == "" || len(t.ID) > 256 || len(t.Makers) == 0 {
			return false
		}
		for _, m := range t.Makers {
			a := s.byID[m.ID]
			if a == nil {
				if m.Owner == s.auth.creds.APIKey {
					return false
				}
				continue
			}
			if t.Role != "MAKER" || !s.bound(m.Wallet, m.Owner) || m.Token != a.terms.Token || m.Side != a.terms.Side || micros(m.Price) != micros(a.terms.Price) {
				return false
			}
			status := strings.TrimPrefix(t.Status, "TRADE_STATUS_")
			if prior, seen := states[t.ID]; seen && prior != status {
				return false
			}
			states[t.ID] = status
			// A terminal failure did not settle. The confirmed fills alone
			// must still account for every matched microshare.
			if status == "FAILED" {
				continue
			}
			if status != "CONFIRMED" || !ValidOrderID(t.Tx) {
				return false
			}
			v := match{t.Tx, micros(m.Shares)}
			if out[m.ID] == nil {
				out[m.ID] = make(orderTrades)
			}
			if old, seen := out[m.ID][t.ID]; v.shares <= 0 || seen && v != old {
				return false
			}
			out[m.ID][t.ID] = v
		}
		return true
	})
	return out, ok
}

// A fee rate is not evidence of an amount. Match each authenticated trade
// to one canonical, finalized exchange event. Never infer zero fees.
func (s *SessionWorker) reconcile(ctx context.Context, e *orderEvidence, trades orderTrades, previous *orderEvidence) bool {
	// associate_trades is deprecated and may be empty even after a fill.
	// Use every authenticated maker match keyed by our accepted order ID.
	seen := make(map[string]finalFill)
	// A BUY can exhaust its signed quote before receiving the last
	// microshare, because each fill is rounded independently.
	remaining := units(e.Terms.Price, 4) * units(e.Terms.Size, 2)
	var sum int64
	for _, m := range trades {
		if m.shares > e.Matched-sum {
			return false
		}
		f, ok := s.polygon.settlement(ctx, s.id.Wallet, e, m)
		if !ok || seen[f.ID].Final {
			return false
		}
		if e.Terms.Side == "BUY" {
			if f.Quote > remaining {
				return false
			}
			remaining -= f.Quote
		}
		seen[f.ID] = f
		e.Fills = append(e.Fills, f)
		sum += f.Shares
	}
	if previous != nil {
		for _, f := range previous.Fills {
			if seen[f.ID] != f {
				return false
			}
		}
	}
	sort.Slice(e.Fills, func(i, j int) bool { return e.Fills[i].ID < e.Fills[j].ID })
	complete := sum == micros(e.Terms.Size) || e.Terms.Side == "BUY" && remaining == 0
	return sum == e.Matched && complete == (e.Status == "filled")
}

// Polymarket/ctf-exchange-v2 ccc05960 Events.sol and polymarket-v2-external
// 741f8bbe Exchange.sol: indexed order hash, maker, taker; fee in collateral.
var filledTopic = digestHex([]byte("OrderFilled(bytes32,address,address,uint8,uint256,uint256,uint256,uint256,bytes32,bytes32)"))

type settlementLog struct {
	Address, Data string
	Topics        []string
	Removed       *bool
}

func (p *Polygon) settlement(ctx context.Context, wallet string, e *orderEvidence, m match) (finalFill, bool) {
	var receipt struct {
		TransactionHash, BlockHash, BlockNumber, Status string
		Logs                                            []settlementLog
	}
	var unknown finalFill
	if !p.call(ctx, "eth_getTransactionReceipt", &receipt, m.tx) || receipt.TransactionHash != m.tx || receipt.Status != "0x1" || !ValidOrderID(receipt.BlockHash) {
		return unknown, false
	}
	n, ok := quantity(receipt.BlockNumber)
	if !ok || n == 0 {
		return unknown, false
	}
	final, ok := p.head(ctx, "finalized")
	last, _ := quantity(final.Number)
	var canonical chainBlock
	if !ok || n > last || !p.call(ctx, "eth_getBlockByNumber", &canonical, receipt.BlockNumber, false) || canonical.Hash != receipt.BlockHash || canonical.Number != receipt.BlockNumber {
		return unknown, false
	}
	maker, _ := parseAddress(wallet)
	token, err := parsePositiveUint256(e.Terms.Token)
	if err != nil {
		return unknown, false
	}
	var result finalFill
	for _, event := range receipt.Logs {
		if len(event.Topics) < 2 || event.Topics[0] != filledTopic || event.Topics[1] != e.ID {
			continue
		}
		if event.Removed == nil && p.quickNode || event.Removed != nil && *event.Removed {
			return unknown, false
		}
		if result.Final || len(event.Topics) != 4 || event.Topics[2] != addressWord(maker) || !strings.EqualFold(event.Address, polygonExchanges[e.Terms.Exchange].contract) || len(event.Data) != 450 || !strings.HasPrefix(event.Data, "0x") {
			return unknown, false
		}
		data, err := hex.DecodeString(event.Data[2:])
		if err != nil {
			return unknown, false
		}
		word := func(i int) *big.Int { return new(big.Int).SetBytes(data[i*32 : (i+1)*32]) }
		side, quote, shares, fee := int64(0), word(2), word(3), word(4)
		if e.Terms.Side == "SELL" {
			side = 1
			quote, shares = shares, quote
		}
		if word(0).Cmp(big.NewInt(side)) != 0 || word(1).Cmp(token) != 0 || shares.Cmp(big.NewInt(m.shares)) != 0 || quote.Sign() <= 0 || quote.BitLen() > 53 || fee.BitLen() > 53 {
			return unknown, false
		}
		// Exchange._calculateTakingAmount floors the taker amount per fill.
		// The signed ratio is price/1e6 on SELL and its inverse on BUY.
		numerator, denominator := micros(e.Terms.Price), int64(1_000_000)
		if side == 0 {
			numerator, denominator = denominator, numerator
		}
		taking := new(big.Int).Mul(word(2), big.NewInt(numerator))
		if denominator <= 0 || taking.Quo(taking, big.NewInt(denominator)).Cmp(word(3)) != 0 {
			return unknown, false
		}
		result = finalFill{digestHex([]byte(e.ID + m.tx)), m.shares, quote.Int64(), fee.Int64(), true}
	}
	return result, result.Final
}
