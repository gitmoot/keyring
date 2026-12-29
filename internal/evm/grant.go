package evm

import (
	"errors"
	"math/big"
	"time"
)

// OrderLifetime is fixed by the signer, never a request parameter. A GTD
// expiration is not part of the signed struct: only Keyring may submit it.
const OrderLifetime = 190 * time.Second

// Grant is one owner-confirmed, passive Polygon order, not a general wallet
// permission. Amounts are exact millionths, so there is no price rounding.
type Grant struct {
	Signer      string `json:"signer"`
	Deposit     string `json:"deposit"`
	Exchange    string `json:"exchange"`
	TokenID     string `json:"token_id"`
	Side        string `json:"side"`
	MakerAmount int64  `json:"maker_amount"`
	TakerAmount int64  `json:"taker_amount"`
	MaxDaily    int64  `json:"max_daily"`
}

// Notional is the collateral committed by this BUY.
func (g Grant) Notional() int64 { return g.MakerAmount }

func (g Grant) Validate() error {
	switch {
	case !ValidAddress(g.Signer):
		return errors.New("signer must be a nonzero checksummed EVM address")
	case g.Deposit != "EOA" && (g.Deposit == g.Signer || !ValidAddress(g.Deposit)):
		return errors.New("choose EOA explicitly or a distinct checksummed Deposit Wallet")
	case g.Exchange != "position" && g.Exchange != "standard" && g.Exchange != "neg-risk":
		return errors.New("choose the position, standard or neg-risk exchange")
	case g.Side != "BUY" || g.TakerAmount != 5_000_000 || g.MakerAmount < 500 || g.MakerAmount > 1_000_000 || g.MakerAmount%500 != 0:
		return errors.New("only a BUY of 5 shares at an exact price of 0.0001 to 0.20 is permitted")
	case g.MaxDaily < g.Notional() || g.MaxDaily > 1_000_000:
		return errors.New("daily collateral limit must cover the order and not exceed 1000000 millionths")
	}
	if len(g.TokenID) > 0 && len(g.TokenID) <= 78 && g.TokenID[0] >= '1' && g.TokenID[0] <= '9' {
		if id, ok := new(big.Int).SetString(g.TokenID, 10); ok && id.BitLen() <= 256 {
			return nil
		}
	}
	return errors.New("token ID must be a positive uint256 in canonical decimal")
}
