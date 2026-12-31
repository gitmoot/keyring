package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gitmoot/keyring/internal/admin"
	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

func runSession(cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("polygon-socket", "", "private HTTP Unix socket to a trusted Polygon node")
	hosted := fs.Bool("polygon-quicknode", false, "experimental one-buy reads: disclose wallet and transaction lookups to QuickNode")
	impl := fs.String("implementation", "", "independently verified implementation address for upgraded wallets")
	hash := fs.String("implementation-hash", "", "independently pinned Keccak-256 of implementation runtime")
	polygon := func() (*evm.Polygon, error) {
		if *hosted {
			if *socket != "" {
				return nil, errors.New("select exactly one Polygon source")
			}
			return evm.NewQuickNodePolygon(*impl, *hash)
		}
		if privateControlSocket(*socket) != nil || (*impl != "" && (!evm.ValidAddress(*impl) || !evm.ValidOrderID(*hash))) || (*hash != "" && !evm.ValidOrderID(*hash)) {
			return nil, errors.New("private Polygon socket and valid implementation pins required")
		}
		return evm.NewPolygon(*socket, *impl, *hash), nil
	}
	var err error
	if cmd == "session-verify" {
		if fs.Parse(args) != nil || fs.NArg() != 0 {
			return 2
		}
		p, e := polygon()
		owner, readErr := bufio.NewReader(io.LimitReader(stdin, 44)).ReadString('\n')
		if e == nil && readErr == nil && len(owner) == 43 {
			if wallet := p.Verify(ctx, owner[:42]); wallet != "" {
				fmt.Fprintln(stdout, "verified", wallet)
				return 0
			}
		}
		fmt.Fprintln(stdout, "unknown")
		return 1
	} else if cmd == "session-worker" {
		dir := fs.String("dir", "", "dedicated signer-owned Unix socket directory")
		uid := fs.Int("maker-uid", -1, "separate unprivileged maker UID")
		owner := fs.String("owner", "", "expected owner EOA")
		wallet := fs.String("wallet", "", "existing Polygon Deposit Wallet")
		if fs.Parse(args) != nil || fs.NArg() != 0 {
			return 2
		}
		var p *evm.Polygon
		if p, err = polygon(); err == nil {
			err = serveSession(ctx, *dir, *uid, *owner, *wallet, p, stdout)
		}
	} else {
		err = ownerSession(ctx, fs, args, stdin, stdout, stderr, polygon, hosted)
	}
	if err != nil {
		fmt.Fprintf(stderr, "keyring %s: %v\n", cmd, err)
		return 1
	}
	return 0
}

// Fixed HTTPS origins only. Neither host may inherit a debugging proxy, debug
// HTTP/2 header dumps or credentials from the maker's environment.
func sessionTransport() *http.Transport {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Transport{Protocols: protocols, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 32768, IdleConnTimeout: 60 * time.Second}
}

func ownerSession(ctx context.Context, fs *flag.FlagSet, args []string, stdin io.Reader, stdout, stderr io.Writer, polygon func() (*evm.Polygon, error), hosted *bool) error {
	action := fs.String("action", "", "authorize (then monitor), revoke, inspect or withdraw")
	config := fs.String("config", "", "owner rules file")
	path := fs.String("store", "", "owner key store")
	service := fs.String("service", "", "existing EVM owner service")
	wallet := fs.String("wallet", "", "existing Polygon Deposit Wallet")
	signer := fs.String("signer", "", "independently verified Dublin session address")
	socket := fs.String("control", "", "private SSH-forwarded control socket (required for authorize, optional for revoke)")
	bindings := fs.String("bindings", "", "private durable owner directory for pre-dispatch records (authorize only)")
	var p evm.SessionPolicy
	fs.StringVar(&p.Exchange, "exchange", "", "position, standard or neg-risk")
	fs.StringVar(&p.TokenID, "token", "", "outcome token ID")
	fs.StringVar(&p.Side, "side", "", "BUY or SELL")
	fs.StringVar(&p.Tick, "tick", "", "exact market tick")
	fs.StringVar(&p.Limit, "limit", "", "maximum bid or minimum ask")
	fs.StringVar(&p.MaxSize, "max-size", "", "maximum shares per order")
	fs.StringVar(&p.OneBuy.LimitCents, "one-buy-cents", "", "one exact passive BUY only, total loss ceiling in cents (1-500)")
	fs.StringVar(&p.OneBuy.FixedCostsCents, "fixed-costs-cents", "", "verified total non-trading costs including setup, in cents")
	fs.StringVar(&p.OneBuy.MaxFeeCents, "max-fee-cents", "", "verified fee ceiling across all fills, in cents")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return errors.New("invalid owner arguments")
	}
	budgetSpecified := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "one-buy-cents", "fixed-costs-cents", "max-fee-cents":
			budgetSpecified = true
		}
	})
	if budgetSpecified && (*action != "authorize" || p.OneBuy == (evm.BuyBudget{}) || !p.Valid()) {
		return errors.New("one BUY requires exact price and size, --one-buy-cents (1-500), --fixed-costs-cents and --max-fee-cents within the total; specify zero costs explicitly")
	}
	var reader *evm.Polygon
	if *hosted {
		if !budgetSpecified {
			return errors.New("hosted Polygon requires a one-buy authorization; remove --polygon-quicknode for revoke, inspect or withdraw")
		}
		var err error
		if reader, err = polygon(); err != nil {
			return err
		}
	}
	revoke := *action == "revoke"
	recovery := *action == "inspect" || *action == "withdraw"
	if (*action == "authorize") != (*bindings != "") {
		return errors.New("specify --bindings only for authorize; required before delegation")
	}
	if !revoke && !recovery && (*action != "authorize" || !p.Valid() || *socket == "") || (revoke || recovery) && p != (evm.SessionPolicy{}) || recovery && *socket != "" || *config == "" || *path == "" || *service == "" {
		return errors.New("specify authorize with policy and control, revoke without policy, or inspect/withdraw without policy or control")
	}
	input, ok := stdin.(*os.File)
	if !ok {
		return errors.New("owner terminal required")
	}
	if info, e := input.Stat(); e != nil || info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("owner terminal required")
	}
	cfg, err := policy.Load(*config)
	if err != nil {
		return errors.New("cannot load owner configuration")
	}
	svc := cfg.Services[*service]
	if svc.Auth != policy.AuthEVM {
		return errors.New("expected an EVM owner service")
	}
	password, err := admin.LoadPasswordFile(cfg.AdminPasswordFile)
	if err != nil {
		return errors.New("dashboard password unavailable")
	}
	in := bufio.NewReader(input)
	pw, err := readHidden(in, input, stderr, "Dashboard password (not shown): ")
	if err != nil || !password.Matches(pw) {
		return errors.New("owner authentication failed")
	}
	keys, err := store.Load(*path)
	if err != nil {
		return errors.New("cannot load owner store")
	}
	key := keys[svc.Key]
	clear(keys)
	owner, err := evm.NewSessionOwner(sessionTransport(), key, *wallet, *signer)
	if err != nil {
		return err
	}
	address, _ := evm.Address(key)
	if recovery {
		fmt.Fprintf(stderr, "Polygon 137 | owner %s | Deposit Wallet %s | session %s\n", address, *wallet, *signer)
		return owner.ReviewOpen(ctx, *action == "withdraw", func(orders []evm.OpenSessionOrder) (string, error) {
			for _, o := range orders {
				fmt.Fprintf(stderr, "%s | token %s | %s %s at %s | matched %s\n", o.ID, o.Token, o.Side, o.Size, o.Price, o.Matched)
			}
			fmt.Fprintln(stderr, "Open orders only. Absence is not settlement. Keep exposure reserved until fills and fees reconcile.")
			if *action == "inspect" || len(orders) == 0 {
				return "", nil
			}
			fmt.Fprint(stderr, "Type withdraw followed by a space and one full listed order ID: ")
			line, err := in.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "withdraw ") {
				return "", errors.New("withdrawal not confirmed")
			}
			return strings.TrimSuffix(strings.TrimPrefix(line, "withdraw "), "\n"), nil
		})
	}
	var control *evm.SessionControl
	if *socket != "" {
		if err = privateControlSocket(*socket); err == nil {
			control, err = evm.ConnectSession(ctx, *socket, owner)
		}
		if err != nil && !revoke {
			return err
		}
	}
	fmt.Fprintf(stderr, "Polygon 137 | owner %s | Deposit Wallet %s | session %s\n", address, *wallet, *signer)
	if revoke {
		fmt.Fprintln(stderr, "Revoke this session at the relayer and confirm removal. Open orders may fill before cancellation.")
	} else {
		fmt.Fprintln(stderr, "Authorize CLOB ONLY for 4315 hours (about 180 days). Creates missing CLOB credentials. No exchange loss cap.")
		if budgetSpecified {
			fmt.Fprintf(stderr, "Local policy: ONE post-only GTC BUY on %s token %s tick %s, exactly %s shares at %s. Total limit %s cents including %s fixed and up to %s fees. Cancellation is best effort. If uncertain, count the full loss and never retry.\n", p.Exchange, p.TokenID, p.Tick, p.MaxSize, p.Limit, p.OneBuy.LimitCents, p.OneBuy.FixedCostsCents, p.OneBuy.MaxFeeCents)
		} else {
			fmt.Fprintf(stderr, "Local policy: %s %s token %s tick %s limit %s up to %s shares per post-only GTC order.\n", p.Exchange, p.Side, p.TokenID, p.Tick, p.Limit, p.MaxSize)
		}
		fmt.Fprintln(stderr, "Orders can fill and outlive this process.")
	}
	fmt.Fprintf(stderr, "Type %s followed by a space and the full session address to continue: ", *action)
	line, err := in.ReadString('\n')
	if err != nil || line != *action+" "+*signer+"\n" {
		return errors.New("confirmation did not match; no change submitted")
	}
	if revoke && (control == nil || control.Stop() != nil) {
		fmt.Fprintln(stderr, "Local stop unconfirmed; proceeding with remote revocation.")
	}
	relayerKey, err := readHidden(in, input, stderr, "Owner Relayer API key (not shown): ")
	if err != nil {
		return err
	}
	var expiry int64
	if !revoke {
		if err := evm.ValidateRelayerKey(relayerKey); err != nil {
			return err
		}
		if reader == nil {
			reader, err = polygon()
			if err != nil {
				return err
			}
		}
		reader.BindSession(p)
		if reader.Verify(ctx, address) != *wallet {
			return errors.New("Deposit Wallet ownership unknown; authorization refused")
		}
		if err := control.PrepareBindings(*bindings); err != nil {
			return err
		}
		expiry = time.Now().Add(evm.SessionDuration).Unix()
	}
	changeCtx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	err = owner.Change(changeCtx, relayerKey, revoke, expiry)
	cancel()
	if err != nil {
		return fmt.Errorf("%s not confirmed; reconcile before retrying: %w", *action, err)
	}
	if revoke {
		fmt.Fprintln(stdout, "Session revocation confirmed.")
		return nil
	}
	fmt.Fprintf(stdout, "CLOB authority confirmed through %d. Monitoring now. Keep this running. Stopping is NOT revocation.\n", expiry)
	err = control.Maintain(ctx, owner, p, expiry, reader)
	return fmt.Errorf("session monitor stopped; revoke at the relayer and reconcile open orders: %w", err)
}

func privateControlSocket(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("absolute control socket path required")
	}
	for _, p := range []string{filepath.Dir(path), path} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Perm()&0077 != 0 || fi.Mode()&os.ModeSymlink != 0 || (p == path && fi.Mode()&os.ModeSocket == 0) {
			return errors.New("private control socket in a private directory required")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != os.Geteuid() {
			return errors.New("owner must own control path")
		}
	}
	return nil
}
