package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/evm"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

// The access grid: rows are roles (agents), columns are services. A token is
// made here and shown in the one response that made it; only its SHA-256 is
// kept.

var (
	readMethods = []string{"GET", "HEAD"}
	fullMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
	// tokenDir is where the relay on the calling machine reads role tokens.
	tokenDir = "/etc/keyring/tokens"
)

func registerAccess(b *Backend) {
	a := b.Admin
	a.Handle("GET /access", b.accessPage)
	a.Handle("POST /requests/{id}", b.answerRequest)
	a.Handle("GET /access/{role}/{service}", b.cellPage)
	a.Handle("POST /access/{role}/{service}", b.saveCell)
	a.Handle("GET /new/agent", b.newAgentPage) // not under /agents/: a role may be named "new"
	a.Handle("POST /agents", b.addAgent)
	a.Handle("GET /agents/{role}", b.agentPage)
	a.Handle("POST /agents/{role}/token", b.newAgentToken)
	a.Handle("POST /agents/{role}/revoke", b.revokeAgent)
	a.Handle("POST /agents/{role}/audit", b.setRoleRead("agent_audit_read", "audit", func(rl *policy.Role) *bool { return &rl.AuditRead }))
	a.Handle("POST /agents/{role}/usage", b.setRoleRead("agent_usage_read", "usage", func(rl *policy.Role) *bool { return &rl.UsageRead }))
}

// maxChips is how many APIs an agent's row lists before "+N more".
const maxChips = 6

type gridCell struct {
	Full          bool // every method and path, no limit, no end
	Role, Service string
	On, Ended     bool
	Label, Detail string
	// Via names the project whose grant gives this access, when the agent has
	// no grant of its own for the service.
	Via string
}

// gridRow is one agent's line in the agents table.
type gridRow struct {
	Role       string
	Ended      bool
	Cells      []gridCell
	CallsToday int
	// For the agents table: full access first, at most maxChips, then a
	// count of the rest.
	Chips      []gridCell
	More       int
	LastCall   string
	lastCallAt time.Time
	Ends       string
}

// sortAgents orders the agents table by a column; the default is by name.
func sortAgents(rows []gridRow, by string, desc bool) {
	less := func(a, b gridRow) int {
		switch by {
		case "apis":
			return len(a.Cells) - len(b.Cells)
		case "today":
			return a.CallsToday - b.CallsToday
		case "last":
			return a.lastCallAt.Compare(b.lastCallAt)
		}
		return 0
	}
	sort.SliceStable(rows, func(i, j int) bool {
		c := less(rows[i], rows[j])
		if c == 0 {
			c = strings.Compare(rows[i].Role, rows[j].Role)
		}
		if desc {
			return c > 0
		}
		return c < 0
	})
}

// methodsLabel names a method list the way the cell form offers it.
func methodsLabel(m []string) string {
	switch {
	case len(m) == 0:
		return "GET, HEAD, POST"
	case sameSet(m, readMethods):
		return "Read only"
	case sameSet(m, fullMethods):
		return "Full"
	}
	return strings.Join(inOrder(m), ", ")
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			return false
		}
	}
	return true
}

// inOrder sorts methods as fullMethods lists them.
func inOrder(m []string) []string {
	out := make([]string, 0, len(m))
	for _, x := range fullMethods {
		if slices.Contains(m, x) {
			out = append(out, x)
		}
	}
	return out
}

func calls(n int) string {
	if n == 1 {
		return "1 call"
	}
	return strconv.Itoa(n) + " calls"
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var accessErrors = map[string]string{
	"password":          "Enter your dashboard password to answer a request.",
	"gone":              "That request was already answered.",
	"seal-orphan-pass":  "Enter your dashboard password to mark the reveal done.",
	"seal-orphan-gone":  "That reveal is not waiting any more.",
	"seal-orphan-saved": "The reveal could not be marked done: the reveals file could not be saved. Try again.",
	"seal-orphans-left": "Key deleted, but the pending reveals of its removed seal services could not be removed (the reveals file could not be saved): mark them done below.",
}

var accessNotices = map[string]string{
	"saved":            "Access saved. It applies to the next call.",
	"revoked":          "Agent revoked. Its token no longer works.",
	"seal-orphan-done": "Reveal marked done.",
}

func (b *Backend) accessPage(w http.ResponseWriter, r *http.Request, sid string) {
	cfg := b.Proxy.Config()
	now := b.Now()
	count := map[[2]string]int{}
	lastCall := map[string]time.Time{}
	for _, u := range b.Proxy.Usage() {
		count[[2]string{u.Role, u.Service}] += u.Calls
		if u.LastUsed.After(lastCall[u.Role]) {
			lastCall[u.Role] = u.LastUsed
		}
	}
	services := sortedNames(cfg.Services)
	query := r.URL.Query()
	project := query.Get("project")
	inProject := func(svc, p string) bool {
		if p == "-" {
			return cfg.Services[svc].Project == ""
		}
		return cfg.Services[svc].Project == p
	}
	agentCount := func(p string) int {
		n := 0
		for _, rl := range cfg.Roles {
			for svc := range cfg.Grants(rl) {
				if inProject(svc, p) {
					n++
					break
				}
			}
		}
		return n
	}
	projectChips := projectFilters(cfg, "/access", query, project, agentCount)
	if project != "" {
		kept := services[:0:0]
		for _, svc := range services {
			if inProject(svc, project) {
				kept = append(kept, svc)
			}
		}
		services = kept
	}
	var rows []gridRow
	for _, role := range sortedNames(cfg.Roles) {
		rl := cfg.Roles[role]
		row := gridRow{Role: role, Ended: rl.Expired(now)}
		grants := cfg.Grants(rl)
		for _, svc := range services {
			c := gridCell{Role: role, Service: svc}
			if acc, ok := grants[svc]; ok {
				if _, own := rl.Access[svc]; !own {
					c.Via = cfg.Services[svc].Project
				}
				c.On, c.Ended = true, row.Ended || acc.Expired(now)
				c.Label = methodsLabel(acc.Methods)
				if cfg.Services[svc].Auth == policy.AuthEVM {
					c.Label = evmGrantSummary(acc)
				}
				n := count[[2]string{role, svc}]
				row.CallsToday += n
				switch {
				case c.Ended:
					c.Detail = "ended"
				// Calls counts attempts, refused ones too; the limit counts
				// only calls that went out, so the two are shown apart.
				case acc.DailyRequests > 0:
					c.Detail = fmt.Sprintf("%s today · limit %d", calls(n), acc.DailyRequests)
				default:
					c.Detail = calls(n) + " today · no limit"
				}
			}
			if c.On {
				c.Full = isFull(grants[svc]) && !c.Ended && cfg.Services[svc].Auth != policy.AuthEVM
				row.Cells = append(row.Cells, c)
			}
		}
		row.Chips = slices.Clone(row.Cells)
		sort.SliceStable(row.Chips, func(i, j int) bool { return row.Chips[i].Full && !row.Chips[j].Full })
		if len(row.Chips) > maxChips {
			row.More, row.Chips = len(row.Chips)-maxChips, row.Chips[:maxChips]
		}
		if project != "" && len(row.Cells) == 0 {
			continue // no access in this project
		}
		if at, ok := lastCall[role]; ok {
			row.lastCallAt, row.LastCall = at, ago(now, at)
		}
		switch {
		case row.Ended:
			row.Ends = "ended"
		case rl.Expires != nil:
			row.Ends = rl.Expires.UTC().Format("2 Jan 2006")
		}
		rows = append(rows, row)
	}
	notice := accessNotices[r.URL.Query().Get("done")]
	if notice == "" {
		notice = requestNotice(r.URL.Query())
	}
	pending, err := b.pendingRequests()
	errMsg := accessErrors[r.URL.Query().Get("error")]
	if err != nil {
		errMsg = "Access requests cannot be read: " + err.Error()
	}
	by, desc := query.Get("sort"), query.Get("desc") == "1"
	sortAgents(rows, by, desc)
	cols := columns("/access", query, by, desc, [][3]string{{"name", "Agent", ""}, {"", "Can use", ""}, {"apis", "APIs", "num"},
		{"today", "Calls today", "num"}, {"last", "Last call", ""}, {"", "Ends", ""}, {"", "", ""}})
	// Approving a request for a mainnet Bitcoin service asks for its sats
	// limits and the typed confirmation.
	mainnet := map[string]bool{}
	for name, svc := range cfg.Services {
		if svc.BitcoinMainnet() {
			mainnet[name] = true
		}
	}
	// A proposed service's card lets the owner pick its key (#216): each
	// card lists the stored keys that fit that service (keyFits, read-only
	// checks; sharing rules depend on the whole service, so menus are per
	// proposal). A store that cannot be read is reported once; the agents
	// and requests still show. A name taken since filing offers no key.
	keyMenu := map[string][]string{}
	keyDefaults := map[string]keyDefault{}
	suggest, taken := map[string]string{}, map[string]bool{}
	bitcoinKeyTaken := map[string]*bitcoinKeyConflict{}
	var keys map[string]string
	loaded := false
	for _, p := range pending {
		if p.NewService == nil {
			continue
		}
		if !loaded {
			loaded = true
			if keys, err = store.Load(b.StorePath); err != nil && errMsg == "" {
				errMsg = "Keys cannot be read for the proposed services: " + err.Error()
			}
		}
		if p.NewService.IsBitcoin() {
			if _, isTaken := cfg.Services[p.NewService.Name]; isTaken {
				taken[p.ID] = true
				continue
			}
			if c := bitcoinKeyInUse(cfg.Services, keys, suggestedBitcoinKey(p.NewService.Name)); c != nil {
				bitcoinKeyTaken[p.ID] = c
			}
			continue
		}
		suggest[p.ID] = suggestedKey(p.NewService.Name)
		choices, isTaken := proposedKeyChoices(cfg.AccessList, cfg.NotifyTokenKey(), keys, p.NewService)
		keyMenu[p.ID] = choices
		keyDefaults[p.ID] = proposedKeyDefault(cfg.AccessList, choices, p.NewService)
		if isTaken {
			taken[p.ID] = true
		}
	}
	b.render(w, http.StatusOK, "access", sid, map[string]any{
		"Services": services, "Rows": rows, "Notice": notice, "Requests": pending, "Error": errMsg, "Columns": cols,
		"Project": project, "ProjectFilters": projectChips, "Mainnet": mainnet,
		"MainnetMaxTx": policy.BitcoinMainnetMaxSatsPerTx, "MainnetMaxDay": policy.BitcoinMainnetMaxSatsPerDay,
		"KeyMenu": keyMenu, "KeyDefault": keyDefaults, "KeySuggest": suggest, "NewKeyChoice": newKeyChoice, "Taken": taken,
		"BitcoinKeyTaken": bitcoinKeyTaken,
		// Reveals whose seal service was removed: never opened, only
		// marked done.
		"SealOrphans": b.Proxy.SealOrphanReveals(),
	})
}

// cellForm is the cell editor's state, as shown and as posted.
type cellForm struct {
	Role, Service string
	On            bool
	Mode          string // read, full or custom
	Methods       []string
	Paths         string // one per line
	Daily         string
	Expires       string // YYYY-MM-DD, UTC
	// MaxSatsTx and MaxSatsDay are a bitcoin-psbt-sign grant's limits.
	MaxSatsTx, MaxSatsDay string
	// SealOps, MaxEncrypts, MaxMatches, MaxReveals and RequireTicket are an
	// aes-gcm-seal grant's ops, daily caps and ticket requirement (#221, #241).
	SealOps                             []string
	MaxEncrypts, MaxMatches, MaxReveals string
	RequireTicket                       bool
	// EVM order grant fields (#325): when EVMOrder is false on an EVM service,
	// acc.EVM stays nil and the grant gives public address only.
	EVMOrder                                                                     bool
	EVMDeposit, EVMExchange, EVMTokenID, EVMSide, EVMMakerAmount, EVMTakerAmount string
	EVMMaxDaily, EVMTTLMinutes, EVMCurrentExpires                                string
}

func (f cellForm) Has(method string) bool { return slices.Contains(f.Methods, method) }

// HasSeal reports whether the form ticks seal operation op.
func (f cellForm) HasSeal(op string) bool { return slices.Contains(f.SealOps, op) }

// sealAccess puts the form's seal ops and caps in acc, a grant on a seal
// service; a cap goes only with its op. It returns the message for a form
// that does not make a grant, or "".
func (f cellForm) sealAccess(acc *policy.Access) string {
	for _, op := range policy.SealOps {
		if f.HasSeal(op) {
			acc.SealOps = append(acc.SealOps, op)
		}
	}
	switch {
	case len(acc.SealOps) != len(f.SealOps):
		return "Pick seal ops from the list."
	case len(acc.SealOps) == 0:
		return "Tick at least one seal op (encrypt, match, reveal or rewrap): a grant on a seal service allows only the ops ticked here."
	}
	if acc.AllowsSeal(policy.SealEncrypt) {
		if s := strings.TrimSpace(f.MaxEncrypts); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 {
				return "Give the encrypts per day, a whole number of 1 or more, or leave it blank for no limit."
			}
			acc.SealMaxEncryptsPerDay = n
		}
	}
	if acc.AllowsSeal(policy.SealMatch) {
		n, err := strconv.Atoi(strings.TrimSpace(f.MaxMatches))
		if err != nil || n < 1 {
			return "Give the matches per day, a whole number of 1 or more: match is capped."
		}
		acc.SealMaxMatchesPerDay = n
	}
	if acc.AllowsSeal(policy.SealReveal) {
		n, err := strconv.Atoi(strings.TrimSpace(f.MaxReveals))
		if err != nil || n < 1 || n > policy.SealMaxRevealsCeiling {
			return fmt.Sprintf("Give the reveals per day, from 1 to %d: each shows you a plaintext here.", policy.SealMaxRevealsCeiling)
		}
		acc.SealMaxRevealsPerDay = n
	}
	if f.RequireTicket {
		if !acc.AllowsSeal(policy.SealEncrypt) && !acc.AllowsSeal(policy.SealMatch) && !acc.AllowsSeal(policy.SealReveal) {
			return "Requiring a single-use ticket applies only when encrypt, match or reveal is ticked."
		}
		acc.SealRequireTicket = true
	}
	return ""
}

func formFromAccess(role, service string, acc policy.Access, on bool) cellForm {
	// A service not granted yet opens ready for full access: switched on,
	// every method, every path, no limit. Saving is all it takes.
	f := cellForm{Role: role, Service: service, On: true, Mode: "full", Paths: "/"}
	if !on {
		return f
	}
	f.Paths = strings.Join(acc.Paths, "\n")
	if acc.DailyRequests > 0 {
		f.Daily = strconv.Itoa(acc.DailyRequests)
	}
	if acc.BitcoinMaxSatsPerTx > 0 {
		f.MaxSatsTx = strconv.FormatInt(acc.BitcoinMaxSatsPerTx, 10)
	}
	if acc.BitcoinMaxSatsPerDay > 0 {
		f.MaxSatsDay = strconv.FormatInt(acc.BitcoinMaxSatsPerDay, 10)
	}
	f.SealOps = slices.Clone(acc.SealOps)
	if acc.SealMaxEncryptsPerDay > 0 {
		f.MaxEncrypts = strconv.Itoa(acc.SealMaxEncryptsPerDay)
	}
	if acc.SealMaxMatchesPerDay > 0 {
		f.MaxMatches = strconv.Itoa(acc.SealMaxMatchesPerDay)
	}
	if acc.SealMaxRevealsPerDay > 0 {
		f.MaxReveals = strconv.Itoa(acc.SealMaxRevealsPerDay)
	}
	f.RequireTicket = acc.SealRequireTicket
	if acc.EVM != nil {
		f.EVMOrder = true
		f.EVMDeposit = acc.EVM.Deposit
		f.EVMExchange = acc.EVM.Exchange
		f.EVMTokenID = acc.EVM.TokenID
		f.EVMSide = acc.EVM.Side
		f.EVMMakerAmount = strconv.FormatInt(acc.EVM.MakerAmount, 10)
		f.EVMTakerAmount = strconv.FormatInt(acc.EVM.TakerAmount, 10)
		f.EVMMaxDaily = strconv.FormatInt(acc.EVM.MaxDaily, 10)
		if acc.Expires != nil {
			f.EVMCurrentExpires = acc.Expires.UTC().Format("2006-01-02 15:04:05 UTC")
		}
	} else if acc.Expires != nil {
		f.Expires = acc.Expires.UTC().Format(time.DateOnly)
	}
	switch {
	case len(acc.Methods) == 0:
		f.Mode, f.Methods = "custom", []string{"GET", "HEAD", "POST"}
	case sameSet(acc.Methods, readMethods):
		f.Mode = "read"
	case sameSet(acc.Methods, fullMethods):
		f.Mode = "full"
	default:
		f.Mode, f.Methods = "custom", inOrder(acc.Methods)
	}
	return f
}

// access turns the posted form into an Access. The policy checks the rest
// (path shapes) when the whole access list is validated.
func (f cellForm) access(now time.Time) (policy.Access, error) {
	var acc policy.Access
	switch f.Mode {
	case "read":
		acc.Methods = slices.Clone(readMethods)
	case "full":
		acc.Methods = slices.Clone(fullMethods)
	case "custom":
		acc.Methods = inOrder(f.Methods)
		if len(acc.Methods) != len(f.Methods) || len(acc.Methods) == 0 {
			return acc, errors.New("Pick at least one method from the list.")
		}
	default:
		return acc, errors.New("Choose read only, full or custom methods.")
	}
	for _, line := range strings.Split(f.Paths, "\n") {
		if p := strings.TrimSpace(line); p != "" {
			acc.Paths = append(acc.Paths, p)
		}
	}
	if len(acc.Paths) == 0 {
		return acc, errors.New("Give at least one path; / allows every path.")
	}
	if d := strings.TrimSpace(f.Daily); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 {
			return acc, errors.New("The daily limit must be a whole number, 0 or more (0 or empty: no limit).")
		}
		acc.DailyRequests = n
	}
	for _, limit := range []struct {
		text string
		into *int64
	}{{f.MaxSatsTx, &acc.BitcoinMaxSatsPerTx}, {f.MaxSatsDay, &acc.BitcoinMaxSatsPerDay}} {
		if t := strings.TrimSpace(limit.text); t != "" {
			n, err := strconv.ParseInt(t, 10, 64)
			if err != nil || n < 0 {
				return acc, errors.New("The sats limits must be whole numbers, 0 or more (0 or empty: no limit).")
			}
			*limit.into = n
		}
	}
	if e := strings.TrimSpace(f.Expires); e != "" {
		t, err := time.Parse(time.DateOnly, e)
		if err != nil {
			return acc, errors.New("The end date must look like 2026-12-31.")
		}
		if !t.After(now) {
			return acc, errors.New("The end date must be after today (UTC).")
		}
		acc.Expires = &t
	}
	return acc, nil
}

func (b *Backend) cellPage(w http.ResponseWriter, r *http.Request, sid string) {
	role, service := r.PathValue("role"), r.PathValue("service")
	if service == "-" { // "Add a service" without JavaScript: ?service=NAME
		http.Redirect(w, r, "/access/"+url.PathEscape(role)+"/"+url.PathEscape(r.URL.Query().Get("service")), http.StatusSeeOther)
		return
	}
	cfg := b.Proxy.Config()
	rl, ok := cfg.Roles[role]
	if _, known := cfg.Services[service]; !ok || !known {
		b.notFound(w, sid)
		return
	}
	// Access through a whole-project grant opens with that grant's limits, so
	// saving the form unchanged keeps them rather than widening to full access.
	acc, on := cfg.AccessFor(rl, service)
	f := formFromAccess(role, service, acc, on)
	if cfg.Services[service].Auth == policy.AuthEVM {
		if !on {
			f.Mode = "custom"
			f.Methods = slices.Clone(evmOrderMethods)
			f.Paths = "/address\n/order\n/orders"
		}
		if f.EVMSide == "" {
			f.EVMSide = "BUY"
		}
		if f.EVMExchange == "" {
			f.EVMExchange = "position"
		}
		if f.EVMTakerAmount == "" {
			f.EVMTakerAmount = strconv.FormatInt(evmExactTakerAmount, 10)
		}
		if f.EVMTTLMinutes == "" {
			f.EVMTTLMinutes = "10"
		}
	}
	b.renderCell(w, sid, http.StatusOK, f, "")
}

func (b *Backend) renderCell(w http.ResponseWriter, sid string, status int, f cellForm, msg string) {
	// Via: the agent reaches this service through a whole-project grant.
	cfg := b.Proxy.Config()
	via := ""
	if rl, ok := cfg.Roles[f.Role]; ok {
		if _, own := rl.Access[f.Service]; !own {
			if _, ok := cfg.AccessFor(rl, f.Service); ok {
				via = cfg.Services[f.Service].Project
			}
		}
	}
	svc := cfg.Services[f.Service]
	isEVM := svc.Auth == policy.AuthEVM
	evmSigner, evmSignerErr := "", ""
	if isEVM {
		keys, err := store.Load(b.StorePath)
		if err != nil {
			evmSignerErr = "The key store could not be read."
		} else {
			evmSigner, evmSignerErr = evmAddressOf(keys, svc.Key)
		}
	}
	b.render(w, status, "cell", sid, map[string]any{"Form": f, "Error": msg, "AllMethods": fullMethods, "Via": via,
		"Bitcoin": svc.Auth == policy.AuthBitcoinPSBTSign, "Mainnet": svc.BitcoinMainnet(),
		"MainnetMaxTx": policy.BitcoinMainnetMaxSatsPerTx, "MainnetMaxDay": policy.BitcoinMainnetMaxSatsPerDay,
		"Seal": svc.Auth == policy.AuthAESGCMSeal, "SealOps": policy.SealOps, "SealMaxReveals": policy.SealMaxRevealsCeiling,
		"EVM": isEVM, "EVMExchanges": evmExchanges, "EVMOrderSeconds": int(evm.OrderLifetime / time.Second),
		"EVMNotifyReady": cfg.Notify != nil, "EVMSigner": evmSigner, "EVMSignerError": evmSignerErr,
		"EVMMaxMaker": evmMaxMakerAmount, "EVMMakerStep": evmMakerStep, "EVMExactTaker": evmExactTakerAmount,
		"EVMMaxDaily": evmMaxDailyCap, "EVMMinTTL": evmMinTTLMinutes, "EVMMaxTTL": evmMaxTTLMinutes})
}

func (b *Backend) saveCell(w http.ResponseWriter, r *http.Request, sid string) {
	f := cellForm{
		Role: r.PathValue("role"), Service: r.PathValue("service"), On: r.PostFormValue("on") == "yes",
		Mode: r.PostFormValue("mode"), Methods: r.PostForm["method"], Paths: r.PostFormValue("paths"),
		Daily: r.PostFormValue("daily"), Expires: r.PostFormValue("expires"),
		MaxSatsTx: r.PostFormValue("max_sats_tx"), MaxSatsDay: r.PostFormValue("max_sats_day"),
		SealOps: r.PostForm["seal_op"], MaxEncrypts: r.PostFormValue("max_encrypts"), MaxMatches: r.PostFormValue("max_matches"), MaxReveals: r.PostFormValue("max_reveals"),
		RequireTicket: r.PostFormValue("seal_require_ticket") == "yes",
		EVMOrder:      r.PostFormValue("evm_order") == "yes",
		EVMDeposit:    r.PostFormValue("evm_deposit"), EVMExchange: r.PostFormValue("evm_exchange"),
		EVMTokenID: r.PostFormValue("evm_token_id"), EVMSide: r.PostFormValue("evm_side"),
		EVMMakerAmount: r.PostFormValue("evm_maker_amount"), EVMTakerAmount: r.PostFormValue("evm_taker_amount"),
		EVMMaxDaily: r.PostFormValue("evm_max_daily"), EVMTTLMinutes: r.PostFormValue("evm_ttl_minutes"),
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		b.renderCell(w, sid, http.StatusForbidden, f, "Enter your dashboard password to change access.")
		return
	}
	var acc policy.Access
	if f.On {
		if f.EVMOrder {
			f.Expires = ""
		}
		var err error
		if acc, err = f.access(b.Now()); err != nil {
			b.renderCell(w, sid, http.StatusBadRequest, f, err.Error())
			return
		}
	}
	b.Mu.Lock()
	defer b.Mu.Unlock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	rl, ok := next.Roles[f.Role]
	if _, known := next.Services[f.Service]; !ok || !known {
		b.notFound(w, sid)
		return
	}
	if rl.Access == nil {
		rl.Access = map[string]policy.Access{}
	}
	if f.On && next.Services[f.Service].Auth == policy.AuthAESGCMSeal {
		if msg := f.sealAccess(&acc); msg != "" {
			b.renderCell(w, sid, http.StatusBadRequest, f, msg)
			return
		}
	}
	if f.On && next.Services[f.Service].Auth == policy.AuthEVM {
		if f.EVMOrder {
			keys, err := store.Load(b.StorePath)
			if err != nil {
				b.fail(w, sid, err)
				return
			}
			cfg := &policy.Config{Rules: b.rules(), AccessList: next}
			g, msg := f.evmAccess(&acc, cfg, keys, next.Services[f.Service].Key, r.PostFormValue("confirm_service"), b.Now())
			if msg != "" {
				b.renderCell(w, sid, http.StatusBadRequest, f, msg)
				return
			}
			acc.EVM = g
		} else {
			acc.EVM = nil
		}
	}
	before, had := rl.Access[f.Service]
	if f.On {
		rl.Access[f.Service] = acc
	} else {
		delete(rl.Access, f.Service)
	}
	next.Roles[f.Role] = rl
	if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
		b.renderCell(w, sid, http.StatusBadRequest, f, err.Error())
		return
	}
	// Creating or raising a mainnet grant also takes the service name and
	// the daily limit typed out (owner, 2026-11-26); lowering or removing
	// one takes the password only.
	if f.On && next.Services[f.Service].BitcoinMainnet() && raisesMainnetGrant(before, had, acc, b.Now()) {
		if msg := mainnetConfirmProblem(f.Service, acc.BitcoinMaxSatsPerDay, r.PostFormValue("confirm_service"), r.PostFormValue("confirm_daily")); msg != "" {
			b.renderCell(w, sid, http.StatusBadRequest, f, msg)
			return
		}
	}
	if err := b.saveAndApply(next); err != nil {
		b.fail(w, sid, err)
		return
	}
	fields := map[string]any{"role": f.Role, "service": f.Service, "on": f.On}
	if f.On {
		fields["methods"], fields["paths"], fields["daily_requests"] = acc.Methods, acc.Paths, acc.DailyRequests
		if acc.BitcoinMaxSatsPerTx > 0 || acc.BitcoinMaxSatsPerDay > 0 {
			fields["bitcoin_max_sats_per_tx"], fields["bitcoin_max_sats_per_day"] = acc.BitcoinMaxSatsPerTx, acc.BitcoinMaxSatsPerDay
		}
		if len(acc.SealOps) > 0 {
			fields["seal_ops"], fields["seal_max_encrypts_per_day"], fields["seal_max_matches_per_day"], fields["seal_max_reveals_per_day"], fields["seal_require_ticket"] =
				acc.SealOps, acc.SealMaxEncryptsPerDay, acc.SealMaxMatchesPerDay, acc.SealMaxRevealsPerDay, acc.SealRequireTicket
		}
		if acc.EVM != nil {
			fields["evm_order"] = true
			fields["evm_signer"] = acc.EVM.Signer
			fields["evm_deposit"] = acc.EVM.Deposit
			fields["evm_exchange"] = acc.EVM.Exchange
			fields["evm_token_id"] = acc.EVM.TokenID
			fields["evm_side"] = acc.EVM.Side
			fields["evm_maker_amount"] = acc.EVM.MakerAmount
			fields["evm_taker_amount"] = acc.EVM.TakerAmount
			fields["evm_max_daily"] = acc.EVM.MaxDaily
			if acc.Expires != nil {
				fields["expires"] = acc.Expires.UTC().Format(time.RFC3339)
			}
		} else if acc.Expires != nil {
			fields["expires"] = acc.Expires.Format(time.DateOnly)
		}
	}
	b.Admin.Audit("access_changed", sid, fields)
	if f.On && !reflect.DeepEqual(before, acc) {
		if !had || before.Expired(b.Now()) {
			b.Proxy.NotifyApproval(f.Role, "", "Keyring granted access to "+f.Service+".")
		} else {
			b.Proxy.NotifyApproval(f.Role, "", "Keyring updated access to "+f.Service+". Check the new limits with keyring services.")
		}
	}
	http.Redirect(w, r, "/access?done=saved", http.StatusSeeOther)
}

// saveAndApply writes the access file and swaps it into the proxy with the
// keys as they are on disk. Callers hold b.Mu.
func (b *Backend) saveAndApply(next policy.AccessList) error {
	return b.saveAndApplyChecked(next, nil)
}

// saveAndApplyChecked is saveAndApply with check, when set, run first on
// the keys it puts in force; it may complete next from them (the key a
// proposed service sends), and an error saves nothing. It saves nothing
// either and returns a *policy.StoredKeyError when the change would have a
// service use a stored key it may not, such as a Bitcoin key outside a
// Bitcoin signing service (server.Handler.CheckStoredKeyChange). The keys
// are read, checked, and put in force with the saved file inside the seal
// fence, where every key write of the keyring publishes: the proxy gets the
// store on disk, never a read from before a write that came meanwhile
// (and a reader needs no store lock: a write replaces the file whole).
// Once the file is written nothing can fail, so the file and the running
// config never disagree, and a token shown after a rotation is the one in
// force. The fence also covers the change itself: it can remove or replace
// a seal service or withdraw a grant on one. Callers hold b.Mu, outside any
// SealFence.
func (b *Backend) saveAndApplyChecked(next policy.AccessList, check func(next *policy.AccessList, keys map[string]string) error) error {
	return b.Proxy.SealFence(func() error {
		keys, err := store.Load(b.StorePath)
		if err != nil {
			return err
		}
		if check != nil {
			if err := check(&next, keys); err != nil {
				return err
			}
		}
		if err := b.Proxy.CheckStoredKeyChange(next, keys); err != nil {
			return err
		}
		cfg, err := policy.SaveAccess(b.rules(), next)
		if err != nil {
			return err
		}
		b.Proxy.Swap(cfg, keys)
		return nil
	})
}

// saveChecked saves next like saveAndApply when the service name, as next
// has it, works with the keys it puts in force; otherwise it returns the
// message to show and saves nothing. Refused are a service other than a
// Bitcoin signing service that would use a Bitcoin key, and a
// bitcoin-psbt-sign service whose key does not fit it (another network, a
// WIF key given paths) or that another service signs with on the other side
// of mainnet: validation does not read the store, so that would otherwise
// show only on the first PSBT. Callers hold b.Mu and have validated next.
func (b *Backend) saveChecked(next policy.AccessList, name string) (string, error) {
	var msg string
	err := b.saveAndApplyChecked(next, func(_ *policy.AccessList, keys map[string]string) error {
		svc := next.Services[name]
		if svc.Auth != policy.AuthEVM {
			for _, k := range svc.KeyNames() {
				if base, _ := store.SplitPart(k); evmHeld(keys, base) {
					msg = k + " holds an EVM key: it can only be used by its EVM service. Nothing was saved."
					return errRefused
				}
			}
		}
		switch svc.Auth {
		case policy.AuthBitcoinPSBTSign:
			if msg = bitcoinKeyProblem(next, name, keys); msg != "" {
				return errRefused
			}
		case policy.AuthR2TempCredentials:
			if msg = r2KeyFormatProblem(keys[svc.Key]); msg != "" {
				return errRefused
			}
		}
		return nil
	})
	if errors.Is(err, errRefused) {
		return msg, nil
	}
	if refused := (*policy.StoredKeyError)(nil); errors.As(err, &refused) {
		return refused.Error(), nil
	}
	return "", err
}

func (b *Backend) newAgentPage(w http.ResponseWriter, r *http.Request, sid string) {
	b.render(w, http.StatusOK, "newagent", sid, map[string]any{})
}

func (b *Backend) addAgent(w http.ResponseWriter, r *http.Request, sid string) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	// fingerprint: the SHA-256 of a token made on the calling machine
	// (keyring new-token). Then no token is shown here or ever leaves it.
	fingerprint := strings.ToLower(strings.TrimSpace(r.PostFormValue("fingerprint")))
	again := func(status int, msg string) {
		b.render(w, status, "newagent", sid, map[string]any{"Name": name, "Fingerprint": fingerprint, "Error": msg})
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to add an agent.")
		return
	}
	b.Mu.Lock()
	defer b.Mu.Unlock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	if _, taken := next.Roles[name]; taken {
		again(http.StatusConflict, "An agent with this name exists. Open it to make a new token.")
		return
	}
	token, sha := "", fingerprint
	if sha == "" {
		if token, sha, err = policy.NewToken(); err != nil {
			b.fail(w, sid, err)
			return
		}
	} else if !fingerprintShape.MatchString(sha) {
		again(http.StatusBadRequest, "The fingerprint must be the 64-character sha256 that keyring new-token prints.")
		return
	}
	next.Roles[name] = policy.Role{TokenSHA256: sha, Access: map[string]policy.Access{}}
	if !policy.ValidRoleName(name) {
		again(http.StatusBadRequest, "The name must be letters, digits, dot, dash or underscore, starting with a letter or digit.")
		return
	}
	for other, rl := range next.Roles {
		if other != name && rl.TokenSHA256 == sha {
			again(http.StatusConflict, "Agent "+other+" already uses this token. Make a new token with keyring new-token.")
			return
		}
	}
	if err := (&policy.Config{Rules: b.rules(), AccessList: next}).Validate(); err != nil {
		again(http.StatusBadRequest, err.Error())
		return
	}
	if err := b.saveAndApply(next); err != nil {
		b.fail(w, sid, err)
		return
	}
	b.Admin.Audit("agent_added", sid, map[string]any{"role": name, "own_token": token == ""})
	if token == "" {
		http.Redirect(w, r, "/agents/"+url.PathEscape(name)+"?done=added", http.StatusSeeOther)
		return
	}
	b.showToken(w, sid, name, token, false)
}

var fingerprintShape = regexp.MustCompile(`^[0-9a-f]{64}$`)

// showToken is the only response that ever contains the token.
func (b *Backend) showToken(w http.ResponseWriter, sid, role, token string, replaced bool) {
	b.render(w, http.StatusOK, "token", sid, map[string]any{
		"Role": role, "Token": token, "Replaced": replaced, "File": tokenDir + "/" + role + ".token",
	})
}

var agentErrors = map[string]string{
	"password": "Enter your dashboard password.",
	"confirm":  "Tick the box to revoke the agent.",
	"stale":    "The token was already replaced (was the page sent twice?). Nothing changed; make a new one if you need it.",
}

func (b *Backend) agentPage(w http.ResponseWriter, r *http.Request, sid string) {
	role := r.PathValue("role")
	cfg := b.Proxy.Config()
	rl, ok := cfg.Roles[role]
	if !ok {
		b.notFound(w, sid)
		return
	}
	type svcRow struct{ Service, Label, Via string }
	grants := cfg.Grants(rl)
	var services []svcRow
	for _, s := range sortedNames(grants) {
		label := methodsLabel(grants[s].Methods)
		if cfg.Services[s].Auth == policy.AuthEVM {
			label = evmGrantSummary(grants[s])
		}
		row := svcRow{Service: s, Label: label}
		if _, own := rl.Access[s]; !own {
			row.Via = cfg.Services[s].Project
		}
		services = append(services, row)
	}
	var off []string
	for _, s := range sortedNames(cfg.Services) {
		if _, on := grants[s]; !on {
			off = append(off, s)
		}
	}
	expires := ""
	if rl.Expires != nil {
		expires = rl.Expires.UTC().Format(time.DateOnly)
	}
	b.render(w, http.StatusOK, "agent", sid, map[string]any{
		"Role": role, "Services": services, "Off": off, "Expires": expires, "Ended": rl.Expired(b.Now()),
		"ProjectGrants": sortedNames(rl.Projects),
		"File":          tokenDir + "/" + role + ".token", "Current": rl.TokenSHA256[:12],
		"Error": agentErrors[r.URL.Query().Get("error")], "Added": r.URL.Query().Get("done") == "added",
		"AuditRead": rl.AuditRead, "AuditSaved": r.URL.Query().Get("done") == "audit",
		"UsageRead": rl.UsageRead, "UsageSaved": r.URL.Query().Get("done") == "usage",
	})
}

// setRoleRead allows or stops something the agent may read about every agent:
// the audit search (owner, 2026-11-15) or the call counts. Per agent, off by
// default; event is audited and done names the saved notice.
func (b *Backend) setRoleRead(event, done string, field func(*policy.Role) *bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, sid string) {
		b.saveRoleRead(w, r, sid, event, done, field)
	}
}

func (b *Backend) saveRoleRead(w http.ResponseWriter, r *http.Request, sid, event, done string, field func(*policy.Role) *bool) {
	role := r.PathValue("role")
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		http.Redirect(w, r, "/agents/"+role+"?error=password", http.StatusSeeOther)
		return
	}
	allow := r.PostFormValue("allow") == "yes"
	b.Mu.Lock()
	defer b.Mu.Unlock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	rl, ok := next.Roles[role]
	if !ok {
		b.notFound(w, sid)
		return
	}
	if on := field(&rl); *on != allow {
		*on = allow
		next.Roles[role] = rl
		if err := b.saveAndApply(next); err != nil {
			b.fail(w, sid, err)
			return
		}
		b.Admin.Audit(event, sid, map[string]any{"role": role, "allowed": allow})
		if allow {
			permission := "the audit log"
			if done == "usage" {
				permission = "all agents' call counts"
			}
			b.Proxy.NotifyApproval(role, "", "Keyring granted access to "+permission+".")
		}
	}
	http.Redirect(w, r, "/agents/"+role+"?done="+done, http.StatusSeeOther)
}

func (b *Backend) newAgentToken(w http.ResponseWriter, r *http.Request, sid string) {
	role := r.PathValue("role")
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		http.Redirect(w, r, "/agents/"+role+"?error=password", http.StatusSeeOther)
		return
	}
	b.Mu.Lock()
	defer b.Mu.Unlock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	rl, ok := next.Roles[role]
	if !ok {
		b.notFound(w, sid)
		return
	}
	// The form names the token it replaces, so a form sent twice (a reload
	// of the result page) cannot silently replace the token just shown.
	if cur := r.PostFormValue("current"); len(cur) != 12 || !strings.HasPrefix(rl.TokenSHA256, cur) {
		http.Redirect(w, r, "/agents/"+role+"?error=stale", http.StatusSeeOther)
		return
	}
	token, sha, err := policy.NewToken()
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	rl.TokenSHA256 = sha
	next.Roles[role] = rl
	if err := b.saveAndApply(next); err != nil {
		b.fail(w, sid, err)
		return
	}
	b.Admin.Audit("token_replaced", sid, map[string]any{"role": role})
	b.showToken(w, sid, role, token, true)
}

func (b *Backend) revokeAgent(w http.ResponseWriter, r *http.Request, sid string) {
	role := r.PathValue("role")
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		http.Redirect(w, r, "/agents/"+role+"?error=password", http.StatusSeeOther)
		return
	}
	if r.PostFormValue("confirm") != "yes" {
		http.Redirect(w, r, "/agents/"+role+"?error=confirm", http.StatusSeeOther)
		return
	}
	b.Mu.Lock()
	defer b.Mu.Unlock()
	next, err := policy.LoadAccess(b.rules().AccessFile)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	if _, ok := next.Roles[role]; !ok {
		b.notFound(w, sid)
		return
	}
	delete(next.Roles, role)
	if err := b.saveAndApply(next); err != nil {
		b.fail(w, sid, err)
		return
	}
	b.Admin.Audit("agent_revoked", sid, map[string]any{"role": role})
	http.Redirect(w, r, "/access?done=revoked", http.StatusSeeOther)
}

func (b *Backend) notFound(w http.ResponseWriter, sid string) {
	b.render(w, http.StatusNotFound, "error", sid, map[string]any{"Error": "Not found."})
}
