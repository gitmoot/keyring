// Command keyring holds API keys and makes API calls on behalf of agents, so
// the agents never see a key.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gitmoot/keyring/internal/admin"
	"github.com/gitmoot/keyring/internal/consent"
	dashboardpkg "github.com/gitmoot/keyring/internal/dashboard"
	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/r2"
	"github.com/gitmoot/keyring/internal/relay"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/server"
	"github.com/gitmoot/keyring/internal/store"
)

const usage = `Usage:
  keyring cloudflare-import-client --relay-base URL --account ID --worker NAME --keyring-id ID
                                             preflight with --check-only; initial opaque pipe import with --exclusive-writer
  keyring session-verify --polygon-socket SOCKET
                                             read verified public owner address from stdin; no key or enrollment
  keyring session-worker --dir DIR --maker-uid UID --owner ADDRESS --wallet ADDRESS --polygon-socket SOCKET
                                             start an inactive Linux CLOB signer with a fresh memory-only key
  keyring session-owner --action authorize|revoke --config FILE --store FILE --service NAME --wallet ADDRESS --signer ADDRESS ...
                                             owner-only Deposit Wallet session control (see docs/signing.md)
  keyring serve --config FILE --store FILE   run the keyring
  keyring instance --admin-listen ADDR --admin-token-sha256 HEX [--state FILE] [--audit FILE] [--container]
                                             run one person's keyring, configured only through its admin
                                             API, its state sealed with a data key from the supervisor
  keyring check --config FILE [--store FILE] check the rules and access file (and which keys are missing)
  keyring migrate --config FILE --access FILE move services and roles from an old rules file into an access file
  keyring enable-dashboard --config FILE [--admin-listen 127.0.0.1:7702] [--https-host NAME --device IP ...]
                                             turn the dashboard on (loopback only; kept if already on)
  keyring admin-password --config FILE [--if-missing]
                                             set the dashboard password (asked twice, not shown)
  keyring set --store FILE [--config FILE] [--file PATH] NAME
                                             add or replace a key; --file imports up to 1 MiB without echo;
                                             a Bitcoin key needs --config, to check only a Bitcoin signing
                                             service uses it
  keyring delete --store FILE NAME           remove a key
  keyring list --store FILE                  print key names (never values)
  keyring minisign-keygen --store FILE NAME  make a new Ed25519 signing key in the store (never shown) and
                                             print its minisign public key
  keyring bitcoin-import --config FILE --store FILE --network mainnet|regtest|testnet|signet NAME
                                             import a Bitcoin tprv/xprv, WIF or BIP39 seed phrase from stdin (never shown)
                                             and print its fingerprint and first receive addresses
  keyring new-token                          make a role token and its hash for the rules file
  keyring request --upstream URL --role NAME --service S [--service S ...] [--project P ...] [--note TEXT] [--new TOKENS_DIR]
                                             ask the owner for full access to services (approved in the dashboard);
                                             --new only for a role the keyring does not know yet (makes its token)
  keyring request --upstream URL --role NAME --new-service NAME --base URL --auth bearer|header|query
        [--header NAME | --param NAME | --scheme WORD] [--service S ...] [--note TEXT] [--new TOKENS_DIR]
                                             propose a new service; the owner picks its key when approving
  keyring request --upstream URL --role NAME --new-service NAME --auth r2-temp-credentials
        --r2-account ID --r2-bucket NAME --r2-prefix PREFIX/ --r2-permission object-read-only|object-read-write
        [--r2-ttl 900] [--r2-jurisdiction eu|fedramp] [--note TEXT] [--new TOKENS_DIR]
                                             propose an R2 temporary-credentials service; the owner enters its key
  keyring request --upstream URL --role NAME --new-service NAME --base URL --auth oauth2-client-credentials
        --token-url URL [--client-id ID] [--token-scope SCOPE] [--token-body form|json] [--note TEXT] [--new TOKENS_DIR]
                                             propose an OAuth client-credentials service; the owner enters its secret,
                                             and the client ID too when it is left out
        --methods GET[,POST ...] --path /PATH [--path ...] [--daily N]
                                             with any --new-service except R2 and Bitcoin: ask for this access only,
                                             which approving then grants, instead of full access
  keyring services --role NAME [--relay http://127.0.0.1:7700] [--search TEXT] [--details] [--json]
                                             list or search the services (name, provider, kind, whether
                                             the role may use them and how; --details adds settings and
                                             pool health); without --role, --upstream URL lists what a
                                             new agent may ask for
  keyring store-key --role NAME --service S [--relay http://127.0.0.1:7700]
                                             store the initial API key for an empty service the role
                                             was approved for (write-only; value from stdin only)
  keyring relay --listen 127.0.0.1:7700 --upstream URL --tokens DIR
        [--uid-role ACCOUNT=ROLE ...]
        [--notify-listen IP:PORT --notify-allow IP [--notify-allow IP ...] --notify-token-file FILE [--gram-command PATH] [--notify-spool DIR]]
                                             on the agent machine: forward /<role>/<service>/... to the keyring;
                                             with --uid-role, lock each listed local account to its own role (Linux);
                                             with --notify-listen, send owner notices with herdr gram send;
                                             --notify-spool queues approvals for the named seat
  keyring upgrade [--version vX.Y.Z]        on the Mac, as root (sudo keyring-upgrade): install the latest
                                             release from GitHub after checking its SHA-256 (or go to vX.Y.Z)
  keyring version                            print this build's release tag
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	if cmd == "session-worker" || cmd == "session-owner" || cmd == "session-verify" {
		return runSession(cmd, rest, stdin, stdout, stderr)
	}
	if cmd == "cloudflare-import-client" {
		return runCloudflareClientImport(rest, stdin, stdout, stderr)
	}
	fs := flag.NewFlagSet("keyring "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "rules file")
	storePath := fs.String("store", "", "key store file")
	accessPath := fs.String("access", "", "migrate: absolute path of the access file to create")
	listen := fs.String("listen", "127.0.0.1:7700", "relay: loopback address to listen on")
	upstream := fs.String("upstream", "", "relay: keyring URL, e.g. http://192.0.2.10:7701")
	ifMissing := fs.Bool("if-missing", false, "admin-password: keep a password that is already set")
	adminListen := fs.String("admin-listen", "127.0.0.1:7702", "enable-dashboard: loopback address of the dashboard")
	httpsHost := fs.String("https-host", "", "enable-dashboard: DNS name served by the local HTTPS proxy")
	var devices, services, projects stringList
	role := fs.String("role", "", "request: the agent (role) asking")
	fs.Var(&services, "service", "request: a service to get full access to (repeat)")
	fs.Var(&projects, "project", "request: a whole project to get full access to, services added later included (repeat)")
	note := fs.String("note", "", "request: why, shown to the owner")
	limitMethods := fs.String("methods", "", "request --new-service: ask only for these methods, e.g. GET or GET,POST (with --path)")
	var limitPaths stringList
	fs.Var(&limitPaths, "path", "request --new-service: ask only for this path and below, e.g. /v1/models (repeat; with --methods)")
	limitDaily := fs.Int("daily", 0, "request --new-service: with --methods and --path, at most this many calls per UTC day")
	var proposal requests.NewService
	fs.StringVar(&proposal.Name, "new-service", "", "request: propose a new service with this name")
	fs.StringVar(&proposal.Base, "base", "", "request --new-service: the API's URL, e.g. https://api.example.com/v1")
	fs.StringVar(&proposal.Auth, "auth", "", "request --new-service: bearer, header, query, bitcoin-psbt-sign, r2-temp-credentials or oauth2-client-credentials")
	fs.StringVar(&proposal.Header, "header", "", "request --new-service --auth header: the header carrying the key")
	fs.StringVar(&proposal.Param, "param", "", "request --new-service --auth query: the query parameter carrying the key")
	fs.StringVar(&proposal.Scheme, "scheme", "", "request --new-service --auth bearer: a scheme other than Bearer, e.g. Token")
	tokenURL := fs.String("token-url", "", "request --new-service --auth oauth2-client-credentials: OAuth2 token endpoint URL")
	clientID := fs.String("client-id", "", "request --new-service --auth oauth2-client-credentials: OAuth2 client ID")
	tokenScope := fs.String("token-scope", "", "request --new-service --auth oauth2-client-credentials: optional OAuth2 scope")
	tokenBody := fs.String("token-body", "", "request --new-service --auth oauth2-client-credentials: token request body encoding (form or json, default form)")
	r2Account := fs.String("r2-account", "", "request --new-service --auth r2-temp-credentials: Cloudflare account ID (32 lowercase hex)")
	r2Bucket := fs.String("r2-bucket", "", "request --new-service --auth r2-temp-credentials: R2 bucket name")
	r2Prefix := fs.String("r2-prefix", "", "request --new-service --auth r2-temp-credentials: non-empty key prefix ending in /")
	r2Permission := fs.String("r2-permission", "", "request --new-service --auth r2-temp-credentials: object-read-only or object-read-write")
	r2TTL := fs.Int("r2-ttl", 0, "request --new-service --auth r2-temp-credentials: credential lifetime in seconds (60-900, default 900)")
	r2Jurisdiction := fs.String("r2-jurisdiction", "", "request --new-service --auth r2-temp-credentials: optional jurisdiction (eu or fedramp)")
	relayURL := fs.String("relay", "http://127.0.0.1:7700", "services: the agent machine's relay")
	search := fs.String("search", "", "services: words to look for in names, providers and projects")
	details := fs.Bool("details", false, "services: show non-secret service settings and granted pool health")
	asJSON := fs.Bool("json", false, "services: print the keyring's JSON answer")
	newTokens := fs.String("new", "", "request: a new agent; make or reuse <dir>/<role>.token and send its sha256")
	fs.Var(&devices, "device", "enable-dashboard: IP of a device allowed on --https-host (repeat)")
	tokensDir := fs.String("tokens", "", "relay: directory of <role>.token files (mode 700)")
	var uidRoleSpecs stringList
	fs.Var(&uidRoleSpecs, "uid-role", "relay: lock a local account (name or UID) to one role, ACCOUNT=ROLE (repeat; Linux only)")
	notifyListen := fs.String("notify-listen", "", "relay: IP:port taking the keyring's signature notices (POST /notify)")
	var notifyAllow stringList
	fs.Var(&notifyAllow, "notify-allow", "relay: source IP allowed on --notify-listen (repeat)")
	notifyTokenFile := fs.String("notify-token-file", "", "relay: file holding the notice token (mode 600, the relay user's)")
	gramCommand := fs.String("gram-command", "herdr", "relay: the herdr command, a name looked up in PATH or an absolute path")
	notifySpool := fs.String("notify-spool", "", "relay: private outbox directory for seat approvals")
	upgradeTo := fs.String("version", "", "upgrade: install this release tag instead of the latest")
	secretFile := fs.String("file", "", "set: import a private file verbatim, or /dev/stdin for a protected pipe (up to 1 MiB)")
	adminTokenSHA := fs.String("admin-token-sha256", "", "instance: hex SHA-256 of the supervisor's admin token")
	statePath := fs.String("state", "", "instance: keep the sealed state in this file (default: memory only)")
	network := fs.String("network", "", "bitcoin-import: mainnet, regtest, testnet or signet; request --new-service --auth bitcoin-psbt-sign: regtest, testnet or signet")
	auditPath := fs.String("audit", "", "instance: audit log file (default: stdout)")
	containerMode := fs.Bool("container", false, "instance: run in a container reached only through its supervisor (wildcard listen, no source check)")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if *secretFile != "" && cmd != "set" {
		fmt.Fprintln(stderr, "--file is only supported by keyring set")
		return 2
	}
	need := func(flags ...string) bool {
		for _, f := range flags {
			if (f == "config" && *configPath == "") || (f == "store" && *storePath == "") {
				fmt.Fprintf(stderr, "keyring %s: --%s is required\n", cmd, f)
				return false
			}
		}
		return true
	}
	var err error
	switch cmd {
	case "instance":
		if fs.NArg() != 0 || *adminTokenSHA == "" {
			fmt.Fprintln(stderr, "keyring instance: pass --admin-listen and --admin-token-sha256")
			return 2
		}
		err = runInstance(*adminListen, *adminTokenSHA, *statePath, *auditPath, *containerMode, stdout, stderr)
	case "serve":
		if !need("config", "store") || fs.NArg() != 0 {
			return 2
		}
		err = serve(*configPath, *storePath, stderr)
	case "check":
		if !need("config") || fs.NArg() != 0 {
			return 2
		}
		err = check(*configPath, *storePath, stdout)
	case "migrate":
		if !need("config") || *accessPath == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, "keyring migrate: --config and --access are required")
			return 2
		}
		err = migrate(*configPath, *accessPath, stdout)
	case "enable-dashboard":
		if !need("config") || fs.NArg() != 0 {
			return 2
		}
		var https *policy.AdminHTTPS
		if *httpsHost != "" || len(devices) > 0 {
			https = &policy.AdminHTTPS{Host: *httpsHost, Devices: devices}
		}
		err = enableDashboard(*configPath, *adminListen, https, stdout)
	case "admin-password":
		if !need("config") || fs.NArg() != 0 {
			return 2
		}
		err = setAdminPassword(*configPath, *ifMissing, stdin, stdout, stderr)
	case "set":
		if !need("store") || fs.NArg() != 1 {
			fmt.Fprintln(stderr, "keyring set: pass --store FILE and one NAME")
			return 2
		}
		var value string
		if *secretFile != "" {
			value, err = readSecretFile(*secretFile, stdin)
		} else {
			value, err = readSecret(stdin, stderr, fs.Arg(0))
		}
		if err == nil {
			err = checkBitcoinValue(*configPath, *storePath, fs.Arg(0), value)
		}
		if err == nil {
			err = setKey(*storePath, fs.Arg(0), value)
		}
		if err == nil {
			fmt.Fprintf(stdout, "stored %s\n", fs.Arg(0))
		}
	case "delete":
		if !need("store") || fs.NArg() != 1 {
			return 2
		}
		if err = deleteKey(*storePath, fs.Arg(0)); err == nil {
			fmt.Fprintf(stdout, "deleted %s\n", fs.Arg(0))
		}
	case "list":
		if !need("store") || fs.NArg() != 0 {
			return 2
		}
		var names []string
		if names, err = store.Names(*storePath); err == nil {
			for _, n := range names {
				fmt.Fprintln(stdout, n)
			}
		}
	case "minisign-keygen":
		if !need("store") || fs.NArg() != 1 {
			fmt.Fprintln(stderr, "keyring minisign-keygen: pass --store FILE and one NAME")
			return 2
		}
		err = minisignKeygen(*storePath, fs.Arg(0), stdout)
	case "bitcoin-import":
		if !need("config", "store") || fs.NArg() != 1 {
			fmt.Fprintln(stderr, "keyring bitcoin-import: pass --config FILE, --store FILE, --network and one NAME; the key is read from stdin, never from arguments")
			return 2
		}
		err = bitcoinImport(*configPath, *storePath, *network, fs.Arg(0), stdin, stdout, stderr)
	case "new-token":
		if fs.NArg() != 0 {
			return 2
		}
		var token, sha string
		if token, sha, err = policy.NewToken(); err == nil {
			fmt.Fprintf(stdout, "token:  %s\nsha256: %s\n", token, sha)
			fmt.Fprintln(stderr, "Put the token only on the machine that calls the keyring; put the sha256 in the rules file.")
		}
	case "request":
		if *upstream == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, "keyring request: --upstream, --role and --service are required")
			return 2
		}
		proposal.Network = *network
		r2FlagSet := false
		ccFlagSet := false
		limitFlagSet := false
		fs.Visit(func(f *flag.Flag) {
			if strings.HasPrefix(f.Name, "r2-") {
				r2FlagSet = true
			}
			switch f.Name {
			case "token-url", "client-id", "token-scope", "token-body":
				ccFlagSet = true
			case "methods", "path", "daily":
				limitFlagSet = true
			}
		})
		if r2FlagSet {
			proposal.R2 = &r2.Config{
				AccountID:    *r2Account,
				Bucket:       *r2Bucket,
				Prefix:       *r2Prefix,
				Permission:   *r2Permission,
				TTLSeconds:   *r2TTL,
				Jurisdiction: *r2Jurisdiction,
			}
		}
		if ccFlagSet {
			proposal.ClientCredentials = &policy.ClientCredentials{
				TokenURL: *tokenURL,
				ClientID: *clientID,
				Scope:    *tokenScope,
				Body:     *tokenBody,
			}
		}
		if limitFlagSet {
			proposal.Limits = &requests.Limits{Paths: limitPaths, DailyRequests: *limitDaily}
			for _, m := range strings.Split(*limitMethods, ",") {
				if m = strings.ToUpper(strings.TrimSpace(m)); m != "" {
					proposal.Limits.Methods = append(proposal.Limits.Methods, m)
				}
			}
		}
		var newService *requests.NewService
		if proposal != (requests.NewService{}) {
			if proposal.Name == "" {
				fmt.Fprintln(stderr, "keyring request: --base, --auth, --header, --param, --scheme, --network, --r2-*, --token-*/--client-id and --methods/--path/--daily describe a --new-service NAME")
				return 2
			}
			newService = &proposal
		}
		err = fileRequest(*upstream, *role, services, projects, newService, *note, *newTokens, stdout, stderr)
	case "services":
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "keyring services: takes only flags")
			return 2
		}
		err = listServices(*relayURL, *upstream, *role, *search, *details, *asJSON, stdout)
	case "store-key":
		if fs.NArg() != 0 || *role == "" || len(services) != 1 {
			fmt.Fprintln(stderr, "keyring store-key: pass --role NAME and one --service NAME; the value is read from stdin, never from arguments")
			return 2
		}
		err = storeAgentKeyCLI(*relayURL, *role, services[0], stdin, stdout, stderr)
	case "relay":
		if *upstream == "" || *tokensDir == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, "keyring relay: --upstream and --tokens are required")
			return 2
		}
		notify := relayNotify{listen: *notifyListen, allow: notifyAllow, tokenFile: *notifyTokenFile, gramCommand: *gramCommand, spool: *notifySpool}
		fs.Visit(func(f *flag.Flag) { notify.gramSet = notify.gramSet || f.Name == "gram-command" })
		err = runRelay(*listen, *upstream, *tokensDir, uidRoleSpecs, notify, stderr)
	case "upgrade":
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "keyring upgrade: takes only --version")
			return 2
		}
		err = upgrade(*upgradeTo, stdin, stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
	default:
		fmt.Fprintf(stderr, "keyring: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "keyring %s: %v\n", cmd, err)
		return 1
	}
	return 0
}

func check(configPath, storePath string, stdout io.Writer) error {
	cfg, keys, err := loadConfig(configPath, storePath, false, stdout)
	if err != nil {
		return err
	}
	// An omitted store is not an empty store. Only a store-backed check
	// can reject the key mismatches that serve warns about at startup.
	if storePath != "" {
		if err := cfg.CheckStoredKeys(keys, cfg.NotifyTokenKey()); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "rules ok: %d services, %d roles\n", len(cfg.Services), len(cfg.Roles))
	if cfg.AdminListen != "" {
		fmt.Fprintf(stdout, "dashboard: http://%s\n", cfg.AdminListen)
		if h := cfg.AdminHTTPS; h != nil {
			fmt.Fprintf(stdout, "dashboard https: %s %d devices\n", h.Host, len(h.Devices))
		}
	}
	if storePath == "" {
		return nil
	}
	if missing := missingKeys(cfg, keys); len(missing) > 0 {
		fmt.Fprintf(stdout, "warning: keys not in the store (their services answer 503): %s\n", strings.Join(missing, ", "))
		return nil
	}
	fmt.Fprintln(stdout, "every service's key is in the store")
	return nil
}

func missingKeys(cfg *policy.Config, keys map[string]string) []string {
	var missing []string
	for _, svc := range cfg.Services {
		if svc.KeyPool || svc.Auth == policy.AuthAESGCMSeal {
			// A pool names its key; any stored value of it will do. A seal
			// service's values are its seal keys.
			if len(policy.PoolMembers(svc, keys, nil)) == 0 && len(policy.SealValues(svc, keys, nil)) == 0 {
				missing = append(missing, svc.Key)
			}
			continue
		}
		for _, name := range svc.KeyNames() {
			if keys[name] == "" {
				missing = append(missing, name)
			}
		}
	}
	if name := cfg.NotifyTokenKey(); name != "" && keys[name] == "" {
		missing = append(missing, name)
	}
	sort.Strings(missing)
	return slices.Compact(missing)
}

func serve(configPath, storePath string, stderr io.Writer) error {
	cfg, keys, err := loadConfig(configPath, storePath, true, stderr)
	if err != nil {
		return err
	}
	if missing := missingKeys(cfg, keys); len(missing) > 0 {
		fmt.Fprintf(stderr, "warning: keys not in the store (their services answer 503): %s\n", strings.Join(missing, ", "))
	}
	for _, w := range bitcoinKeyWarnings(cfg, keys) {
		fmt.Fprintln(stderr, w)
	}
	audit, err := openAudit(cfg.AuditLog)
	if err != nil {
		return err
	}
	defer audit.Close()
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	handler := server.New(cfg, keys, audit)
	if err := handler.OpenGoogleHistory(filepath.Join(filepath.Dir(storePath), "google-renewals.json")); err != nil {
		// Keep unrelated services available, but make lost persistence visible.
		// The unsafe/corrupt file is never replaced by an empty history.
		fmt.Fprintf(stderr, "Google renewal history unavailable: %v\n", err)
	}
	if err := handler.OpenBitcoinSpend(server.BitcoinSpendPath(storePath)); err != nil {
		// Kept closed: grants with bitcoin_max_sats_per_day sign nothing
		// until the file is fixed; the file is never replaced.
		fmt.Fprintf(stderr, "bitcoin daily totals unavailable: %v\n", err)
	}
	if err := handler.OpenEVMOrders(storePath); err != nil {
		fmt.Fprintf(stderr, "EVM order tracking unavailable: %v\n", err)
	}
	if err := handler.OpenSeal(storePath); err != nil {
		// Kept closed likewise: capped seal operations, reveals and
		// ticketed calls are refused until the files are fixed.
		fmt.Fprintf(stderr, "seal counts, reveals or tickets unavailable: %v\n", err)
	}
	if err := handler.OpenBitfinexNonces(storePath); err != nil {
		// Kept closed likewise: every Bitfinex call is refused until the
		// file is fixed; it is never replaced.
		fmt.Fprintf(stderr, "bitfinex nonces unavailable: %v\n", err)
	}
	if err := handler.OpenOAuthNotices(storePath); err != nil {
		// Notice state is not a security gate: start empty rather than not start.
		fmt.Fprintf(stderr, "oauth notices state not loaded: %v\n", err)
	}
	handler.StartOAuthMonitor()
	defer handler.CloseOAuthNotices()
	// Stops the hourly reveal pruner when the server stops.
	defer handler.CloseSeal()
	usageFile := usagePath(storePath)
	if rows, err := loadUsage(usageFile); err != nil {
		// Usage is only statistics: start without it rather than not start.
		fmt.Fprintf(stderr, "usage history not loaded: %v\n", err)
	} else {
		handler.RestoreUsage(rows)
	}
	defer func() {
		if err := saveUsage(usageFile, handler.Usage()); err != nil {
			fmt.Fprintf(stderr, "usage not saved: %v\n", err)
		}
	}()
	// changes serializes the dashboard's writes, consent links and the
	// SIGHUP reload.
	changes := &sync.Mutex{}
	metaPath := metaPathOf(storePath)
	// Key pools try a key's values in the list order the dashboard keeps.
	if order, labels, err := dashboardpkg.ValueMeta(metaPath); err != nil {
		fmt.Fprintf(stderr, "key value order not loaded (key pools use name order): %v\n", err)
	} else {
		handler.SetValueMeta(order, labels)
	}
	keysWriter := storeKeys{path: storePath, metaPath: metaPath, mu: changes, proxy: handler}
	handler.SetOAuthRefreshSaver(keysWriter.RotateRefreshToken)
	handler.SetAgentKeySaver(keysWriter.StoreAgentKey)
	var consentSrv *consent.Server
	var links dashboardpkg.LinkMaker
	if cfg.Consent != nil {
		consentSrv = consent.New(handler.Config, keysWriter, audit)
		consentSrv.SetRefreshExpiryRecorder(handler.RecordOAuthRefreshExpiry)
		links = consentSrv
	}
	var dashBackend *dashboardpkg.Backend
	dashboard, dashboardSrv, err := startDashboard(cfg, audit, stderr, func(a *admin.Server) {
		reqs := requests.Open(filepath.Join(filepath.Dir(storePath), "requests.json"))
		handler.SetRequests(reqs)
		dashBackend = &dashboardpkg.Backend{
			Mu: changes, StorePath: storePath, MetaPath: metaPath, Requests: reqs,
			Proxy: handler, Admin: a, Links: links, Version: version,
		}
		dashboardpkg.Register(dashBackend)
		mountConsentOnDashboard(cfg, a, consentSrv, stderr)
	})
	if err != nil {
		return err
	}
	if dashBackend != nil {
		defer dashBackend.StopDeviceFlows()
	}
	if dashboardSrv != nil {
		defer dashboardSrv.Close()
	}
	consentSrvs, err := startConsent(cfg, consentSrv, stderr)
	if err != nil {
		return err
	}
	for _, s := range consentSrvs {
		defer s.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// SIGHUP re-reads the access file, rules and keys without a restart.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	rl := reloader{configPath: configPath, storePath: storePath, fixed: cfg.Rules, handler: handler, dashboard: dashboard, mu: changes}
	saveTick := time.NewTicker(time.Minute)
	defer saveTick.Stop()
	// The final usage save (deferred above) must come after both the loop
	// below and in-flight requests are done: a tick save still running could
	// rename older counts over it, and a request still running would record
	// its call after it.
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-saveTick.C:
				if err := saveUsage(usageFile, handler.Usage()); err != nil {
					fmt.Fprintf(stderr, "usage not saved: %v\n", err)
				}
			case <-hup:
				next, keys, err := rl.reload()
				var missing []string
				if err == nil {
					missing = missingKeys(next, keys)
				}
				fmt.Fprintln(stderr, reloadMessage(next, err, missing))
				if err == nil {
					for _, w := range bitcoinKeyWarnings(next, keys) {
						fmt.Fprintln(stderr, w)
					}
				}
			}
		}
	}()
	fmt.Fprintf(stderr, "keyring listening on %s: %d services, %d roles\n", cfg.Listen, len(cfg.Services), len(cfg.Roles))
	// serveTracked closes the listener on signal and waits for in-flight
	// calls (including hijacked WebSockets and tunnels) to finish or be cut
	// before returning, so deferred audit/usage writes run after every call.
	// With the drain, not after it: both must fit in its budget.
	context.AfterFunc(ctx, handler.StopOAuthMonitor)
	serveErr := serveTracked(ctx, stop, listener, handler, defaultDrainLimits, stderr)
	<-loopDone
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

func runRelay(listen, upstreamURL, tokensDir string, uidRoleSpecs []string, notify relayNotify, stderr io.Writer) error {
	// Register SIGHUP before loading so a reload right after start cannot kill the relay.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveRelay(ctx, listen, upstreamURL, tokensDir, uidRoleSpecs, notify, hup, stderr)
}

func serveRelay(ctx context.Context, listen, upstreamURL, tokensDir string, uidRoleSpecs []string, notify relayNotify, hup <-chan os.Signal, stderr io.Writer) error {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() {
		return fmt.Errorf("--listen %q: the relay must listen on a loopback address", listen)
	}
	upstream, err := relay.CheckUpstream(upstreamURL)
	if err != nil {
		return err
	}
	var uidRoles map[uint32]string
	if len(uidRoleSpecs) > 0 {
		if err := relay.SelfTestPeerUID(listen); err != nil {
			return err
		}
		uidRoles, err = relay.ParseUIDRoles(uidRoleSpecs)
		if err != nil {
			return err
		}
		if err := relay.CheckSubUIDs(uidRoles); err != nil {
			return err
		}
	}
	tokens, err := relay.LoadTokens(tokensDir)
	if err != nil {
		return err
	}
	notifySrv, err := notify.server()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	var notifyListener net.Listener
	if notifySrv != nil {
		if notifyListener, err = net.Listen("tcp", notify.listen); err != nil {
			listener.Close()
			return err
		}
	}
	rl := relay.New(upstream, tokens)
	srv := &http.Server{
		Handler:           rl,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	if len(uidRoles) > 0 {
		rl.SetUIDRoles(uidRoles)
		srv.ConnContext = rl.ConnContext
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	hupDone := make(chan struct{})
	go func() {
		defer close(hupDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				_ = reloadTokens(tokensDir, rl, func(format string, args ...any) {
					fmt.Fprintf(stderr, format+"\n", args...)
				})
			}
		}
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		if notifySrv != nil {
			_ = notifySrv.Shutdown(shutdown)
		}
	}()
	notifyDone := make(chan error, 1)
	if notifySrv != nil {
		go func() {
			err := notifySrv.Serve(notifyListener)
			stop() // one listener failing stops both
			notifyDone <- err
		}()
	}
	roles := rl.Roles()
	fmt.Fprintf(stderr, "keyring relay on %s -> %s; roles: %s\n", listen, upstream.Host, strings.Join(roles, ", "))
	if notifySrv != nil {
		fmt.Fprintf(stderr, "keyring relay notices on %s from %s -> %s gram send\n", notify.listen, strings.Join(notify.allow, ", "), notify.gramCommand)
	}
	serveErr := srv.Serve(listener)
	stop()
	<-hupDone
	if notifySrv != nil {
		if err := <-notifyDone; serveErr == nil || errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = err
		}
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

// reloadTokens re-reads dir with relay.LoadTokens and swaps the relay's token
// map on success. On error, the previous tokens stay in use and one line is
// logged saying the reload was refused and why (never logging a token).
func reloadTokens(dir string, rl *relay.Relay, logf func(string, ...any)) error {
	tokens, err := relay.LoadTokens(dir)
	if err != nil {
		logf("reload refused, previous tokens kept: %v", err)
		return err
	}
	added, removed, changed := rl.Reload(tokens)
	logf("reloaded: %d roles; added: %s; removed: %s; changed: %s", len(tokens), formatRoleList(added), formatRoleList(removed), formatRoleList(changed))
	return nil
}

func formatRoleList(roles []string) string {
	if len(roles) == 0 {
		return "none"
	}
	return strings.Join(roles, ", ")
}

// openAudit opens the audit log for appending. The log names roles, services
// and paths, so a file other users can read is refused, as for the key store.
func openAudit(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s is open to other users (mode %04o); run chmod 600 %s", path, perm, path)
	}
	return f, nil
}

// readSecret reads one value from stdin. On a terminal, echo is turned off so
// the value is not shown.
func readSecret(stdin io.Reader, stderr io.Writer, name string) (string, error) {
	return readHidden(bufio.NewReader(stdin), stdin, stderr, "value for "+name+" (not shown): ")
}

// readHidden reads one non-empty line from in. When stdin is a terminal it
// prints prompt and turns echo off for the read.
func readHidden(in *bufio.Reader, stdin io.Reader, stderr io.Writer, prompt string) (string, error) {
	value, ok, err := readHiddenLine(in, stdin, stderr, prompt)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("no value on stdin")
	}
	if value == "" {
		return "", errors.New("empty value")
	}
	return value, nil
}

// readHiddenOptional reads an optional line from in (e.g. a BIP39 passphrase).
// Empty input or EOF without a second line returns "", nil.
func readHiddenOptional(in *bufio.Reader, stdin io.Reader, stderr io.Writer, prompt string) (string, error) {
	value, _, err := readHiddenLine(in, stdin, stderr, prompt)
	return value, err
}

func readHiddenLine(in *bufio.Reader, stdin io.Reader, stderr io.Writer, prompt string) (string, bool, error) {
	if f, ok := stdin.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			off := exec.Command("stty", "-echo")
			off.Stdin = f
			if err := off.Run(); err != nil {
				return "", false, errors.New("cannot disable terminal echo (stty -echo failed); pipe input on stdin instead")
			}
			defer func() {
				on := exec.Command("stty", "echo")
				on.Stdin = f
				_ = on.Run()
				fmt.Fprintln(stderr)
			}()
			fmt.Fprint(stderr, prompt)
		}
	}
	line, err := in.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			if line == "" {
				return "", false, nil
			}
			return strings.TrimRight(line, "\r\n"), true, nil
		}
		return "", false, err
	}
	return strings.TrimRight(line, "\r\n"), true, nil
}

// stringList is a flag that may be given more than once.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }
