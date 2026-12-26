package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

const (
	oauthNoticesBytes    = 64 << 10
	oauthWarn48          = 48 * time.Hour
	oauthWarn12          = 12 * time.Hour
	oauthCheckBase       = 23 * time.Hour
	oauthCheckJitter     = 2 * time.Hour // 23h..25h around 24h
	oauthFirstCheckBase  = 5 * time.Minute
	oauthFirstCheckJit   = 5 * time.Minute // 5m..10m after start
	oauthExpiryTick      = time.Hour
	oauthNoticeRetryWait = 5 * time.Minute
	oauthCheckMaxAge     = 24 * time.Hour
	// A background check in flight when the keyring stops is not cut (the
	// provider may already have rotated the token), so it must fit in the
	// 24 s drain budget of cmd/keyring/drain.go.
	oauthCheckTimeout = 20 * time.Second
)

var errOAuthNoticesFull = errors.New("oauth notices state file would be too large")

type oauthNoticesFile struct {
	Version int                           `json:"version"`
	Tokens  map[string]*oauthNoticeEntry  `json:"tokens,omitempty"`
	Gcloud  map[string]*gcloudNoticeEntry `json:"gcloud,omitempty"`
}

type oauthNoticeEntry struct {
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	Warn48Sent bool      `json:"warn_48_sent,omitempty"`
	Warn12Sent bool      `json:"warn_12_sent,omitempty"`
	Failed     bool      `json:"failed,omitempty"`
	FailedSent bool      `json:"failed_sent,omitempty"`
}

type gcloudNoticeEntry struct {
	Failed     bool `json:"failed,omitempty"`
	FailedSent bool `json:"failed_sent,omitempty"`
}

// oauthNoticesBook tracks per-token sign-in expiry and failure notices,
// persisted in <store>.oauth-notices.json so restarts never repeat notices
// or forget known end times.
type oauthNoticesBook struct {
	mu         sync.Mutex
	path       string
	closed     bool
	tokens     map[string]*oauthNoticeEntry
	gcloud     map[string]*gcloudNoticeEntry
	sending    map[string]bool
	retryAfter map[string]time.Time
	ctx        context.Context
	cancel     context.CancelFunc
	monitorOn  bool
	wg         sync.WaitGroup
	// send overrides SendNotice in tests when non-nil.
	send func(context.Context, TestView, string) error
}

// OAuthNoticesPath is where the keyring whose store (or instance state) is
// base keeps OAuth sign-in expiry and notice state.
func OAuthNoticesPath(base string) string {
	return base + ".oauth-notices.json"
}

func oauthTokenFingerprint(refresh string) string {
	h := sha256.New()
	h.Write([]byte("keyring-oauth-signin-v1\x00"))
	h.Write([]byte(refresh))
	return hex.EncodeToString(h.Sum(nil))
}

func gcloudAccountFingerprint(name string, a policy.GoogleAccount) string {
	h := sha256.New()
	h.Write([]byte("keyring-gcloud-signin-v1\x00"))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(name)))
	h.Write(n[:])
	h.Write([]byte(name))
	binary.BigEndian.PutUint64(n[:], uint64(len(a.Account)))
	h.Write(n[:])
	h.Write([]byte(a.Account))
	return hex.EncodeToString(h.Sum(nil))
}

func validFingerprintHex(s string) bool {
	if len(s) != 2*sha256.Size || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (n *oauthNoticesBook) ensureLocked() {
	if n.tokens == nil {
		n.tokens = map[string]*oauthNoticeEntry{}
	}
	if n.gcloud == nil {
		n.gcloud = map[string]*gcloudNoticeEntry{}
	}
	if n.sending == nil {
		n.sending = map[string]bool{}
	}
	if n.retryAfter == nil {
		n.retryAfter = map[string]time.Time{}
	}
	if n.ctx == nil {
		n.ctx, n.cancel = context.WithCancel(context.Background())
	}
}

func (n *oauthNoticesBook) writeLocked() error {
	if n.path == "" {
		return nil
	}
	file := oauthNoticesFile{Version: 1}
	if len(n.tokens) > 0 {
		file.Tokens = n.tokens
	}
	if len(n.gcloud) > 0 {
		file.Gcloud = n.gcloud
	}
	return writeStateFile(n.path, oauthNoticesBytes, file, errOAuthNoticesFull)
}

// OpenOAuthNotices loads and from then on saves OAuth sign-in notice state in
// OAuthNoticesPath(base). A damaged file never stops the keyring: it starts
// empty and returns the error so the caller can log it.
func (h *Handler) OpenOAuthNotices(base string) error {
	n := &h.oauthNotices
	n.mu.Lock()
	n.path = OAuthNoticesPath(base)
	n.tokens = map[string]*oauthNoticeEntry{}
	n.gcloud = map[string]*gcloudNoticeEntry{}
	n.ensureLocked()
	path := n.path
	n.mu.Unlock()

	const what = "oauth notices"
	raw, found, err := readStateFile(path, what, oauthNoticesBytes)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	var file oauthNoticesFile
	if err := decodeStateFile(raw, what, &file); err != nil {
		return err
	}
	if file.Version != 1 {
		return errors.New(what + " file is not valid")
	}
	for fp, e := range file.Tokens {
		if !validFingerprintHex(fp) || e == nil {
			return errors.New(what + " file is not valid")
		}
	}
	for fp, e := range file.Gcloud {
		if !validFingerprintHex(fp) || e == nil {
			return errors.New(what + " file is not valid")
		}
	}
	n.mu.Lock()
	for fp, e := range file.Tokens {
		cp := *e
		n.tokens[fp] = &cp
	}
	for fp, e := range file.Gcloud {
		cp := *e
		n.gcloud[fp] = &cp
	}
	n.mu.Unlock()

	if snap := h.snap.Load(); snap != nil {
		h.pruneOAuthNotices(snap.config, snap.keys)
	}
	return nil
}

// StopOAuthMonitor starts no more background checks and sends no more
// notices. A check in flight ends within oauthCheckTimeout. Call it as soon as
// the keyring begins to stop; what is learned until CloseOAuthNotices is saved.
func (h *Handler) StopOAuthMonitor() {
	n := &h.oauthNotices
	n.mu.Lock()
	n.closed = true
	cancel := n.cancel
	n.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// CloseOAuthNotices stops the background monitor and waits for a check or
// send in flight, so that its result is saved.
func (h *Handler) CloseOAuthNotices() {
	h.StopOAuthMonitor()
	n := &h.oauthNotices
	n.wg.Wait()
	// Only now stop saving: a notice delivered during the wait was marked.
	n.mu.Lock()
	n.path = ""
	n.mu.Unlock()
}

// StartOAuthMonitor starts the background OAuth sign-in monitor: an hourly
// local check for 48h/12h expiry warnings and unsent-notice retries, plus a
// ~24h (with jitter) refresh check for each connected oauth2 service.
func (h *Handler) StartOAuthMonitor() {
	n := &h.oauthNotices
	n.mu.Lock()
	if n.closed || n.monitorOn {
		n.mu.Unlock()
		return
	}
	n.ensureLocked()
	n.monitorOn = true
	ctx := n.ctx
	n.wg.Add(1)
	n.mu.Unlock()

	go func() {
		defer n.wg.Done()
		expiryTicker := time.NewTicker(oauthExpiryTick)
		defer expiryTicker.Stop()

		refreshTimer := time.NewTimer(oauthFirstCheckBase + randomDuration(oauthFirstCheckJit))
		defer refreshTimer.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-expiryTicker.C:
				h.CheckOAuthExpiries()
			case <-refreshTimer.C:
				h.checkOAuthConnections(ctx)
				if ctx.Err() != nil {
					return
				}
				refreshTimer.Reset(oauthCheckBase + randomDuration(oauthCheckJitter))
			}
		}
	}()
}

func randomDuration(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return max / 2
	}
	return time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(max))
}

// checkOAuthConnections checks each connected oauth2 service one at a time
// using the same path as real calls. A cached access token older than
// oauthCheckMaxAge is not enough: the provider is asked, while calls keep
// using that token.
// It never calls the service's API itself.
func (h *Handler) checkOAuthConnections(ctx context.Context) {
	snap := h.snap.Load()
	if snap == nil || snap.config == nil {
		return
	}
	names := slices.Sorted(maps.Keys(snap.config.Services))
	for _, name := range names {
		if ctx.Err() != nil {
			return
		}
		// Re-read the latest snapshot each iteration so config/key swaps
		// take effect immediately.
		cur := h.snap.Load()
		if cur == nil || cur.config == nil {
			return
		}
		svc, ok := cur.config.Services[name]
		if !ok || svc.Auth != policy.AuthOAuth2 || svc.OAuth2 == nil {
			continue
		}
		refresh, secret := oauthSecrets(svc, cur.keys)
		if refresh == "" {
			continue
		}
		// The same refusals as for a call: a paused or expired project's
		// keys stay unused, and a refused value is never sent.
		if cur.config.ProjectStopped(svc, h.now()) != "" || cur.sendsRefusedKey(svc, refresh, nil) != nil {
			continue
		}
		_, _, _ = h.freshAccessToken(ctx, name, svc, refresh, secret, oauthCheckMaxAge, oauthCheckTimeout)
	}
}

// RecordOAuthRefreshExpiry stores the known expiry time for refreshToken and
// sends any due warning notice asynchronously. Missing or zero values are
// ignored.
func (h *Handler) RecordOAuthRefreshExpiry(refreshToken string, expiresAt time.Time) {
	if refreshToken == "" || expiresAt.IsZero() {
		return
	}
	fp := oauthTokenFingerprint(refreshToken)
	exp := expiresAt.UTC()

	n := &h.oauthNotices
	n.mu.Lock()
	n.ensureLocked()
	e := n.tokens[fp]
	if e == nil {
		e = &oauthNoticeEntry{}
		n.tokens[fp] = e
	}
	if !e.ExpiresAt.Equal(exp) {
		// More than the seconds a remaining lifetime loses to rounding.
		renewed := !e.ExpiresAt.IsZero() && exp.Sub(e.ExpiresAt) > time.Minute
		e.ExpiresAt = exp
		if renewed {
			// Extended by the provider: warn again before the new end. A
			// sign-in that renews itself for less than the warning time
			// would warn at every refresh, so it only reports a failure.
			short := exp.Sub(h.now()) < oauthWarn48
			e.Warn48Sent, e.Warn12Sent = short, short
		}
		_ = n.writeLocked()
	}
	kind := dueExpiryWarning(e, h.now())
	n.mu.Unlock()

	if kind != "" {
		h.dispatchOAuthNotice(fp, kind, exp, false)
	}
}

// oauthNotice returns what is known about refreshToken's sign-in.
func (h *Handler) oauthNotice(refreshToken string) oauthNoticeEntry {
	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.tokens[oauthTokenFingerprint(refreshToken)]; e != nil {
		return *e
	}
	return oauthNoticeEntry{}
}

// carryOAuthNotice gives a rotated token the end time and sent warnings of
// the token it replaced: it is still the same sign-in.
func (h *Handler) carryOAuthNotice(old oauthNoticeEntry, refreshToken string) {
	if old.ExpiresAt.IsZero() {
		return
	}
	old.Failed, old.FailedSent = false, false
	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ensureLocked()
	fp := oauthTokenFingerprint(refreshToken)
	if n.tokens[fp] == nil {
		n.tokens[fp] = &old
	}
}

// OAuthRefreshExpiry returns the known sign-in expiry time for keyName's
// currently stored refresh token, if any.
func (h *Handler) OAuthRefreshExpiry(keyName string) (time.Time, bool) {
	snap := h.snap.Load()
	if snap == nil {
		return time.Time{}, false
	}
	refresh := snap.keys[keyName]
	if refresh == "" {
		return time.Time{}, false
	}
	fp := oauthTokenFingerprint(refresh)
	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.tokens[fp]; e != nil && !e.ExpiresAt.IsZero() {
		return e.ExpiresAt, true
	}
	return time.Time{}, false
}

// oauthNoticeSent reports whether a failure notice was actually delivered for
// refreshToken.
func (h *Handler) oauthNoticeSent(refreshToken string) bool {
	if refreshToken == "" {
		return false
	}
	fp := oauthTokenFingerprint(refreshToken)
	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.tokens[fp]
	return e != nil && e.FailedSent
}

// oauthNoticeFailed reports whether refreshToken was previously rejected by
// the provider (persisted in <store>.oauth-notices.json across restarts).
func (h *Handler) oauthNoticeFailed(refreshToken string) bool {
	if refreshToken == "" {
		return false
	}
	fp := oauthTokenFingerprint(refreshToken)
	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.tokens[fp]
	return e != nil && e.Failed
}

// recordOAuthRejected marks refreshToken as rejected by the provider and
// dispatches one notice asynchronously (never delaying the caller).
func (h *Handler) recordOAuthRejected(refreshToken string) {
	if refreshToken == "" {
		return
	}
	fp := oauthTokenFingerprint(refreshToken)
	n := &h.oauthNotices
	n.mu.Lock()
	n.ensureLocked()
	e := n.tokens[fp]
	if e == nil {
		e = &oauthNoticeEntry{}
		n.tokens[fp] = e
	}
	changed := !e.Failed
	e.Failed = true
	alreadySent := e.FailedSent
	if changed {
		_ = n.writeLocked()
	}
	n.mu.Unlock()

	if !alreadySent {
		h.dispatchOAuthNotice(fp, "failed", time.Time{}, false)
	}
}

// recordOAuthWorks forgets an earlier rejection of refreshToken: the provider
// accepts it again, for example after a client secret was corrected.
func (h *Handler) recordOAuthWorks(refreshToken string) {
	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.tokens[oauthTokenFingerprint(refreshToken)]; e != nil && e.Failed {
		e.Failed, e.FailedSent = false, false
		_ = n.writeLocked()
	}
}

func dueExpiryWarning(e *oauthNoticeEntry, now time.Time) string {
	if e == nil || e.Failed || e.FailedSent || e.ExpiresAt.IsZero() {
		return ""
	}
	rem := e.ExpiresAt.Sub(now)
	if rem <= 0 {
		return ""
	}
	if rem < oauthWarn12 {
		if !e.Warn12Sent {
			return "warn12"
		}
		return ""
	}
	if rem < oauthWarn48 {
		if !e.Warn48Sent {
			return "warn48"
		}
	}
	return ""
}

// CheckOAuthExpiries checks all tracked tokens for 48h/12h expiry warnings
// and retries any previously failed notice deliveries. It makes no calls to
// OAuth providers.
func (h *Handler) CheckOAuthExpiries() {
	now := h.now()
	type pendingOAuth struct {
		fp   string
		kind string
		exp  time.Time
	}
	var oauthWork []pendingOAuth
	var gcloudWork []string

	n := &h.oauthNotices
	n.mu.Lock()
	for fp, e := range n.tokens {
		if e.Failed && !e.FailedSent {
			oauthWork = append(oauthWork, pendingOAuth{fp: fp, kind: "failed"})
			continue
		}
		if kind := dueExpiryWarning(e, now); kind != "" {
			oauthWork = append(oauthWork, pendingOAuth{fp: fp, kind: kind, exp: e.ExpiresAt})
		}
	}
	for fp, e := range n.gcloud {
		if e.Failed && !e.FailedSent {
			gcloudWork = append(gcloudWork, fp)
		}
	}
	n.mu.Unlock()

	for _, w := range oauthWork {
		h.dispatchOAuthNotice(w.fp, w.kind, w.exp, true)
	}
	for _, fp := range gcloudWork {
		h.dispatchGcloudNotice(fp, true)
	}
}

// pruneOAuthNotices drops state entries whose refresh token or gcloud account
// is no longer stored/configured.
func (h *Handler) pruneOAuthNotices(config *policy.Config, keys map[string]string) {
	if config == nil {
		return
	}
	keepTokens := map[string]bool{}
	for _, svc := range config.Services {
		if svc.Auth == policy.AuthOAuth2 {
			if refresh := keys[svc.Key]; refresh != "" {
				keepTokens[oauthTokenFingerprint(refresh)] = true
			}
		}
	}
	keepGcloud := map[string]bool{}
	for name, acc := range config.GoogleAccounts {
		keepGcloud[gcloudAccountFingerprint(name, acc)] = true
	}

	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	changed := false
	for fp := range n.tokens {
		if !keepTokens[fp] {
			delete(n.tokens, fp)
			delete(n.retryAfter, "oauth:"+fp)
			changed = true
		}
	}
	for fp := range n.gcloud {
		if !keepGcloud[fp] {
			delete(n.gcloud, fp)
			delete(n.retryAfter, "gcloud:"+fp)
			changed = true
		}
	}
	if changed {
		_ = n.writeLocked()
	}
}

func (h *Handler) recordGcloudFailure(name string, a policy.GoogleAccount, err error) {
	var gf *GoogleFailure
	if !errors.As(err, &gf) || gf.Category != "reauth_required" {
		return
	}
	h.markGcloudFailed(gcloudAccountFingerprint(name, a))
}

func (h *Handler) recordGcloudOK(name string, a policy.GoogleAccount) {
	h.clearGcloudFailed(gcloudAccountFingerprint(name, a))
}

func (h *Handler) markGcloudFailed(fp string) {
	n := &h.oauthNotices
	n.mu.Lock()
	n.ensureLocked()
	e := n.gcloud[fp]
	if e == nil {
		e = &gcloudNoticeEntry{}
		n.gcloud[fp] = e
	}
	changed := !e.Failed
	e.Failed = true
	alreadySent := e.FailedSent
	if changed {
		_ = n.writeLocked()
	}
	n.mu.Unlock()

	if !alreadySent {
		h.dispatchGcloudNotice(fp, false)
	}
}

func (h *Handler) clearGcloudFailed(fp string) {
	n := &h.oauthNotices
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.gcloud[fp]; ok {
		delete(n.gcloud, fp)
		delete(n.retryAfter, "gcloud:"+fp)
		_ = n.writeLocked()
	}
}

func dashboardBaseURL(cfg *policy.Config) string {
	if cfg == nil {
		return ""
	}
	if cfg.AdminHTTPS != nil && cfg.AdminHTTPS.Host != "" {
		return "https://" + cfg.AdminHTTPS.Host
	}
	if cfg.AdminListen != "" {
		return "http://" + cfg.AdminListen
	}
	return ""
}

// oauthNoticeTarget names the services that use the token, and their page. A
// paused or expired project's services are left out: the owner stopped them.
func oauthNoticeTarget(cfg *policy.Config, keys map[string]string, fp string, now time.Time) (services []string, dashPath string) {
	var keyNames []string
	var hosts []string
	for name, svc := range cfg.Services {
		if svc.Auth != policy.AuthOAuth2 || svc.OAuth2 == nil {
			continue
		}
		refresh := keys[svc.Key]
		if refresh == "" || oauthTokenFingerprint(refresh) != fp || cfg.ProjectStopped(svc, now) != "" {
			continue
		}
		services = append(services, name)
		keyNames = append(keyNames, svc.Key)
		if u, err := url.Parse(svc.OAuth2.TokenURL); err == nil {
			hosts = append(hosts, strings.ToLower(u.Hostname()))
		}
	}
	if len(services) == 0 {
		return nil, ""
	}
	slices.Sort(services)

	allGoogle := len(hosts) == len(services)
	allMicrosoft := len(hosts) == len(services)
	for _, host := range hosts {
		if host != "oauth2.googleapis.com" {
			allGoogle = false
		}
		if host != "login.microsoftonline.com" {
			allMicrosoft = false
		}
	}
	switch {
	case allGoogle:
		dashPath = "/google"
	case allMicrosoft:
		dashPath = "/microsoft"
	default:
		firstKey := keyNames[0]
		sameKey := true
		for _, k := range keyNames[1:] {
			if k != firstKey {
				sameKey = false
				break
			}
		}
		if sameKey && firstKey != "" {
			dashPath = "/keys/" + url.PathEscape(firstKey)
		}
	}
	return services, dashPath
}

func gcloudNoticeTarget(cfg *policy.Config, fp string) (services []string, dashPath string) {
	var accountName string
	for name, acc := range cfg.GoogleAccounts {
		if gcloudAccountFingerprint(name, acc) == fp {
			accountName = name
			break
		}
	}
	if accountName == "" {
		return nil, ""
	}
	for svcName, svc := range cfg.Services {
		if svc.Auth == policy.AuthGcloud && svc.GoogleAccount == accountName {
			services = append(services, svcName)
		}
	}
	if len(services) == 0 {
		return []string{accountName}, ""
	}
	slices.Sort(services)
	return services, ""
}

func formatSignInNotice(services []string, dashBase, dashPath, kind string, expiresAt time.Time) string {
	names := strings.Join(services, ", ")
	var msg string
	if kind == "failed" {
		msg = "Keyring: the sign-in for " + names + " has ended. Please sign in again"
	} else {
		msg = "Keyring: the sign-in for " + names + " ends on " + expiresAt.UTC().Format("2 Jan 15:04 UTC") + ". Please sign in again"
	}
	if dashBase != "" {
		return msg + ": " + dashBase + dashPath
	}
	return msg + "."
}

func (h *Handler) dispatchOAuthNotice(fp, kind string, expiresAt time.Time, bypassRetry bool) {
	target := func(cfg *policy.Config, keys map[string]string) ([]string, string) {
		return oauthNoticeTarget(cfg, keys, fp, h.now())
	}
	h.dispatchNotice("oauth:"+fp, target, kind, expiresAt, bypassRetry, func(n *oauthNoticesBook) {
		e := n.tokens[fp]
		if e == nil {
			return
		}
		switch kind {
		case "failed":
			// False if the sign-in worked again while the notice was sent.
			e.FailedSent = e.Failed
		case "warn12":
			e.Warn12Sent, e.Warn48Sent = true, true
		case "warn48":
			e.Warn48Sent = true
		}
	})
}

func (h *Handler) dispatchGcloudNotice(fp string, bypassRetry bool) {
	target := func(cfg *policy.Config, _ map[string]string) ([]string, string) { return gcloudNoticeTarget(cfg, fp) }
	h.dispatchNotice("gcloud:"+fp, target, "failed", time.Time{}, bypassRetry, func(n *oauthNoticesBook) {
		if e := n.gcloud[fp]; e != nil {
			e.FailedSent = true
		}
	})
}

// dispatchNotice sends one sign-in notice in the background, at most one at a
// time per sendKey. sent marks it, with n.mu held, only after it was
// delivered. bypassRetry skips the wait after a failed send.
func (h *Handler) dispatchNotice(sendKey string, target func(*policy.Config, map[string]string) ([]string, string), kind string, expiresAt time.Time, bypassRetry bool, sent func(*oauthNoticesBook)) {
	snap := h.snap.Load()
	if snap == nil || snap.config == nil || snap.config.Notify == nil {
		return
	}
	services, dashPath := target(snap.config, snap.keys)
	if len(services) == 0 {
		return
	}
	text := formatSignInNotice(services, dashboardBaseURL(snap.config), dashPath, kind, expiresAt)
	view := TestView{config: snap.config, keys: snap.keys, live: snap.config.BitfinexValues(snap.keys)}

	n := &h.oauthNotices
	n.mu.Lock()
	n.ensureLocked()
	if n.closed || n.sending[sendKey] || !bypassRetry && h.now().Before(n.retryAfter[sendKey]) {
		n.mu.Unlock()
		return
	}
	n.sending[sendKey] = true
	ctx, send := n.ctx, n.send
	if send == nil {
		send = SendNotice
	}
	n.wg.Add(1)
	n.mu.Unlock()

	go func() {
		defer n.wg.Done()
		err := send(ctx, view, text)
		n.mu.Lock()
		delete(n.sending, sendKey)
		if err == nil {
			delete(n.retryAfter, sendKey)
			sent(n)
			_ = n.writeLocked()
			n.mu.Unlock()
			return
		}
		n.retryAfter[sendKey] = h.now().Add(oauthNoticeRetryWait)
		n.mu.Unlock()
		h.writeAudit(auditRecord{
			Time:    h.now().UTC().Format(time.RFC3339),
			Source:  "keyring",
			Service: services[0],
			Method:  "NOTIFY",
			Path:    "/oauth-signin",
			Note:    "sign-in notice not sent: " + err.Error(),
		})
	}()
}
