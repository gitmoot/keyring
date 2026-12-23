package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/store"
)

const (
	maxDeviceFlows     = 20
	maxDeviceExpiresIn = 30 * 60 // 30 minutes
	minDeviceInterval  = 5
	maxDeviceInterval  = 60
	deviceGrantType    = "urn:ietf:params:oauth:grant-type:device_code"
)

var (
	deviceErrorCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	errServiceChanged = errors.New("service changed during sign-in")
	errFlowSuperseded = errors.New("sign-in flow superseded")
)

type deviceFlowState string

const (
	deviceFlowPending   deviceFlowState = "pending"
	deviceFlowConnected deviceFlowState = "connected"
	deviceFlowFailed    deviceFlowState = "failed"
)

type deviceFlow struct {
	service         string
	key             string
	oauth           policy.OAuth2
	userCode        string
	verificationURI string
	expiresAt       time.Time
	state           deviceFlowState
	reason          string
	cancel          context.CancelFunc
	done            chan struct{}
}

type deviceFlowView struct {
	state     deviceFlowState
	userCode  string
	expiresAt time.Time
	reason    string
}

func (b *Backend) deviceHTTPClient() *http.Client {
	if b.deviceClient != nil {
		return b.deviceClient
	}
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	if b.deviceDefaultHTTP == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		// Never send device codes, tokens or secrets through an environment proxy.
		transport.Proxy = nil
		b.deviceDefaultHTTP = &http.Client{
			Transport:     transport,
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return b.deviceDefaultHTTP
}

func (b *Backend) sleepDevice(ctx context.Context, d time.Duration) error {
	if b.deviceSleep != nil {
		return b.deviceSleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (b *Backend) validDeviceVerificationURI(p *oauthProvider, raw string) bool {
	if b.deviceHostOK != nil {
		return b.deviceHostOK(raw)
	}
	if raw == "" || len(raw) > 512 || hasControlChar(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return false
	}
	return slices.Contains(p.VerificationHosts, strings.ToLower(u.Hostname()))
}

func validUserCode(s string) bool {
	if s == "" || len(s) > 32 || strings.TrimSpace(s) == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func sanitizeDeviceError(code string) string {
	if deviceErrorCodeRe.MatchString(code) {
		return code
	}
	return "error"
}

// StopDeviceFlows cancels all active device sign-in pollers.
func (b *Backend) StopDeviceFlows() {
	b.deviceMu.Lock()
	var cancels []context.CancelFunc
	for _, f := range b.deviceFlows {
		if f.cancel != nil {
			cancels = append(cancels, f.cancel)
		}
	}
	b.deviceMu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func (b *Backend) deviceFlowSnapshot(service string, svc policy.Service, hasVal bool) (deviceFlowView, bool) {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	f, ok := b.deviceFlows[service]
	if !ok {
		return deviceFlowView{}, false
	}
	matches := svc.Auth == policy.AuthOAuth2 && svc.Key == f.key && svc.OAuth2.Equal(&f.oauth)
	switch f.state {
	case deviceFlowPending:
		if !matches {
			return deviceFlowView{}, false
		}
		return deviceFlowView{
			state:     f.state,
			userCode:  f.userCode,
			expiresAt: f.expiresAt,
		}, true
	case deviceFlowFailed:
		if !matches {
			delete(b.deviceFlows, service)
			return deviceFlowView{}, false
		}
		return deviceFlowView{
			state:  f.state,
			reason: f.reason,
		}, true
	default:
		// "Connected" comes only from the key being stored; drop finished
		// connected entries once the service or stored key no longer matches.
		if !matches || !hasVal {
			delete(b.deviceFlows, service)
		}
		return deviceFlowView{}, false
	}
}

// countActiveDeviceFlowsLocked counts pending flows for services other than exclude.
// Callers hold b.deviceMu.
func (b *Backend) countActiveDeviceFlowsLocked(exclude string) int {
	active := 0
	for name, f := range b.deviceFlows {
		if name == exclude {
			continue
		}
		if f.state == deviceFlowPending {
			active++
		}
	}
	return active
}

func (b *Backend) deviceFlowCapacityOK(service string) bool {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	return b.countActiveDeviceFlowsLocked(service) < maxDeviceFlows
}

func (b *Backend) registerDeviceFlow(f *deviceFlow) bool {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	if b.deviceFlows == nil {
		b.deviceFlows = map[string]*deviceFlow{}
	}
	if b.countActiveDeviceFlowsLocked(f.service) >= maxDeviceFlows {
		return false
	}
	if old, ok := b.deviceFlows[f.service]; ok && old.cancel != nil {
		old.cancel()
	}
	// Keep total stored entries bounded to maxDeviceFlows by evicting the
	// oldest finished flow if the map is at capacity.
	if _, exists := b.deviceFlows[f.service]; !exists && len(b.deviceFlows) >= maxDeviceFlows {
		var oldestName string
		var oldestTime time.Time
		for name, existing := range b.deviceFlows {
			if existing.state == deviceFlowPending {
				continue
			}
			if oldestName == "" || existing.expiresAt.Before(oldestTime) {
				oldestName = name
				oldestTime = existing.expiresAt
			}
		}
		if oldestName == "" {
			return false
		}
		delete(b.deviceFlows, oldestName)
	}
	b.deviceFlows[f.service] = f
	return true
}

func (b *Backend) isCurrentDeviceFlow(f *deviceFlow) bool {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	return b.deviceFlows[f.service] == f
}

func (b *Backend) finishDeviceFlow(f *deviceFlow, state deviceFlowState, reason string) bool {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	if b.deviceFlows[f.service] != f {
		return false
	}
	f.state = state
	f.reason = reason
	return true
}

func (b *Backend) startDeviceSignIn(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	service := strings.TrimSpace(r.PostFormValue("service"))
	again := func(status int, msg string) {
		b.renderOAuthConnect(w, r, sid, p, status, oauthConnectForm{}, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to start a "+p.DisplayName+" device sign-in.")
		return
	}
	cfg := b.Proxy.Config()
	svc, ok := cfg.Services[service]
	if !ok || !p.matchesService(svc) {
		again(http.StatusNotFound, "Unknown "+p.DisplayName+" service.")
		return
	}
	if !svc.OAuth2.CanDeviceSignIn() {
		again(http.StatusBadRequest, "This service does not have a device_auth_url.")
		return
	}
	if !b.deviceFlowCapacityOK(service) {
		again(http.StatusServiceUnavailable, "Too many device sign-ins are in progress. Wait for one to finish.")
		return
	}

	form := url.Values{
		"client_id": {svc.OAuth2.ClientID},
	}
	if len(svc.OAuth2.Scopes) > 0 {
		form.Set("scope", strings.Join(svc.OAuth2.Scopes, " "))
	}
	reqCtx, reqCancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, svc.OAuth2.DeviceAuthURL, strings.NewReader(form.Encode()))
	if err != nil {
		b.Admin.Audit("device_failed", sid, map[string]any{"service": service, "reason": "bad_endpoint"})
		again(http.StatusBadGateway, "Device sign-in could not be started (bad device_auth_url).")
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := b.deviceHTTPClient().Do(req)
	if err != nil {
		b.Admin.Audit("device_failed", sid, map[string]any{"service": service, "reason": "unreachable"})
		again(http.StatusBadGateway, "The provider could not be reached to start device sign-in.")
		return
	}
	defer resp.Body.Close()

	var body struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
	if resp.StatusCode != http.StatusOK {
		code := "error"
		if decodeErr == nil && body.Error != "" {
			code = sanitizeDeviceError(body.Error)
		}
		b.Admin.Audit("device_failed", sid, map[string]any{"service": service, "reason": code})
		again(http.StatusBadGateway, "Device sign-in could not be started ("+code+").")
		return
	}
	if decodeErr != nil {
		b.Admin.Audit("device_failed", sid, map[string]any{"service": service, "reason": "invalid_json"})
		again(http.StatusBadGateway, "The provider sent an invalid response for device sign-in.")
		return
	}
	if !policy.UsableOAuthToken(body.DeviceCode) || !validUserCode(body.UserCode) || !b.validDeviceVerificationURI(p, body.VerificationURI) || body.ExpiresIn <= 0 {
		b.Admin.Audit("device_failed", sid, map[string]any{"service": service, "reason": "invalid_response"})
		again(http.StatusBadGateway, "The provider sent an unusable device sign-in response (code, link, or expiry refused).")
		return
	}

	expiresIn := body.ExpiresIn
	if expiresIn > maxDeviceExpiresIn {
		expiresIn = maxDeviceExpiresIn
	}
	interval := body.Interval
	if interval <= 0 {
		interval = minDeviceInterval
	} else if interval < minDeviceInterval {
		interval = minDeviceInterval
	} else if interval > maxDeviceInterval {
		interval = maxDeviceInterval
	}

	expiresAt := b.Now().Add(time.Duration(expiresIn) * time.Second)
	pollCtx, pollCancel := context.WithCancel(context.Background())
	flow := &deviceFlow{
		service:         service,
		key:             svc.Key,
		oauth:           *svc.OAuth2,
		userCode:        body.UserCode,
		verificationURI: body.VerificationURI,
		expiresAt:       expiresAt,
		state:           deviceFlowPending,
		cancel:          pollCancel,
		done:            make(chan struct{}),
	}
	if !b.registerDeviceFlow(flow) {
		pollCancel()
		again(http.StatusServiceUnavailable, "Too many device sign-ins are in progress. Wait for one to finish.")
		return
	}

	b.Admin.Audit("device_sign_in_started", sid, map[string]any{"service": service})
	go b.pollDeviceFlow(pollCtx, flow, body.DeviceCode, time.Duration(interval)*time.Second)

	w.Header().Set("Cache-Control", "no-store")
	b.render(w, http.StatusOK, p.ID+"device", sid, map[string]any{
		"Provider":        p,
		"Service":         service,
		"UserCode":        body.UserCode,
		"VerificationURI": body.VerificationURI,
		"Expires":         expiresAt.UTC().Format("2006-01-02 15:04 UTC"),
	})
}

// storeOAuthRefreshToken validates a token response from an interactive sign-in
// (device code or PKCE link) and commits the refresh token to the store if the
// service is unchanged. beforeCommit, if non-nil, runs under b.Mu right before
// CommitStore; returning errFlowSuperseded aborts silently, any other non-nil
// error fails with its message as the reason.
func (b *Backend) storeOAuthRefreshToken(
	service, key string,
	oauth policy.OAuth2,
	refreshToken string,
	grantedScope *string,
	refreshLifetime time.Duration,
	beforeCommit func() error,
) (reason string, aborted bool) {
	if !policy.GrantedScopesCover(oauth.Scopes, grantedScope) {
		return "scope_missing", false
	}
	if !policy.UsableOAuthToken(refreshToken) {
		return "no_refresh_token", false
	}
	if err := policy.RefuseStoredKeys(refreshToken); err != nil {
		return "token_refused", false
	}

	b.Mu.Lock()
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			b.Mu.Unlock()
			if errors.Is(err, errFlowSuperseded) {
				return "", true
			}
			return err.Error(), false
		}
	}
	err := CommitStore(b.Proxy, b.StorePath, StoreChange{
		Edit: func(cfg *policy.Config, keys map[string]string) error {
			cur, ok := cfg.Services[service]
			if !ok || cur.Auth != policy.AuthOAuth2 || cur.Key != key || !cur.OAuth2.Equal(&oauth) {
				return errServiceChanged
			}
			keys[key] = refreshToken
			if err := b.Proxy.CheckStoredKeyChange(cfg.AccessList, keys); err != nil {
				return errRefused
			}
			return nil
		},
	})
	if err == nil {
		now := b.Now()
		_ = NoteKeyChange(b.MetaPath, key, false, now)
		if refreshLifetime > 0 {
			b.Proxy.RecordOAuthRefreshExpiry(refreshToken, now.Add(refreshLifetime))
		}
	}
	b.Mu.Unlock()

	if err != nil {
		if errors.Is(err, errServiceChanged) {
			return "service_changed", false
		}
		return "store", false
	}
	return "", false
}

func (b *Backend) pollDeviceFlow(ctx context.Context, flow *deviceFlow, deviceCode string, interval time.Duration) {
	defer close(flow.done)
	defer flow.cancel()

	fail := func(reason string) {
		if b.finishDeviceFlow(flow, deviceFlowFailed, reason) {
			b.Admin.Audit("device_failed", "", map[string]any{
				"service": flow.service,
				"reason":  reason,
			})
		}
	}

	for {
		if !b.Now().Before(flow.expiresAt) {
			fail("expired_token")
			return
		}
		if err := b.sleepDevice(ctx, interval); err != nil {
			return
		}
		if !b.isCurrentDeviceFlow(flow) {
			return
		}
		if !b.Now().Before(flow.expiresAt) {
			fail("expired_token")
			return
		}

		cfg := b.Proxy.Config()
		svc, ok := cfg.Services[flow.service]
		if !ok || svc.Auth != policy.AuthOAuth2 || svc.Key != flow.key || !svc.OAuth2.Equal(&flow.oauth) {
			fail("service_changed")
			return
		}

		var secret string
		if flow.oauth.ClientSecretKey != "" {
			keys, err := store.Load(b.StorePath)
			if err != nil {
				fail("store")
				return
			}
			secret = keys[flow.oauth.ClientSecretKey]
			if secret == "" {
				fail("no_client_secret")
				return
			}
			if err := policy.RefuseStoredKeys(secret); err != nil {
				fail("client_secret_refused")
				return
			}
		}

		form := url.Values{
			"grant_type":  {deviceGrantType},
			"client_id":   {flow.oauth.ClientID},
			"device_code": {deviceCode},
		}
		if secret != "" {
			form.Set("client_secret", secret)
		}

		reqCtx, reqCancel := context.WithTimeout(ctx, 30*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, flow.oauth.TokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			reqCancel()
			fail("bad_endpoint")
			return
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")

		resp, err := b.deviceHTTPClient().Do(req)
		if err != nil {
			reqCancel()
			if ctx.Err() != nil {
				return
			}
			fail("unreachable")
			return
		}
		var body struct {
			RefreshToken          string          `json:"refresh_token"`
			RefreshTokenExpiresIn json.RawMessage `json:"refresh_token_expires_in"`
			Error                 string          `json:"error"`
			Scope                 *string         `json:"scope"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
		resp.Body.Close()
		reqCancel()

		if resp.StatusCode != http.StatusOK || body.Error != "" {
			if decodeErr == nil && body.Error == "authorization_pending" {
				continue
			}
			if decodeErr == nil && body.Error == "slow_down" {
				interval += 5 * time.Second
				continue
			}
			code := "error"
			if decodeErr == nil && body.Error != "" {
				code = sanitizeDeviceError(body.Error)
			}
			fail(code)
			return
		}
		if decodeErr != nil {
			fail("invalid_json")
			return
		}
		refreshLifetime, _ := policy.ParseRefreshTokenExpiresIn(body.RefreshTokenExpiresIn)
		reason, aborted := b.storeOAuthRefreshToken(flow.service, flow.key, flow.oauth, body.RefreshToken, body.Scope, refreshLifetime, func() error {
			if !b.isCurrentDeviceFlow(flow) {
				return errFlowSuperseded
			}
			if !b.Now().Before(flow.expiresAt) {
				return errors.New("expired_token")
			}
			return nil
		})
		if aborted {
			return
		}
		if reason != "" {
			fail(reason)
			return
		}
		if b.finishDeviceFlow(flow, deviceFlowConnected, "") {
			b.Admin.Audit("device_connected", "", map[string]any{
				"service": flow.service,
				"key":     flow.key,
			})
		}
		return
	}
}
