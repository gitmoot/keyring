package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

const (
	linkRedirectURI = "http://localhost"
	linkFlowTTL     = 10 * time.Minute
)

var aadstsRe = regexp.MustCompile(`AADSTS\d{4,8}`)

type linkFlow struct {
	service   string
	key       string
	oauth     policy.OAuth2
	verifier  string
	state     string
	expiresAt time.Time
}

func cloneOAuth2(o *policy.OAuth2) policy.OAuth2 {
	c := *o
	c.Scopes = slices.Clone(o.Scopes)
	c.AuthParams = maps.Clone(o.AuthParams)
	return c
}

// microsoftPublicLinkTenant returns the Entra tenant for a public-client
// Microsoft service from token_url (falling back to device_auth_url). It never
// trusts a stored auth_url.
func microsoftPublicLinkTenant(svc policy.Service) (string, bool) {
	if svc.Auth != policy.AuthOAuth2 || svc.OAuth2 == nil || svc.OAuth2.ClientSecretKey != "" {
		return "", false
	}
	if tenant, ok := policy.MicrosoftTenantFromURL(svc.OAuth2.TokenURL); ok {
		return tenant, true
	}
	if tenant, ok := policy.MicrosoftTenantFromURL(svc.OAuth2.DeviceAuthURL); ok {
		return tenant, true
	}
	return "", false
}

func randomBase64URL(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func parseLocalhostRedirect(raw string) (code, state, oauthErr, errDesc string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 8192 || hasControlChar(raw) {
		return "", "", "", "", false
	}
	u, err := url.Parse(raw)
	if err != nil || strings.ToLower(u.Scheme) != "http" || u.User != nil || u.Host == "" {
		return "", "", "", "", false
	}
	if strings.ToLower(u.Hostname()) != "localhost" {
		return "", "", "", "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", "", "", "", false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", "", "", "", false
	}
	return q.Get("code"), q.Get("state"), q.Get("error"), q.Get("error_description"), true
}

func formatLinkError(code, desc string) string {
	sanitized := sanitizeDeviceError(code)
	if m := aadstsRe.FindString(desc); m != "" {
		return sanitized + " (" + m + ")"
	}
	return sanitized
}

func (b *Backend) registerLinkFlow(f *linkFlow) bool {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	if b.linkFlows == nil {
		b.linkFlows = map[string]*linkFlow{}
	}
	now := b.Now()
	for name, existing := range b.linkFlows {
		if !now.Before(existing.expiresAt) {
			delete(b.linkFlows, name)
		}
	}
	if _, exists := b.linkFlows[f.service]; !exists && len(b.linkFlows) >= maxDeviceFlows {
		return false
	}
	b.linkFlows[f.service] = f
	return true
}

func (b *Backend) consumeLinkFlow(service, state string) (*linkFlow, string) {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	f, ok := b.linkFlows[service]
	if !ok {
		return nil, "no_pending_sign_in"
	}
	if !b.Now().Before(f.expiresAt) {
		delete(b.linkFlows, service)
		return nil, "expired"
	}
	if subtle.ConstantTimeCompare([]byte(f.state), []byte(state)) != 1 {
		return nil, "state_mismatch"
	}
	delete(b.linkFlows, service)
	return f, ""
}

func (b *Backend) linkFlowSnapshot(service string, svc policy.Service) (time.Time, bool) {
	b.deviceMu.Lock()
	defer b.deviceMu.Unlock()
	f, ok := b.linkFlows[service]
	if !ok {
		return time.Time{}, false
	}
	if !b.Now().Before(f.expiresAt) {
		delete(b.linkFlows, service)
		return time.Time{}, false
	}
	matches := svc.Auth == policy.AuthOAuth2 && svc.Key == f.key && svc.OAuth2.Equal(&f.oauth)
	if !matches {
		delete(b.linkFlows, service)
		return time.Time{}, false
	}
	return f.expiresAt, true
}

func (b *Backend) clearDeviceFlowForService(service string) {
	b.deviceMu.Lock()
	old, ok := b.deviceFlows[service]
	if ok {
		delete(b.deviceFlows, service)
	}
	b.deviceMu.Unlock()
	if ok && old.cancel != nil {
		old.cancel()
	}
}

func (b *Backend) renderLinkResult(w http.ResponseWriter, status int, sid string, p *oauthProvider, service string, connected bool, reason string) {
	w.Header().Set("Cache-Control", "no-store")
	b.render(w, status, p.ID+"linkdone", sid, map[string]any{
		"Provider":  p,
		"Service":   service,
		"Connected": connected,
		"Reason":    reason,
	})
}

func (b *Backend) startLinkSignIn(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	service := strings.TrimSpace(r.PostFormValue("service"))
	again := func(status int, msg string) {
		b.renderOAuthConnect(w, r, sid, p, status, oauthConnectForm{}, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to start a "+p.DisplayName+" link sign-in.")
		return
	}
	cfg := b.Proxy.Config()
	svc, ok := cfg.Services[service]
	if !ok || !p.matchesService(svc) {
		again(http.StatusNotFound, "Unknown "+p.DisplayName+" service.")
		return
	}
	tenant, ok := microsoftPublicLinkTenant(svc)
	if !ok {
		again(http.StatusBadRequest, "This service does not use the public client.")
		return
	}

	verifier, err := randomBase64URL(32)
	if err != nil {
		b.fail(w, sid, err)
		return
	}
	state, err := randomBase64URL(32)
	if err != nil {
		b.fail(w, sid, err)
		return
	}

	expiresAt := b.Now().Add(linkFlowTTL)
	flow := &linkFlow{
		service:   service,
		key:       svc.Key,
		oauth:     cloneOAuth2(svc.OAuth2),
		verifier:  verifier,
		state:     state,
		expiresAt: expiresAt,
	}
	if !b.registerLinkFlow(flow) {
		again(http.StatusServiceUnavailable, "Too many sign-ins are in progress. Wait for one to finish.")
		return
	}

	q := url.Values{
		"client_id":             {svc.OAuth2.ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {linkRedirectURI},
		"response_mode":         {"query"},
		"state":                 {state},
		"code_challenge":        {pkceS256Challenge(verifier)},
		"code_challenge_method": {"S256"},
		"prompt":                {"select_account"},
	}
	if len(svc.OAuth2.Scopes) > 0 {
		q.Set("scope", strings.Join(svc.OAuth2.Scopes, " "))
	}
	authURL := p.AuthURL(tenant) + "?" + q.Encode()

	b.Admin.Audit("link_sign_in_started", sid, map[string]any{"service": service})

	w.Header().Set("Cache-Control", "no-store")
	b.render(w, http.StatusOK, p.ID+"linksignin", sid, map[string]any{
		"Provider": p,
		"Service":  service,
		"AuthURL":  authURL,
		"Expires":  expiresAt.UTC().Format("2006-01-02 15:04 UTC"),
	})
}

func (b *Backend) finishLinkSignIn(w http.ResponseWriter, r *http.Request, sid string, p *oauthProvider) {
	service := strings.TrimSpace(r.PostFormValue("service"))
	again := func(status int, msg string) {
		b.renderOAuthConnect(w, r, sid, p, status, oauthConnectForm{}, msg, "")
	}
	if !b.Admin.Confirm(sid, r.PostFormValue("password")) {
		again(http.StatusForbidden, "Enter your dashboard password to finish "+p.DisplayName+" sign-in.")
		return
	}
	if service == "" {
		again(http.StatusBadRequest, "Unknown "+p.DisplayName+" service.")
		return
	}

	fail := func(status int, reason string) {
		b.Admin.Audit("link_failed", sid, map[string]any{
			"service": service,
			"reason":  reason,
		})
		b.renderLinkResult(w, status, sid, p, service, false, reason)
	}

	code, state, oauthErr, errDesc, ok := parseLocalhostRedirect(r.PostFormValue("redirect_url"))
	if !ok {
		fail(http.StatusBadRequest, "invalid_redirect_url")
		return
	}
	if oauthErr != "" {
		_, _ = b.consumeLinkFlow(service, state)
		fail(http.StatusBadRequest, formatLinkError(oauthErr, errDesc))
		return
	}
	if !policy.UsableOAuthToken(code) {
		fail(http.StatusBadRequest, "missing_code")
		return
	}

	flow, reason := b.consumeLinkFlow(service, state)
	if reason != "" {
		fail(http.StatusBadRequest, reason)
		return
	}

	cfg := b.Proxy.Config()
	svc, exists := cfg.Services[flow.service]
	if !exists || svc.Auth != policy.AuthOAuth2 || svc.Key != flow.key || !svc.OAuth2.Equal(&flow.oauth) {
		fail(http.StatusConflict, "service_changed")
		return
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {flow.oauth.ClientID},
		"code":          {code},
		"redirect_uri":  {linkRedirectURI},
		"code_verifier": {flow.verifier},
	}
	if len(flow.oauth.Scopes) > 0 {
		form.Set("scope", strings.Join(flow.oauth.Scopes, " "))
	}

	reqCtx, reqCancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, flow.oauth.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		fail(http.StatusBadGateway, "bad_endpoint")
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := b.deviceHTTPClient().Do(req)
	if err != nil {
		fail(http.StatusBadGateway, "unreachable")
		return
	}
	defer resp.Body.Close()

	var body struct {
		RefreshToken          string          `json:"refresh_token"`
		RefreshTokenExpiresIn json.RawMessage `json:"refresh_token_expires_in"`
		Error                 string          `json:"error"`
		ErrorDescription      string          `json:"error_description"`
		Scope                 *string         `json:"scope"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
	if resp.StatusCode != http.StatusOK || body.Error != "" {
		errReason := "error"
		if decodeErr == nil && body.Error != "" {
			errReason = formatLinkError(body.Error, body.ErrorDescription)
		}
		fail(http.StatusBadGateway, errReason)
		return
	}
	if decodeErr != nil {
		fail(http.StatusBadGateway, "invalid_json")
		return
	}

	// Expiry was checked once in consumeLinkFlow: the code is spent now, so a
	// refresh token already obtained is kept even if the deadline just passed.
	refreshLifetime, _ := policy.ParseRefreshTokenExpiresIn(body.RefreshTokenExpiresIn)
	storeReason, _ := b.storeOAuthRefreshToken(flow.service, flow.key, flow.oauth, body.RefreshToken, body.Scope, refreshLifetime, nil)
	if storeReason != "" {
		status := http.StatusBadGateway
		if storeReason == "service_changed" {
			status = http.StatusConflict
		}
		fail(status, storeReason)
		return
	}

	b.clearDeviceFlowForService(flow.service)
	b.Admin.Audit("link_connected", sid, map[string]any{
		"service": flow.service,
		"key":     flow.key,
	})
	b.renderLinkResult(w, http.StatusOK, sid, p, flow.service, true, "")
}
