package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/workspace"
)

const (
	// oauthEarly is how long before its expiry an access token is replaced.
	oauthEarly = time.Minute
	// oauthRetry is how long a failed refresh is reported to callers before
	// the token endpoint is asked again.
	oauthRetry = 10 * time.Second
	// oauthNoExpiry is how long a token is used when the provider does not
	// say when it expires.
	oauthNoExpiry = 10 * time.Minute
	oauthTimeout  = 30 * time.Second
)

// errOAuthRejected: the provider refused the refresh token or the client, so
// the account must be connected again. Other refresh errors are transient.
var errOAuthRejected = errors.New("refresh token or client rejected")

// oauthError is a failed refresh. Its text is safe to show and log: it never
// holds a token, a secret or the provider's free-text description. The
// description is kept apart, checked, for the owner's dashboard only (#144).
type oauthError struct {
	rejected         bool
	providerRejected bool
	msg              string
	description      string
}

func (e *oauthError) Error() string { return e.msg }

func (e *oauthError) Is(target error) bool { return target == errOAuthRejected && e.rejected }

func isOAuthProviderRejected(err error) bool {
	var oe *oauthError
	return errors.As(err, &oe) && oe.providerRejected
}

// oauthCache holds the access tokens minted from stored refresh tokens. An
// entry is keyed by a hash of everything the token was minted from, so a
// changed refresh token, client or endpoint never reuses an old token.
type oauthCache struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]*oauthEntry
}

type oauthEntry struct {
	token          string
	rotatedRefresh string
	mintedAt       time.Time
	refreshAt      time.Time // replace the token from this time on
	// refreshing is non-nil while one refresh runs; it is closed when the
	// refresh ends, and every caller that found it waits for that one.
	refreshing chan struct{}
	err        error // the last refresh failed; nil after a success
	retryAt    time.Time
}

// oauthKey identifies a refresh token and the client it belongs to.
func oauthKey(cfg policy.OAuth2, refresh, secret string) [sha256.Size]byte {
	h := sha256.New()
	for _, s := range []string{cfg.TokenURL, cfg.ClientID, refresh, secret} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	var k [sha256.Size]byte
	h.Sum(k[:0])
	return k
}

// oauthSecrets returns the refresh token and client secret of an oauth2
// service from keys.
func oauthSecrets(svc policy.Service, keys map[string]string) (refresh, secret string) {
	refresh = keys[svc.Key]
	if svc.OAuth2.ClientSecretKey != "" {
		secret = keys[svc.OAuth2.ClientSecretKey]
	}
	return refresh, secret
}

// accessToken returns a current access token for an oauth2 service, minting
// one from the refresh token if the cached one is missing or about to expire.
// It also returns the active refresh token (which is the rotated token if the
// provider issued one and it was stored); service == "" means the caller does
// not persist a rotated refresh token. Concurrent callers share one refresh.
// A failed refresh fails closed: callers get its error until oauthRetry has
// passed, and nothing else is tried.
func (h *Handler) accessToken(ctx context.Context, service string, svc policy.Service, refresh, secret string) (string, string, error) {
	return h.freshAccessToken(ctx, service, svc, refresh, secret, 0, oauthTimeout)
}

// freshAccessToken is accessToken with a limit on the age of a cached token
// (0: none) and on the provider's answer time. Other callers keep using a
// cached token while it is replaced, and after a temporary error.
func (h *Handler) freshAccessToken(ctx context.Context, service string, svc policy.Service, refresh, secret string, maxAge, timeout time.Duration) (string, string, error) {
	cfg := *svc.OAuth2
	k := oauthKey(cfg, refresh, secret)
	c := &h.oauth
	for {
		c.mu.Lock()
		if c.entries == nil {
			c.entries = map[[sha256.Size]byte]*oauthEntry{}
		}
		e := c.entries[k]
		if e == nil {
			e = &oauthEntry{}
			c.entries[k] = e
		}
		now := h.now()
		if e.token != "" && now.Before(e.refreshAt) && (maxAge == 0 || now.Sub(e.mintedAt) < maxAge) {
			token := e.token
			activeRefresh := refresh
			if e.rotatedRefresh != "" {
				activeRefresh = e.rotatedRefresh
			}
			c.mu.Unlock()
			return token, activeRefresh, nil
		}
		if wait := e.refreshing; wait != nil {
			c.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return "", "", ctx.Err()
			}
		}
		if e.err != nil && now.Before(e.retryAt) {
			err := e.err
			c.mu.Unlock()
			return "", "", err
		}
		done := make(chan struct{})
		e.refreshing = done
		c.mu.Unlock()

		// The refresh outlives a caller that gives up: others may be waiting.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		token, newRefresh, lifetime, refreshLifetime, err := h.fetchAccessToken(fetchCtx, cfg, refresh, secret)
		cancel()

		activeRefresh := refresh
		if err == nil && newRefresh != "" && service != "" && h.saveRefreshToken != nil {
			var note string
			// Saving drops what is known about the replaced token.
			known := h.oauthNotice(refresh)
			if saved, saveErr := h.saveRefreshToken(service, svc.Key, cfg, refresh, newRefresh); saveErr != nil {
				note = "oauth2 rotated refresh token save failed"
			} else if saved {
				activeRefresh = newRefresh
				if refreshLifetime > 0 {
					h.carryOAuthNotice(known, newRefresh)
				}
				note = "oauth2 refresh token rotated"
			}
			if note != "" {
				h.writeAudit(auditRecord{
					Time:    h.now().UTC().Format(time.RFC3339),
					Service: service,
					Key:     svc.Key,
					Note:    note,
				})
			}
		}

		c.mu.Lock()
		now = h.now()
		if err != nil && !isOAuthProviderRejected(err) && e.token != "" && now.Before(e.refreshAt) {
			// Only asked early: the cached token is still good.
		} else if err != nil {
			e.token, e.rotatedRefresh, e.mintedAt, e.err, e.retryAt = "", "", time.Time{}, err, now.Add(oauthRetry)
		} else {
			refreshAt := now.Add(lifetime - min(oauthEarly, lifetime/2))
			e.token, e.rotatedRefresh, e.mintedAt, e.err, e.refreshAt = token, activeRefresh, now, nil, refreshAt
			if activeRefresh != refresh {
				nk := oauthKey(cfg, activeRefresh, secret)
				if c.entries[nk] == nil {
					c.entries[nk] = &oauthEntry{token: token, mintedAt: now, refreshAt: refreshAt}
				}
			}
		}
		e.refreshing = nil
		close(done)
		c.mu.Unlock()
		if err != nil {
			if isOAuthProviderRejected(err) {
				h.recordOAuthRejected(refresh)
			}
			return "", "", err
		}
		h.recordOAuthWorks(activeRefresh)
		if refreshLifetime > 0 {
			h.RecordOAuthRefreshExpiry(activeRefresh, now.Add(refreshLifetime))
		}
		return token, activeRefresh, nil
	}
}

// dropAccessToken forgets token if it is still the cached one for the
// service, so the next call mints a new one (the upstream refused it).
func (h *Handler) dropAccessToken(svc policy.Service, refresh, secret, token string) {
	k := oauthKey(*svc.OAuth2, refresh, secret)
	h.oauth.mu.Lock()
	defer h.oauth.mu.Unlock()
	if e := h.oauth.entries[k]; e != nil && e.token == token {
		e.token = ""
	}
}

// retainOAuth forgets the tokens of refresh tokens and clients no longer in
// use by any service.
func (h *Handler) retainOAuth(config *policy.Config, keys map[string]string) {
	keep := map[[sha256.Size]byte]bool{}
	for _, svc := range config.Services {
		if svc.Auth == policy.AuthOAuth2 {
			refresh, secret := oauthSecrets(svc, keys)
			keep[oauthKey(*svc.OAuth2, refresh, secret)] = true
		}
	}
	// Additional slots use the same Workspace client with their own sealed key.
	// They are not separate public services, but their cache/failure state must
	// survive an unrelated state swap just like the legacy default's does.
	if svc, ok := config.Services["gmail"]; h.workspace != nil && ok && svc.Auth == policy.AuthOAuth2 {
		secret := keys[svc.OAuth2.ClientSecretKey]
		for name, refresh := range keys {
			if id, account := strings.CutPrefix(name, workspace.AccountKeyPrefix); account && workspace.ValidID(id) {
				keep[oauthKey(*svc.OAuth2, refresh, secret)] = true
			}
		}
	}
	h.oauth.mu.Lock()
	defer h.oauth.mu.Unlock()
	for k, e := range h.oauth.entries {
		// A running refresh removes nothing; its waiters still hold e.
		if !keep[k] && e.refreshing == nil {
			delete(h.oauth.entries, k)
		}
	}
}

// OAuthFailure returns the last refresh failure and whether the provider
// rejected the credential or client. Values in use now are checked, so a
// replaced token starts clean. Neither result contains credential material.
func (h *Handler) OAuthFailure(keyName string) (message string, reconnect bool) {
	snap := h.snap.Load()
	for _, svc := range snap.config.Services {
		if svc.Auth != policy.AuthOAuth2 || svc.Key != keyName {
			continue
		}
		refresh, secret := oauthSecrets(svc, snap.keys)
		k := oauthKey(*svc.OAuth2, refresh, secret)
		h.oauth.mu.Lock()
		e := h.oauth.entries[k]
		var msg string
		var rejected bool
		if e != nil && e.err != nil {
			msg = e.err.Error()
			rejected = errors.Is(e.err, errOAuthRejected)
			var oe *oauthError
			if errors.As(e.err, &oe) && oe.description != "" {
				// For the owner only; agents' 503 bodies carry msg alone.
				msg += ` — provider said: "` + oe.description + `"`
			}
		}
		h.oauth.mu.Unlock()
		if msg != "" {
			return msg, rejected
		}
	}
	return "", false
}

var oauthErrorCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// oauthDescription is the provider's error_description fit to show: printable
// ASCII, at most 160 bytes, and "" if it contains the refresh token, secret or
// client ID (a provider could echo them).
func oauthDescription(d, refresh, secret, clientID string) string {
	d = strings.TrimSpace(d)
	if d == "" {
		return ""
	}
	for _, v := range []string{refresh, secret, clientID} {
		if v != "" && strings.Contains(d, v) {
			return ""
		}
	}
	if len(d) > 160 {
		d = d[:160]
	}
	for i := 0; i < len(d); i++ {
		if d[i] < 0x20 || d[i] > 0x7e {
			return ""
		}
	}
	return d
}

// fetchAccessToken asks the token endpoint for a new access token
// (RFC 6749 section 6) and returns it, any usable rotated refresh token, its
// lifetime, and any valid refresh_token_expires_in lifetime (0 if absent or
// unusable).
func (h *Handler) fetchAccessToken(ctx context.Context, cfg policy.OAuth2, refresh, secret string) (string, string, time.Duration, time.Duration, error) {
	fail := func(rejected bool, format string, args ...any) (string, string, time.Duration, time.Duration, error) {
		return "", "", 0, 0, &oauthError{rejected: rejected, msg: "oauth2 refresh failed: " + fmt.Sprintf(format, args...)}
	}
	if refresh == "" {
		return fail(true, "no refresh token stored")
	}
	// Every refresh comes here, including those for Workspace accounts,
	// whose tokens no service names: a Bitcoin key never goes to a token
	// endpoint. It is refused like a rejected token, to be replaced.
	if err := policy.RefuseStoredKeys(refresh, secret); err != nil {
		return fail(true, "%v", err)
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {cfg.ClientID},
	}
	if cfg.ClientSecretKey != "" {
		if secret == "" {
			return fail(true, "no client secret stored")
		}
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fail(false, "bad token endpoint")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "keyring")
	resp, err := h.client.Do(req)
	if err != nil {
		return fail(false, "token endpoint unreachable")
	}
	defer resp.Body.Close()
	var body struct {
		AccessToken           string          `json:"access_token"`
		RefreshToken          string          `json:"refresh_token"`
		TokenType             string          `json:"token_type"`
		ExpiresIn             json.RawMessage `json:"expires_in"`
		RefreshTokenExpiresIn json.RawMessage `json:"refresh_token_expires_in"`
		Error                 string          `json:"error"`
		// Description tells cases apart that share one code (Google's
		// invalid_client: "The OAuth client was not found." for the ID,
		// "Unauthorized" for the secret).
		Description string `json:"error_description"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
	if resp.StatusCode != http.StatusOK {
		code := "no error code"
		if decodeErr == nil && oauthErrorCode.MatchString(body.Error) {
			code = body.Error
		}
		e := &oauthError{msg: fmt.Sprintf("oauth2 refresh failed: token endpoint answered %d (%s)", resp.StatusCode, code)}
		switch body.Error {
		case "invalid_grant", "invalid_client", "unauthorized_client":
			e.rejected = true
			e.providerRejected = true
			e.msg = "oauth2 refresh failed: the provider rejected the refresh token or client (" + code + "); connect the account again"
		}
		if decodeErr == nil {
			e.description = oauthDescription(body.Description, refresh, secret, cfg.ClientID)
		}
		return "", "", 0, 0, e
	}
	if decodeErr != nil {
		return fail(false, "token endpoint sent invalid JSON")
	}
	if !strings.EqualFold(body.TokenType, "bearer") {
		return fail(false, "token endpoint sent a token that is not a bearer token")
	}
	if !policy.UsableOAuthToken(body.AccessToken) {
		return fail(false, "token endpoint sent no usable access token")
	}
	lifetime := oauthNoExpiry
	if len(body.ExpiresIn) > 0 && string(body.ExpiresIn) != "null" {
		// Some providers send the number as a string.
		seconds, err := strconv.ParseInt(strings.Trim(string(body.ExpiresIn), `"`), 10, 64)
		if err != nil || seconds <= 0 || seconds > 366*24*3600 {
			return fail(false, "token endpoint sent an invalid expires_in")
		}
		lifetime = time.Duration(seconds) * time.Second
	}
	refreshLifetime, _ := policy.ParseRefreshTokenExpiresIn(body.RefreshTokenExpiresIn)
	var rotated string
	if body.RefreshToken != "" && body.RefreshToken != refresh && policy.UsableOAuthToken(body.RefreshToken) {
		rotated = body.RefreshToken
	}
	return body.AccessToken, rotated, lifetime, refreshLifetime, nil
}
