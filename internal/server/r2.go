package server

// Cloudflare R2 temporary credential minting (auth "r2-temp-credentials", #287).
// The keyring holds a long-lived bucket-only R2 parent token as
// "ACCESS_KEY_ID:SECRET_ACCESS_KEY" and mints short-lived S3 credentials locally
// via HS256 JWT signing. The caller chooses nothing: bucket, prefix, permission,
// jurisdiction and TTL are fixed in policy.
//
// Route: POST /_keyring/r2/<service>/credentials
//   Body: empty or {}
//   200:  AWS credential_process JSON + endpoint, region, bucket, prefix, permission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/r2"
)

const (
	r2Prefix            = "/_keyring/r2/"
	r2CredentialsAction = "credentials"
	r2MaxBodyBytes      = 4096
)

// R2Audit records one minted R2 temporary credential in the audit log without
// ever recording any secret, JWT, session token or derived secret.
type R2Audit struct {
	Action     string `json:"action"`
	Bucket     string `json:"bucket"`
	Prefix     string `json:"prefix"`
	Permission string `json:"permission"`
	ExpiresAt  string `json:"expires_at"`
}

// r2Route resolves "/_keyring/r2/<service>/credentials" to (service, "credentials"),
// or ("", "") when path is not an R2 credentials route.
func r2Route(path string) (service, action string) {
	rest, found := strings.CutPrefix(path, r2Prefix)
	if !found {
		return "", ""
	}
	svc, act, ok := strings.Cut(rest, "/")
	if !ok || svc == "" || act != r2CredentialsAction {
		return "", ""
	}
	for _, r := range svc {
		if r == '/' || r == '%' || r == '?' || r < 33 || r > 126 {
			return "", ""
		}
	}
	return svc, act
}

// decodeR2CredentialsRequest accepts only an empty body (or whitespace) or an
// empty JSON object "{}". Any parameter or other body is refused with 400 so
// no caller believes a parameter took effect.
func decodeR2CredentialsRequest(body io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(body, r2MaxBodyBytes+1))
	if err != nil {
		return errors.New("request body could not be read")
	}
	if len(raw) > r2MaxBodyBytes {
		return errors.New("body must be empty or {}")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil {
		return errors.New("body must be empty or {}")
	}
	if obj == nil || len(obj) != 0 {
		return errors.New("body must be empty or {}")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("body must be empty or {}")
	}
	return nil
}

func (h *Handler) serveR2Credentials(
	w http.ResponseWriter,
	svc policy.Service,
	key, roleName, service string,
	access policy.Access,
	now time.Time,
	day string,
	rec *auditRecord,
	fail func(int, string),
) {
	accessKeyID, secretAccessKey, ok := r2.ParseParentKey(key)
	if !ok {
		h.refund(roleName, service, access.DailyRequests, day)
		fail(http.StatusServiceUnavailable, fmt.Sprintf("stored key %s is not ACCESS_KEY_ID:SECRET_ACCESS_KEY (32 lowercase hex, ':', 64 lowercase hex); replace it in the dashboard", svc.Key))
		return
	}
	cred, _, err := r2.Mint(accessKeyID, secretAccessKey, svc.R2.Config(), now)
	if err != nil {
		h.refund(roleName, service, access.DailyRequests, day)
		fail(http.StatusServiceUnavailable, "R2 credential minting unavailable")
		return
	}
	rec.R2 = &R2Audit{
		Action:     r2CredentialsAction,
		Bucket:     cred.Bucket,
		Prefix:     cred.Prefix,
		Permission: cred.Permission,
		ExpiresAt:  cred.Expiration,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	rec.Status = http.StatusOK
	sink := &countingWriter{w: w}
	_ = json.NewEncoder(sink).Encode(cred)
	rec.Bytes = sink.n
}
