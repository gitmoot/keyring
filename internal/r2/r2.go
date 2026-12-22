// Package r2 mints short-lived Cloudflare R2 temporary S3 credentials by local
// HS256 JWT signing, locked to one bucket, one non-empty prefix, and one
// object permission. Pure functions: no I/O and no clock of its own.
package r2

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	PermissionObjectReadOnly  = "object-read-only"
	PermissionObjectReadWrite = "object-read-write"

	JurisdictionDefault = "default"
	JurisdictionEU      = "eu"
	JurisdictionFedRAMP = "fedramp"

	MinTTLSeconds     = 60
	MaxTTLSeconds     = 900
	DefaultTTLSeconds = 900

	MaxPrefixBytes = 512

	RegionAuto = "auto"

	sessionTokenPrefix = "jwt/"
)

// Config fixes the R2 account, bucket, prefix, permission, lifetime and
// jurisdiction for minted temporary credentials.
type Config struct {
	AccountID    string `json:"account_id"`
	Bucket       string `json:"bucket"`
	Prefix       string `json:"prefix"`
	Permission   string `json:"permission"`
	TTLSeconds   int    `json:"ttl_seconds,omitempty"`
	Jurisdiction string `json:"jurisdiction,omitempty"`
}

// EffectiveTTL returns the credential lifetime in seconds (default 900).
func (c Config) EffectiveTTL() int {
	return EffectiveTTL(c.TTLSeconds)
}

// Endpoint returns the R2 S3 HTTPS endpoint URL for this config.
func (c Config) Endpoint() string {
	return EndpointURL(c.AccountID, c.Jurisdiction)
}

// Credential is the AWS credential_process-compatible response returned by
// local R2 temporary credential minting.
type Credential struct {
	Version         int    `json:"Version"`
	AccessKeyId     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
	Endpoint        string `json:"endpoint"`
	Region          string `json:"region"`
	Bucket          string `json:"bucket"`
	Prefix          string `json:"prefix"`
	Permission      string `json:"permission"`
}

// String redacts secret fields so a Credential is never accidentally logged.
func (c Credential) String() string {
	return fmt.Sprintf("Credential{AccessKeyId=%s, Expiration=%s, Bucket=%s, Prefix=%s, Permission=%s}",
		c.AccessKeyId, c.Expiration, c.Bucket, c.Prefix, c.Permission)
}

// isLowerHex reports whether s has length n and consists solely of [0-9a-f].
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidAccountID reports whether id is 32 lowercase hex characters.
func ValidAccountID(id string) bool {
	return isLowerHex(id, 32)
}

// ValidBucket reports whether name matches Cloudflare R2 bucket naming rules:
// 3-63 characters, lowercase letters, digits and '-', starting and ending with
// an alphanumeric character.
func ValidBucket(name string) bool {
	if len(name) < 3 || len(name) > 63 {
		return false
	}
	isAlphaNum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
	}
	if !isAlphaNum(name[0]) || !isAlphaNum(name[len(name)-1]) {
		return false
	}
	for i := 1; i < len(name)-1; i++ {
		c := name[i]
		if !isAlphaNum(c) && c != '-' {
			return false
		}
	}
	return true
}

// ValidPrefix reports whether prefix is a non-empty, non-root R2 key prefix:
// ends in '/', does not start with '/', has no empty, '.' or '..' segments,
// uses only [A-Za-z0-9._/=-], and is at most 512 bytes.
func ValidPrefix(prefix string) bool {
	if len(prefix) == 0 || len(prefix) > MaxPrefixBytes {
		return false
	}
	if prefix[0] == '/' || prefix[len(prefix)-1] != '/' {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '/' || c == '=' || c == '-'
		if !ok {
			return false
		}
	}
	trimmed := prefix[:len(prefix)-1]
	if trimmed == "" {
		return false
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// ValidPermission reports whether perm is object-read-only or object-read-write.
func ValidPermission(perm string) bool {
	return perm == PermissionObjectReadOnly || perm == PermissionObjectReadWrite
}

// ValidTTL reports whether ttlSeconds is 0 (default) or within 60-900 seconds.
func ValidTTL(ttlSeconds int) bool {
	return ttlSeconds == 0 || (ttlSeconds >= MinTTLSeconds && ttlSeconds <= MaxTTLSeconds)
}

// EffectiveTTL returns ttlSeconds or DefaultTTLSeconds when unset (0).
func EffectiveTTL(ttlSeconds int) int {
	if ttlSeconds == 0 {
		return DefaultTTLSeconds
	}
	return ttlSeconds
}

// ValidJurisdiction reports whether j is "", "default", "eu" or "fedramp".
func ValidJurisdiction(j string) bool {
	return j == "" || j == JurisdictionDefault || j == JurisdictionEU || j == JurisdictionFedRAMP
}

// EndpointHost returns the R2 S3 API hostname for accountID and jurisdiction.
func EndpointHost(accountID, jurisdiction string) string {
	switch jurisdiction {
	case JurisdictionEU:
		return accountID + ".eu.r2.cloudflarestorage.com"
	case JurisdictionFedRAMP:
		return accountID + ".fedramp.r2.cloudflarestorage.com"
	default:
		return accountID + ".r2.cloudflarestorage.com"
	}
}

// EndpointURL returns the HTTPS S3 endpoint URL for accountID and jurisdiction.
func EndpointURL(accountID, jurisdiction string) string {
	return "https://" + EndpointHost(accountID, jurisdiction)
}

// ValidateConfig checks all fields of cfg.
func ValidateConfig(cfg Config) error {
	if !ValidAccountID(cfg.AccountID) {
		return errors.New("account_id must be 32 lowercase hex characters")
	}
	if !ValidBucket(cfg.Bucket) {
		return errors.New("bucket must be 3-63 lowercase letters, digits or '-', starting and ending with a letter or digit")
	}
	if !ValidPrefix(cfg.Prefix) {
		return errors.New("prefix is required, must end with '/', not start with '/', have no empty, '.' or '..' segments, use only [A-Za-z0-9._/=-], and be at most 512 bytes")
	}
	if !ValidPermission(cfg.Permission) {
		return errors.New("permission must be object-read-only or object-read-write")
	}
	if !ValidTTL(cfg.TTLSeconds) {
		return fmt.Errorf("ttl_seconds must be between %d and %d", MinTTLSeconds, MaxTTLSeconds)
	}
	if !ValidJurisdiction(cfg.Jurisdiction) {
		return errors.New("jurisdiction must be eu, fedramp, default or empty")
	}
	return nil
}

// ParentKeyFormatMessage describes the required format of a stored R2 parent
// key value without echoing any input.
const ParentKeyFormatMessage = `ACCESS_KEY_ID:SECRET_ACCESS_KEY (32 lowercase hex, ":", 64 lowercase hex)`

// ParseParentKey parses a stored R2 parent key value of the form
// ACCESS_KEY_ID:SECRET_ACCESS_KEY (32 lowercase hex, ':', 64 lowercase hex).
func ParseParentKey(raw string) (accessKeyID, secretAccessKey string, ok bool) {
	id, secret, found := strings.Cut(raw, ":")
	if !found {
		return "", "", false
	}
	if !isLowerHex(id, 32) || !isLowerHex(secret, 64) {
		return "", "", false
	}
	return id, secret, true
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtPaths struct {
	PrefixPaths []string `json:"prefixPaths"`
	ObjectPaths []string `json:"objectPaths"`
}

type jwtClaims struct {
	Sub    string   `json:"sub"`
	Iss    string   `json:"iss"`
	Aud    string   `json:"aud"`
	Iat    int64    `json:"iat"`
	Exp    int64    `json:"exp"`
	Bucket string   `json:"bucket"`
	Scope  string   `json:"scope"`
	Paths  jwtPaths `json:"paths"`
}

// Mint signs a short-lived R2 temporary credential locally using HS256.
// The expiration timestamp is truncated to whole seconds to match the JWT exp claim.
func Mint(parentKeyID, parentSecret string, cfg Config, now time.Time) (Credential, error) {
	if !isLowerHex(parentKeyID, 32) || !isLowerHex(parentSecret, 64) {
		return Credential{}, errors.New("parent key must be 32 lowercase hex access key id and 64 lowercase hex secret access key")
	}
	if err := ValidateConfig(cfg); err != nil {
		return Credential{}, err
	}
	issuedAt := now.UTC().Truncate(time.Second)
	ttl := EffectiveTTL(cfg.TTLSeconds)
	expiresAt := issuedAt.Add(time.Duration(ttl) * time.Second)
	host := EndpointHost(cfg.AccountID, cfg.Jurisdiction)

	headerJSON, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return Credential{}, err
	}
	claimsJSON, err := json.Marshal(jwtClaims{
		Sub:    cfg.AccountID,
		Iss:    parentKeyID,
		Aud:    host,
		Iat:    issuedAt.Unix(),
		Exp:    expiresAt.Unix(),
		Bucket: cfg.Bucket,
		Scope:  cfg.Permission,
		Paths: jwtPaths{
			PrefixPaths: []string{cfg.Prefix},
			ObjectPaths: []string{},
		},
	})
	if err != nil {
		return Credential{}, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	mac := hmac.New(sha256.New, []byte(parentSecret))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	jwt := signingInput + "." + sig

	sum := sha256.Sum256([]byte(jwt))
	derivedSecret := hex.EncodeToString(sum[:])
	sessionToken := base64.StdEncoding.EncodeToString([]byte(sessionTokenPrefix + jwt))

	cred := Credential{
		Version:         1,
		AccessKeyId:     parentKeyID,
		SecretAccessKey: derivedSecret,
		SessionToken:    sessionToken,
		Expiration:      expiresAt.Format(time.RFC3339),
		Endpoint:        "https://" + host,
		Region:          RegionAuto,
		Bucket:          cfg.Bucket,
		Prefix:          cfg.Prefix,
		Permission:      cfg.Permission,
	}
	return cred, nil
}
