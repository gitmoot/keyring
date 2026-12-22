package r2

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func TestMintFixedVector(t *testing.T) {
	// Independent vector computed with Python (hmac/hashlib/base64/json).
	const (
		accountID    = "0123456789abcdef0123456789abcdef"
		parentID     = "aabbccddeeff00112233445566778899"
		parentSecret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
		wantJWT      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsImlzcyI6ImFhYmJjY2RkZWVmZjAwMTEyMjMzNDQ1NTY2Nzc4ODk5IiwiYXVkIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYuZXUucjIuY2xvdWRmbGFyZXN0b3JhZ2UuY29tIiwiaWF0IjoxNzY2NDIyODAwLCJleHAiOjE3NjY0MjM3MDAsImJ1Y2tldCI6Im15LWJ1Y2tldCIsInNjb3BlIjoib2JqZWN0LXJlYWQtd3JpdGUiLCJwYXRocyI6eyJwcmVmaXhQYXRocyI6WyJ3b3Jrc3BhY2UvIl0sIm9iamVjdFBhdGhzIjpbXX19.U7pEqvLeyLbw2bV3zox5MACvcA_TdIeLXq_H8s5RHYU"
		wantSecret   = "1457b9260e2bacca6578be2e9f7bf8a0e9fe0e3177bf63228cc56305688b805b"
		wantSession  = "and0L2V5SmhiR2NpT2lKSVV6STFOaUlzSW5SNWNDSTZJa3BYVkNKOS5leUp6ZFdJaU9pSXdNVEl6TkRVMk56ZzVZV0pqWkdWbU1ERXlNelExTmpjNE9XRmlZMlJsWmlJc0ltbHpjeUk2SW1GaFltSmpZMlJrWldWbVpqQXdNVEV5TWpNek5EUTFOVFkyTnpjNE9EazVJaXdpWVhWa0lqb2lNREV5TXpRMU5qYzRPV0ZpWTJSbFpqQXhNak0wTlRZM09EbGhZbU5rWldZdVpYVXVjakl1WTJ4dmRXUm1iR0Z5WlhOMGIzSmhaMlV1WTI5dElpd2lhV0YwSWpveE56WTJOREl5T0RBd0xDSmxlSEFpT2pFM05qWTBNak0zTURBc0ltSjFZMnRsZENJNkltMTVMV0oxWTJ0bGRDSXNJbk5qYjNCbElqb2liMkpxWldOMExYSmxZV1F0ZDNKcGRHVWlMQ0p3WVhSb2N5STZleUp3Y21WbWFYaFFZWFJvY3lJNld5SjNiM0pyYzNCaFkyVXZJbDBzSW05aWFtVmpkRkJoZEdoeklqcGJYWDE5LlU3cEVxdkxleUxidzJiVjN6b3g1TUFDdmNBX1RkSWVMWHFfSDhzNVJIWVU="
	)

	// Sub-second timestamp must truncate to whole seconds so Expiration == exp.
	now := time.Unix(1766422800, 987654321).UTC()
	cfg := Config{
		AccountID:    accountID,
		Bucket:       "my-bucket",
		Prefix:       "workspace/",
		Permission:   PermissionObjectReadWrite,
		Jurisdiction: JurisdictionEU,
	}

	cred, expAt, err := Mint(parentID, parentSecret, cfg, now)
	if err != nil {
		t.Fatalf("Mint failed: %v", err)
	}
	if cred.Version != 1 {
		t.Errorf("Version = %d, want 1", cred.Version)
	}
	if cred.AccessKeyId != parentID {
		t.Errorf("AccessKeyId = %q, want %q", cred.AccessKeyId, parentID)
	}
	if cred.SecretAccessKey != wantSecret {
		t.Errorf("SecretAccessKey = %q, want %q", cred.SecretAccessKey, wantSecret)
	}
	if cred.SessionToken != wantSession {
		t.Errorf("SessionToken = %q, want %q", cred.SessionToken, wantSession)
	}
	if cred.Expiration != "2025-12-22T17:15:00Z" {
		t.Errorf("Expiration = %q, want 2025-12-22T17:15:00Z", cred.Expiration)
	}
	if expAt.Unix() != 1766423700 {
		t.Errorf("expAt = %d, want 1766423700", expAt.Unix())
	}
	if cred.Endpoint != "https://"+accountID+".eu.r2.cloudflarestorage.com" {
		t.Errorf("Endpoint = %q", cred.Endpoint)
	}
	if cred.Region != "auto" {
		t.Errorf("Region = %q, want auto", cred.Region)
	}
	if cred.Bucket != "my-bucket" || cred.Prefix != "workspace/" || cred.Permission != PermissionObjectReadWrite {
		t.Errorf("metadata mismatch: %+v", cred)
	}
	if strings.Contains(cred.String(), cred.SecretAccessKey) || strings.Contains(cred.String(), cred.SessionToken) {
		t.Errorf("Credential.String() leaked secret material")
	}

	// Independently decode SessionToken -> jwt/<JWT> and verify every claim + HMAC.
	rawSession, err := base64.StdEncoding.DecodeString(cred.SessionToken)
	if err != nil {
		t.Fatalf("decode session token: %v", err)
	}
	jwtStr, ok := strings.CutPrefix(string(rawSession), "jwt/")
	if !ok {
		t.Fatalf("session token missing jwt/ prefix")
	}
	if jwtStr != wantJWT {
		t.Fatalf("JWT = %q, want %q", jwtStr, wantJWT)
	}
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT parts = %d, want 3", len(parts))
	}
	mac := hmac.New(sha256.New, []byte(parentSecret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if gotSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)); gotSig != parts[2] {
		t.Errorf("JWT signature mismatch: got %q, want %q", gotSig, parts[2])
	}
	sum := sha256.Sum256([]byte(jwtStr))
	if hex.EncodeToString(sum[:]) != cred.SecretAccessKey {
		t.Errorf("SecretAccessKey is not sha256(jwt)")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if hdr["alg"] != "HS256" || hdr["typ"] != "JWT" || len(hdr) != 2 {
		t.Errorf("unexpected header: %v", hdr)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims struct {
		Sub    string `json:"sub"`
		Iss    string `json:"iss"`
		Aud    string `json:"aud"`
		Iat    int64  `json:"iat"`
		Exp    int64  `json:"exp"`
		Bucket string `json:"bucket"`
		Scope  string `json:"scope"`
		Paths  *struct {
			PrefixPaths []string `json:"prefixPaths"`
			ObjectPaths []string `json:"objectPaths"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims.Sub != accountID {
		t.Errorf("sub = %q, want %q", claims.Sub, accountID)
	}
	if claims.Iss != parentID {
		t.Errorf("iss = %q, want %q", claims.Iss, parentID)
	}
	if claims.Aud != accountID+".eu.r2.cloudflarestorage.com" {
		t.Errorf("aud = %q", claims.Aud)
	}
	if claims.Iat != 1766422800 || claims.Exp != 1766423700 {
		t.Errorf("iat=%d exp=%d", claims.Iat, claims.Exp)
	}
	if claims.Bucket != "my-bucket" || claims.Scope != PermissionObjectReadWrite {
		t.Errorf("bucket=%q scope=%q", claims.Bucket, claims.Scope)
	}
	if claims.Paths == nil {
		t.Fatalf("paths claim missing")
	}
	if len(claims.Paths.PrefixPaths) != 1 || claims.Paths.PrefixPaths[0] != "workspace/" {
		t.Errorf("prefixPaths = %v", claims.Paths.PrefixPaths)
	}
	if claims.Paths.ObjectPaths == nil || len(claims.Paths.ObjectPaths) != 0 {
		t.Errorf("objectPaths = %#v, want empty non-nil slice", claims.Paths.ObjectPaths)
	}
	parsedExp, err := time.Parse(time.RFC3339, cred.Expiration)
	if err != nil || parsedExp.Unix() != claims.Exp {
		t.Errorf("Expiration %q does not match exp %d", cred.Expiration, claims.Exp)
	}
}

func TestValidationTables(t *testing.T) {
	validBase := Config{
		AccountID:  "0123456789abcdef0123456789abcdef",
		Bucket:     "my-bucket-1",
		Prefix:     "workspace/sub_1.0=a-b/",
		Permission: PermissionObjectReadOnly,
		TTLSeconds: 600,
	}
	if err := ValidateConfig(validBase); err != nil {
		t.Fatalf("validBase refused: %v", err)
	}

	cases := []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		// account_id
		{"account_id empty", func(c *Config) { c.AccountID = "" }, false},
		{"account_id short", func(c *Config) { c.AccountID = "0123456789abcdef" }, false},
		{"account_id uppercase", func(c *Config) { c.AccountID = "0123456789ABCDEF0123456789abcdef" }, false},
		{"account_id non-hex", func(c *Config) { c.AccountID = "0123456789abcdeg0123456789abcdef" }, false},
		{"account_id 33 chars", func(c *Config) { c.AccountID += "0" }, false},

		// bucket
		{"bucket 3 chars", func(c *Config) { c.Bucket = "abc" }, true},
		{"bucket 63 chars", func(c *Config) { c.Bucket = strings.Repeat("a", 63) }, true},
		{"bucket 2 chars", func(c *Config) { c.Bucket = "ab" }, false},
		{"bucket 64 chars", func(c *Config) { c.Bucket = strings.Repeat("a", 64) }, false},
		{"bucket leading dash", func(c *Config) { c.Bucket = "-abc" }, false},
		{"bucket trailing dash", func(c *Config) { c.Bucket = "abc-" }, false},
		{"bucket uppercase", func(c *Config) { c.Bucket = "My-bucket" }, false},
		{"bucket dot", func(c *Config) { c.Bucket = "my.bucket" }, false},
		{"bucket underscore", func(c *Config) { c.Bucket = "my_bucket" }, false},

		// prefix
		{"prefix empty", func(c *Config) { c.Prefix = "" }, false},
		{"prefix slash", func(c *Config) { c.Prefix = "/" }, false},
		{"prefix leading slash", func(c *Config) { c.Prefix = "/workspace/" }, false},
		{"prefix no trailing slash", func(c *Config) { c.Prefix = "workspace" }, false},
		{"prefix double slash", func(c *Config) { c.Prefix = "a//b/" }, false},
		{"prefix trailing double slash", func(c *Config) { c.Prefix = "a//" }, false},
		{"prefix dot segment", func(c *Config) { c.Prefix = "a/./b/" }, false},
		{"prefix dotdot segment", func(c *Config) { c.Prefix = "a/../b/" }, false},
		{"prefix leading dotdot", func(c *Config) { c.Prefix = "../" }, false},
		{"prefix space", func(c *Config) { c.Prefix = "a b/" }, false},
		{"prefix percent", func(c *Config) { c.Prefix = "a%2fb/" }, false},
		{"prefix backslash", func(c *Config) { c.Prefix = `a\b/` }, false},
		{"prefix 512 bytes", func(c *Config) { c.Prefix = strings.Repeat("a", 511) + "/" }, true},
		{"prefix 513 bytes", func(c *Config) { c.Prefix = strings.Repeat("a", 512) + "/" }, false},
		{"prefix single char + slash", func(c *Config) { c.Prefix = "a/" }, true},
		{"prefix dot inside segment", func(c *Config) { c.Prefix = "v1.2/.hidden/a..b/" }, true},

		// permission
		{"permission read-only", func(c *Config) { c.Permission = PermissionObjectReadOnly }, true},
		{"permission read-write", func(c *Config) { c.Permission = PermissionObjectReadWrite }, true},
		{"permission admin-read-only", func(c *Config) { c.Permission = "admin-read-only" }, false},
		{"permission admin-read-write", func(c *Config) { c.Permission = "admin-read-write" }, false},
		{"permission empty", func(c *Config) { c.Permission = "" }, false},

		// ttl_seconds
		{"ttl default 0", func(c *Config) { c.TTLSeconds = 0 }, true},
		{"ttl min 60", func(c *Config) { c.TTLSeconds = 60 }, true},
		{"ttl max 900", func(c *Config) { c.TTLSeconds = 900 }, true},
		{"ttl 59", func(c *Config) { c.TTLSeconds = 59 }, false},
		{"ttl 901", func(c *Config) { c.TTLSeconds = 901 }, false},
		{"ttl negative", func(c *Config) { c.TTLSeconds = -1 }, false},

		// jurisdiction
		{"jurisdiction empty", func(c *Config) { c.Jurisdiction = "" }, true},
		{"jurisdiction default", func(c *Config) { c.Jurisdiction = "default" }, true},
		{"jurisdiction eu", func(c *Config) { c.Jurisdiction = "eu" }, true},
		{"jurisdiction fedramp", func(c *Config) { c.Jurisdiction = "fedramp" }, true},
		{"jurisdiction us refused", func(c *Config) { c.Jurisdiction = "us" }, false},
		{"jurisdiction uppercase refused", func(c *Config) { c.Jurisdiction = "EU" }, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBase
			tc.edit(&cfg)
			err := ValidateConfig(cfg)
			if tc.ok && err != nil {
				t.Errorf("expected valid, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Errorf("expected invalid, got nil")
			}
		})
	}
}

func TestEndpointHosts(t *testing.T) {
	acct := "0123456789abcdef0123456789abcdef"
	if got := EndpointURL(acct, ""); got != "https://"+acct+".r2.cloudflarestorage.com" {
		t.Errorf("default empty = %q", got)
	}
	if got := EndpointURL(acct, "default"); got != "https://"+acct+".r2.cloudflarestorage.com" {
		t.Errorf("default = %q", got)
	}
	if got := EndpointURL(acct, "eu"); got != "https://"+acct+".eu.r2.cloudflarestorage.com" {
		t.Errorf("eu = %q", got)
	}
	if got := EndpointURL(acct, "fedramp"); got != "https://"+acct+".fedramp.r2.cloudflarestorage.com" {
		t.Errorf("fedramp = %q", got)
	}
}

func TestFuzzParseParentKeySeeded(t *testing.T) {
	rng := rand.New(rand.NewSource(28701))
	hexChars := "0123456789abcdef"
	allChars := "0123456789abcdefABCDEFghxyz: \t\r\n/\\."
	randStr := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}

	// Deterministic boundary cases plus 400 seeded inputs.
	inputs := []string{
		"",
		":",
		randStr(hexChars, 32) + ":" + randStr(hexChars, 64),
		randStr(hexChars, 31) + ":" + randStr(hexChars, 64),
		randStr(hexChars, 33) + ":" + randStr(hexChars, 64),
		randStr(hexChars, 32) + ":" + randStr(hexChars, 63),
		randStr(hexChars, 32) + ":" + randStr(hexChars, 65),
		strings.ToUpper(randStr(hexChars, 32)) + ":" + randStr(hexChars, 64),
		randStr(hexChars, 32) + ":" + strings.ToUpper(randStr(hexChars, 64)),
		" " + randStr(hexChars, 32) + ":" + randStr(hexChars, 64),
		randStr(hexChars, 32) + ":" + randStr(hexChars, 64) + "\n",
		randStr(hexChars, 32) + ":" + randStr(hexChars, 64) + ":extra",
		randStr(hexChars, 32) + randStr(hexChars, 64),
	}
	for i := 0; i < 400; i++ {
		switch i % 5 {
		case 0:
			inputs = append(inputs, randStr(hexChars, 32)+":"+randStr(hexChars, 64))
		case 1:
			inputs = append(inputs, randStr(hexChars, rng.Intn(40))+":"+randStr(hexChars, rng.Intn(80)))
		case 2:
			inputs = append(inputs, randStr(allChars, 32)+":"+randStr(allChars, 64))
		case 3:
			inputs = append(inputs, randStr(allChars, rng.Intn(120)))
		case 4:
			inputs = append(inputs, randStr(hexChars, 32)+":"+randStr(hexChars, 32)+":"+randStr(hexChars, 31))
		}
	}

	accepted := 0
	for _, in := range inputs {
		id, sec, ok := ParseParentKey(in)
		if !ok {
			if id != "" || sec != "" {
				t.Fatalf("rejected input %q returned non-empty parts", in)
			}
			continue
		}
		accepted++
		if len(id) != 32 || len(sec) != 64 || id+":"+sec != in {
			t.Fatalf("accepted malformed key %q -> (%q, %q)", in, id, sec)
		}
		if _, err := hex.DecodeString(id); err != nil || strings.ToLower(id) != id {
			t.Fatalf("accepted non-lowercase-hex id %q", id)
		}
		if _, err := hex.DecodeString(sec); err != nil || strings.ToLower(sec) != sec {
			t.Fatalf("accepted non-lowercase-hex secret %q", sec)
		}
	}
	if accepted == 0 || accepted == len(inputs) {
		t.Fatalf("expected mix of accepted and rejected keys, got %d/%d", accepted, len(inputs))
	}
}

func TestFuzzValidPrefixSeeded(t *testing.T) {
	rng := rand.New(rand.NewSource(28702))
	safeChars := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._=-"
	unsafeChars := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/=- %\\?*:\t\r\n"
	randStr := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}

	inputs := []string{
		"", "/", "//", "./", "../", "a/", "a/b/", "/a/", "a//b/", "a/./b/", "a/../b/",
		"a/b", "a/..", "a/.", ".../", "a/.b/", "a/b./",
		strings.Repeat("x", 511) + "/",
		strings.Repeat("x", 512) + "/",
	}
	for i := 0; i < 400; i++ {
		switch i % 6 {
		case 0:
			segs := make([]string, 1+rng.Intn(4))
			for j := range segs {
				segs[j] = randStr(safeChars, 1+rng.Intn(12))
			}
			inputs = append(inputs, strings.Join(segs, "/")+"/")
		case 1:
			inputs = append(inputs, randStr(unsafeChars, rng.Intn(40)))
		case 2:
			inputs = append(inputs, randStr(safeChars, 1+rng.Intn(8))+"/../"+randStr(safeChars, 1+rng.Intn(8))+"/")
		case 3:
			inputs = append(inputs, "/"+randStr(safeChars, 1+rng.Intn(8))+"/")
		case 4:
			inputs = append(inputs, randStr(safeChars, 1+rng.Intn(8))+"//"+randStr(safeChars, 1+rng.Intn(8))+"/")
		case 5:
			inputs = append(inputs, randStr(safeChars, 505+rng.Intn(15))+"/")
		}
	}

	accepted := 0
	for _, p := range inputs {
		if !ValidPrefix(p) {
			continue
		}
		accepted++
		// Invariants: an accepted prefix NEVER permits the whole bucket,
		// NEVER starts with '/', ALWAYS ends with '/', <= 512 bytes, and
		// NEVER contains an empty, '.', or '..' segment.
		if p == "" || p == "/" || strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") || len(p) > MaxPrefixBytes {
			t.Fatalf("accepted invalid prefix boundary: %q", p)
		}
		segs := strings.Split(strings.TrimSuffix(p, "/"), "/")
		if len(segs) == 0 {
			t.Fatalf("accepted prefix with zero segments: %q", p)
		}
		for _, seg := range segs {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("accepted prefix with forbidden segment %q: %q", seg, p)
			}
		}
	}
	if accepted == 0 || accepted == len(inputs) {
		t.Fatalf("expected mix of accepted and rejected prefixes, got %d/%d", accepted, len(inputs))
	}
}
