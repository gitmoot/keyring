package server

import (
	"errors"
	"sort"
	"strings"

	"github.com/gitmoot/keyring/internal/policy"
)

var (
	// ErrKeyValueEmpty is returned by NormalizeKeyValue when the trimmed value is empty.
	ErrKeyValueEmpty = errors.New("value is empty")
	// ErrKeyValueControl is returned by NormalizeKeyValue when the trimmed value
	// contains a line break or control character that cannot go in an HTTP header.
	ErrKeyValueControl = errors.New("value contains a line break or control character")
)

// NormalizeKeyValue trims surrounding ASCII spaces, tabs, CR and LF and checks
// that the result is non-empty and header-safe. Shared by the dashboard's
// pasted-value check and the agent key store route.
func NormalizeKeyValue(raw string) (string, error) {
	v := strings.Trim(raw, " \t\r\n")
	if v == "" {
		return "", ErrKeyValueEmpty
	}
	if !HeaderSafe(v) {
		return "", ErrKeyValueControl
	}
	return v, nil
}

// HeaderSafe reports whether value can be sent as an HTTP header value: no
// byte below space except tab, and no DEL (RFC 9110 5.5). Net/http refuses to
// send anything else, and its error says nothing about the key. Spaces, tabs
// and non-ASCII bytes are legal and are not touched.
func HeaderSafe(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// unsendableKey names the store key whose value cannot go in the header the
// service puts it in, or "". Only bearer and header services send the stored
// value in a header as it is; a query key is escaped, and OAuth and Google
// services send a token the provider issued.
func unsendableKey(svc policy.Service, key string, keys map[string]string) string {
	if svc.Auth == policy.AuthBearer || svc.Auth == policy.AuthHeader {
		if !HeaderSafe(key) {
			return svc.Key
		}
	}
	names := make([]string, 0, len(svc.ExtraHeaders))
	for _, name := range svc.ExtraHeaders {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !HeaderSafe(keys[name]) {
			return name
		}
	}
	return ""
}
