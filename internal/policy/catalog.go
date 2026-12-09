package policy

import (
	"slices"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/store"
)

// Service discovery for agents (owner, 2026-11-22): an agent can list and
// search the services, and a wrong name gets "did you mean". Names, providers
// and kinds only; never a key, key name or setting that holds one.

// ServiceVisible reports whether role may learn that the named service exists.
// role is nil for a caller without a role token (a new agent filing a
// request). A service in a client-owned project is shown only to roles whose
// grant for it has not expired at now; every other service to everyone.
func (a AccessList) ServiceVisible(role *Role, name string, now time.Time) bool {
	svc, ok := a.Services[name]
	if !ok {
		return false
	}
	if svc.Project == "" || !a.Projects[svc.Project].ClientOwned {
		return true
	}
	if role == nil {
		return false
	}
	acc, granted := a.AccessFor(*role, name)
	return granted && !acc.Expired(now)
}

// Provider is the host a service calls ("" for a service that calls nothing,
// such as a signing service).
func (s Service) Provider() string {
	if s.base == nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(s.base.Hostname()), ".")
}

// serviceWords is what a search matches: the name, the provider host, the
// project and the kind of service, lowercased.
func serviceWords(name string, s Service) string {
	return strings.ToLower(name + " " + s.Provider() + " " + s.Project + " " + s.Auth)
}

// queryWords splits a query into its words: letters and digits, at least 3
// long ("ai" alone would match "mail" and "gmail"), unless every word is
// shorter, then all of them.
func queryWords(q string) []string {
	all := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	var long []string
	for _, w := range all {
		if len(w) >= 3 {
			long = append(long, w)
		}
	}
	if len(long) > 0 {
		return long
	}
	return all
}

// SearchServices returns the services role may see that match query, best
// first: by how many of the query's words they contain, then by name. An
// empty query returns every visible service, by name.
func (a AccessList) SearchServices(role *Role, query string, now time.Time) []string {
	words := queryWords(query)
	type hit struct {
		name  string
		score int
	}
	var hits []hit
	for name, svc := range a.Services {
		if !a.ServiceVisible(role, name, now) {
			continue
		}
		score := 0
		if len(words) > 0 {
			hay := serviceWords(name, svc)
			for _, w := range words {
				if strings.Contains(hay, w) {
					score++
				}
			}
			if score == 0 {
				continue
			}
		}
		hits = append(hits, hit{name, score})
	}
	slices.SortFunc(hits, func(x, y hit) int {
		if x.score != y.score {
			return y.score - x.score
		}
		return strings.Compare(x.name, y.name)
	})
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.name
	}
	return out
}

// DidYouMean is the hint added to an "unknown service" answer: up to three
// visible services sharing a word with name, best first; "" when none.
func (a AccessList) DidYouMean(role *Role, name string, now time.Time) string {
	if strings.TrimSpace(name) == "" {
		return ""
	}
	similar := a.SearchServices(role, name, now)
	if len(similar) > 3 {
		similar = similar[:3]
	}
	if len(similar) == 0 {
		return ""
	}
	return " (did you mean " + strings.Join(similar, ", ") + "?)"
}

// visitKeyValues invokes fn once per stored non-empty value that svc's key
// refers to: fn("") when svc.Key names a specific part or falls back to a
// plain value, or fn(part) for each named value part of a base key.
func visitKeyValues(svc Service, keys map[string]string, fn func(part string)) {
	if svc.Key == "" {
		return
	}
	if _, part := store.SplitPart(svc.Key); part != "" {
		if keys[svc.Key] != "" {
			fn("")
		}
		return
	}
	foundPart := false
	for name, value := range keys {
		if b, part := store.SplitPart(name); b == svc.Key && part != "" && value != "" {
			foundPart = true
			fn(part)
		}
	}
	if !foundPart && keys[svc.Key] != "" {
		fn("")
	}
}

// KeyValueCount returns the number of stored values svc selects: for a key
// pool or seal service, the values KeyValues lists (counted without sorting
// or allocating names); for any other service, 1 when its key itself has a
// value, because that value is the only one it uses (#260: named values of
// a base key that no pool uses are never sent, and the service answers
// 503). It says nothing of whether a value can be sent: the pool's health
// reports values that cannot.
func KeyValueCount(svc Service, keys map[string]string) int {
	if !svc.KeyPool && svc.Auth != AuthAESGCMSeal {
		if svc.Key != "" && keys[svc.Key] != "" {
			return 1
		}
		return 0
	}
	n := 0
	visitKeyValues(svc, keys, func(string) { n++ })
	return n
}

// KeyValues returns the stored value names that svc's key refers to: the named
// value itself when svc.Key names a part, otherwise the key's named values (in
// list order) or its plain value. Only names with a non-empty value in keys
// are returned.
func KeyValues(svc Service, keys map[string]string, order []string) []string {
	var parts []string
	plain := false
	visitKeyValues(svc, keys, func(part string) {
		if part == "" {
			plain = true
			return
		}
		parts = append(parts, part)
	})
	if plain {
		return []string{svc.Key}
	}
	if len(parts) == 0 {
		return nil
	}
	store.OrderParts(parts, order)
	out := make([]string, len(parts))
	for i, part := range parts {
		out[i] = svc.Key + "." + part
	}
	return out
}

// PoolMembers are the store keys a key-pool service may send, in the order
// tried: the named values of its key (CLAUDE_KEYS.1, CLAUDE_KEYS.2) in the
// key's list order (order holds value names, kept by the dashboard; see
// store.OrderParts), or the key itself while it has one plain value. Only
// names with a value in keys are listed.
func PoolMembers(svc Service, keys map[string]string, order []string) []string {
	if !svc.KeyPool {
		return nil
	}
	return KeyValues(svc, keys, order)
}

// InPool reports whether svc, a key-pool service, may send the store key
// name holding value: its key or one of the key's values, and not empty.
func InPool(svc Service, name, value string) bool {
	if !svc.KeyPool || value == "" {
		return false
	}
	base, _ := store.SplitPart(name)
	return base == svc.Key
}
