package relay

import (
	"context"
	"fmt"
	"maps"
	"math"
	"net"
	"os/user"
	"strconv"
	"strings"
)

// PeerUIDLookup identifies the local UID that opened a TCP connection from
// client to server.
type PeerUIDLookup func(client, server net.Addr) (uint32, error)

type peerUIDKey struct{}

type peerUIDResult struct {
	uid uint32
	ok  bool
}

// ParseUIDRoles parses repeatable --uid-role ACCOUNT=ROLE flags. ACCOUNT may
// be a local user name or a numeric UID; uid 0 is refused, and the same
// account cannot appear twice.
func ParseUIDRoles(specs []string) (map[uint32]string, error) {
	return parseUIDRoles(specs, lookupLocalUser)
}

func parseUIDRoles(specs []string, lookupUser func(string) (uint32, error)) (map[uint32]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make(map[uint32]string, len(specs))
	for _, raw := range specs {
		acct, role, ok := strings.Cut(raw, "=")
		if !ok || acct == "" || role == "" {
			return nil, fmt.Errorf("--uid-role %q: want ACCOUNT=ROLE", raw)
		}
		if !roleName.MatchString(role) {
			return nil, fmt.Errorf("--uid-role %q: invalid role name %q", raw, role)
		}
		uid, err := resolveAccount(acct, lookupUser)
		if err != nil {
			return nil, fmt.Errorf("--uid-role %q: %w", raw, err)
		}
		if uid == 0 {
			return nil, fmt.Errorf("--uid-role %q: uid 0 cannot be locked to a role", raw)
		}
		if uid == math.MaxUint32 {
			return nil, fmt.Errorf("--uid-role %q: invalid uid %d", raw, uid)
		}
		if prev, dup := out[uid]; dup {
			return nil, fmt.Errorf("--uid-role %q: account %s (uid %d) already mapped to role %q", raw, acct, uid, prev)
		}
		out[uid] = role
	}
	return out, nil
}

func resolveAccount(acct string, lookupUser func(string) (uint32, error)) (uint32, error) {
	if isASCIIUint(acct) {
		n, err := strconv.ParseUint(acct, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid uid %q", acct)
		}
		return uint32(n), nil
	}
	uid, err := lookupUser(acct)
	if err != nil {
		return 0, fmt.Errorf("unknown account %q: %w", acct, err)
	}
	return uid, nil
}

func isASCIIUint(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func lookupLocalUser(name string) (uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("non-numeric uid %q", u.Uid)
	}
	return uint32(n), nil
}

// SetUIDRoles locks each mapped UID to its own role. When lookup is nil,
// LookupPeerUID is used. Must be called before the relay starts serving.
func (rl *Relay) SetUIDRoles(roles map[uint32]string, lookup PeerUIDLookup) {
	if len(roles) == 0 {
		rl.uidRoles = nil
		rl.peerUIDLookup = nil
		return
	}
	rl.uidRoles = maps.Clone(roles)
	if lookup == nil {
		lookup = LookupPeerUID
	}
	rl.peerUIDLookup = lookup
}

// ConnContext looks up the peer UID once when a connection is accepted and
// attaches the result to the connection's context for all requests on that
// connection (including keep-alive reuse).
func (rl *Relay) ConnContext(ctx context.Context, c net.Conn) context.Context {
	if len(rl.uidRoles) == 0 {
		return ctx
	}
	uid, err := rl.peerUIDLookup(c.RemoteAddr(), c.LocalAddr())
	if err != nil {
		return context.WithValue(ctx, peerUIDKey{}, peerUIDResult{ok: false})
	}
	return context.WithValue(ctx, peerUIDKey{}, peerUIDResult{uid: uid, ok: true})
}
