package relay

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
)

var etcSubUIDPath = "/etc/subuid"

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

// resolveAccount returns the UID of an account given by name or number. The
// account must exist: a mistyped number would lock nobody.
func resolveAccount(acct string, lookupUser func(string) (uint32, error)) (uint32, error) {
	if isASCIIUint(acct) {
		if _, err := strconv.ParseUint(acct, 10, 32); err != nil {
			return 0, fmt.Errorf("invalid uid %q", acct)
		}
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

// lookupLocalUser returns the UID of a local account given by name or number.
func lookupLocalUser(acct string) (uint32, error) {
	lookup := user.Lookup
	if isASCIIUint(acct) {
		lookup = user.LookupId
	}
	u, err := lookup(acct)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("non-numeric uid %q", u.Uid)
	}
	return uint32(n), nil
}

type subUIDEntry struct {
	owner string
	first uint32
	count uint32
}

// parseSubUID parses /etc/subuid lines of the form NAME:START:COUNT.
// Blank lines are ignored; any malformed line returns an error.
func parseSubUID(data []byte) ([]subUIDEntry, error) {
	lines := strings.Split(string(data), "\n")
	var out []subUIDEntry
	for i, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 3 {
			return nil, fmt.Errorf("line %d: want NAME:START:COUNT", i+1)
		}
		owner := parts[0]
		if owner == "" || strings.ContainsAny(owner, " \t") {
			return nil, fmt.Errorf("line %d: invalid account %q", i+1, owner)
		}
		first, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid start uid %q", i+1, parts[1])
		}
		count, err := strconv.ParseUint(parts[2], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid count %q", i+1, parts[2])
		}
		out = append(out, subUIDEntry{
			owner: owner,
			first: uint32(first),
			count: uint32(count),
		})
	}
	return out, nil
}

// checkSubUIDs refuses to lock an account that owns a subordinate UID range,
// because its processes could then connect as a UID that is not locked. Every
// range owner is resolved to a UID, as the kernel tools do, so a second name
// for the same UID counts too; an owner that cannot be resolved is refused,
// because it might be another name of a locked account.
func checkSubUIDs(data []byte, roles map[uint32]string, lookupUser func(string) (uint32, error)) error {
	entries, err := parseSubUID(data)
	if err != nil {
		return fmt.Errorf("--uid-role: malformed /etc/subuid: %w", err)
	}
	for _, e := range entries {
		if e.count == 0 {
			continue
		}
		last := uint64(e.first) + uint64(e.count) - 1
		uid, err := lookupUser(e.owner)
		if err != nil {
			return fmt.Errorf("--uid-role: /etc/subuid gives the range %d-%d to %q, which is not a local account; remove that line first: %w", e.first, last, e.owner, err)
		}
		if _, locked := roles[uid]; locked {
			return fmt.Errorf("--uid-role: account %s (uid %d) has a subordinate UID range %d-%d in /etc/subuid; remove it first (usermod --del-subuids %d-%d %s)",
				e.owner, uid, e.first, last, e.first, last, e.owner)
		}
	}
	return nil
}

func checkSubUIDFile(path string, roles map[uint32]string, lookupUser func(string) (uint32, error)) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("--uid-role: cannot read %s: %w", path, err)
	}
	return checkSubUIDs(data, roles, lookupUser)
}

// CheckSubUIDs refuses to lock any account in roles that has a subordinate UID
// range (count > 0) in /etc/subuid. A missing /etc/subuid means no ranges; an
// unreadable or malformed file is refused.
func CheckSubUIDs(roles map[uint32]string) error {
	return checkSubUIDFile(etcSubUIDPath, roles, lookupLocalUser)
}

// SetUIDRoles locks each mapped UID to its own role using LookupPeerUID.
// Must be called before the relay starts serving.
func (rl *Relay) SetUIDRoles(roles map[uint32]string) {
	rl.uidRoles = maps.Clone(roles)
	rl.peerUIDLookup = LookupPeerUID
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
