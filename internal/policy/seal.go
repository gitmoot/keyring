package policy

// Seal services (auth "aes-gcm-seal", #221): AES-256-GCM with keys the
// keyring generates and never lets out (internal/seal). The service names a
// key ("OPENAPI_NAMES"); its values ("OPENAPI_NAMES.1", ...) are seal keys,
// the first in the key's list order is the one new ciphertexts use, and a
// value's store name is the key_id callers see. A grant lists the
// operations it allows (seal_ops) and caps the two that could read names
// back: match and reveal.

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gitmoot/keyring/internal/store"
)

// Seal operations a grant may allow (Access.SealOps).
const (
	SealEncrypt = "encrypt"
	SealMatch   = "match"
	SealReveal  = "reveal"
	SealRewrap  = "rewrap"
)

// SealOps are the seal operations, in the order the dashboard offers them.
var SealOps = []string{SealEncrypt, SealMatch, SealReveal, SealRewrap}

// SealMaxRevealsCeiling is the most reveals a grant may allow a day: each
// shows a name on the owner's dashboard.
const SealMaxRevealsCeiling = 5

// AllowsSeal reports whether the grant allows seal operation op.
func (a Access) AllowsSeal(op string) bool { return slices.Contains(a.SealOps, op) }

// hasSealFields reports whether the grant sets any seal field.
func (a Access) hasSealFields() bool {
	return len(a.SealOps) != 0 || a.SealMaxMatchesPerDay != 0 || a.SealMaxRevealsPerDay != 0
}

// CheckSealGrant checks a grant on a seal service: seal_ops lists one or
// more distinct operations; match needs seal_max_matches_per_day above 0,
// reveal seal_max_reveals_per_day from 1 to SealMaxRevealsCeiling; a cap is
// set only with its operation.
func CheckSealGrant(a Access) error {
	if len(a.SealOps) == 0 {
		return fmt.Errorf("a grant on a seal service needs seal_ops, some of %s", strings.Join(SealOps, ", "))
	}
	for i, op := range a.SealOps {
		if !slices.Contains(SealOps, op) {
			return fmt.Errorf("seal_ops: %q is not one of %s", op, strings.Join(SealOps, ", "))
		}
		if slices.Contains(a.SealOps[:i], op) {
			return fmt.Errorf("seal_ops lists %s twice", op)
		}
	}
	match, reveal := a.AllowsSeal(SealMatch), a.AllowsSeal(SealReveal)
	switch {
	case match && a.SealMaxMatchesPerDay <= 0:
		return errors.New("seal_ops with match needs seal_max_matches_per_day above 0")
	case !match && a.SealMaxMatchesPerDay != 0:
		return errors.New("seal_max_matches_per_day applies only when seal_ops lists match")
	case reveal && (a.SealMaxRevealsPerDay < 1 || a.SealMaxRevealsPerDay > SealMaxRevealsCeiling):
		return fmt.Errorf("seal_ops with reveal needs seal_max_reveals_per_day from 1 to %d", SealMaxRevealsCeiling)
	case !reveal && a.SealMaxRevealsPerDay != 0:
		return errors.New("seal_max_reveals_per_day applies only when seal_ops lists reveal")
	}
	return nil
}

// SealCap is the grant's daily cap on op: 0 for an operation without one.
func (a Access) SealCap(op string) int {
	switch op {
	case SealMatch:
		return a.SealMaxMatchesPerDay
	case SealReveal:
		return a.SealMaxRevealsPerDay
	}
	return 0
}

// SealValues are the store names of the values of a seal service's key, in
// the key's list order (order holds value names, kept by the dashboard; see
// store.OrderParts): the first is the current key. Only names with a value
// in keys are listed; a plain value under the key's own name counts only
// while it has no named ones, as for a key pool.
func SealValues(svc Service, keys map[string]string, order []string) []string {
	if svc.Auth != AuthAESGCMSeal {
		return nil
	}
	return keyValues(svc.Key, keys, order)
}

// keyValues are the values of key base as a key pool and a seal service see
// them: its named values in list order, or the plain one.
func keyValues(base string, keys map[string]string, order []string) []string {
	var parts []string
	for name, value := range keys {
		if b, part := store.SplitPart(name); b == base && part != "" && value != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		if keys[base] != "" {
			return []string{base}
		}
		return nil
	}
	store.OrderParts(parts, order)
	out := make([]string, len(parts))
	for i, part := range parts {
		out[i] = base + "." + part
	}
	return out
}

// SealKeyOf names the seal service whose key name (any of its values, or
// the key itself) belongs to, or "".
func (a AccessList) SealKeyOf(name string) string {
	base, _ := store.SplitPart(name)
	found := ""
	for svcName, svc := range a.Services {
		if svc.Auth == AuthAESGCMSeal && svc.Key == base && (found == "" || svcName < found) {
			found = svcName
		}
	}
	return found
}
