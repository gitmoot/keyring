package evm

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// A lookup key, never an acceptance or permission to replay. Do not persist
// the signed wire order, its salt, signature, headers or authentication data.
type orderBinding struct {
	SessionIdentity
	RequestID   string       `json:"request_id"`
	CandidateID string       `json:"candidate_order_id"`
	Terms       passiveTerms `json:"terms"`
	MakerAmount int64        `json:"maker_amount"`
	TakerAmount int64        `json:"taker_amount"`
}

func (b orderBinding) valid(id SessionIdentity, policy SessionPolicy) bool {
	t := b.Terms
	maker, taker, ok := policy.amounts(t.Price, t.Size)
	return b.SessionIdentity == id && validReference(b.RequestID) && ValidOrderID(b.CandidateID) &&
		t.Exchange == policy.Exchange && t.Token == policy.TokenID && t.Side == policy.Side &&
		t.Tick == policy.Tick && t.PostOnly && ok && maker == b.MakerAmount && taker == b.TakerAmount
}

var errBinding = errors.New("private durable session binding unavailable; do not retry an uncertain order")

func privateBindingDir(path string) (os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return nil, errBinding
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return nil, errBinding
	}
	return fi, nil
}

func syncBindingDir(path string, expected os.FileInfo) error {
	d, err := os.Open(path)
	if err != nil {
		return errBinding
	}
	info, err := d.Stat()
	ok := err == nil && os.SameFile(info, expected) && d.Sync() == nil
	if d.Close() != nil || !ok {
		return errBinding
	}
	return nil
}

// PrepareBindings runs before delegation. Never resume an existing session,
// including one whose last record is empty or torn after a crash.
func (c *SessionControl) PrepareBindings(parent string) error {
	if c.record != nil || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || !validReference(c.id.ID) {
		return errBinding
	}
	base, err := privateBindingDir(parent)
	if err != nil {
		return err
	}
	dir := filepath.Join(parent, c.id.ID)
	if err := os.Mkdir(dir, 0700); errors.Is(err, os.ErrExist) {
		return errors.New("session directory already exists; preserve it, reconcile authorization and orders, then start a fresh worker")
	} else if err != nil || syncBindingDir(parent, base) != nil {
		return errBinding
	}
	created, err := privateBindingDir(dir)
	if err != nil {
		return errBinding
	}
	c.record = func(b orderBinding) error {
		current, err := privateBindingDir(dir)
		if err != nil || !os.SameFile(current, created) || !validReference(b.RequestID) {
			return errBinding
		}
		path := filepath.Join(dir, b.RequestID+".json")
		data, err := json.Marshal(b)
		if err != nil {
			return errBinding
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return errBinding
		}
		_, err = f.Write(data)
		ok := err == nil && f.Sync() == nil
		if f.Close() != nil || !ok || syncBindingDir(dir, created) != nil {
			return errBinding
		}
		// Confirm the durable name, not just the possibly unlinked descriptor.
		stored, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, stored) {
			return errBinding
		}
		return nil
	}
	return nil
}
