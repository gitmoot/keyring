package evm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"
)

// SessionControl uses an owner-private Unix socket forwarded over authenticated
// SSH. Only the public identity, locally approved policy and freshness cross it.
type SessionControl struct {
	client *http.Client
	id     SessionIdentity
}

func ConnectSession(ctx context.Context, socket string, owner *SessionOwner) (*SessionControl, error) {
	client := newHTTPClient(&http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}})
	client.Timeout = 8 * time.Second
	req, err := http.NewRequestWithContext(ctx, "GET", "http://session/identity", nil)
	if err != nil {
		return nil, err
	}
	data, err := doRequest(ctx, client, req, "check session identity", 200)
	if err != nil {
		return nil, err
	}
	var id SessionIdentity
	if decodeSingleJSONObject(data, &id) != nil || !validReference(id.ID) || id.Owner != owner.ownerAddr || id.Wallet != owner.walletAddr || id.Signer != owner.signerAddr {
		return nil, errors.New("session identity mismatch")
	}
	return &SessionControl{client, id}, nil
}

// Stop permanently fences this signer locally. It is not proof of revocation
// at the exchange; Change must still run if the local endpoint is unavailable.
func (c *SessionControl) Stop() error {
	req, _ := http.NewRequest("DELETE", "http://session/lease/"+c.id.ID, nil)
	_, err := doRequest(req.Context(), c.client, req, "stop local session", 204)
	return err
}

func (c *SessionControl) refresh(ctx context.Context, o *SessionOwner, p SessionPolicy, expiry int64) error {
	if o.ownerAddr != c.id.Owner || o.walletAddr != c.id.Wallet || o.signerAddr != c.id.Signer || !p.Valid() {
		return errors.New("invalid session policy or identity")
	}
	lease := sessionLease{c.id, p, sessionScopeCLOB, expiry, time.Now().Unix()}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := o.Verify(ctx, expiry); err != nil {
		return err
	}
	data, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://session/lease", bytes.NewReader(data))
	if err != nil {
		return err
	}
	_, err = doRequest(ctx, c.client, req, "confirm local lease", 204)
	return err
}

// Maintain fails closed on any loss of owner verification, without automatic
// reactivation or retry. A broken SSH connection also expires at the worker.
func (c *SessionControl) Maintain(ctx context.Context, o *SessionOwner, p SessionPolicy, expiry int64) error {
	defer c.Stop()
	for {
		if err := c.refresh(ctx, o, p, expiry); err != nil {
			return err
		}
		if err := sleepContext(ctx, 5*time.Second); err != nil {
			return err
		}
	}
}
