package evm

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Only the explicitly started session processes may enroll a new API key.
// This type never crosses the process boundary, including through errors.
type sessionCredentials struct {
	creds  apiCreds
	secret []byte
	l1     string
}

func provision(ctx context.Context, client *http.Client, key, addr string, now time.Time) (sessionCredentials, error) {
	if actual, err := Address(key); err != nil || actual != addr {
		return sessionCredentials{}, errSignerMatch
	}
	creds, secret, sig, err := credentials(ctx, client, key, addr, now, true)
	if err != nil {
		return sessionCredentials{}, errors.New("session credentials unavailable")
	}
	return sessionCredentials{creds: creds, secret: secret, l1: sig}, nil
}

// Match the official createOrDeriveApiKey flow: only an explicit enrollment
// can POST, and only its 400 response permits a GET. Never infer permission
// to enroll from an unsuccessful credential lookup.
func provisionResponse(ctx context.Context, client *http.Client, derive *http.Request) ([]byte, error) {
	create := derive.Clone(ctx)
	create.Method = http.MethodPost
	create.URL.Path = "/auth/api-key"
	resp, err := client.Do(create)
	if err != nil {
		return nil, errors.New("session enrollment unconfirmed")
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		defer resp.Body.Close()
		return readBoundedBody(resp.Body)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		return nil, errors.New("session enrollment refused")
	}
	return doRequest(ctx, client, derive, "session credential lookup", http.StatusOK)
}
