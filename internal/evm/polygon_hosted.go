package evm

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
)

const quickNodeURL = "https://rpc-mainnet.matic.quiknode.pro/"

// NewQuickNodePolygon trusts this single origin for chain state and settlement.
// TLS verifies its identity, not its answers. Never use a caller-supplied URL,
// proxy, credentials, redirect or alternate service for these reads.
func NewQuickNodePolygon(implementation, codeHash string) (*Polygon, error) {
	if !ValidAddress(implementation) || !ValidOrderID(codeHash) {
		return nil, errors.New("QuickNode requires independent implementation address and runtime pins")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	tr := &http.Transport{
		Protocols:              protocols,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		MaxResponseHeaderBytes: 32768,
		DisableCompression:     true,
		DialContext:            (&net.Dialer{}).DialContext,
	}
	singleConnection(tr)
	return &Polygon{client: newHTTPClient(tr), quickNode: true, single: true, implementation: implementation, codeHash: codeHash}, nil
}
