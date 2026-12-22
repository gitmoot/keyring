//go:build !linux

package relay

import (
	"errors"
	"net"
)

var errPeerUIDUnsupported = errors.New("--uid-role is only supported on Linux")

// PeerUIDSupported reports whether this platform supports --uid-role.
func PeerUIDSupported() bool { return false }

// LookupPeerUID is only supported on Linux.
func LookupPeerUID(client, server net.Addr) (uint32, error) {
	return 0, errPeerUIDUnsupported
}

// SelfTestPeerUID is only supported on Linux.
func SelfTestPeerUID(listen string) error {
	return errPeerUIDUnsupported
}
