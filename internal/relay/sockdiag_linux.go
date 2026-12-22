//go:build linux

package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
)

const (
	netlinkSockDiag   = 4
	sockDiagByFamily  = 20
	tcpEstablished    = 1
	inetDiagReqV2Len  = 56
	inetDiagMsgLen    = 72
	netlinkMsgHdrLen  = 16
	netlinkErrPayload = 4
)

// PeerUIDSupported reports whether this platform supports --uid-role.
func PeerUIDSupported() bool { return true }

// LookupPeerUID asks the Linux kernel (NETLINK_SOCK_DIAG) which local UID owns
// the client TCP socket connected from client to server. It fails closed: only
// an ESTABLISHED socket with a non-zero inode matching the exact 4-tuple is
// accepted, because closed or orphaned sockets are reported with uid 0.
func LookupPeerUID(client, server net.Addr) (uint32, error) {
	cAP, err := addrPortFromNetAddr(client)
	if err != nil {
		return 0, fmt.Errorf("client address: %w", err)
	}
	sAP, err := addrPortFromNetAddr(server)
	if err != nil {
		return 0, fmt.Errorf("server address: %w", err)
	}
	cIP := cAP.Addr().Unmap()
	sIP := sAP.Addr().Unmap()

	if cIP.Is4() && sIP.Is4() {
		uid, err := sockDiagExact(syscall.AF_INET, cIP, cAP.Port(), sIP, sAP.Port())
		if err == nil || !errors.Is(err, syscall.ENOENT) {
			return uid, err
		}
		// Fallback for an AF_INET6 client socket connected to ::ffff:<ipv4>.
		c6 := netip.AddrFrom16(cIP.As16())
		s6 := netip.AddrFrom16(sIP.As16())
		return sockDiagExact(syscall.AF_INET6, c6, cAP.Port(), s6, sAP.Port())
	}
	if cIP.Is6() && sIP.Is6() {
		return sockDiagExact(syscall.AF_INET6, cIP, cAP.Port(), sIP, sAP.Port())
	}
	return 0, errors.New("mismatched address families")
}

func addrPortFromNetAddr(a net.Addr) (netip.AddrPort, error) {
	if ta, ok := a.(*net.TCPAddr); ok && ta != nil {
		ap := ta.AddrPort()
		if ap.IsValid() {
			return ap, nil
		}
	}
	if a == nil {
		return netip.AddrPort{}, errors.New("nil address")
	}
	return netip.ParseAddrPort(a.String())
}

func sockDiagExact(family uint8, src netip.Addr, sport uint16, dst netip.Addr, dport uint16) (uint32, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return 0, fmt.Errorf("socket(AF_NETLINK, NETLINK_SOCK_DIAG): %w", err)
	}
	defer syscall.Close(fd)

	tv := syscall.Timeval{Sec: 2}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)

	const seq uint32 = 1
	req := buildSockDiagReq(seq, family, src, sport, dst, dport)
	kernelAddr := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: 0}
	for {
		err = syscall.Sendto(fd, req[:], 0, kernelAddr)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("sock_diag send: %w", err)
		}
		break
	}

	var buf [4096]byte
	for {
		n, from, err := syscall.Recvfrom(fd, buf[:], 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("sock_diag recv: %w", err)
		}
		sa, ok := from.(*syscall.SockaddrNetlink)
		if !ok || sa.Pid != 0 {
			return 0, errors.New("sock_diag reply not from kernel")
		}
		return parseSockDiagReply(buf[:n], seq, src, sport, dst, dport)
	}
}

func buildSockDiagReq(seq uint32, family uint8, src netip.Addr, sport uint16, dst netip.Addr, dport uint16) [netlinkMsgHdrLen + inetDiagReqV2Len]byte {
	var req [netlinkMsgHdrLen + inetDiagReqV2Len]byte
	// nlmsghdr (16 bytes, host byte order)
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], sockDiagByFamily)
	binary.NativeEndian.PutUint16(req[6:8], syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(req[8:12], seq)
	binary.NativeEndian.PutUint32(req[12:16], 0)

	// inet_diag_req_v2 (56 bytes) at offset 16
	body := req[netlinkMsgHdrLen:]
	body[0] = family
	body[1] = syscall.IPPROTO_TCP
	body[2] = 0 // idiag_ext
	body[3] = 0 // pad
	binary.NativeEndian.PutUint32(body[4:8], 1<<tcpEstablished)

	// inet_diag_sockid (48 bytes) at body[8:56]
	id := body[8:]
	binary.BigEndian.PutUint16(id[0:2], sport)
	binary.BigEndian.PutUint16(id[2:4], dport)
	if family == syscall.AF_INET {
		s4 := src.As4()
		d4 := dst.As4()
		copy(id[4:8], s4[:])
		copy(id[20:24], d4[:])
	} else {
		s16 := src.As16()
		d16 := dst.As16()
		copy(id[4:20], s16[:])
		copy(id[20:36], d16[:])
	}
	// idiag_if = 0 (id[36:40])
	// idiag_cookie = INET_DIAG_NOCOOKIE (~0U, ~0U)
	binary.NativeEndian.PutUint32(id[40:44], ^uint32(0))
	binary.NativeEndian.PutUint32(id[44:48], ^uint32(0))
	return req
}

func parseSockDiagReply(buf []byte, wantSeq uint32, wantSrc netip.Addr, wantSport uint16, wantDst netip.Addr, wantDport uint16) (uint32, error) {
	if len(buf) < netlinkMsgHdrLen {
		return 0, errors.New("sock_diag: truncated netlink header")
	}
	msgLen := binary.NativeEndian.Uint32(buf[0:4])
	msgType := binary.NativeEndian.Uint16(buf[4:6])
	msgSeq := binary.NativeEndian.Uint32(buf[8:12])
	if msgLen < netlinkMsgHdrLen || int(msgLen) > len(buf) {
		return 0, fmt.Errorf("sock_diag: invalid netlink message length %d (have %d)", msgLen, len(buf))
	}
	if msgSeq != wantSeq {
		return 0, fmt.Errorf("sock_diag: sequence mismatch %d != %d", msgSeq, wantSeq)
	}
	payload := buf[netlinkMsgHdrLen:msgLen]

	if msgType == syscall.NLMSG_ERROR {
		if len(payload) < netlinkErrPayload {
			return 0, errors.New("sock_diag: truncated netlink error")
		}
		code := int32(binary.NativeEndian.Uint32(payload[0:4]))
		if code == 0 {
			return 0, errors.New("sock_diag: unexpected netlink ack without data")
		}
		if code < 0 {
			return 0, syscall.Errno(-code)
		}
		return 0, fmt.Errorf("sock_diag: netlink error %d", code)
	}
	if msgType != sockDiagByFamily {
		return 0, fmt.Errorf("sock_diag: unexpected netlink message type %d", msgType)
	}
	if len(payload) < inetDiagMsgLen {
		return 0, fmt.Errorf("sock_diag: truncated inet_diag_msg (%d < %d)", len(payload), inetDiagMsgLen)
	}

	family := payload[0]
	state := payload[1]
	if state != tcpEstablished {
		return 0, fmt.Errorf("sock_diag: socket state %d is not ESTABLISHED", state)
	}

	id := payload[4:52]
	gotSport := binary.BigEndian.Uint16(id[0:2])
	gotDport := binary.BigEndian.Uint16(id[2:4])
	var gotSrc, gotDst netip.Addr
	switch family {
	case syscall.AF_INET:
		gotSrc = netip.AddrFrom4([4]byte(id[4:8]))
		gotDst = netip.AddrFrom4([4]byte(id[20:24]))
	case syscall.AF_INET6:
		gotSrc = netip.AddrFrom16([16]byte(id[4:20]))
		gotDst = netip.AddrFrom16([16]byte(id[20:36]))
	default:
		return 0, fmt.Errorf("sock_diag: unexpected address family %d", family)
	}
	if gotSport != wantSport || gotDport != wantDport || gotSrc.Unmap() != wantSrc.Unmap() || gotDst.Unmap() != wantDst.Unmap() {
		return 0, errors.New("sock_diag: reply socket tuple does not match request")
	}

	uid := binary.NativeEndian.Uint32(payload[64:68])
	inode := binary.NativeEndian.Uint32(payload[68:72])
	if inode == 0 {
		return 0, errors.New("sock_diag: socket has zero inode")
	}
	return uid, nil
}

// SelfTestPeerUID opens a real loopback TCP connection from this process to
// itself and verifies that LookupPeerUID returns our own effective UID.
// If it fails, the relay must refuse to start.
func SelfTestPeerUID(listen string) error {
	host := "127.0.0.1"
	if ap, err := netip.ParseAddrPort(listen); err == nil && ap.Addr().IsLoopback() {
		host = ap.Addr().String()
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return fmt.Errorf("uid-role self-test: listen: %w", err)
	}
	defer ln.Close()

	type acceptRes struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptRes, 1)
	go func() {
		c, err := ln.Accept()
		accepted <- acceptRes{conn: c, err: err}
	}()

	client, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("uid-role self-test: dial: %w", err)
	}
	defer client.Close()

	res := <-accepted
	if res.err != nil {
		return fmt.Errorf("uid-role self-test: accept: %w", res.err)
	}
	defer res.conn.Close()

	got, err := LookupPeerUID(res.conn.RemoteAddr(), res.conn.LocalAddr())
	if err != nil {
		return fmt.Errorf("uid-role self-test failed: %w (under systemd, RestrictAddressFamilies in keyring-relay.service needs AF_NETLINK)", err)
	}
	want := uint32(os.Geteuid())
	if got != want {
		return fmt.Errorf("uid-role self-test failed: got uid %d, want %d (under systemd, RestrictAddressFamilies in keyring-relay.service needs AF_NETLINK)", got, want)
	}
	return nil
}
