//go:build linux

package relay

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestLookupPeerUIDLoopbackIPv4(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	uid, err := LookupPeerUID(serverConn.RemoteAddr(), serverConn.LocalAddr())
	if err != nil {
		t.Fatalf("LookupPeerUID: %v", err)
	}
	if want := uint32(os.Geteuid()); uid != want {
		t.Fatalf("got uid %d, want %d", uid, want)
	}
}

func TestLookupPeerUIDIPv6MappedIPv4(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	// Explicitly open an AF_INET6 socket and connect to ::ffff:127.0.0.1.
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket(AF_INET6): %v", err)
	}
	defer syscall.Close(fd)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0)

	var v4mapped [16]byte
	v4mapped[10] = 0xff
	v4mapped[11] = 0xff
	v4mapped[12] = 127
	v4mapped[13] = 0
	v4mapped[14] = 0
	v4mapped[15] = 1
	if err := syscall.Connect(fd, &syscall.SockaddrInet6{Port: port, Addr: v4mapped}); err != nil {
		t.Fatalf("connect ::ffff:127.0.0.1:%d: %v", port, err)
	}

	serverConn := <-accepted
	defer serverConn.Close()

	uid, err := LookupPeerUID(serverConn.RemoteAddr(), serverConn.LocalAddr())
	if err != nil {
		t.Fatalf("LookupPeerUID for AF_INET6->::ffff:127.0.0.1: %v", err)
	}
	if want := uint32(os.Geteuid()); uid != want {
		t.Fatalf("got uid %d, want %d", uid, want)
	}
}

func TestLookupPeerUIDFrom127002(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	dialer := &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2"), Port: 0},
		Timeout:   2 * time.Second,
	}
	client, err := dialer.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial from 127.0.0.2: %v", err)
	}
	defer client.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	if ip := serverConn.RemoteAddr().(*net.TCPAddr).IP.String(); ip != "127.0.0.2" {
		t.Fatalf("expected remote IP 127.0.0.2, got %s", ip)
	}

	uid, err := LookupPeerUID(serverConn.RemoteAddr(), serverConn.LocalAddr())
	if err != nil {
		t.Fatalf("LookupPeerUID from 127.0.0.2: %v", err)
	}
	if want := uint32(os.Geteuid()); uid != want {
		t.Fatalf("got uid %d, want %d", uid, want)
	}
}

func TestLookupPeerUIDClosedClientRefusedNeverUID0(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Send a byte and close immediately so the client socket leaves ESTABLISHED
	// (FIN_WAIT2 / TIME_WAIT / orphaned, which Linux reports with uid 0).
	_, _ = client.Write([]byte("x"))
	_ = client.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	// Drain until EOF so we know the client's FIN has been processed by the kernel.
	_, _ = io.Copy(io.Discard, serverConn)

	uid, err := LookupPeerUID(serverConn.RemoteAddr(), serverConn.LocalAddr())
	if err == nil {
		t.Fatalf("LookupPeerUID succeeded after client close (uid=%d); must fail closed and never return uid 0", uid)
	}
}

func TestSelfTestPeerUID(t *testing.T) {
	if err := SelfTestPeerUID("127.0.0.1:7700"); err != nil {
		t.Fatalf("SelfTestPeerUID: %v", err)
	}
}

func TestKeepAliveReusesSingleLookup(t *testing.T) {
	upstream := startWebSocketCapableUpstream(t)
	defer upstream.Close()

	rl := New(mustUpstream(t, upstream.URL), map[string]string{
		"phobos": tokenPhobos,
		"joltra": tokenJoltra,
	})

	myUID := uint32(os.Geteuid())
	var lookups atomic.Int32
	// Map a non-zero synthetic UID or our own UID if non-zero; we want to verify
	// real LookupPeerUID runs once on keep-alive.
	mapped := map[uint32]string{65533: "phobos"}
	if myUID != 0 {
		mapped[myUID] = "phobos"
	}
	rl.SetUIDRoles(mapped, func(client, server net.Addr) (uint32, error) {
		lookups.Add(1)
		return LookupPeerUID(client, server)
	})

	srv := httptest.NewUnstartedServer(rl)
	srv.Config.ConnContext = rl.ConnContext
	srv.Start()
	defer srv.Close()

	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
		},
	}
	defer client.CloseIdleConnections()

	for i := 0; i < 4; i++ {
		resp, err := client.Get(srv.URL + "/phobos/svc/req")
		if err != nil {
			t.Fatalf("req %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("req %d: status %d, want 200", i, resp.StatusCode)
		}
	}
	if n := lookups.Load(); n != 1 {
		t.Fatalf("LookupPeerUID called %d times over keep-alive, want 1", n)
	}
}

func TestPortReuseDoesNotInheritIdentity(t *testing.T) {
	upstream := startWebSocketCapableUpstream(t)
	defer upstream.Close()

	rl := New(mustUpstream(t, upstream.URL), map[string]string{
		"phobos": tokenPhobos,
		"joltra": tokenJoltra,
	})

	var calls atomic.Int32
	var seenPorts [2]int
	rl.SetUIDRoles(map[uint32]string{
		1001: "phobos",
		1002: "joltra",
	}, func(client, server net.Addr) (uint32, error) {
		idx := calls.Add(1) - 1
		if idx < 2 {
			seenPorts[idx] = client.(*net.TCPAddr).Port
		}
		if idx == 0 {
			return 1001, nil
		}
		return 1002, nil
	})

	srv := httptest.NewUnstartedServer(rl)
	srv.Config.ConnContext = rl.ConnContext
	srv.Start()
	defer srv.Close()

	srvAddr := srv.Listener.Addr().(*net.TCPAddr)

	// Pick a fixed local port and reuse it across two sequential connections by
	// having the first connection send an RST (SO_LINGER=0) so it does not stay
	// in TIME_WAIT on the client side, then immediately dialing again from the
	// exact same local port.
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	dialSamePort := func(path string) int {
		d := &net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: localPort},
			Control: func(network, address string, c syscall.RawConn) error {
				var serr error
				if err := c.Control(func(fd uintptr) {
					serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				}); err != nil {
					return err
				}
				return serr
			},
			Timeout: 2 * time.Second,
		}
		conn, err := d.Dial("tcp4", srvAddr.String())
		if err != nil {
			t.Fatalf("dial from port %d: %v", localPort, err)
		}
		defer func() {
			// Linger 0 sends RST so the local port is immediately reusable.
			_ = conn.(*net.TCPConn).SetLinger(0)
			_ = conn.Close()
		}()
		_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, srvAddr.String())
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	if code := dialSamePort("/phobos/svc/1"); code != 200 {
		t.Fatalf("first conn on port %d: got %d, want 200", localPort, code)
	}
	if code := dialSamePort("/phobos/svc/2"); code != 403 {
		t.Fatalf("second conn reusing port %d: got %d, want 403", localPort, code)
	}
	if seenPorts[0] != localPort || seenPorts[1] != localPort {
		t.Fatalf("expected both connections from port %d, saw %v", localPort, seenPorts)
	}
}

func TestUIDRoleAsRootMultiUIDSubprocesses(t *testing.T) {
	if os.Getenv("KEYRING_UIDROLE_HELPER") == "1" {
		url := os.Getenv("KEYRING_UIDROLE_URL")
		resp, err := http.Get(url)
		if err != nil {
			fmt.Fprintf(os.Stderr, "get error: %v\n", err)
			os.Exit(2)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Printf("%d|%s", resp.StatusCode, strings.TrimSpace(string(body)))
		os.Exit(0)
	}

	if os.Geteuid() != 0 {
		t.Skip("skipping multi-UID subprocess test: requires root (euid != 0)")
	}

	upstream := startWebSocketCapableUpstream(t)
	defer upstream.Close()

	const (
		uidAlpha uint32 = 65533
		uidBeta  uint32 = 65534
	)

	rl := New(mustUpstream(t, upstream.URL), map[string]string{
		"phobos": tokenPhobos,
		"joltra": tokenJoltra,
	})
	rl.SetUIDRoles(map[uint32]string{
		uidAlpha: "phobos",
		uidBeta:  "joltra",
	}, nil)

	srv := httptest.NewUnstartedServer(rl)
	srv.Config.ConnContext = rl.ConnContext
	srv.Start()
	defer srv.Close()

	// go test places os.Args[0] inside a 0700 temp dir that unprivileged UIDs
	// cannot traverse. Copy the test binary into a 0755 dir for the helpers.
	helperDir, err := os.MkdirTemp("", "keyring-uidrole-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(helperDir) })
	if err := os.Chmod(helperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	helperBin := filepath.Join(helperDir, "relay.test")
	srcBin, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	dstBin, err := os.OpenFile(helperBin, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		srcBin.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(dstBin, srcBin)
	srcBin.Close()
	closeErr := dstBin.Close()
	if copyErr != nil {
		t.Fatal(copyErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}

	runAs := func(uid uint32, path string) (int, string) {
		t.Helper()
		cmd := exec.Command(helperBin, "-test.run=^TestUIDRoleAsRootMultiUIDSubprocesses$")
		cmd.Env = append(os.Environ(),
			"KEYRING_UIDROLE_HELPER=1",
			"KEYRING_UIDROLE_URL="+srv.URL+path,
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uid, Gid: uid},
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("helper uid=%d path=%s failed: %v (output=%q)", uid, path, err, string(out))
		}
		codeStr, body, ok := strings.Cut(string(out), "|")
		if !ok {
			t.Fatalf("unexpected helper output %q", string(out))
		}
		var code int
		if _, err := fmt.Sscanf(codeStr, "%d", &code); err != nil {
			t.Fatalf("bad status in %q: %v", string(out), err)
		}
		return code, body
	}

	// uidAlpha (phobos): own role 200, other role 403, unknown role 403, health 200.
	if code, body := runAs(uidAlpha, "/phobos/svc/a"); code != 200 || !strings.Contains(body, tokenPhobos) {
		t.Fatalf("uidAlpha /phobos: got (%d, %q)", code, body)
	}
	if code, body := runAs(uidAlpha, "/joltra/svc/a"); code != 403 || !strings.Contains(body, "relay: this account may use only role phobos") {
		t.Fatalf("uidAlpha /joltra: got (%d, %q)", code, body)
	}
	if code, body := runAs(uidAlpha, "/unknown/svc/a"); code != 403 || !strings.Contains(body, "relay: this account may use only role phobos") {
		t.Fatalf("uidAlpha /unknown: got (%d, %q)", code, body)
	}
	if code, body := runAs(uidAlpha, HealthPath); code != 200 || !strings.Contains(body, "ok:") {
		t.Fatalf("uidAlpha health: got (%d, %q)", code, body)
	}

	// uidBeta (joltra): own role 200, other role 403.
	if code, body := runAs(uidBeta, "/joltra/svc/b"); code != 200 || !strings.Contains(body, tokenJoltra) {
		t.Fatalf("uidBeta /joltra: got (%d, %q)", code, body)
	}
	if code, body := runAs(uidBeta, "/phobos/svc/b"); code != 403 || !strings.Contains(body, "relay: this account may use only role joltra") {
		t.Fatalf("uidBeta /phobos: got (%d, %q)", code, body)
	}

	// Root (uid 0, unmapped): unaffected, can call both roles.
	for _, p := range []string{"/phobos/svc/r", "/joltra/svc/r", HealthPath} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("root GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("root GET %s: got %d, want 200", p, resp.StatusCode)
		}
	}
}

func makeValidSockDiagReply(seq uint32, family uint8, state uint8, src netip.Addr, sport uint16, dst netip.Addr, dport uint16, uid, inode uint32) []byte {
	buf := make([]byte, netlinkMsgHdrLen+inetDiagMsgLen)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(len(buf)))
	binary.NativeEndian.PutUint16(buf[4:6], sockDiagByFamily)
	binary.NativeEndian.PutUint16(buf[6:8], 0)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0)

	p := buf[netlinkMsgHdrLen:]
	p[0] = family
	p[1] = state
	id := p[4:52]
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
	binary.NativeEndian.PutUint32(p[64:68], uid)
	binary.NativeEndian.PutUint32(p[68:72], inode)
	return buf
}

func TestParseSockDiagReplySeededFuzz(t *testing.T) {
	src := netip.MustParseAddr("127.0.0.1")
	dst := netip.MustParseAddr("127.0.0.1")
	const (
		seq   uint32 = 1
		sport uint16 = 45678
		dport uint16 = 7700
	)

	// Sanity check: valid reply parses cleanly.
	valid := makeValidSockDiagReply(seq, syscall.AF_INET, tcpEstablished, src, sport, dst, dport, 1001, 424242)
	if uid, err := parseSockDiagReply(valid, seq, src, sport, dst, dport); err != nil || uid != 1001 {
		t.Fatalf("valid reply failed: (%d, %v)", uid, err)
	}

	// Deterministic boundary/invalid cases.
	var bad [][]byte
	// All truncations of a valid message.
	for n := 0; n < len(valid); n++ {
		bad = append(bad, append([]byte(nil), valid[:n]...))
	}
	// Every non-ESTABLISHED state.
	for st := 0; st <= 15; st++ {
		if st == tcpEstablished {
			continue
		}
		bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, uint8(st), src, sport, dst, dport, 1001, 424242))
	}
	bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, 255, src, sport, dst, dport, 1001, 424242))
	// Zero inode (orphaned/closed socket).
	bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, tcpEstablished, src, sport, dst, dport, 0, 0))
	bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, tcpEstablished, src, sport, dst, dport, 1001, 0))
	// Wrong seq, family, ports, IPs.
	bad = append(bad, makeValidSockDiagReply(seq+1, syscall.AF_INET, tcpEstablished, src, sport, dst, dport, 1001, 42))
	bad = append(bad, makeValidSockDiagReply(seq, 99, tcpEstablished, src, sport, dst, dport, 1001, 42))
	bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, tcpEstablished, src, sport+1, dst, dport, 1001, 42))
	bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, tcpEstablished, src, sport, dst, dport+1, 1001, 42))
	bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, tcpEstablished, netip.MustParseAddr("127.0.0.2"), sport, dst, dport, 1001, 42))
	bad = append(bad, makeValidSockDiagReply(seq, syscall.AF_INET, tcpEstablished, src, sport, netip.MustParseAddr("127.0.0.2"), dport, 1001, 42))

	// Bad nlmsg_len values.
	for _, l := range []uint32{0, 1, 15, 16, 87, 89, 1000, 0xffffffff} {
		b := append([]byte(nil), valid...)
		binary.NativeEndian.PutUint32(b[0:4], l)
		bad = append(bad, b)
	}
	// NLMSG_ERROR with 0, -ENOENT, +1, truncated.
	for _, code := range []int32{0, -int32(syscall.ENOENT), -int32(syscall.EPERM), 5} {
		b := make([]byte, netlinkMsgHdrLen+4)
		binary.NativeEndian.PutUint32(b[0:4], uint32(len(b)))
		binary.NativeEndian.PutUint16(b[4:6], syscall.NLMSG_ERROR)
		binary.NativeEndian.PutUint32(b[8:12], seq)
		binary.NativeEndian.PutUint32(b[16:20], uint32(code))
		bad = append(bad, b)
	}
	// Truncated NLMSG_ERROR.
	{
		b := make([]byte, netlinkMsgHdrLen+2)
		binary.NativeEndian.PutUint32(b[0:4], uint32(len(b)))
		binary.NativeEndian.PutUint16(b[4:6], syscall.NLMSG_ERROR)
		binary.NativeEndian.PutUint32(b[8:12], seq)
		bad = append(bad, b)
	}
	// NLMSG_DONE and unknown message types.
	for _, typ := range []uint16{syscall.NLMSG_NOOP, syscall.NLMSG_DONE, 999} {
		b := append([]byte(nil), valid...)
		binary.NativeEndian.PutUint16(b[4:6], typ)
		bad = append(bad, b)
	}

	// 400 seeded random/mutated inputs (well over 300 total).
	rng := rand.New(rand.NewSource(3012026))
	for i := 0; i < 400; i++ {
		if i%2 == 0 {
			// Pure random bytes of length 0..160.
			b := make([]byte, rng.Intn(161))
			rng.Read(b)
			bad = append(bad, b)
		} else {
			// Mutate a critical field of a valid message.
			b := append([]byte(nil), valid...)
			switch i % 7 {
			case 0:
				b = b[:rng.Intn(len(b))] // truncate
			case 1:
				b[netlinkMsgHdrLen+1] = uint8(2 + rng.Intn(254)) // non-ESTABLISHED state
			case 2:
				binary.NativeEndian.PutUint32(b[netlinkMsgHdrLen+68:netlinkMsgHdrLen+72], 0) // zero inode
			case 3:
				binary.NativeEndian.PutUint16(b[4:6], uint16(rng.Intn(19))) // wrong msg type
			case 4:
				binary.NativeEndian.PutUint32(b[8:12], seq+1+uint32(rng.Intn(1000))) // wrong seq
			case 5:
				binary.NativeEndian.PutUint32(b[0:4], uint32(len(b)+1+rng.Intn(500))) // length > buf
			case 6:
				b[netlinkMsgHdrLen+8] ^= 0xff // corrupt src IP
			}
			bad = append(bad, b)
		}
	}

	if len(bad) < 300 {
		t.Fatalf("expected >= 300 fuzz inputs, got %d", len(bad))
	}
	for i, input := range bad {
		uid, err := parseSockDiagReply(input, seq, src, sport, dst, dport)
		if err == nil {
			t.Fatalf("input #%d (len=%d) unexpectedly succeeded with uid=%d", i, len(input), uid)
		}
		if uid != 0 {
			t.Fatalf("input #%d returned non-zero uid=%d alongside error %v", i, uid, err)
		}
	}
}

func BenchmarkLookupPeerUID(b *testing.B) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	remote := serverConn.RemoteAddr()
	local := serverConn.LocalAddr()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := LookupPeerUID(remote, local); err != nil {
			b.Fatal(err)
		}
	}
}
