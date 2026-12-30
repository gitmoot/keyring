package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gitmoot/keyring/internal/evm"
)

// Authenticate before HTTP parsing. The maker cannot call the control socket,
// even if someone changes its mode while the service is running.
type sessionListener struct {
	*net.UnixListener
	uid uint32
}

func (l sessionListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := c.SyscallConn()
		var cred *syscall.Ucred
		if err == nil {
			err = raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
		}
		if err == nil && cred != nil && cred.Uid == l.uid {
			return c, nil
		}
		c.Close()
	}
}

func serveSession(ctx context.Context, dir string, uid int, owner, wallet string, polygon *evm.Polygon, out io.Writer) error {
	self := os.Geteuid()
	if self == 0 || uid <= 0 || uid == self || int(uint32(uid)) != uid {
		return errors.New("use distinct non-root signer and maker accounts")
	}
	fi, err := os.Lstat(dir)
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || err != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != self {
		return errors.New("signer-owned socket directory required; no group or other writes")
	}
	if syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil {
		return errors.New("cannot disable core dumps")
	}
	worker, err := evm.NewRecoveryWorker(sessionTransport(), owner, wallet, polygon)
	if err != nil {
		return err
	}
	// Use a restrictive mask from bind onward. Never unlink an existing socket.
	syscall.Umask(0077)
	servers := make([]*http.Server, 0, 2)
	done := make(chan error, 2)
	for _, spec := range []struct {
		name    string
		uid     int
		perm    os.FileMode
		handler http.Handler
	}{
		{"control.sock", self, 0600, http.HandlerFunc(worker.Control)},
		{"orders.sock", uid, 0666, worker},
	} {
		path := filepath.Join(dir, spec.name)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			return err
		}
		defer ln.Close()
		if err := os.Chmod(path, spec.perm); err != nil {
			return err
		}
		srv := &http.Server{Handler: spec.handler, ReadTimeout: 4 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
		servers = append(servers, srv)
		go func() { done <- srv.Serve(sessionListener{ln, uint32(spec.uid)}) }()
	}
	defer func() {
		for _, srv := range servers {
			srv.Close()
		}
	}()
	if err := json.NewEncoder(out).Encode(worker.Identity()); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-done:
		return err
	}
}
