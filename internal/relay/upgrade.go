package relay

import (
	"io"
	"net/http"
	"strings"
	"time"
)

// isWebSocketUpgrade reports whether r asks for a WebSocket.
func isWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "upgrade") {
				return true
			}
		}
	}
	return false
}

// pipeUpgrade passes the keyring's 101 on to the caller and then copies
// bytes both ways until either side ends. The keyring checks the frames; the
// relay only carries them.
func pipeUpgrade(w http.ResponseWriter, resp *http.Response) {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	hj, canHijack := w.(http.Hijacker)
	if !ok || !canHijack {
		resp.Body.Close()
		w.Header().Set(SentHeader, SentMaybe)
		http.Error(w, "relay: cannot pass the WebSocket on; the call may have been sent, so check before you retry anything that costs money or changes data", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	// The server's read timeout must not end a long session.
	_ = client.SetDeadline(time.Time{})
	var head strings.Builder
	head.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n")
	for name, values := range resp.Header {
		if hopByHopHeader(name) || strings.EqualFold(name, SentHeader) {
			continue
		}
		for _, v := range values {
			head.WriteString(name + ": " + v + "\r\n")
		}
	}
	head.WriteString("\r\n")
	if _, err := brw.WriteString(head.String()); err != nil || brw.Flush() != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, brw.Reader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		done <- struct{}{}
	}()
	<-done
}

func hopByHopHeader(name string) bool {
	for _, h := range hopByHop {
		if strings.EqualFold(name, h) {
			return true
		}
	}
	return false
}
