package relay

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/framing"
)

func TestRelayGivesHTTP10CallerWholeAnswerOrA502(t *testing.T) {
	// The keyring cuts the answer to /cut and completes every other one.
	keyring := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "event: content_block_delta\n\n")
		w.(http.Flusher).Flush()
		if r.URL.Path != "/anthropic/v1/messages/cut" {
			_, _ = io.WriteString(w, "event: message_stop\n\n")
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	defer keyring.Close()
	front := httptest.NewServer(New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos}))
	defer front.Close()
	get := func(path string) (*http.Response, string) {
		conn, err := net.Dial("tcp", front.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET /phobos/anthropic/v1/"+path+" HTTP/1.0\r\nHost: x\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("HTTP/1.0 body: %v", err)
		}
		return resp, string(body)
	}
	if resp, body := get("messages/cut"); resp.StatusCode != http.StatusBadGateway || strings.Contains(body, "content_block_delta") || resp.Header.Get(SentHeader) != SentMaybe {
		t.Fatalf("cut stream to an HTTP/1.0 caller: %d %s=%q %q", resp.StatusCode, SentHeader, resp.Header.Get(SentHeader), body)
	}
	if resp, body := get("messages"); resp.StatusCode != 200 || resp.ContentLength != int64(len(body)) || !strings.HasSuffix(body, "message_stop\n\n") {
		t.Fatalf("complete answer to an HTTP/1.0 caller: %d len %d %q", resp.StatusCode, resp.ContentLength, body)
	}
}

func TestRelayAnswersHTTP10HeadAsIs(t *testing.T) {
	keyring := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "42")
	}))
	defer keyring.Close()
	front := httptest.NewServer(New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos}))
	defer front.Close()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "HEAD /phobos/files/a HTTP/1.0\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Length") != "42" {
		t.Fatalf("HEAD to an HTTP/1.0 caller: %d, Content-Length %q", resp.StatusCode, resp.Header.Get("Content-Length"))
	}
}

func TestRelayHTTP10OversizedAnswer502Maybe(t *testing.T) {
	keyring := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := bytes.Repeat([]byte("a"), 64<<10)
		remaining := framing.HTTP10AnswerLimit + 1
		for remaining > 0 {
			n := min(len(chunk), remaining)
			if _, err := w.Write(chunk[:n]); err != nil {
				return
			}
			remaining -= n
		}
	}))
	defer keyring.Close()
	front := httptest.NewServer(New(mustUpstream(t, keyring.URL), map[string]string{"phobos": tokenPhobos}))
	defer front.Close()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /phobos/svc/big HTTP/1.0\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("HTTP/1.0 body: %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body=%q", resp.StatusCode, body)
	}
	if got := resp.Header.Get(SentHeader); got != SentMaybe {
		t.Fatalf("%s = %q, want %q; body=%q", SentHeader, got, SentMaybe, body)
	}
	if !strings.Contains(string(body), "answer too large") || !strings.Contains(string(body), "the call may have been sent") {
		t.Fatalf("body = %q, want oversized maybe-sent message", body)
	}
}
