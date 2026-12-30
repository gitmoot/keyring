package evm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

const readerTimeout = 5 * time.Second

// One response stream per worker lifetime. A nonce names exactly one waiting
// operation, not a time window or a reusable grant. No maker data crosses it.
type readerCheck struct {
	ctx    context.Context
	answer chan walletProof
}

type readerAnswer struct {
	Nonce string
	Proof walletProof
}

func (s *SessionWorker) watch(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.stopped || s.watching {
		s.mu.Unlock()
		w.WriteHeader(403)
		return
	}
	s.watching = true
	s.mu.Unlock()
	defer s.stop()
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/x-ndjson")
	if rc.Flush() != nil {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		case check := <-s.checks:
			var id [16]byte
			rand.Read(id[:])
			nonce := hex.EncodeToString(id[:])
			if rc.SetWriteDeadline(time.Now().Add(readerTimeout)) != nil || json.NewEncoder(w).Encode(nonce) != nil || rc.Flush() != nil || rc.SetWriteDeadline(time.Time{}) != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-s.done:
				return
			case <-check.ctx.Done():
				return
			case a := <-s.answers:
				if a.Nonce != nonce || a.Proof.Wallet != s.id.Wallet {
					return
				}
				check.answer <- a.Proof
			}
		}
	}
}

func (s *SessionWorker) confirm(w http.ResponseWriter, r *http.Request) {
	var a readerAnswer
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if err == nil && evidenceJSON(data, &a) {
		select {
		case s.answers <- a:
			w.WriteHeader(204)
			return
		case <-s.done:
		case <-r.Context().Done():
		case <-time.After(readerTimeout):
		}
	}
	s.stop()
	w.WriteHeader(403)
}

func (s *SessionWorker) readers(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	check := readerCheck{ctx, make(chan walletProof, 1)}
	select {
	case s.checks <- check:
		select {
		case a := <-check.answer:
			if s.polygon.agrees(ctx, s.id, a) {
				return true
			}
		case <-s.done:
		case <-ctx.Done():
		}
	case <-ctx.Done():
	case <-s.done:
	}
	s.stop()
	return false
}

var errReader = errors.New("session reader or private monitor unavailable")

// Keep the response body open; EOF, malformed challenges and failed reads
// end the session. Never reconnect, even if the socket comes back.
func (c *SessionControl) monitor(parent context.Context, p *Polygon) error {
	if p == nil {
		return errReader
	}
	ctx, cancel := context.WithCancel(parent)
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://session/watch/"+c.id.ID, nil)
	stream := *c.client
	stream.Timeout = 0
	timer := time.AfterFunc(readerTimeout, cancel)
	resp, err := stream.Do(req)
	timer.Stop()
	if err != nil {
		cancel()
		return errReader
	}
	if resp.StatusCode != 200 {
		cancel()
		resp.Body.Close()
		return errReader
	}
	c.done = make(chan struct{})
	go func() {
		defer close(c.done)
		defer resp.Body.Close()
		defer cancel()
		d := json.NewDecoder(resp.Body)
		for {
			var nonce string
			if d.Decode(&nonce) != nil || !validReference(nonce) {
				return
			}
			read, end := context.WithTimeout(ctx, readerTimeout)
			proof := p.proof(read, c.id.Owner, walletProof{})
			end()
			if proof.Wallet != c.id.Wallet {
				return
			}
			data, _ := json.Marshal(readerAnswer{nonce, proof})
			req, _ := http.NewRequestWithContext(ctx, "POST", "http://session/confirm/"+c.id.ID, bytes.NewReader(data))
			if _, err := doRequest(ctx, c.client, req, "answer private challenge", 204); err != nil {
				return
			}
		}
	}()
	return nil
}
