package evm

import (
	"bufio"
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
// operation, not a time window or a reusable grant. Only the pre-signing
// challenge includes an order binding. Both sides require the exact echo.
type readerCheck struct {
	ctx     context.Context
	answer  chan walletProof
	binding *orderBinding
}

type readerChallenge struct {
	Nonce   string
	Binding *orderBinding
}

type readerAnswer struct {
	readerChallenge
	Proof walletProof
}

func (a readerChallenge) matches(b readerChallenge) bool {
	return a.Nonce == b.Nonce && (a.Binding == nil && b.Binding == nil ||
		a.Binding != nil && b.Binding != nil && *a.Binding == *b.Binding)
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
			challenge := readerChallenge{hex.EncodeToString(id[:]), check.binding}
			if rc.SetWriteDeadline(time.Now().Add(readerTimeout)) != nil || json.NewEncoder(w).Encode(challenge) != nil || rc.Flush() != nil || rc.SetWriteDeadline(time.Time{}) != nil {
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
				if !challenge.matches(a.readerChallenge) || a.Proof.Wallet != s.id.Wallet {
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
	return s.checkReaders(ctx, nil)
}

func (s *SessionWorker) checkReaders(ctx context.Context, binding *orderBinding) bool {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	check := readerCheck{ctx, make(chan walletProof, 1), binding}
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
func (c *SessionControl) monitor(parent context.Context, p *Polygon, policy SessionPolicy) error {
	if p == nil || c.record == nil || !policy.Valid() {
		return errReader
	}
	p.BindSession(policy)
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
		stream := bufio.NewReaderSize(resp.Body, 2048)
		recorded := false
		for {
			line, err := stream.ReadSlice('\n')
			var challenge readerChallenge
			if err != nil || !evidenceJSON(line, &challenge) || !validReference(challenge.Nonce) {
				return
			}
			read, end := context.WithTimeout(ctx, readerTimeout)
			proof := p.proof(read, c.id.Owner, nil)
			b := challenge.Binding
			ok := proof.Wallet == c.id.Wallet
			if b != nil {
				ok = ok && (!recorded || policy.OneBuy == (BuyBudget{})) && b.valid(c.id, policy) && c.record(*b) == nil
				recorded = true
			}
			expired := read.Err() != nil
			end()
			if !ok || expired {
				return
			}
			data, _ := json.Marshal(readerAnswer{challenge, proof})
			req, _ := http.NewRequestWithContext(ctx, "POST", "http://session/confirm/"+c.id.ID, bytes.NewReader(data))
			if _, err := doRequest(ctx, c.client, req, "answer private challenge", 204); err != nil {
				return
			}
		}
	}()
	return nil
}
