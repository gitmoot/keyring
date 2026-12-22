package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gitmoot/keyring/internal/policy"
)

// Keyed WebSockets (#255, #276) carry WebSocket upgrades to services that
// authenticate with a bearer, header or query key:
//   - websocket_key_path (#255): the keyring opens the WebSocket to the
//     service with the key in the handshake, puts the key at that dotted JSON
//     path in the caller's first message (e.g. Northflank command exec), and
//     then passes frames both ways.
//   - websocket: true (#276): handshake-only mode — the keyring opens the
//     WebSocket with the key in the handshake and passes frames both ways
//     with no first-message rewrite.
//
// In both modes the key never goes back: a service frame that contains it
// closes the connection.
const (
	// keyedFirstMessageLimit bounds the first message, the only one read
	// whole.
	keyedFirstMessageLimit = 64 << 10
	// keyedFrameLimit bounds one service frame, checked whole for the key.
	keyedFrameLimit = 16 << 20
	keyedSocketIdle = 30 * time.Minute
	keyedSocketMax  = 6 * time.Hour
)

// wsAccept is the Sec-WebSocket-Accept answer to key (RFC 6455 4.2.2).
func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// setKeyAt replaces the string at the dotted path in the JSON object msg with
// key. Every object along the path is decoded and encoded again, so a field
// sent twice reaches the service once, holding the key; the rest of the
// message keeps its values. It refuses anything else: not UTF-8 JSON, a
// missing field, or a field that is not a string.
func setKeyAt(msg []byte, path, key string) ([]byte, bool) {
	if !utf8.Valid(msg) {
		return nil, false
	}
	names := strings.Split(path, ".")
	var walk func(raw json.RawMessage, i int) (json.RawMessage, bool)
	walk = func(raw json.RawMessage, i int) (json.RawMessage, bool) {
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil || obj == nil {
			return nil, false
		}
		child, ok := obj[names[i]]
		if !ok {
			return nil, false
		}
		if i == len(names)-1 {
			var s string
			if !bytes.HasPrefix(bytes.TrimSpace(child), []byte(`"`)) || json.Unmarshal(child, &s) != nil {
				return nil, false
			}
			v, err := json.Marshal(key)
			if err != nil {
				return nil, false
			}
			obj[names[i]] = v
		} else if obj[names[i]], ok = walk(child, i+1); !ok {
			return nil, false
		}
		out, err := json.Marshal(obj)
		return out, err == nil
	}
	return walk(msg, 0)
}

// wsFrame is one RFC 6455 frame, payload unmasked.
type wsFrame struct {
	fin     bool
	op      byte
	payload []byte
}

// readWSFrame reads one frame: masked (client to server) or not (server to
// client) as masked says, no extension bits, control frames short and whole,
// known opcodes only, the payload at most limit bytes. allow, if set, judges
// the frame's kind before its payload is read. The tunnel and the keyed
// WebSocket share it.
func readWSFrame(r *bufio.Reader, masked bool, limit int64, allow func(op byte) error) (wsFrame, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return wsFrame{}, err
	}
	f := wsFrame{fin: h[0]&0x80 != 0, op: h[0] & 0x0F}
	if h[0]&0x70 != 0 || (h[1]&0x80 != 0) != masked {
		return wsFrame{}, protocolError(closeProtocol)
	}
	n := int64(h[1] & 0x7F)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return wsFrame{}, err
		}
		n = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return wsFrame{}, err
		}
		n = int64(binary.BigEndian.Uint64(b[:]))
	}
	control := f.op >= 0x8
	switch {
	case n < 0 || n > limit:
		return wsFrame{}, protocolError(closeTooBig)
	case control && (n > 125 || !f.fin):
		return wsFrame{}, protocolError(closeProtocol)
	case !control && f.op != opContinuation && f.op != opText && f.op != opBinary:
		return wsFrame{}, protocolError(closeProtocol)
	case control && f.op != opClose && f.op != opPing && f.op != opPong:
		return wsFrame{}, protocolError(closeProtocol)
	}
	if allow != nil {
		if err := allow(f.op); err != nil {
			return wsFrame{}, err
		}
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return wsFrame{}, err
		}
	}
	f.payload = make([]byte, n)
	if _, err := io.ReadFull(r, f.payload); err != nil {
		return wsFrame{}, err
	}
	if masked {
		for i := range f.payload {
			f.payload[i] ^= mask[i%4]
		}
	}
	return f, nil
}

// encodeWSFrame encodes one frame; masked for a frame the keyring sends to a
// service, as a client must.
func encodeWSFrame(fin bool, op byte, payload []byte, masked bool) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	var m byte
	if masked {
		m = 0x80
	}
	head := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		head = append(head, m|byte(n))
	case n <= 0xFFFF:
		head = binary.BigEndian.AppendUint16(append(head, m|126), uint16(n))
	default:
		head = binary.BigEndian.AppendUint64(append(head, m|127), uint64(n))
	}
	if !masked {
		return append(head, payload...)
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	out := append(head, mask[:]...)
	for i, c := range payload {
		out = append(out, c^mask[i%4])
	}
	return out
}

// socketEnd is why a keyed WebSocket ended: the close code sent to the
// caller and its reason.
type socketEnd struct {
	code   int
	reason string
}

// keyFirstMessage reads the caller's frames up to the end of its first data
// message, which must be one JSON text message with a string at path; it is
// sent on with the key there. Control frames before it go on as they are.
// A zero end means the message went out.
func keyFirstMessage(from *bufio.Reader, to io.Writer, path, key string, up *atomic.Int64) socketEnd {
	var msg []byte
	started := false
	for {
		f, err := readWSFrame(from, true, keyedFirstMessageLimit, nil)
		if err != nil {
			var pe protocolError
			if errors.As(err, &pe) {
				return socketEnd{int(pe), "protocol error"}
			}
			return socketEnd{closeNormal, ""}
		}
		switch {
		case f.op == opClose:
			return socketEnd{closeNormal, ""}
		case f.op == opPing || f.op == opPong:
			if _, err := to.Write(encodeWSFrame(true, f.op, f.payload, true)); err != nil {
				return socketEnd{closeError, "service connection failed"}
			}
			continue
		case !started && f.op != opText, started && f.op != opContinuation:
			return socketEnd{closePolicy, "the first message must be one JSON text message with " + path}
		}
		started = true
		if msg = append(msg, f.payload...); len(msg) > keyedFirstMessageLimit {
			return socketEnd{closeTooBig, "the first message is too large"}
		}
		if !f.fin {
			continue
		}
		keyed, ok := setKeyAt(msg, path, key)
		if !ok {
			return socketEnd{closePolicy, "the first message must be one JSON text message with " + path}
		}
		if _, err := to.Write(encodeWSFrame(true, opText, keyed, true)); err != nil {
			return socketEnd{closeError, "service connection failed"}
		}
		up.Add(int64(len(msg)))
		return socketEnd{}
	}
}

// activeWriter counts what goes through it and when it last moved.
type activeWriter struct {
	w          io.Writer
	n, lastNow *atomic.Int64
}

func (a activeWriter) Write(p []byte) (int, error) {
	n, err := a.w.Write(p)
	a.n.Add(int64(n))
	a.lastNow.Store(time.Now().UnixNano())
	return n, err
}

// openKeyedSocket opens the WebSocket to the service, accepts the caller's,
// and passes frames between them. A failure before the service answered is
// not charged.
func (h *Handler) openKeyedSocket(w http.ResponseWriter, r *http.Request, svc policy.Service, key, rest string, header http.Header, forms [][]byte, role, service string, access policy.Access, day string, rec *auditRecord, fail func(int, string), abort *bool) {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	secKey := base64.StdEncoding.EncodeToString(nonce)
	for name := range header {
		if strings.HasPrefix(strings.ToLower(name), "sec-websocket-") {
			header.Del(name)
		}
	}
	// No extensions: a compressed frame would hide the key from the check.
	if p := r.Header.Values("Sec-WebSocket-Protocol"); len(p) > 0 {
		header["Sec-Websocket-Protocol"] = p
	}
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
	header.Set("Sec-WebSocket-Version", "13")
	header.Set("Sec-WebSocket-Key", secKey)
	// The connection outlives the handshake; it ends with the WebSocket.
	out, err := buildOutbound(context.WithoutCancel(r.Context()), svc, key, http.MethodGet, rest, r.URL.RawQuery, header, nil, 0)
	if err != nil {
		h.refund(role, service, access.DailyRequests, day)
		if errors.Is(err, errBadQuery) {
			fail(http.StatusBadRequest, "malformed query string")
		} else {
			fail(http.StatusBadGateway, "could not build upstream request")
		}
		return
	}
	resp, err := h.clientFor(svc).Do(out)
	if err != nil {
		if isDrainCut(r.Context()) {
			rec.Note = drainCutNote
			*abort = true
			return
		}
		h.refund(role, service, access.DailyRequests, day)
		if errors.Is(err, errTLSPin) {
			fail(http.StatusBadGateway, "upstream certificate does not match the pinned certificate")
		} else {
			fail(http.StatusBadGateway, "upstream unreachable")
		}
		return
	}
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		fail(http.StatusBadGateway, fmt.Sprintf("the service refused the WebSocket (HTTP %d)", resp.StatusCode))
		return
	}
	defer upstream.Close()
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(secKey) || resp.Header.Get("Sec-WebSocket-Extensions") != "" ||
		!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		fail(http.StatusBadGateway, "the service's WebSocket answer is not valid")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		fail(http.StatusInternalServerError, "could not upgrade")
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		rec.Status, rec.Note = 499, "websocket: client went away during the upgrade"
		return
	}
	defer client.Close()
	rec.Status = http.StatusSwitchingProtocols
	_ = client.SetDeadline(time.Now().Add(wsWriteTimeout))
	accept := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n"
	if p := resp.Header.Get("Sec-WebSocket-Protocol"); p != "" && !strings.ContainsAny(p, "\r\n") {
		accept += "Sec-WebSocket-Protocol: " + p + "\r\n"
	}
	if _, err := brw.WriteString(accept + "\r\n"); err != nil || brw.Flush() != nil {
		rec.Status, rec.Note = 499, "websocket: client went away during the upgrade"
		return
	}
	// The server's read timeout must not end a long session.
	_ = client.SetDeadline(time.Time{})

	// One writer to the caller at a time. A write counts the payload bytes
	// it got out under the lock, a cut-off frame's too, and the end takes
	// the lock and shuts writing off before the audit reads the counts, so
	// every byte delivered is counted. After a cut-off frame the caller's
	// stream is out of step, so no Close frame follows it.
	var mu sync.Mutex
	var shut, cut bool
	var closing atomic.Bool
	var up, down, lastActive atomic.Int64
	writeClient := func(f wsFrame) error {
		mu.Lock()
		defer mu.Unlock()
		if shut || cut || closing.Load() {
			return io.ErrClosedPipe
		}
		b := encodeWSFrame(f.fin, f.op, f.payload, false)
		_ = client.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		n, err := client.Write(b)
		down.Add(int64(max(0, n-(len(b)-len(f.payload)))))
		if err != nil {
			cut = n > 0
			return err
		}
		return nil
	}
	var serviceClosed atomic.Bool
	lastActive.Store(time.Now().UnixNano())
	done := make(chan socketEnd, 2)
	// Caller to service: with websocket_key_path the first message gets
	// the key; the rest (or everything when websocket is handshake-only,
	// #276) goes on as the caller framed it.
	go func() {
		if svc.WebSocketKeyPath != "" {
			if end := keyFirstMessage(brw.Reader, upstream, svc.WebSocketKeyPath, key, &up); end.code != 0 {
				done <- end
				return
			}
			lastActive.Store(time.Now().UnixNano())
		}
		_, _ = io.Copy(activeWriter{upstream, &up, &lastActive}, brw.Reader)
		done <- socketEnd{closeNormal, ""}
	}()
	// Service to caller, frame by frame, through echoGuard.
	go func() {
		ur := bufio.NewReader(upstream)
		guard := newEchoGuard(forms, keyedFrameLimit)
		for {
			f, err := readWSFrame(ur, false, keyedFrameLimit, nil)
			if err != nil {
				var pe protocolError
				if errors.As(err, &pe) {
					done <- socketEnd{closeError, "the service broke the WebSocket protocol"}
				} else {
					done <- socketEnd{closeNormal, ""}
				}
				return
			}
			out, echo, err := guard.pass(f)
			if echo {
				done <- socketEnd{closePolicy, "the service sent the key back"}
				return
			}
			if err != nil {
				done <- socketEnd{closeError, "the service broke the WebSocket protocol"}
				return
			}
			lastActive.Store(time.Now().UnixNano())
			if f.op == opClose {
				serviceClosed.Store(true)
			}
			for _, o := range out {
				if writeClient(o) != nil {
					done <- socketEnd{closeNormal, ""}
					return
				}
			}
		}
	}()
	limit := time.NewTimer(keyedSocketMax)
	defer limit.Stop()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var end socketEnd
wait:
	for {
		select {
		case end = <-done:
			break wait
		case <-r.Context().Done():
			end = socketEnd{closeGoingAway, "server stopping"}
			break wait
		case <-limit.C:
			end = socketEnd{closeMaxDuration, "maximum duration reached"}
			break wait
		case <-tick.C:
			if time.Since(time.Unix(0, lastActive.Load())) >= keyedSocketIdle {
				end = socketEnd{closeIdle, "idle timeout"}
				break wait
			}
		}
	}
	upstream.Close()
	// Stop new client writes and shorten any blocked write before taking the
	// writer lock, so a client that stopped reading cannot stall close for
	// wsWriteTimeout.
	closing.Store(true)
	_ = client.SetWriteDeadline(time.Now().Add(wsCloseTimeout))
	mu.Lock()
	shut = true
	if !serviceClosed.Load() && !cut {
		_ = client.SetWriteDeadline(time.Now().Add(wsCloseTimeout))
		_, _ = client.Write(encodeWSFrame(true, opClose, append(binary.BigEndian.AppendUint16(nil, uint16(end.code)), end.reason...), false))
	}
	mu.Unlock()
	rec.Bytes = up.Load() + down.Load()
	rec.Note = fmt.Sprintf("websocket closed %d, up %d down %d", end.code, up.Load(), down.Load())
	if end.reason != "" {
		rec.Note += ": " + end.reason
	}
}

// echoGuard keeps the key from going back to the caller. It does two things,
// each over the bytes of every data frame in order:
//
//   - It detects: the end of what came before (any frames, any messages) is
//     kept for the check only, so a frame that completes a form of the key
//     closes the WebSocket, wherever the key started.
//   - It holds: a message may come in fragments that the caller joins, with
//     control frames between them, so within an open message the end of a
//     fragment that could start a form of the key is not sent until the next
//     fragment settles it. No byte of a key split across fragments reaches
//     the caller, and output that only looks like a key's start is delayed,
//     never refused. A complete message is never held (that would stall a
//     session's last output), so a key spread over separate messages is
//     caught, but its first part has gone.
//
// Detection runs on two tails: over the data bytes the service sent (a
// message and its fragments, held bytes included) and over the bytes the
// caller is sent, in wire order with control frames, so a control frame can
// neither hide nor split a key, and bytes held back cannot join a control
// frame that goes first. Frames to the caller stay within limit bytes; one
// fragment may become several.
type echoGuard struct {
	forms   [][]byte
	keep    int    // longest form less one: the most a check needs from before
	limit   int    // most payload bytes in one frame to the caller
	data    []byte // the last keep bytes of all data payloads, for the check
	wire    []byte // the last keep bytes sent to the caller, all frames
	scratch []byte // a boundary under check
	held    []byte // the open message's bytes not yet sent
	open    bool   // the service has a fragmented message open
	op      byte   // that message's opcode
	sent    bool   // its first fragment has gone to the caller
}

func newEchoGuard(forms [][]byte, limit int) *echoGuard {
	g := &echoGuard{forms: forms, limit: limit}
	for _, f := range forms {
		g.keep = max(g.keep, len(f)-1)
	}
	return g
}

// across reports whether a form runs from tail into p: it starts in tail (at
// most keep bytes) and ends in p's first keep bytes, so only those are joined.
func (g *echoGuard) across(tail, p []byte) bool {
	if len(tail) == 0 || len(p) == 0 {
		return false
	}
	g.scratch = append(append(g.scratch[:0], tail...), p[:min(len(p), g.keep)]...)
	return holdsForm(g.scratch, g.forms)
}

// slide returns the last keep bytes of tail followed by p, in tail's storage.
func (g *echoGuard) slide(tail, p []byte) []byte {
	if len(p) >= g.keep {
		return append(tail[:0], p[len(p)-g.keep:]...)
	}
	tail = append(tail, p...)
	if over := len(tail) - g.keep; over > 0 {
		tail = tail[:copy(tail, tail[over:])]
	}
	return tail
}

// pass judges one service frame: the frames to send the caller (perhaps
// none yet), echo when it completes a form of the key, or a protocol error
// for a continuation outside a message or a new message inside one.
func (g *echoGuard) pass(f wsFrame) ([]wsFrame, bool, error) {
	if f.op >= 0x8 {
		if holdsForm(f.payload, g.forms) || g.across(g.wire, f.payload) {
			return nil, true, nil
		}
		g.wire = g.slide(g.wire, f.payload)
		return []wsFrame{f}, false, nil
	}
	switch {
	case (f.op == opContinuation) != g.open:
		return nil, false, protocolError(closeProtocol)
	case f.op != opContinuation:
		g.op, g.sent = f.op, false
	}
	if holdsForm(f.payload, g.forms) || g.across(g.data, f.payload) {
		return nil, true, nil
	}
	g.data = g.slide(g.data, f.payload)
	// What goes out: the held bytes and the payload, less a new end that
	// could start a form while the message stays open. A payload longer
	// than keep holds that end itself, so the held bytes go out whole and
	// the payload is not copied; a short one is joined with them.
	segs := [][]byte{g.held, f.payload}
	if len(f.payload) <= g.keep {
		segs = [][]byte{append(g.held, f.payload...)}
	}
	g.held, g.open = nil, !f.fin
	if g.open {
		last := segs[len(segs)-1]
		k := 0
		for _, form := range g.forms {
			k = max(k, pendingPrefix(last, form))
		}
		g.held = append([]byte(nil), last[len(last)-k:]...)
		segs[len(segs)-1] = last[:len(last)-k]
	}
	var out []wsFrame
	for i, seg := range segs {
		for len(seg) > 0 || f.fin && i == len(segs)-1 && len(out) == 0 {
			n := min(len(seg), g.limit)
			op := byte(opContinuation)
			if !g.sent {
				op, g.sent = g.op, true
			}
			out = append(out, wsFrame{op: op, payload: seg[:n]})
			seg = seg[n:]
		}
	}
	if f.fin {
		out[len(out)-1].fin = true
	}
	// A form inside what goes out was caught above; what is left is one
	// running from earlier output, a control frame's included, into it.
	for _, o := range out {
		if g.across(g.wire, o.payload) {
			return nil, true, nil
		}
		g.wire = g.slide(g.wire, o.payload)
	}
	return out, false, nil
}

func holdsForm(data []byte, forms [][]byte) bool {
	for _, form := range forms {
		if bytes.Contains(data, form) {
			return true
		}
	}
	return false
}
