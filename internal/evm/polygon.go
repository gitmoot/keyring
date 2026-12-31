package evm

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Polygon defaults to a trusted private reader. QuickNode is explicit,
// never a fallback. Neither path uses the CLOB client.
type Polygon struct {
	client                   *http.Client
	quickNode                bool
	failed                   atomic.Bool
	implementation, codeHash string
	single                   bool
}

func NewPolygon(socket, implementation, codeHash string) *Polygon {
	tr := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32768,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	return &Polygon{client: newHTTPClient(tr), implementation: implementation, codeHash: codeHash}
}

// BindSession runs before the first wallet proof. The owner's preflight and
// monitor share a reader; starting the monitor must never reset the dial guard.
func (p *Polygon) BindSession(policy SessionPolicy) {
	if p == nil || p.single || policy.OneBuy == (BuyBudget{}) {
		return
	}
	p.single = true
	if tr, ok := p.client.Transport.(*http.Transport); ok {
		singleConnection(tr)
	}
}

func singleConnection(tr *http.Transport) {
	tr.DisableKeepAlives = false
	tr.MaxConnsPerHost = 1
	dial := tr.DialContext
	var attempted atomic.Bool
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Even the same socket path or hostname could now name a different server.
		if attempted.Swap(true) {
			return nil, net.ErrClosed
		}
		return dial(ctx, network, addr)
	}
}

// Reject ambiguous upstream JSON, including case aliases accepted by encoding/json.
func evidenceJSON(raw []byte, dst any) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 32 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		if t != json.Delim('{') && t != json.Delim('[') {
			return true
		}
		var names map[string]bool
		if t == json.Delim('{') {
			names = make(map[string]bool)
		}
		for d.More() {
			if names != nil {
				k, err := d.Token()
				name, ok := k.(string)
				if err != nil || !ok {
					return false
				}
				for _, c := range name {
					if c > 127 {
						return false
					}
				}
				name = strings.ToLower(name)
				if names[name] {
					return false
				}
				names[name] = true
			}
			if !value(depth + 1) {
				return false
			}
		}
		_, err = d.Token()
		return err == nil
	}
	return value(0) && d.Decode(new(any)) == io.EOF && json.Unmarshal(raw, dst) == nil
}

const evidenceLimit = 1 << 20

type polygonRead struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
	dst     any
}

type proofBatch []polygonRead

func (b *proofBatch) add(method string, dst any, params ...any) {
	if params == nil {
		params = []any{}
	}
	*b = append(*b, polygonRead{"2.0", len(*b) + 1, method, params, dst})
}

func (p *Polygon) exchange(ctx context.Context, request, dst any) bool {
	if ctx.Err() != nil {
		return false
	}
	body, err := json.Marshal(request)
	if err != nil {
		return false
	}
	if !p.quickNode {
		return readRPC(ctx, p.client, "http://polygon/", p.single, body, dst)
	}
	if p.failed.Load() {
		return false
	}
	if !readRPC(ctx, p.client, quickNodeURL, true, body, dst) {
		p.failed.Store(true)
		return false
	}
	return !p.failed.Load()
}

func readRPC(ctx context.Context, client *http.Client, url string, single bool, body []byte, dst any) bool {
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if single {
		req.GetBody = nil // Never replay a failed write on a reused connection.
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || single && resp.Close {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, evidenceLimit+1))
	return err == nil && len(raw) <= evidenceLimit && evidenceJSON(raw, dst) && ctx.Err() == nil
}

// Settlement requests stay individual: a receipt determines the block to read.
func (p *Polygon) call(ctx context.Context, method string, dst any, params ...any) bool {
	var reply struct {
		JSONRPC       string
		ID            int
		Result, Error json.RawMessage
	}
	return p.exchange(ctx, polygonRead{"2.0", 1, method, params, nil}, &reply) &&
		reply.JSONRPC == "2.0" && reply.ID == 1 && reply.Error == nil &&
		!bytes.Equal(reply.Result, []byte("null")) && json.Unmarshal(reply.Result, dst) == nil
}

// Responses may be reordered. Accept exactly one successful result per ID;
// never fall back to scalar reads or use a partially decoded batch.
func (p *Polygon) batch(ctx context.Context, b proofBatch) bool {
	var replies []map[string]json.RawMessage
	if len(b) > 8 || !p.exchange(ctx, b, &replies) || len(replies) != len(b) {
		return false
	}
	var seen uint16
	for _, reply := range replies {
		var id int
		if len(reply) != 3 || string(reply["jsonrpc"]) != `"2.0"` ||
			json.Unmarshal(reply["id"], &id) != nil || id < 1 || id > len(b) || seen&(1<<id) != 0 {
			return false
		}
		seen |= 1 << id
		raw := reply["result"]
		if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, b[id-1].dst) != nil {
			return false
		}
	}
	return true
}

func hexData(b []byte) string          { return "0x" + hex.EncodeToString(b) }
func digestHex(b []byte) string        { h := keccak256(b); return hexData(h[:]) }
func addressWord(addr [20]byte) string { word := encodeAddress(addr); return hexData(word[:]) }

// Pinned to Polymarket/ts-sdk 4e6c3635 packages/client/src/{wallet,environments}.ts.
// Both factory generations may have deployed a wallet for the same signer.
const (
	depositFactory        = "0x00000000000Fb5C9ADea0298D729A0CB3823Cc07"
	depositBeacon         = "0x7A18EDfe055488A3128f01F563e5B479D92ffc3a"
	depositImplementation = "0x58CA52ebe0DadfdF531Cde7062e76746de4Db1eB"
	implementationSlot    = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
	beaconSlot            = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
)

type walletProxy struct {
	address, runtime string
	beacon           bool
}

func depositProxy(owner [20]byte, beacon bool) walletProxy {
	factory, _ := parseAddress(depositFactory)
	f, id := encodeAddress(factory), encodeAddress(owner)
	salt := keccak256(f[:], id[:])
	prefix := "61007d3d8160233d3973" + depositImplementation[2:] + "60095155f3363d3d373d3d363d7f" + implementationSlot[2:] + "545af43d6000803e6038573d6000fd5b3d6000f3"
	if beacon {
		prefix = "6100923d8160233d3973" + depositBeacon[2:] + "60195155f3363d3d373d3d363d602036600436635c60da1b60e01b36527fa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50545afa5036515af43d6000803e604d573d6000fd5b3d6000f3"
	}
	init, _ := hex.DecodeString(prefix)
	init = append(append(init, f[:]...), id[:]...)
	hash := keccak256(init)
	create := keccak256([]byte{0xff}, factory[:], salt[:], hash[:])
	return walletProxy{checksumAddress([20]byte(create[12:])), hexData(init[35:]), beacon}
}

type chainBlock struct{ Hash, Number, Timestamp string }

func quantity(s string) (uint64, bool) {
	if len(s) < 3 || !strings.HasPrefix(s, "0x") || len(s) > 3 && s[2] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(s[2:], 16, 64)
	return n, err == nil
}
func (p *Polygon) head(ctx context.Context, tag string) (chainBlock, bool) {
	var b chainBlock
	ok := p.call(ctx, "eth_getBlockByNumber", &b, tag, false)
	return b, ok && b.fresh()
}

func (b chainBlock) fresh() bool {
	ts, ok := quantity(b.Timestamp)
	n, valid := quantity(b.Number)
	now := uint64(time.Now().Unix())
	return ok && valid && n > 0 && ts <= now+10 && ts >= now-300 && ValidOrderID(b.Hash)
}

type walletProof struct {
	Wallet, Runtime string
	Final, Latest   chainBlock
}

// Only lag permits another trip. Reserve the last two trips for state
// reads; a failed request or a conflicting block never gets retried.
func (p *Polygon) proofHeads(ctx context.Context, remote *walletProof) (walletProof, bool) {
	for attempt := 0; attempt < 2; attempt++ {
		var heads walletProof
		var chain string
		var b proofBatch
		b.add("eth_chainId", &chain)
		b.add("eth_getBlockByNumber", &heads.Final, "finalized", false)
		b.add("eth_getBlockByNumber", &heads.Latest, "latest", false)
		if !p.batch(ctx, b) || chain != "0x89" || !heads.fresh() {
			break
		}
		if remote == nil {
			return heads, true
		}
		lag := false
		for _, pair := range [2][2]chainBlock{{heads.Final, remote.Final}, {heads.Latest, remote.Latest}} {
			local, peer := pair[0], pair[1]
			m, _ := quantity(local.Number)
			n, _ := quantity(peer.Number)
			if m == n && local != peer {
				return walletProof{}, false
			}
			lag = lag || m < n
		}
		if !lag {
			return heads, true
		}
		if p.quickNode || attempt == 1 || sleepContext(ctx, 100*time.Millisecond) != nil {
			break
		}
	}
	return walletProof{}, false
}

// Verify returns no candidate on missing, stale or conflicting evidence. The
// caller supplies an independently verified public signer, never a secret.
func (p *Polygon) Verify(ctx context.Context, signer string) string {
	return p.proof(ctx, signer, nil).Wallet
}

type pinnedBlock struct {
	Hash      string `json:"blockHash"`
	Canonical bool   `json:"requireCanonical"`
}

func (p *Polygon) proof(ctx context.Context, signer string, remote *walletProof) walletProof {
	owner, err := parseAddress(signer)
	if p == nil || err != nil {
		return walletProof{}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	proof, ok := p.proofHeads(ctx, remote)
	if !ok {
		return walletProof{}
	}

	// A batch is not a snapshot. Pin every state read to its own head,
	// and verify any older peer heads by height on our canonical chain.
	refs := [2]pinnedBlock{{proof.Final.Hash, true}, {proof.Latest.Hash, true}}
	candidates := [2]walletProxy{depositProxy(owner, false), depositProxy(owner, true)}
	var codes [2][2]string
	var canonical [2]chainBlock
	b := make(proofBatch, 0, 8)
	for i, ref := range refs {
		for j, candidate := range candidates {
			b.add("eth_getCode", &codes[i][j], candidate.address, ref)
		}
	}
	if remote != nil {
		canonical = [2]chainBlock{proof.Final, proof.Latest}
		for i, peer := range [2]chainBlock{remote.Final, remote.Latest} {
			if peer != canonical[i] {
				canonical[i] = chainBlock{}
				b.add("eth_getBlockByNumber", &canonical[i], peer.Number, false)
			}
		}
	}
	if !p.batch(ctx, b) || remote != nil && (canonical[0] != remote.Final || canonical[1] != remote.Latest) {
		return walletProof{}
	}
	if codes[0] != codes[1] {
		return walletProof{}
	}
	var candidate walletProxy
	switch codes[0] {
	case [2]string{candidates[0].runtime, "0x"}:
		candidate = candidates[0]
	case [2]string{"0x", candidates[1].runtime}:
		candidate = candidates[1]
	default:
		return walletProof{}
	}

	// Read only the proven proxy and trusted implementation, never an
	// address selected by an untrusted slot or beacon response.
	trusted := depositImplementation
	if p.implementation != "" {
		trusted = p.implementation
	}
	addr, err := parseAddress(trusted)
	if err != nil {
		return walletProof{}
	}
	var impl, beacon, actual, code [2]string
	b = b[:0]
	for i, ref := range refs {
		if candidate.beacon {
			b.add("eth_getStorageAt", &beacon[i], candidate.address, beaconSlot, ref)
			b.add("eth_call", &impl[i], map[string]string{"to": depositBeacon, "data": "0x5c60da1b"}, ref)
		} else {
			b.add("eth_getStorageAt", &impl[i], candidate.address, implementationSlot, ref)
		}
		b.add("eth_getCode", &code[i], trusted, ref)
		b.add("eth_call", &actual[i], map[string]string{"to": candidate.address, "data": "0x8da5cb5b"}, ref)
	}
	if !p.batch(ctx, b) {
		return walletProof{}
	}
	if candidate.beacon {
		expected, _ := parseAddress(depositBeacon)
		if beacon[0] != beacon[1] || beacon[0] != addressWord(expected) {
			return walletProof{}
		}
	}
	if impl[0] != impl[1] || impl[0] != addressWord(addr) || actual[0] != actual[1] || actual[0] != addressWord(owner) ||
		code[0] != code[1] || !strings.HasPrefix(code[0], "0x") {
		return walletProof{}
	}
	runtime, err := hex.DecodeString(code[0][2:])
	if err != nil || len(runtime) == 0 {
		return walletProof{}
	}
	proof.Runtime = digestHex(runtime)
	if (trusted != depositImplementation || p.codeHash != "") && proof.Runtime != p.codeHash {
		return walletProof{}
	}
	if !proof.fresh() || ctx.Err() != nil {
		return walletProof{}
	}
	proof.Wallet = candidate.address
	return proof
}

func (p walletProof) fresh() bool {
	f, _ := quantity(p.Final.Number)
	l, _ := quantity(p.Latest.Number)
	ft, _ := quantity(p.Final.Timestamp)
	lt, _ := quantity(p.Latest.Timestamp)
	return p.Final.fresh() && p.Latest.fresh() && ft <= lt && (l > f || l == f && p.Final == p.Latest)
}

// Require both remote blocks to be canonical locally.
func (p *Polygon) agrees(ctx context.Context, id SessionIdentity, remote walletProof) bool {
	if remote.Wallet != id.Wallet || !remote.fresh() {
		return false
	}
	local := p.proof(ctx, id.Owner, &remote)
	return local.Wallet == id.Wallet && local.Runtime == remote.Runtime && local.fresh() && remote.fresh() && ctx.Err() == nil
}
