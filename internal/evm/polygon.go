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
	"time"
	"unicode/utf8"
)

// Polygon is a read-only view over a trusted, owner-provided HTTP Unix socket.
// Never fall back to a public chain service or use the CLOB transport here.
type Polygon struct {
	client                   *http.Client
	implementation, codeHash string
}

func NewPolygon(socket, implementation, codeHash string) *Polygon {
	return &Polygon{newHTTPClient(&http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}), implementation, codeHash}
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

func (p *Polygon) call(ctx context.Context, method string, dst any, params ...any) bool {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://polygon/", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, evidenceLimit+1))
	var reply struct {
		JSONRPC       string
		ID            int
		Result, Error json.RawMessage
	}
	return err == nil && len(raw) <= evidenceLimit && evidenceJSON(raw, &reply) && reply.JSONRPC == "2.0" && reply.ID == 1 && reply.Error == nil && !bytes.Equal(reply.Result, []byte("null")) && json.Unmarshal(reply.Result, dst) == nil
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
	if !p.call(ctx, "eth_getBlockByNumber", &b, tag, false) || !ValidOrderID(b.Hash) {
		return b, false
	}
	return b, b.fresh()
}

func (b chainBlock) fresh() bool {
	ts, ok := quantity(b.Timestamp)
	n, valid := quantity(b.Number)
	now := uint64(time.Now().Unix())
	return ok && valid && n > 0 && ts <= now+10 && ts >= now-300
}

type walletProof struct {
	Wallet, Runtime string
	Final, Latest   chainBlock
}

type walletIdentity struct{ Wallet, Runtime string }

func (p *Polygon) ownerAt(ctx context.Context, owner [20]byte, candidates [2]walletProxy, block chainBlock) walletIdentity {
	ref := map[string]any{"blockHash": block.Hash, "requireCanonical": true}
	var found walletIdentity
	for _, candidate := range candidates {
		var code string
		if !p.call(ctx, "eth_getCode", &code, candidate.address, ref) {
			return walletIdentity{}
		}
		if code == "0x" {
			continue
		}
		if found.Wallet != "" || code != candidate.runtime {
			return walletIdentity{}
		}
		var slot, impl, actual string
		if candidate.beacon {
			beacon, _ := parseAddress(depositBeacon)
			if !p.call(ctx, "eth_getStorageAt", &slot, candidate.address, beaconSlot, ref) || slot != addressWord(beacon) || !p.call(ctx, "eth_call", &impl, map[string]string{"to": depositBeacon, "data": "0x5c60da1b"}, ref) {
				return walletIdentity{}
			}
		} else if !p.call(ctx, "eth_getStorageAt", &impl, candidate.address, implementationSlot, ref) {
			return walletIdentity{}
		}
		trusted := depositImplementation
		if p.implementation != "" {
			trusted = p.implementation
		}
		addr, err := parseAddress(trusted)
		if err != nil || impl != addressWord(addr) || !p.call(ctx, "eth_getCode", &code, trusted, ref) || !strings.HasPrefix(code, "0x") {
			return walletIdentity{}
		}
		runtime, err := hex.DecodeString(code[2:])
		hash := digestHex(runtime)
		if err != nil || len(runtime) == 0 || (trusted != depositImplementation || p.codeHash != "") && hash != p.codeHash {
			return walletIdentity{}
		}
		if !p.call(ctx, "eth_call", &actual, map[string]string{"to": candidate.address, "data": "0x8da5cb5b"}, ref) || actual != addressWord(owner) {
			return walletIdentity{}
		}
		found = walletIdentity{candidate.address, hash}
	}
	return found
}

// Verify returns no candidate on missing, stale or conflicting evidence. The
// caller supplies an independently verified public signer, never a secret.
func (p *Polygon) Verify(ctx context.Context, signer string) string {
	return p.proof(ctx, signer, walletProof{}).Wallet
}

// Wait only for a valid but lagging head, under the original challenge
// deadline. Never retry a failed read or a conflicting canonical block.
func (p *Polygon) matchingHead(ctx context.Context, tag string, remote chainBlock) (chainBlock, bool) {
	n, _ := quantity(remote.Number)
	for {
		local, ok := p.head(ctx, tag)
		if !ok || n == 0 {
			return local, ok
		}
		m, _ := quantity(local.Number)
		if m == n {
			return local, local == remote
		}
		if m > n {
			canonical, ok := p.head(ctx, remote.Number)
			return local, ok && canonical == remote
		}
		if sleepContext(ctx, 100*time.Millisecond) != nil {
			return chainBlock{}, false
		}
	}
}

func (p *Polygon) proof(ctx context.Context, signer string, remote walletProof) walletProof {
	owner, err := parseAddress(signer)
	if p == nil || err != nil {
		return walletProof{}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var chain string
	if !p.call(ctx, "eth_chainId", &chain) || chain != "0x89" {
		return walletProof{}
	}
	candidates := [2]walletProxy{depositProxy(owner, false), depositProxy(owner, true)}
	var proof walletProof
	var ok bool
	proof.Final, ok = p.matchingHead(ctx, "finalized", remote.Final)
	if !ok {
		return walletProof{}
	}
	final := p.ownerAt(ctx, owner, candidates, proof.Final)
	if final.Wallet == "" {
		return walletProof{}
	}
	proof.Wallet, proof.Runtime = final.Wallet, final.Runtime
	proof.Latest, ok = p.matchingHead(ctx, "latest", remote.Latest)
	if !ok || !proof.fresh() || p.ownerAt(ctx, owner, candidates, proof.Latest) != final || ctx.Err() != nil {
		return walletProof{}
	}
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
	local := p.proof(ctx, id.Owner, remote)
	return local.Wallet == id.Wallet && local.Runtime == remote.Runtime && local.fresh() && remote.fresh() && ctx.Err() == nil
}
