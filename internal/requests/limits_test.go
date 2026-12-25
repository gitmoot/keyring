package requests

import (
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gitmoot/keyring/internal/policy"
)

func limited(l *Limits) *NewService {
	return &NewService{Name: "echo", Base: "https://api.example.com", Auth: policy.AuthBearer, Limits: l}
}

// TestAcceptedLimitsAreGrantedAsAsked: whatever limits are accepted, the
// grant is exactly them, passes the policy, and never means more than asked
// (an empty method list would mean GET, HEAD and POST).
func TestAcceptedLimitsAreGrantedAsAsked(t *testing.T) {
	rng := rand.New(rand.NewPCG(308, 1))
	some := func(xs ...string) []string {
		var out []string
		for range rng.IntN(4) {
			out = append(out, xs[rng.IntN(len(xs))])
		}
		return out
	}
	accepted, refused := 0, 0
	for range 500 {
		l := &Limits{
			Methods: some("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "get", "CONNECT", ""),
			Paths: some("/", "/v1", "/v1/models", "/a-b_c~d", "v1", "", "/../x", "/a%2fb", "/a b", "/a\nb", "/\u202ex", "/a?x=1", "/a;b", "/a#b", `/a\b`,
				"/"+strings.Repeat("p", 199), "/"+strings.Repeat("p", 200)),
			DailyRequests: []int{0, 1, 200, -1}[rng.IntN(4)],
		}
		if rng.IntN(4) == 0 {
			l = &Limits{Methods: some("GET", "POST"), Paths: some("/v1", "/v1/models", "/"+strings.Repeat("p", 199))}
		}
		if err := Check(Request{Role: "phobos", NewService: limited(l)}, access()); err != nil {
			refused++
			continue
		}
		accepted++
		acc, ok := limited(l).LimitedAccess()
		if !ok || acc.Check() != nil || len(acc.EffectiveMethods()) != len(l.Methods) || !slices.Equal(acc.Paths, l.Paths) || acc.DailyRequests != l.DailyRequests {
			t.Fatalf("%+v was accepted but grants %+v", l, acc)
		}
		for _, p := range l.Paths {
			if len(p) > 200 || strings.ContainsAny(p, " \n%\u202e?;#\\") {
				t.Fatalf("path %q was accepted", p)
			}
		}
	}
	if accepted < 20 || refused < 20 {
		t.Fatalf("%d accepted, %d refused: the generator tests too little", accepted, refused)
	}
}

func TestLimitsOnlyWhereTheyApply(t *testing.T) {
	get := &Limits{Methods: []string{"GET"}, Paths: []string{"/"}}
	btc := NewService{Name: "btc", Auth: policy.AuthBitcoinPSBTSign, Network: "signet"}
	if err := btc.Check(); err != nil {
		t.Fatal(err)
	}
	btc.Limits = get
	if btc.Check() == nil {
		t.Error("limits on a Bitcoin service were accepted, but its grant ignores them")
	}
	many := &Limits{Methods: []string{"GET"}}
	for i := range 21 {
		many.Paths = append(many.Paths, "/"+strings.Repeat("x", i+1))
	}
	if limited(many).Check() == nil {
		t.Error("21 paths were accepted")
	}
	if many.Paths = many.Paths[:20]; limited(many).Check() != nil {
		t.Error("20 paths were refused")
	}
}

func TestFileTellsLimitsApart(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "requests.json"))
	seen := map[string]int{}
	for i, l := range []*Limits{nil,
		{Methods: []string{"GET"}, Paths: []string{"/a"}},
		{Methods: []string{"POST"}, Paths: []string{"/a"}},
		{Methods: []string{"GET"}, Paths: []string{"/b"}},
		{Methods: []string{"GET"}, Paths: []string{"/a"}, DailyRequests: 5},
	} {
		for range 2 {
			r, err := s.File(Request{Role: "phobos", NewService: limited(l)}, access(), "x", now)
			if err != nil {
				t.Fatal(err)
			}
			if other, ok := seen[r.ID]; ok && other != i {
				t.Errorf("proposal %d was merged with %d", i, other)
			}
			seen[r.ID] = i
		}
	}
	if len(seen) != 5 {
		t.Errorf("%d requests filed, want 5", len(seen))
	}
}

func TestMissingClientIDStillChecksTheRest(t *testing.T) {
	n := func(tokenURL string) NewService {
		return NewService{Name: "cloud", Base: "https://api.example.com", Auth: policy.AuthOAuth2ClientCredentials,
			ClientCredentials: &policy.ClientCredentials{TokenURL: tokenURL}}
	}
	good := n("https://api.example.com/token")
	if err := good.Check(); err != nil || !good.NeedsClientID() {
		t.Fatalf("without a client ID: %v, needs one: %v", err, good.NeedsClientID())
	}
	if n("").Check() == nil || n("https://u:p@api.example.com/token").Check() == nil {
		t.Error("a bad token URL was accepted without a client ID")
	}
	if with := good.WithClientID("x"); with.NeedsClientID() || !good.NeedsClientID() {
		t.Error("WithClientID changed the original or did not set the ID")
	}
}
