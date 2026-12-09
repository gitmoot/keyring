package policy

import "testing"

// #260: the listing's count is what the service can send. A service that is
// not a pool sends its key's own value only, so named values alone count 0
// (the proxy answers 503 and keyring check names the key).
func TestKeyValueCountMatchesWhatIsSent(t *testing.T) {
	for _, c := range []struct {
		name string
		svc  Service
		keys map[string]string
		want int
	}{
		{"plain value", Service{Key: "PAID"}, map[string]string{"PAID": "v"}, 1},
		{"named value only, not a pool", Service{Key: "PAID"}, map[string]string{"PAID.main": "v"}, 0},
		{"named value only, a pool", Service{Key: "PAID", KeyPool: true}, map[string]string{"PAID.main": "v", "PAID.2": "w"}, 2},
		{"a value named in the key", Service{Key: "MODAL.id"}, map[string]string{"MODAL.id": "v", "MODAL.secret": "w"}, 1},
		{"nothing stored", Service{Key: "PAID"}, map[string]string{}, 0},
	} {
		if got := KeyValueCount(c.svc, c.keys); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
