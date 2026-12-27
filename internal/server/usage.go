package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Usage is what the dashboard shows per role and service. It holds counts,
// times and status codes only: no paths, queries or values.
type Usage struct {
	Role    string `json:"role"`
	Service string `json:"service"`
	// Key is the store key that sent the calls, for a key-pool service;
	// "" otherwise.
	Key        string    `json:"key,omitempty"`
	Day        string    `json:"day"` // UTC date that Calls counts
	Calls      int       `json:"calls"`
	Failed     int       `json:"failed,omitempty"` // those of Calls answered with a status from 400
	LastUsed   time.Time `json:"last_used"`
	LastStatus int       `json:"last_status"`
	// Past and PastFailed hold the counts of the previous days (UTC date →
	// calls), at most keepDays-1 of them.
	Past       map[string]int `json:"past,omitempty"`
	PastFailed map[string]int `json:"past_failed,omitempty"`
}

const (
	historyDays = 7 // shown in the dashboard's chart
	// keepDays is today and 14 full days: an agent comparing once a week
	// finds the whole week even when it runs some days late.
	keepDays = 15
)

// rollTo moves the counts of an earlier day into Past and keeps only the
// days that still fit in the history window ending on day.
func (u *Usage) rollTo(day string) {
	if u.Day == day {
		return
	}
	if u.Day != "" && u.Calls > 0 {
		if u.Past == nil {
			u.Past = map[string]int{}
		}
		u.Past[u.Day] += u.Calls
	}
	if u.Day != "" && u.Failed > 0 {
		if u.PastFailed == nil {
			u.PastFailed = map[string]int{}
		}
		u.PastFailed[u.Day] += u.Failed
	}
	u.Day, u.Calls, u.Failed = day, 0, 0
	end, err := time.Parse("2006-01-02", day)
	if err != nil {
		return
	}
	oldest := end.AddDate(0, 0, -(keepDays - 1)).Format("2006-01-02")
	outside := func(d string, _ int) bool { return d < oldest || d >= day }
	maps.DeleteFunc(u.Past, outside)
	maps.DeleteFunc(u.PastFailed, outside)
	if len(u.Past) == 0 {
		u.Past = nil
	}
	if len(u.PastFailed) == 0 {
		u.PastFailed = nil
	}
}

// addLate counts a call that started on an earlier day than the one being
// counted, such as a stream running past midnight, and reports whether it did.
// Rolling back to that day would drop the newer counts. A day before the
// window means the clock was wrong when u.Day was set: then it reports false.
func (u *Usage) addLate(day string, failed bool) bool {
	end, err := time.Parse("2006-01-02", u.Day)
	if err != nil || day >= u.Day || day < end.AddDate(0, 0, -(keepDays-1)).Format("2006-01-02") {
		return false
	}
	if u.Past == nil {
		u.Past = map[string]int{}
	}
	u.Past[day]++
	if failed {
		if u.PastFailed == nil {
			u.PastFailed = map[string]int{}
		}
		u.PastFailed[day]++
	}
	return true
}

// Week returns the calls of the historyDays days ending today, oldest
// first. It reads a copy made by Handler.Usage, whose Day is today.
func (u Usage) Week() [historyDays]int {
	var out [historyDays]int
	end, err := time.Parse("2006-01-02", u.Day)
	if err != nil {
		return out
	}
	for i := 0; i < historyDays; i++ {
		d := end.AddDate(0, 0, i-(historyDays-1)).Format("2006-01-02")
		if d == u.Day {
			out[i] = u.Calls
		} else {
			out[i] = u.Past[d]
		}
	}
	return out
}

type usageBook struct {
	mu   sync.Mutex
	rows map[[3]string]*Usage
}

// record counts one call. Only a known role and a configured service are
// recorded, so arbitrary requests cannot grow the table.
func (b *usageBook) record(role, service, key string, status int, at time.Time) {
	day := at.UTC().Format("2006-01-02")
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rows == nil {
		b.rows = map[[3]string]*Usage{}
	}
	k := [3]string{role, service, key}
	u, ok := b.rows[k]
	if !ok {
		u = &Usage{Role: role, Service: service, Key: key}
		b.rows[k] = u
	}
	failed := status >= http.StatusBadRequest
	if !u.addLate(day, failed) {
		u.rollTo(day)
		u.Calls++
		if failed {
			u.Failed++
		}
	}
	if at.After(u.LastUsed) {
		u.LastUsed, u.LastStatus = at.UTC(), status
	}
}

// Usage returns a copy of the table, sorted by role then service. Calls from
// an earlier day read as zero today.
func (h *Handler) Usage() []Usage {
	today := h.now().UTC().Format("2006-01-02")
	h.usage.mu.Lock()
	out := make([]Usage, 0, len(h.usage.rows))
	for _, u := range h.usage.rows {
		c := *u
		c.Past, c.PastFailed = maps.Clone(u.Past), maps.Clone(u.PastFailed)
		c.rollTo(today)
		out = append(out, c)
	}
	h.usage.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		if out[i].Service != out[j].Service {
			return out[i].Service < out[j].Service
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// UsagePath answers an agent with its own calls per UTC day and service
// (#311): counts only, so it needs no permission. With ?roles=all it answers
// with every agent's, for a role the owner allows (policy.Role.UsageRead).
const UsagePath = "/_keyring/usage"

// UsageDay is one agent's calls to one service on one UTC day. Calls counts
// refused ones too; Failed is the part answered with a status from 400.
type UsageDay struct {
	Role    string `json:"role,omitempty"` // only in the list of every agent
	Day     string `json:"day"`
	Service string `json:"service"`
	Calls   int    `json:"calls"`
	Failed  int    `json:"failed"`
}

// roleUsage lists role's days with calls, oldest first, then by service; the
// keys of a pool are added up. A service the role may not see now is left out:
// its refused calls are counted too, and would tell that it exists.
func (h *Handler) roleUsage(role string) []UsageDay {
	cfg, now := h.Config(), h.now()
	caller := cfg.Roles[role]
	return h.usageDays(func(u *Usage) (string, bool) {
		return "", u.Role == role && cfg.ServiceVisible(&caller, u.Service, now)
	})
}

// allUsage is roleUsage for every agent and service, removed ones included.
func (h *Handler) allUsage() []UsageDay {
	return h.usageDays(func(u *Usage) (string, bool) { return u.Role, true })
}

// usageDays adds up the rows pick keeps, per role name it returns, day and
// service.
func (h *Handler) usageDays(pick func(*Usage) (role string, keep bool)) []UsageDay {
	sums := map[[3]string]UsageDay{}
	add := func(role, day, service string, calls, failed int) {
		if calls == 0 {
			return
		}
		k := [3]string{role, day, service}
		s := sums[k]
		sums[k] = UsageDay{Role: role, Day: day, Service: service, Calls: s.Calls + calls, Failed: s.Failed + failed}
	}
	for _, u := range h.Usage() {
		role, keep := pick(&u)
		if !keep {
			continue
		}
		add(role, u.Day, u.Service, u.Calls, u.Failed)
		for d, calls := range u.Past {
			add(role, d, u.Service, calls, u.PastFailed[d])
		}
	}
	out := make([]UsageDay, 0, len(sums))
	for _, s := range sums {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return out[i].Service < out[j].Service
	})
	return out
}

func (h *Handler) serveRoleUsage(w http.ResponseWriter, r *http.Request, role string, allowAll bool, rec *auditRecord, fail func(int, string)) {
	rec.Path = UsagePath
	if r.Method != http.MethodGet {
		fail(http.StatusMethodNotAllowed, "the usage list is GET only")
		return
	}
	var days []UsageDay
	switch roles := r.URL.Query().Get("roles"); {
	case roles == "":
		days = h.roleUsage(role)
	case roles != "all":
		fail(http.StatusBadRequest, "roles can only be all; leave it out for your own calls")
		return
	case !allowAll:
		fail(http.StatusForbidden, "this agent may not read other agents' call counts; the owner allows it on the agent's page in the dashboard")
		return
	default:
		rec.Note = "every agent's call counts"
		days = h.allUsage()
	}
	rec.Status = http.StatusOK
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"role": role, "days": days})
}

// keyUsageSummary is today's call count and latest use time for one store key.
type keyUsageSummary struct {
	callsToday int
	lastUsed   time.Time
}

// poolUsageByServiceKey aggregates today's calls and latest use time per
// (service, store key) pair in one pass over the usage table, without cloning
// history or sorting, so a service's pool listing never exposes activity from
// another service sharing the same key.
func (h *Handler) poolUsageByServiceKey(now time.Time) map[[2]string]keyUsageSummary {
	today := now.UTC().Format("2006-01-02")
	h.usage.mu.Lock()
	defer h.usage.mu.Unlock()
	out := make(map[[2]string]keyUsageSummary, len(h.usage.rows))
	for _, u := range h.usage.rows {
		if u.Key == "" {
			continue
		}
		k := [2]string{u.Service, u.Key}
		s := out[k]
		if u.Day == today {
			s.callsToday += u.Calls
		}
		if u.LastUsed.After(s.lastUsed) {
			s.lastUsed = u.LastUsed
		}
		out[k] = s
	}
	return out
}

// RestoreUsage loads a saved table, for example after a restart.
func (h *Handler) RestoreUsage(rows []Usage) {
	h.usage.mu.Lock()
	defer h.usage.mu.Unlock()
	h.usage.rows = make(map[[3]string]*Usage, len(rows))
	for _, u := range rows {
		c := u
		c.Past, c.PastFailed = maps.Clone(u.Past), maps.Clone(u.PastFailed)
		h.usage.rows[[3]string{u.Role, u.Service, u.Key}] = &c
	}
}
