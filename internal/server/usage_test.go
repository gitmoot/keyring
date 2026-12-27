package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
)

func TestUsageCountsCallsAndRefusals(t *testing.T) {
	up, _ := upstream(t)
	h, _ := newHandler(t, up.URL, bearer, policy.Access{Paths: []string{"/v1/a"}, Methods: []string{"GET"}})
	now := time.Date(2026, 9, 27, 10, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if w := call(h, "GET", "/api/v1/a", testToken, nil); w.Code != 200 {
			t.Fatalf("call %d: %d", i, w.Code)
		}
		now = now.Add(time.Minute)
	}
	if w := call(h, "GET", "/api/v1/other", testToken, nil); w.Code != http.StatusForbidden {
		t.Fatalf("refused call: %d", w.Code)
	}
	call(h, "GET", "/nosuchservice/x", testToken, nil)
	call(h, "GET", "/api/v1/a", "wrong-token", nil)
	rows := h.Usage()
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want only phobos/api", rows)
	}
	u := rows[0]
	if u.Role != "phobos" || u.Service != "api" || u.Calls != 4 || u.LastStatus != http.StatusForbidden || !u.LastUsed.Equal(now) {
		t.Fatalf("usage = %+v", u)
	}
}

func TestUsageResetsDailyAndRestores(t *testing.T) {
	up, _ := upstream(t)
	h, _ := newHandler(t, up.URL, bearer, allowAll)
	now := time.Date(2026, 9, 27, 23, 59, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	call(h, "GET", "/api/v1/a", testToken, nil)
	saved := h.Usage()
	now = now.Add(2 * time.Minute) // next UTC day
	if got := h.Usage(); got[0].Calls != 0 || !got[0].LastUsed.Equal(saved[0].LastUsed) {
		t.Fatalf("next day: %+v, want 0 calls and the old last-used time", got[0])
	}
	call(h, "GET", "/api/v1/a", testToken, nil)
	if got := h.Usage(); got[0].Calls != 1 {
		t.Fatalf("first call of the new day: %+v", got[0])
	}
	fresh, _ := newHandler(t, up.URL, bearer, allowAll)
	fresh.now = func() time.Time { return now }
	fresh.RestoreUsage(saved)
	if got := fresh.Usage(); len(got) != 1 || !got[0].LastUsed.Equal(saved[0].LastUsed) || got[0].LastStatus != 200 {
		t.Fatalf("restored: %+v", got)
	}
}

func TestUsageKeepsDaysAcrossRestarts(t *testing.T) {
	up, _ := upstream(t)
	h, _ := newHandler(t, up.URL, bearer, allowAll)
	now := time.Date(2026, 9, 20, 12, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	// Day 20: 1 call, day 21: 2 calls, ... day 28: 9 calls.
	for d := 0; d < 9; d++ {
		for i := 0; i <= d; i++ {
			call(h, "GET", "/api/v1/a", testToken, nil)
		}
		if d == 4 { // a restart mid-way keeps the history
			saved := h.Usage()
			h, _ = newHandler(t, up.URL, bearer, allowAll)
			h.now = func() time.Time { return now }
			h.RestoreUsage(saved)
		}
		now = now.AddDate(0, 0, 1)
	}
	now = now.AddDate(0, 0, -1) // back to day 28, the last day called
	if got := h.Usage()[0].Week(); got != [7]int{3, 4, 5, 6, 7, 8, 9} {
		t.Fatalf("week on day 28 = %v, want 3..9", got)
	}
	now = now.AddDate(0, 0, 2) // two quiet days later
	got := h.Usage()[0]
	if got.Week() != [7]int{5, 6, 7, 8, 9, 0, 0} || len(got.Past) != 9 {
		t.Fatalf("week two days later = %v (past %v)", got.Week(), got.Past)
	}
	now = now.AddDate(0, 0, 8) // day 38: the 14 days before start on day 24
	if got := h.Usage()[0]; len(got.Past) != 5 || got.Past["2026-09-24"] != 5 {
		t.Fatalf("day 38 = %v, want days 24 to 28", got.Past)
	}
}

// A call that ends after midnight counts for the day it started and leaves the
// new day's counts alone.
func TestUsageCallPastMidnightKeepsNewDay(t *testing.T) {
	up, _ := upstream(t)
	h, _ := newHandler(t, up.URL, bearer, allowAll)
	late := time.Date(2026, 9, 27, 23, 59, 0, 0, time.UTC)
	now := late.Add(time.Hour)
	h.now = func() time.Time { return now }
	for range 5 {
		call(h, "GET", "/api/v1/a", testToken, nil)
	}
	h.usage.record("phobos", "api", "", http.StatusBadGateway, late)
	got := h.Usage()[0]
	if got.Day != "2026-09-28" || got.Calls != 5 || got.Failed != 0 || got.LastStatus != http.StatusOK ||
		got.Past["2026-09-27"] != 1 || got.PastFailed["2026-09-27"] != 1 {
		t.Fatalf("usage = %+v", got)
	}
	// A clock that was years ahead does not hold up counting for good.
	h.usage.record("phobos", "api", "", http.StatusOK, now.AddDate(5, 0, 0))
	h.usage.record("phobos", "api", "", http.StatusOK, now)
	if got := h.Usage()[0]; got.Day != "2026-09-28" || got.Calls != 1 {
		t.Fatalf("after a wrong clock: %+v", got)
	}
}

// A refused call must not tell an agent that a client-owned service exists.
func TestAgentUsageHidesClientOwnedServices(t *testing.T) {
	up, _ := upstream(t)
	h, _ := newHandler(t, up.URL, bearer, allowAll)
	cfg := h.Config()
	hidden := cfg.Services["api"]
	hidden.Project = "client"
	cfg.Services["hidden-crm"] = hidden
	cfg.Projects = map[string]policy.Project{"client": {ClientOwned: true}}
	if w := call(h, "GET", "/hidden-crm/v1/a", testToken, nil); w.Code != http.StatusForbidden {
		t.Fatalf("hidden service: %d", w.Code)
	}
	if w := call(h, "GET", UsagePath, testToken, nil); w.Body.String() != `{"days":[],"role":"phobos"}`+"\n" {
		t.Fatalf("own usage: %s", w.Body)
	}
	if rows := h.Usage(); len(rows) != 1 || rows[0].Service != "hidden-crm" {
		t.Fatalf("the owner's table = %+v, want the refused call", rows)
	}
	cfg.Roles["phobos"].Access["hidden-crm"] = allowAll
	if w := call(h, "GET", UsagePath, testToken, nil); !strings.Contains(w.Body.String(), `"service":"hidden-crm","calls":1,"failed":1`) {
		t.Fatalf("usage once granted: %s", w.Body)
	}
}

// The owner allows one agent every agent's counts: also of a removed service,
// pool keys added up without their names. Without that it stays refused.
func TestAllAgentsUsageNeedsPermission(t *testing.T) {
	up, _ := upstream(t)
	h, _ := newHandler(t, up.URL, bearer, allowAll)
	now := time.Date(2026, 9, 28, 10, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	h.RestoreUsage([]Usage{
		{Role: "tandem", Service: "pool", Key: "K.a", Day: "2026-09-28", Calls: 2, Past: map[string]int{"2026-09-27": 4}, PastFailed: map[string]int{"2026-09-27": 1}},
		{Role: "tandem", Service: "pool", Key: "K.b", Day: "2026-09-28", Calls: 3, Failed: 1},
		{Role: "phobos", Service: "removed", Day: "2026-09-28", Calls: 6},
	})
	const all = UsagePath + "?roles=all"
	w := call(h, "GET", all, testToken, nil)
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "tandem") {
		t.Fatalf("without permission: %d %s", w.Code, w.Body)
	}
	role := h.Config().Roles["phobos"]
	role.UsageRead = true
	h.Config().Roles["phobos"] = role
	want := `{"days":[` +
		`{"role":"tandem","day":"2026-09-27","service":"pool","calls":4,"failed":1},` +
		`{"role":"phobos","day":"2026-09-28","service":"removed","calls":6,"failed":0},` +
		`{"role":"tandem","day":"2026-09-28","service":"pool","calls":5,"failed":1}],"role":"phobos"}` + "\n"
	if w := call(h, "GET", all, testToken, nil); w.Code != http.StatusOK || w.Body.String() != want {
		t.Fatalf("with permission: %d %s", w.Code, w.Body)
	}
	if w := call(h, "GET", UsagePath, testToken, nil); w.Body.String() != `{"days":[],"role":"phobos"}`+"\n" {
		t.Fatalf("own counts changed by the permission: %s", w.Body)
	}
	if w := call(h, "GET", UsagePath+"?roles=tandem", testToken, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("roles=tandem: %d", w.Code)
	}
	if w := call(h, "GET", AuditPath, testToken, nil); w.Code != http.StatusForbidden {
		t.Fatalf("the counts permission opened the audit log: %d", w.Code)
	}
}

// An agent reads its own counts per day and service (#311), across a restart,
// pool keys added up, and nothing of another agent.
func TestAgentReadsItsOwnUsageOnly(t *testing.T) {
	up, _ := upstream(t)
	access := policy.Access{Paths: []string{"/v1/a"}, Methods: []string{"GET"}}
	h, _ := newHandler(t, up.URL, bearer, access)
	now := time.Date(2026, 9, 27, 10, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	call(h, "GET", "/api/v1/a", testToken, nil)
	call(h, "GET", "/api/v1/a", testToken, nil)
	call(h, "GET", "/api/v1/other", testToken, nil)
	saved := append(h.Usage(),
		Usage{Role: "phobos", Service: "pool", Key: "K.a", Day: "2026-09-27", Calls: 2},
		Usage{Role: "phobos", Service: "pool", Key: "K.b", Day: "2026-09-27", Calls: 3, Failed: 1},
		Usage{Role: "tandem", Service: "secretservice", Day: "2026-09-27", Calls: 9})
	h, _ = newHandler(t, up.URL, bearer, access)
	h.Config().Services["pool"] = h.Config().Services["api"]
	now = now.AddDate(0, 0, 1)
	h.now = func() time.Time { return now }
	h.RestoreUsage(saved)
	call(h, "GET", "/api/v1/a", testToken, nil)

	want := `{"days":[` +
		`{"day":"2026-09-27","service":"api","calls":3,"failed":1},` +
		`{"day":"2026-09-27","service":"pool","calls":5,"failed":1},` +
		`{"day":"2026-09-28","service":"api","calls":1,"failed":0}],"role":"phobos"}` + "\n"
	for range 2 { // reading is not itself a counted call
		if w := call(h, "GET", UsagePath, testToken, nil); w.Code != http.StatusOK || w.Body.String() != want {
			t.Fatalf("own usage: %d %s", w.Code, w.Body)
		}
	}
	if w := call(h, "GET", UsagePath, "wrong-token", nil); w.Code < 400 {
		t.Fatalf("unknown agent: %d", w.Code)
	}
	if w := call(h, "POST", UsagePath, testToken, nil); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
}
