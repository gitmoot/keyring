package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// #161 review: a cut-off or oversized answer is an error, never printed as
// if it were the list; an answer without the "ask" hint does not crash.
func TestServicesCLIRejectsBadAnswers(t *testing.T) {
	// Each case has its own server answering a fixed body, so no handler
	// goroutine reads state the test changes.
	run := func(body string, declared int, asJSON bool) (string, error) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if declared > 0 {
				w.Header().Set("Content-Length", strconv.Itoa(declared))
			}
			io.WriteString(w, body)
		}))
		defer srv.Close()
		var out bytes.Buffer
		err := listServices("", srv.URL, "", "", false, asJSON, &out)
		return out.String(), err
	}
	// Complete, valid JSON with an overstated Content-Length: only the read
	// error can make this fail, so ignoring it would print the list (#162-f1).
	if out, err := run(`{"services":[{"name":"a","auth":"bearer","kind":"proxy"}]}`, 1000, true); err == nil || out != "" || !strings.Contains(err.Error(), "reading the keyring's answer") {
		t.Fatalf("cut-off answer: err %v, printed %q", err, out)
	}
	if out, err := run(`{"services":[],"x":"`+strings.Repeat("a", 4<<20)+`"}`, 0, true); err == nil || out != "" {
		t.Fatalf("oversized answer: err %v, printed %d bytes", err, len(out))
	}
	if out, err := run(`{"services":[{"name":"a","auth":"bearer","kind":"proxy"}]}`, 0, false); err != nil || !strings.Contains(out, "a ") {
		t.Fatalf("answer without ask: %v %q", err, out)
	}
}

func TestServicesCLIDetails(t *testing.T) {
	body := `{
		"role":"phobos",
		"services":[{
			"name":"gemini",
			"provider":"generativelanguage.googleapis.com",
			"auth":"query",
			"kind":"proxy",
			"granted":true,
			"methods":["GET","POST"],
			"paths":["/"],
			"call":"/gemini/<path>",
			"settings":{
				"origin":"https://generativelanguage.googleapis.com",
				"auth":"query",
				"param":"key",
				"key":"GEMINI_KEY",
				"key_pool":true,
				"key_values":2,
				"has_test":true
			},
			"pool":[
				{"name":"GEMINI_KEY.1","label":"primary","state":"failing","until":"2026-12-08T07:00:00Z","reason":"400 key rejected","calls_today":0,"refusals_today":1},
				{"name":"GEMINI_KEY.2","label":"backup","state":"working","calls_today":3,"refusals_today":0,"last_used":"2026-12-08T06:05:00Z"}
			]
		}]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	defer srv.Close()

	// Default table output remains compact.
	var compact bytes.Buffer
	if err := listServices(srv.URL, "", "phobos", "", false, false, &compact); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(compact.String(), "SERVICE") || strings.Contains(compact.String(), "GEMINI_KEY.1") {
		t.Fatalf("compact output unexpected:\n%s", compact.String())
	}

	// --details shows settings and pool health.
	var detailed bytes.Buffer
	if err := listServices(srv.URL, "", "phobos", "", true, false, &detailed); err != nil {
		t.Fatal(err)
	}
	got := detailed.String()
	for _, want := range []string{
		"gemini (generativelanguage.googleapis.com, proxy)",
		"origin=https://generativelanguage.googleapis.com",
		"param=key",
		"key=GEMINI_KEY",
		"key_pool=true",
		"key_values=2",
		"has_test=true",
		"GEMINI_KEY.1 (primary): failing (400 key rejected) until 2026-12-08T07:00:00Z",
		"GEMINI_KEY.2 (backup): working · 3 today · last 2026-12-08T06:05:00Z",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("--details output missing %q:\n%s", want, got)
		}
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// #248 review: --details propagates write failures instead of returning nil.
func TestServicesCLIDetailsPropagatesWriteError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"role":"phobos","services":[{"name":"gemini","provider":"generativelanguage.googleapis.com","auth":"query","kind":"proxy","granted":true,"methods":["GET"],"paths":["/"],"call":"/gemini/<path>","settings":{"origin":"https://generativelanguage.googleapis.com","auth":"query","param":"key"}}]}`)
	}))
	defer srv.Close()

	err := listServices(srv.URL, "", "phobos", "", true, false, failingWriter{err: io.ErrClosedPipe})
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("--details write error = %v, want %v", err, io.ErrClosedPipe)
	}
}
