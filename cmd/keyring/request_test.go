package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFileRequestRefusalPrintsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Bad Request: agent phobos exists: drop --new to request more services with its current token", http.StatusBadRequest)
	}))
	defer srv.Close()

	var stdout bytes.Buffer
	err := fileRequest(srv.URL, "phobos", []string{"api"}, nil, nil, "need api", t.TempDir(), &stdout)
	if err == nil || !strings.Contains(err.Error(), "drop --new") {
		t.Fatalf("err = %v, want drop --new refusal", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("refused request printed to stdout: %q", stdout.String())
	}
}
