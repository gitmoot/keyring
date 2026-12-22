package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/relay"
	"github.com/gitmoot/keyring/internal/server"
)

// storeAgentKeyCLI reads a key value from stdin (never from arguments or
// flags) and POSTs it to /<role>/_keyring/keys/<service> through the relay.
// On a terminal, echo is turned off; on a pipe, surrounding spaces, tabs and
// line breaks are trimmed. Neither output nor errors ever contain the value.
func storeAgentKeyCLI(relayURL, role, service string, stdin io.Reader, stdout, stderr io.Writer) error {
	if role == "" || service == "" {
		return errors.New("pass --role NAME and --service NAME")
	}
	if !policy.ValidRoleName(role) {
		return fmt.Errorf("%q is not a role name", role)
	}
	if strings.Contains(service, "/") || url.PathEscape(service) != service {
		return fmt.Errorf("%q is not a service name", service)
	}
	u, err := relay.CheckUpstream(relayURL)
	if err != nil {
		return err
	}
	value, err := readAgentKeyStdin(stdin, stderr, service)
	if err != nil {
		return err
	}
	value, err = server.ValidateAgentKeyValue(value)
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Value string `json:"value"`
	}{Value: value})
	if err != nil {
		return errors.New("could not encode request")
	}
	target := strings.TrimSuffix(u.String(), "/") + "/" + role + server.KeysPrefix + service
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(target, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("contacting relay at %s: %w", u.Host, err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("keyring answered %d: %s", resp.StatusCode, strings.TrimSpace(string(answer)))
	}
	var out struct {
		Service string `json:"service"`
		Key     string `json:"key"`
	}
	if err := json.Unmarshal(answer, &out); err != nil || out.Key == "" || out.Service == "" {
		return fmt.Errorf("keyring answered %d without a key name", resp.StatusCode)
	}
	_, err = fmt.Fprintf(stdout, "stored %s for %s\n", out.Key, out.Service)
	return err
}

func readAgentKeyStdin(stdin io.Reader, stderr io.Writer, service string) (string, error) {
	if f, ok := stdin.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return readHidden(bufio.NewReader(stdin), stdin, stderr, "key value for "+service+" (not shown): ")
		}
	}
	// Input that does not fit is refused, never cut: trimming a cut value
	// could bring it under the limit and store a shortened key.
	raw, err := io.ReadAll(io.LimitReader(stdin, server.AgentKeyBodyLimit+1))
	if err != nil {
		return "", fmt.Errorf("reading stdin: %w", err)
	}
	if len(raw) > server.AgentKeyBodyLimit {
		return "", errors.New("the value on stdin is too large")
	}
	if len(raw) == 0 {
		return "", errors.New("no value on stdin")
	}
	return string(raw), nil
}
