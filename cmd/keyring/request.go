package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/relay"
	"github.com/gitmoot/keyring/internal/requests"
	"github.com/gitmoot/keyring/internal/server"
)

const relayReloadHint = "reload the relay so it uses it (systemctl reload keyring-relay, or docker kill -s HUP <container>; open streams stay up)"

// fileRequest asks the keyring for full access to services for role, and
// with newService proposes a service to add, with the limits it names or
// full access without them. With tokensDir (a new agent),
// the role's token is made there if it is missing, and only its SHA-256 is
// sent: the token never leaves this machine. The owner approves the request
// in the dashboard, and picks a proposed service's key there.
func fileRequest(upstream, role string, services, projects []string, newService *requests.NewService, note, tokensDir string, stdout, stderr io.Writer) error {
	u, err := relay.CheckUpstream(upstream)
	if err != nil {
		return err
	}
	if !policy.ValidRoleName(role) || len(services)+len(projects) == 0 && newService == nil {
		return errors.New("give --role NAME and at least one --service, --project or --new-service")
	}
	if newService != nil {
		if err := newService.Check(); err != nil {
			return err
		}
	}
	if services == nil {
		services = []string{}
	}
	body := map[string]any{"role": role, "services": services}
	if len(projects) > 0 {
		body["projects"] = projects
	}
	if newService != nil {
		body["new_service"] = newService
	}
	if note != "" {
		body["note"] = note
	}
	var sha string
	var created bool
	if tokensDir != "" {
		var err error
		sha, created, err = roleToken(tokensDir, role)
		if err != nil {
			return err
		}
		if created {
			fmt.Fprintf(stderr, "made %s; %s\n", filepath.Join(tokensDir, role+".token"), relayReloadHint)
		}
		body["fingerprint"] = sha
	}
	raw, _ := json.Marshal(body)
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(strings.TrimSuffix(u.String(), "/")+server.RequestsPath, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusAccepted {
		msg := strings.TrimSpace(string(answer))
		var refusal struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if json.Unmarshal(answer, &refusal) == nil && refusal.Error != "" {
			msg = refusal.Error
		}
		if tokensDir != "" && resp.StatusCode == http.StatusBadRequest && refusal.Code == requests.ErrorCodeAgentExists {
			return fmt.Errorf("keyring answered %d: %s; drop --new to request more services with its current token", resp.StatusCode, msg)
		}
		return fmt.Errorf("keyring answered %d: %s", resp.StatusCode, msg)
	}
	var out struct{ ID string }
	if err := json.Unmarshal(answer, &out); err != nil || out.ID == "" {
		return fmt.Errorf("keyring answered %d without a request id: %s", resp.StatusCode, strings.TrimSpace(string(answer)))
	}
	if tokensDir != "" {
		fmt.Fprintf(stdout, "token fingerprint (the dashboard shows it on the request): %s\n", sha)
		if !created {
			fmt.Fprintf(stdout, "using %s; %s\n", filepath.Join(tokensDir, role+".token"), relayReloadHint)
		}
	}
	asked := append([]string(nil), services...)
	for _, p := range projects {
		asked = append(asked, "project "+p)
	}
	if newService != nil {
		if newService.IsBitcoin() {
			asked = append(asked, "new service "+newService.Name+" ("+newService.Network+" bitcoin-psbt-sign)")
		} else if newService.IsR2() && newService.R2 != nil {
			asked = append(asked, "new service "+newService.Name+" (r2-temp-credentials "+newService.R2.Bucket+"/"+newService.R2.Prefix+")")
		} else if newService.IsClientCredentials() {
			asked = append(asked, "new service "+newService.Name+" (oauth2-client-credentials "+newService.Base+")")
		} else {
			asked = append(asked, "new service "+newService.Name+" ("+newService.Base+")")
		}
		if l := newService.Limits; l != nil {
			asked[len(asked)-1] += " limited to " + strings.Join(l.Methods, ", ") + " on " + strings.Join(l.Paths, ", ")
		}
	}
	fmt.Fprintf(stdout, "request %s filed: %s for %s; the owner approves it under Agents in the dashboard\n", out.ID, strings.Join(asked, ", "), role)
	return nil
}

// roleToken returns the SHA-256 of dir/<role>.token, making the token
// (mode 600) when the file does not exist.
func roleToken(dir, role string) (sha string, created bool, err error) {
	path := filepath.Join(dir, role+".token")
	token, err := relay.ReadToken(path)
	if errors.Is(err, fs.ErrNotExist) {
		token, sha, err := policy.NewToken()
		if err != nil {
			return "", false, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", false, err
		}
		if _, err := fmt.Fprintln(f, token); err != nil {
			f.Close()
			return "", false, err
		}
		return sha, true, f.Close()
	}
	if err != nil {
		return "", false, err
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:]), false, nil
}
