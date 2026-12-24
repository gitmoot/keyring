package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/gitmoot/keyring/internal/policy"
	"github.com/gitmoot/keyring/internal/relay"
	"github.com/gitmoot/keyring/internal/server"
)

// listServices prints the services an agent can find (owner, 2026-11-22).
// With role, it asks through the relay, which adds the role's token, so the
// answer says what the role may use; without one it asks the keyring
// directly, like keyring request, and lists what any agent may ask for.
func listServices(relayURL, upstream, role, search string, details, asJSON bool, stdout io.Writer) error {
	var target string
	switch {
	case role != "":
		if !policy.ValidRoleName(role) {
			return fmt.Errorf("%q is not a role name", role)
		}
		u, err := relay.CheckUpstream(relayURL)
		if err != nil {
			return err
		}
		target = strings.TrimSuffix(u.String(), "/") + "/" + role + server.ServicesPath
	case upstream != "":
		u, err := relay.CheckUpstream(upstream)
		if err != nil {
			return err
		}
		target = strings.TrimSuffix(u.String(), "/") + server.ServicesPath
	default:
		return errors.New("give --role NAME (through the relay) or --upstream URL (a new agent)")
	}
	if search != "" {
		target += "?search=" + url.QueryEscape(search)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	const limit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("reading the keyring's answer: %w", err)
	}
	if len(raw) > limit {
		return fmt.Errorf("the keyring's answer is over %d MiB; narrow it with --search", limit>>20)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("keyring answered %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var answer struct {
		Services []server.ServiceEntry `json:"services"`
		Ask      string                `json:"ask"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return fmt.Errorf("keyring answered something that is not a service list: %v", err)
	}
	if asJSON {
		_, err := stdout.Write(raw)
		return err
	}
	if len(answer.Services) == 0 {
		if search != "" {
			_, err = fmt.Fprintf(stdout, "no service matches %q; run without --search to see them all\n", search)
		} else {
			_, err = fmt.Fprintln(stdout, "no services")
		}
		return err
	}
	if details {
		for i, s := range answer.Services {
			if i > 0 {
				if _, err := fmt.Fprintln(stdout); err != nil {
					return err
				}
			}
			if err := writeServiceDetails(stdout, role, s); err != nil {
				return err
			}
		}
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SERVICE\tPROVIDER\tKIND\tPROJECT\tACCESS\tCALL")
		for _, s := range answer.Services {
			access := "-"
			if role != "" {
				access = "not granted"
				if s.Granted {
					access = strings.Join(s.Methods, ",") + " " + strings.Join(s.Paths, ",")
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Name, dash(s.Provider), s.Kind, dash(s.Project), access, dash(s.Call))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, s := range answer.Services {
			if s.KeyMissing && s.StoreKey != "" {
				if _, err := fmt.Fprintf(stdout, "\nKey missing for %s; store it with: %s\n", s.Name, s.StoreKey); err != nil {
					return err
				}
			}
		}
	}
	if answer.Ask != "" {
		if _, err := fmt.Fprintln(stdout, "\n"+strings.ToUpper(answer.Ask[:1])+answer.Ask[1:]); err != nil {
			return err
		}
	}
	return nil
}

func writeServiceDetails(w io.Writer, role string, s server.ServiceEntry) error {
	var head []string
	if s.Provider != "" {
		head = append(head, s.Provider)
	}
	if s.Kind != "" {
		head = append(head, s.Kind)
	}
	if s.Project != "" {
		head = append(head, "project="+s.Project)
	}
	header := s.Name
	if len(head) > 0 {
		header += " (" + strings.Join(head, ", ") + ")"
	}
	if role != "" {
		if s.Granted {
			header += "  granted: " + strings.Join(s.Methods, ",") + " " + strings.Join(s.Paths, ",")
			if s.Call != "" {
				header += "  call: " + s.Call
			}
		} else {
			header += "  not granted"
		}
	}
	if _, err := fmt.Fprintln(w, header); err != nil {
		return err
	}
	if s.KeyMissing && s.StoreKey != "" {
		if _, err := fmt.Fprintf(w, "  key missing: store it with: %s\n", s.StoreKey); err != nil {
			return err
		}
	}
	if st := s.Settings; st != nil {
		if parts := formatSettings(st); len(parts) > 0 {
			if _, err := fmt.Fprintf(w, "  settings: %s\n", strings.Join(parts, " ")); err != nil {
				return err
			}
		}
	}
	if len(s.Pool) > 0 {
		if _, err := fmt.Fprintln(w, "  pool:"); err != nil {
			return err
		}
		for _, m := range s.Pool {
			name := m.Name
			if m.Label != "" {
				name += " (" + m.Label + ")"
			}
			state := m.State
			if m.Reason != "" {
				state += " (" + m.Reason + ")"
			}
			if m.Until != "" {
				state += " until " + m.Until
			}
			var stats []string
			stats = append(stats, fmt.Sprintf("%d today", m.CallsToday))
			if m.RefusalsToday > 0 {
				stats = append(stats, fmt.Sprintf("%d refused", m.RefusalsToday))
			}
			if m.LastUsed != "" {
				stats = append(stats, "last "+m.LastUsed)
			}
			if _, err := fmt.Fprintf(w, "    %s: %s · %s\n", name, state, strings.Join(stats, " · ")); err != nil {
				return err
			}
		}
	}
	return nil
}

func formatSettings(st *server.ServiceSettings) []string {
	var parts []string
	if st.Origin != "" {
		parts = append(parts, "origin="+st.Origin)
	}
	if st.Auth != "" {
		parts = append(parts, "auth="+st.Auth)
	}
	if st.Header != "" {
		parts = append(parts, "header="+st.Header)
	}
	if st.Param != "" {
		parts = append(parts, "param="+st.Param)
	}
	if st.Scheme != "" {
		parts = append(parts, "scheme="+st.Scheme)
	}
	if st.Key != "" {
		parts = append(parts, "key="+st.Key)
	}
	if st.KeyPool {
		parts = append(parts, "key_pool=true")
	}
	if st.KeyValues > 0 {
		parts = append(parts, fmt.Sprintf("key_values=%d", st.KeyValues))
	}
	if st.HasTest {
		parts = append(parts, "has_test=true")
	}
	if len(st.FixedHeaders) > 0 {
		parts = append(parts, "fixed_headers="+strings.Join(st.FixedHeaders, ","))
	}
	if len(st.ExtraHeaders) > 0 {
		parts = append(parts, "extra_headers="+strings.Join(st.ExtraHeaders, ","))
	}
	if st.ForwardRole {
		parts = append(parts, "forward_role=true")
	}
	if st.TLSPin {
		parts = append(parts, "tls_pin=true")
	}
	if st.WebSocketKeyPath != "" {
		parts = append(parts, "websocket_key_path="+st.WebSocketKeyPath)
	}
	if st.WebSocket {
		parts = append(parts, "websocket=true")
	}
	if st.OAuth2 != nil {
		if st.OAuth2.TokenOrigin != "" {
			parts = append(parts, "oauth2.token_origin="+st.OAuth2.TokenOrigin)
		}
		if st.OAuth2.ClientID != "" {
			parts = append(parts, "oauth2.client_id="+st.OAuth2.ClientID)
		}
	}
	if st.ClientCredentials != nil {
		if st.ClientCredentials.TokenURL != "" {
			parts = append(parts, "client_credentials.token_url="+st.ClientCredentials.TokenURL)
		}
		if st.ClientCredentials.ClientID != "" {
			parts = append(parts, "client_credentials.client_id="+st.ClientCredentials.ClientID)
		}
		if st.ClientCredentials.Scope != "" {
			parts = append(parts, "client_credentials.scope="+st.ClientCredentials.Scope)
		}
		if st.ClientCredentials.Body != "" {
			parts = append(parts, "client_credentials.body="+st.ClientCredentials.Body)
		}
	}
	if st.R2 != nil {
		parts = append(parts,
			"r2.bucket="+st.R2.Bucket,
			"r2.prefix="+st.R2.Prefix,
			"r2.permission="+st.R2.Permission,
			fmt.Sprintf("r2.ttl_seconds=%d", st.R2.TTLSeconds),
			"r2.endpoint="+st.R2.Endpoint,
		)
		if st.R2.Jurisdiction != "" {
			parts = append(parts, "r2.jurisdiction="+st.R2.Jurisdiction)
		}
	}
	return parts
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
