package googlelogin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/keyring/internal/gcloudexec"
	"github.com/gitmoot/keyring/internal/policy"
)

// View contains no credentials. URL is returned only to the consent session
// that started the login, never through Status or the instance admin metadata.
type View struct {
	Phase   string `json:"phase"`
	Account string `json:"account,omitempty"`
	Project string `json:"quota_project,omitempty"`
	Busy    bool   `json:"busy"`
	URL     string `json:"-"`
	Error   string `json:"error,omitempty"`
	// Step is the fixed name of the project setup command that failed
	// (project_describe, project_create, services_enable, access_token).
	Step string `json:"step,omitempty"`
	// ProjectChoosable: a finished flow whose retained sign-in may still
	// take an existing project (see ChooseProject). Only the consent page
	// of that flow sees it.
	ProjectChoosable bool `json:"-"`
	// Refused: Google refuses the connected login's tokens (it answered 401
	// and has accepted no call since), whatever the phase shows. Status
	// sets it.
	Refused bool `json:"-"`
}

type job struct {
	id         string
	generation string
	view       View
	code       chan string
	cancel     context.CancelFunc
	done       bool
	// project is an existing project chosen with this retry; the job saves
	// it once it holds the writer, before connecting.
	project string
}

// Controller serializes every SDK writer, including refresh and revocation.
// save checks ctx and the expected generation inside the instance transaction,
// durably commits, then calls SetState. "*" is accepted only for disconnect's
// nil snapshot. No controller mutex is held while save runs.
type Controller struct {
	mu           sync.Mutex
	ops          chan struct{}
	state        *Snapshot
	job          *job
	closing      bool
	activeCancel context.CancelFunc
	epoch        uint64 // invalidates all pre-disconnect consent capabilities
	save         func(ctx context.Context, expected string, next *Snapshot) error
	executable   string
	root         string
	client       *http.Client
	// answer is Google's latest answer for a ready login's tokens. It
	// counts in this process even when sealing it failed.
	answer *answer
}

// answer is Google's answer to a call with a binding's token: refused (401)
// or accepted. seq orders answers; an older one never overrides a newer one.
type answer struct {
	binding policy.GoogleAccount
	refused bool
	seq     uint64
}

// New is NewAt with the container's login directory,
// policy.ContainerGoogleRoot.
func New(save func(context.Context, string, *Snapshot) error) *Controller {
	return NewAt(policy.ContainerGoogleRoot, save)
}

// NewAt controls a managed Google login whose files live under root.
func NewAt(root string, save func(context.Context, string, *Snapshot) error) *Controller {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Controller{
		ops: make(chan struct{}, 1), save: save,
		executable: policy.ContainerGoogleExecutable, root: root,
		client: &http.Client{Transport: transport, Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// Close cancels SDK writers without revoking a login or changing its sealed
// snapshot. It never waits while the instance transaction mutex may be held.
func (c *Controller) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closing = true
	if c.activeCancel != nil {
		c.activeCancel()
	}
	if c.job != nil && !c.job.done {
		c.job.cancel()
	}
}

// SetState is non-blocking with respect to SDK commands and filesystem I/O.
// It is safe to call while holding the instance transaction mutex.
func (c *Controller) SetState(next *Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = next
	if j := c.job; j != nil && !j.done && j.generation != "" && (next == nil || next.Generation != j.generation) {
		j.cancel()
	}
}

// Restore is used only on initial unlock, before proxy listeners are opened.
func (c *Controller) Restore(next *Snapshot) error {
	if next == nil {
		return nil
	}
	_, err := restore(c.root, next)
	return err
}

func stateView(s *Snapshot, refused bool) View {
	v := View{Phase: "disconnected"}
	if s == nil {
		return v
	}
	v.Account, v.Project = s.Account, s.Project
	switch {
	case s.Ready && refused:
		v.Phase = "reconnect_required"
	case s.Ready:
		v.Phase = "connected"
	case s.NeedsLogin || s.Account == "":
		v.Phase = "login_required"
	default:
		v.Phase = "setup_required"
	}
	return v
}

// refusedLocked reports whether Google refuses the tokens of s, a ready
// login: the latest answer seen for its binding in this process, else the
// sealed one. c.mu is held.
func (c *Controller) refusedLocked(s *Snapshot) bool {
	if s == nil || !s.Ready {
		return false
	}
	if a := c.answer; a != nil && a.binding == s.Binding() {
		return a.refused
	}
	return s.Refused
}

func (c *Controller) Status() View {
	c.mu.Lock()
	defer c.mu.Unlock()
	refused := c.refusedLocked(c.state)
	v := stateView(c.state, refused)
	v.Refused = refused
	if c.closing {
		v.Phase, v.Busy = "disconnecting", true
	} else if c.job != nil && !c.job.done {
		v.Phase, v.Busy = c.job.view.Phase, true
	} else if c.job != nil && c.job.done && (c.state == nil || !c.state.Ready) {
		v.Error, v.Step = c.job.view.Error, c.job.view.Step
	}
	return v
}

func (c *Controller) View(id string) (View, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.job == nil || c.job.id != id {
		return View{}, false
	}
	v := c.job.view
	v.Busy = !c.job.done
	if c.state != nil && c.state.Generation == c.job.generation {
		v.Account, v.Project = c.state.Account, c.state.Project
	}
	v.ProjectChoosable = c.job.done && !c.closing && choosable(c.state)
	return v, true
}

func (c *Controller) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

// Start begins the connection of a consent flow, or retries it. A nonempty
// project first chooses an existing project of the retained sign-in (see
// ChooseProject) in the same operation: the flow's job is reserved before
// the choice is saved, so a refused start never leaves a saved choice behind,
// and a refused choice changes nothing.
func (c *Controller) Start(id string, epoch uint64, project string) error {
	if project != "" && !ValidProject(project) {
		return ErrProjectID
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch != c.epoch {
		return errors.New("this Google connection link was revoked")
	}
	if c.closing || c.job != nil && !c.job.done {
		return errors.New("a Google connection is already in progress")
	}
	if project != "" && !choosable(c.state) {
		return ErrProjectNotChoosable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	j := &job{id: id, view: View{Phase: "starting"}, code: make(chan string, 1), cancel: cancel, project: project}
	if project != "" {
		// Replacing or removing this sign-in cancels the choice too.
		j.generation = c.state.Generation
	}
	c.job = j
	go c.connect(ctx, j)
	return nil
}

func (c *Controller) Submit(id, code string) error {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 4096 || strings.ContainsAny(code, "\r\n\t\x00") {
		return errors.New("enter the code from Google")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	j := c.job
	if c.closing || j == nil || j.id != id || j.done || j.view.Phase != "awaiting_code" {
		return errors.New("this Google sign-in is not waiting for a code")
	}
	j.view.Phase, j.view.URL = "signing_in", ""
	j.code <- code
	return nil
}

// ErrProjectID refuses a project ID that is not in Google's format.
var ErrProjectID = errors.New("enter a Google Cloud project ID: 6-30 lowercase letters, digits or hyphens, starting with a letter and not ending with a hyphen")

// ErrProjectNotChoosable: a project can only be chosen for a retained sign-in
// whose setup has not finished, while no connection runs.
var ErrProjectNotChoosable = errors.New("a project can be chosen only after Google sign-in, before Drive is connected, while no connection runs")

// choosable reports whether s is a retained sign-in whose setup has not
// finished, the only state a project may be chosen for.
func choosable(s *Snapshot) bool {
	return s != nil && !s.Ready && s.Account != ""
}

// ChooseProject makes setup use an existing project the account owns
// instead of creating one: Google limits how many projects an account may
// create, and deleted ones count for 30 days. The ID is not secret; it is
// sealed like a generated one. Setup then only checks it is ACTIVE and
// reachable, enables the APIs and probes; it never creates or replaces it.
// It only chooses; the next connection runs setup. A refused choice
// (ErrProjectID, ErrProjectNotChoosable) changes nothing.
func (c *Controller) ChooseProject(ctx context.Context, project string) error {
	if !ValidProject(project) {
		return ErrProjectID
	}
	busy := func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.closing || c.job != nil && !c.job.done
	}
	if busy() {
		return ErrProjectNotChoosable
	}
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-c.ops }()
	if busy() {
		return ErrProjectNotChoosable
	}
	return c.chooseLocked(ctx, project)
}

// chooseLocked seals project for the retained sign-in. The caller holds the
// writer.
func (c *Controller) chooseLocked(ctx context.Context, project string) error {
	current := c.snapshot()
	if !choosable(current) {
		return ErrProjectNotChoosable
	}
	if current.Project == project && current.ProjectChosen {
		return nil
	}
	next := *current
	next.Project, next.ProjectChosen = project, true
	return c.save(ctx, current.Generation, &next)
}

// RecordRefusal records Google's answer to call seq, made with a token of the
// connected login: refused (it answered 401) or accepted. seq orders the
// answers; one to a call made before the latest recorded one's is ignored. A
// changed answer is sealed before RecordRefusal returns (within ctx), so it
// survives a restart and failed token mints and is saved with the response
// that carried it. Status reports a refusal until Google accepts a call
// again, and the next connection signs in again instead of keeping the
// refused login. Credentials are kept. If sealing fails, the answer still
// counts in this process and the next answer seals it. An answer that
// changes neither the latest answer nor the sealed one costs one lock.
func (c *Controller) RecordRefusal(ctx context.Context, binding policy.GoogleAccount, refused bool, seq uint64) {
	c.mu.Lock()
	s := c.state
	if c.closing || s == nil || !s.Ready || s.Binding() != binding {
		c.mu.Unlock()
		return
	}
	prev := c.answer
	if prev != nil && prev.binding == binding && prev.seq > seq {
		c.mu.Unlock()
		return
	}
	c.answer = &answer{binding, refused, seq}
	// A seal of the previous answer may still run: its result is checked
	// against this answer once it is done.
	unchanged := s.Refused == refused && (prev == nil || prev.binding != binding || prev.refused == refused)
	c.mu.Unlock()
	if !unchanged {
		c.sealRefusal(ctx)
	}
}

// sealRefusal seals the latest answer for the ready login, serialized with
// the other SDK writers. It returns once ctx is done even while the save
// still waits for the instance transaction; that save then fails on ctx.
func (c *Controller) sealRefusal(ctx context.Context) {
	if c.acquire(ctx) != nil {
		return
	}
	c.mu.Lock()
	s := c.state
	refused := c.refusedLocked(s)
	c.mu.Unlock()
	if s == nil || !s.Ready || s.Refused == refused {
		<-c.ops
		return
	}
	next := *s
	next.Refused = refused
	saved := make(chan struct{})
	go func() {
		defer func() { <-c.ops }()
		defer close(saved)
		_ = c.save(ctx, s.Generation, &next)
	}()
	select {
	case <-saved:
	case <-ctx.Done():
	}
}

func (c *Controller) acquire(ctx context.Context) error {
	select {
	case c.ops <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Controller) snapshot() *Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

func generation(s *Snapshot) string {
	if s == nil {
		return ""
	}
	return s.Generation
}

func (c *Controller) finish(j *job, err error) {
	j.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	j.done, j.view.URL = true, ""
	j.view.Phase = "connected"
	if err != nil {
		j.view.Phase = "failed"
		var failed stepError
		if errors.As(err, &failed) {
			j.view.Step = failed.step
		}
		var classified commandError
		if errors.As(err, &classified) {
			j.view.Error = string(classified)
		} else if errors.Is(err, context.DeadlineExceeded) {
			j.view.Error = "connection_timed_out"
		} else {
			j.view.Error = "connection_failed"
		}
	}
}

func (c *Controller) connect(ctx context.Context, j *job) {
	err := c.acquire(ctx)
	if err != nil {
		c.finish(j, err)
		return
	}
	defer func() { <-c.ops }()
	if j.project != "" {
		err = c.chooseLocked(ctx, j.project)
	}
	if err == nil {
		err = c.connectLocked(ctx, j)
	}
	c.finish(j, err)
}

func (c *Controller) connectLocked(ctx context.Context, j *job) error {
	c.mu.Lock()
	current := c.state
	refused := c.refusedLocked(current)
	c.mu.Unlock()
	// A refused login signs in again: gcloud would keep minting tokens
	// Google refuses.
	if current != nil && current.Ready && !refused {
		return nil
	}
	next := current
	if current == nil || refused || current.NeedsLogin || current.Account == "" || len(current.Files["credentials.db"]) == 0 {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		id := hex.EncodeToString(random[:])
		next = &Snapshot{Generation: id, Project: "drivekey-" + id[:20], NeedsLogin: true}
		if current != nil {
			next.Account = current.Account
			if current.Project != "" {
				next.Project, next.ProjectChosen = current.Project, current.ProjectChosen
			}
		}
		c.mu.Lock()
		j.generation = next.Generation
		c.mu.Unlock()
		dir, err := restore(c.root, next)
		if err != nil {
			return err
		}
		if err := c.save(ctx, generation(current), next); err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
		if current != nil && current.Generation != next.Generation {
			_ = os.RemoveAll(filepath.Join(c.root, current.Generation))
		}
		if err := c.login(ctx, j, dir, next.Account); err != nil {
			return err
		}
		account, err := c.run(ctx, dir, nil, "auth", "list", "--filter=status:ACTIVE", "--format=value(account)", "--configuration=default", "--quiet")
		if err != nil {
			return err
		}
		email := strings.TrimSpace(string(account))
		if next.Account != "" && next.Account != email {
			return commandError("wrong_google_account")
		}
		loggedIn := *next
		loggedIn.Account, loggedIn.NeedsLogin = email, false
		if email == "" || loggedIn.Validate() != nil {
			return errLogin
		}
		next, err = capture(dir, &loggedIn)
		if err != nil {
			return err
		}
		if err := c.save(ctx, next.Generation, next); err != nil {
			return err
		}
	} else {
		c.mu.Lock()
		j.generation = next.Generation
		c.mu.Unlock()
	}
	c.mu.Lock()
	j.view.Phase = "setting_up_project"
	c.mu.Unlock()
	if err := c.setup(ctx, next); err != nil {
		return err
	}
	current = c.snapshot()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if current == nil || current.Generation != next.Generation {
		return errors.New("Google connection was replaced")
	}
	done := *current
	done.Ready = true
	return c.save(ctx, next.Generation, &done)
}

// Token is the container provider's command boundary. A refreshed credential
// is sealed before its access token can escape to an upstream request.
func (c *Controller) Token(ctx context.Context, binding policy.GoogleAccount, trace *gcloudexec.RenewalTrace) (string, error) {
	trace.Enter(gcloudexec.RenewalControllerWait)
	if err := c.acquire(ctx); err != nil {
		return "", err
	}
	ctx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		cancel()
		<-c.ops
		return "", errLogin
	}
	c.activeCancel = cancel
	s := c.state
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		c.activeCancel = nil
		c.mu.Unlock()
		<-c.ops
	}()
	if s == nil || !s.Ready || s.Binding() != binding {
		return "", errLogin
	}
	dir := filepath.Join(c.root, s.Generation)
	trace.Enter(gcloudexec.RenewalSDK)
	out, runErr := c.run(ctx, dir, trace, "auth", "print-access-token", s.Account, "--account="+s.Account, "--configuration=default", "--quiet")
	trace.End(runErr)
	trace.Enter(gcloudexec.RenewalPersistence)
	defer clear(out)
	next, err := capture(dir, s)
	if err != nil {
		trace.End(err)
		return "", errCommand
	}
	if errors.Is(runErr, errLogin) {
		invalid := *next
		// NeedsLogin already asks for the sign-in a refusal asked for.
		invalid.Ready, invalid.NeedsLogin, invalid.Refused = false, true, false
		next = &invalid
	}
	if next != s {
		if err := c.save(ctx, s.Generation, next); err != nil {
			trace.End(err)
			return "", errCommand
		}
	}
	if current := c.snapshot(); current == nil || current.Generation != s.Generation {
		trace.End(errLogin)
		return "", errLogin
	}
	trace.End(nil)
	if runErr != nil {
		return "", runErr
	}
	return strings.TrimSpace(string(out)), nil
}

// Disconnect persists denial first. It then cancels and joins the old SDK
// writer, attempts remote revocation and removes the private configuration.
// New logins stay blocked until revocation ends, preventing an old revoke from
// invalidating a newly connected token for the same Google account.
func (c *Controller) Disconnect(ctx context.Context) error {
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return errors.New("Google disconnect is already in progress")
	}
	c.closing = true
	c.epoch++
	if c.activeCancel != nil {
		c.activeCancel()
	}
	if c.job != nil && !c.job.done {
		c.job.cancel()
	}
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.closing = false; c.mu.Unlock() }()
	if err := c.save(context.WithoutCancel(ctx), "*", nil); err != nil {
		return errors.New("Google disconnect could not be saved")
	}
	// Finish local removal even if the caller goes away after the durable
	// denial. The bounded cleanup is independent of the HTTP connection.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
	defer cancel()
	if err := c.acquire(cleanupCtx); err != nil {
		return errors.New("Google access disabled; local credential cleanup timed out")
	}
	defer func() { <-c.ops }()
	entries, err := os.ReadDir(c.root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errors.New("Google access disabled; local credential cleanup failed")
	}
	var revokeErr error
	for _, entry := range entries {
		if !validGeneration(entry.Name()) {
			continue
		}
		dir := filepath.Join(c.root, entry.Name())
		if entry.IsDir() {
			_, err := c.run(cleanupCtx, dir, nil, "auth", "revoke", "--all", "--configuration=default", "--quiet")
			revokeErr = errors.Join(revokeErr, err)
		}
		if err := os.RemoveAll(dir); err != nil {
			return errors.New("Google access disabled; local credential cleanup failed")
		}
	}
	if revokeErr != nil {
		return errors.New("Google access disabled and local credentials removed; remote revocation could not be confirmed")
	}
	return nil
}
