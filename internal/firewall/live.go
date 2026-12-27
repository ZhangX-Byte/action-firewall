package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
)

// Which policy a tool uses (ADR 0001 section 11). A request, a recheck, an approval
// and each action of a sweep take one ActionRegistration and work with it to the end.
// It never changes: an activation replaces it.

const (
	// PolicyPoll is how often a process looks for the activations of others. It is not
	// what keeps an outdated policy from deciding: the store compares PolicySeq.
	PolicyPoll = 5 * time.Second
	// maxPolicyTries bounds how often a decision is repeated because another policy was
	// activated meanwhile.
	maxPolicyTries = 3
	// returnDelay is how long an action that this process must not decide is left to
	// the others.
	returnDelay = 5 * time.Second

	// renewAfter is the age at which a process with the current version renews its sign of
	// life, deadAfter that at which a process with another one takes over. Both are
	// measured by the process that looks, from when it first saw the sign.
	renewAfter = 30 * time.Second
	deadAfter  = 2 * time.Minute
	// maxLookGap is the longest time between two looks that count as one observation.
	// After a longer one nobody knows whether others could have given a sign: the
	// database was away, or this process stood still.
	maxLookGap = 3 * PolicyPoll
	// renewTimeout bounds the wait for one locked row.
	renewTimeout = time.Second
	// apartAfter is how long a process without a worker may have other files than the
	// workers before it says so: after an activation they follow within one poll.
	apartAfter = time.Minute
)

var (
	// ErrPolicyChanged means that a decision of a person is about an action that was
	// evaluated under another policy than the one of this process.
	ErrPolicyChanged = errors.New("the policy has changed since this action was evaluated")
	// ErrPolicyUnavailable is what a PolicyUnavailableError matches.
	ErrPolicyUnavailable = errors.New("the active policy cannot be used here")
)

// PolicyUnavailableError means that this process cannot compile the active release of a
// tool. It never falls back to another policy.
type PolicyUnavailableError struct {
	Tool, ReleaseID string
	Err             error
}

func (e *PolicyUnavailableError) Error() string {
	return fmt.Sprintf("tool %q: the active policy release %s does not fit to the deployed definition, limits and inspection: %v", e.Tool, e.ReleaseID, e.Err)
}
func (e *PolicyUnavailableError) Unwrap() error        { return e.Err }
func (e *PolicyUnavailableError) Is(target error) bool { return target == ErrPolicyUnavailable }

// registry holds the tools of a process.
type registry struct {
	mu    sync.RWMutex
	order []string
	tools map[string]*tool
	// strangers are tools that this process does not have, but was given actions of.
	strangers map[string]*watch
}

type tool struct {
	loading sync.Mutex // one load at a time
	// registry.mu protects the rest.
	files  ActionRegistration // as it was registered
	live   ActionRegistration // what requests work with
	loaded bool               // live follows the head
	watch  watch
}

// watch is what a process has seen of the current version of a tool, in its own time.
type watch struct {
	mu   sync.Mutex
	sign ports.SignOfLife
	// first is when it saw this sign first, steady since when it has looked without a
	// gap, last when it looked last.
	first, steady, last time.Time
	// unannounced is set if the version of this process could not be announced. The next
	// try to change the current version is not before retry.
	unannounced bool
	retry       time.Time
	noticed     string    // the version of others that was logged
	apart       time.Time // since when the workers have another one; zero if they do not
	told        bool      // that was logged, after apartAfter; see FilesApart
}

func (w *watch) look(h release.Head, now time.Time) {
	sign := ports.SignOfLife{Version: h.Current, Beat: h.Beat}
	if sign != w.sign || w.first.IsZero() {
		w.sign, w.first, w.steady = sign, now, now
	} else if gap := now.Sub(w.last); gap < 0 || gap > maxLookGap {
		w.steady = now
	}
	w.last = now
}

func (g *registry) put(name string, reg ActionRegistration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.tools[name]; !exists {
		g.order = append(g.order, name)
	}
	g.tools[name] = &tool{files: reg, live: reg}
	delete(g.strangers, name)
}

// stranger returns what is known about a tool that this process does not have.
func (g *registry) stranger(name string) (w *watch, first bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if w = g.strangers[name]; w == nil {
		if g.strangers == nil {
			g.strangers = map[string]*watch{}
		}
		w, first = &watch{}, true
		g.strangers[name] = w
	}
	return w, first
}

// elsewhere tells whether another process may have a tool that this one lacks. While
// processes are replaced one after the other, the new ones have tools of which the old ones
// know nothing. It takes deadAfter without a sign of life to say no.
func (s *Service) elsewhere(h release.Head) bool {
	w, first := s.tools.stranger(h.ToolName)
	if first {
		slog.Warn("action-firewall was given an action of a tool that it does not have and leaves it to others. If no process with the tool gives a sign of life, "+
			"its permitted actions go to quarantine", "tool", h.ToolName, "after", deadAfter.String())
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := s.now()
	w.look(h, now)
	return now.Sub(w.steady) < deadAfter
}

func (g *registry) get(name string) (reg ActionRegistration, known bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	t, known := g.tools[name]
	if !known {
		return ActionRegistration{}, false
	}
	return t.live, true
}

// all returns the registrations in the order in which the tools were registered.
func (g *registry) all() []ActionRegistration {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]ActionRegistration, 0, len(g.order))
	for _, name := range g.order {
		out = append(out, g.tools[name].live)
	}
	return out
}

// view returns a copy of what is known about a tool, and the tool itself.
func (g *registry) view(name string) (t *tool, files, live ActionRegistration, loaded bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if t = g.tools[name]; t == nil {
		return nil, files, live, false
	}
	return t, t.files, t.live, t.loaded
}

func (g *registry) swap(t *tool, live ActionRegistration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	live.shadow = t.live.shadow // has its own poll
	t.live, t.loaded = live, true
}

func (g *registry) setShadow(name string, shadow *shadowRelease) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t := g.tools[name]; t != nil {
		t.live.shadow = shadow
	}
}

// follows reports whether the registration is the one that the head asks for.
func (r ActionRegistration) follows(h release.Head) bool {
	return r.seq == h.Seq && r.releaseID == h.ReleaseID
}

// Policy describes where the engine of a registration comes from.
type Policy struct {
	Seq       uint64 // of the activation, 0 before the first one
	ReleaseID string // empty: the policy file
	// FileIgnored means that the policy file says something else than the release.
	FileIgnored bool
	// Unavailable is set if this process cannot use the release. Engine is then that of
	// the file, which knows the definition but must not decide.
	Unavailable error
}

func (r ActionRegistration) Policy() Policy {
	return Policy{Seq: r.seq, ReleaseID: r.releaseID, FileIgnored: r.fileIgnored, Unavailable: r.broken}
}

// usable returns the registration that decides about a tool now. The first use after a
// registration loads the head, so nobody can forget to. known is false for a tool that
// this process does not have.
func (s *Service) usable(ctx context.Context, name string) (reg ActionRegistration, known bool, err error) {
	t, _, reg, loaded := s.tools.view(name)
	if t != nil && !loaded {
		reg, err = s.load(ctx, name)
	}
	if err == nil {
		err = reg.broken
	}
	return reg, t != nil, err
}

// fresh is usable for the decision of a person, which should not be refused later
// because this process has not polled yet.
func (s *Service) fresh(ctx context.Context, name string) (reg ActionRegistration, known bool, err error) {
	if _, known = s.tools.get(name); !known {
		return reg, false, nil
	}
	if reg, err = s.load(ctx, name); err == nil {
		err = reg.broken
	}
	return reg, true, err
}

// load makes a tool follow its head and announces the version of this process if it has
// changed, unless the process has no worker. It is announced before anything is decided with it: after an error the
// registration stays as it was, and the store refuses its decisions if it is outdated. A
// release that does not compile is no error of load, see Policy.Unavailable.
//
// Nor is a head that somebody keeps locked. Only the evaluation of waiting actions needs
// the announcement, so the tool is used without it and the poll announces it later.
func (s *Service) load(ctx context.Context, name string) (ActionRegistration, error) {
	t, _, _, _ := s.tools.view(name)
	if t == nil {
		return ActionRegistration{}, nil
	}
	t.loading.Lock()
	defer t.loading.Unlock()
	for try := 1; ; try++ {
		heads, err := s.store.PolicyHeads(ctx, []string{name})
		if err != nil {
			return ActionRegistration{}, fmt.Errorf("read the policy head of %s: %w", name, err)
		}
		head := heads[0]
		_, files, live, loaded := s.tools.view(name)
		if loaded && live.follows(head) && (head.Current != "" || live.broken != nil || s.withoutWorker) {
			return live, nil
		}
		if loaded && live.follows(head) && !t.watch.mayTry(s.now()) {
			return live, nil
		}
		next, base, err := s.compiled(ctx, files, head)
		if err != nil {
			return ActionRegistration{}, err
		}
		if next.broken == nil && !s.withoutWorker {
			_, _, err = s.store.SetCurrentVersion(ctx, ports.CurrentVersionInput{
				ToolName: name, PolicySeq: head.Seq, Version: next.Engine.Version(), Now: s.clock()})
			if errors.Is(err, ports.ErrPolicyMoved) && try < maxPolicyTries {
				continue
			}
			t.watch.tried(s.now(), errors.Is(err, ports.ErrPolicyBusy))
			if errors.Is(err, ports.ErrPolicyBusy) {
				slog.Warn("action-firewall could not announce its policy version, because somebody keeps the policy locked; it tries again", "tool", name)
				err = nil
			}
			if err != nil {
				return ActionRegistration{}, fmt.Errorf("announce the policy version of %s: %w", name, err)
			}
		}
		s.tools.swap(t, next)
		s.reportLoad(ctx, name, next, base)
		return next, nil
	}
}

// changedBase is set if a release was validated against something else than what is
// deployed here.
type changedBase struct{ validated, deployed string }

// compiled builds the registration that a head asks for.
func (s *Service) compiled(ctx context.Context, files ActionRegistration, head release.Head) (ActionRegistration, *changedBase, error) {
	reg := files
	reg.seq, reg.releaseID = head.Seq, head.ReleaseID
	if head.ReleaseID == "" {
		return reg, nil, nil
	}
	r, err := s.store.GetRelease(ctx, head.ToolName, head.ReleaseID)
	if err != nil {
		return reg, nil, fmt.Errorf("read the active policy release of %s: %w", head.ToolName, err)
	}
	engine, err := s.draft(files, r.Policy)
	if err != nil {
		reg.broken = &PolicyUnavailableError{Tool: head.ToolName, ReleaseID: r.ID, Err: err}
		return reg, nil, nil
	}
	reg.Engine, reg.PolicyYAML = engine, []byte(r.Policy)
	reg.fileIgnored = engine.Version() != files.Engine.Version()
	deployed, err := engine.Base()
	if err != nil || deployed == r.Base {
		return reg, nil, err
	}
	return reg, &changedBase{r.Base, deployed}, nil
}

// draft compiles a policy text the way this process would use it.
func (s *Service) draft(reg ActionRegistration, text string) (*policy.Engine, error) {
	engine, err := reg.Engine.Draft([]byte(text))
	if err != nil {
		return nil, err
	}
	if engine.HasMemberSteps() && !reg.WorkspaceScoped() {
		return nil, errors.New("member approvals require a single workspace")
	}
	return engine, s.ValidateNotifyChannels(engine.NotifyChannels())
}

func (s *Service) reportLoad(ctx context.Context, name string, reg ActionRegistration, base *changedBase) {
	log := slog.With("tool", name, "seq", reg.seq, "release", reg.releaseID)
	if reg.broken != nil {
		log.Error("action-firewall cannot use the active policy release; the tool is unavailable in this process", "error", redact.Text(reg.broken.Error()))
		return
	}
	if reg.seq > 0 {
		log.Info("action-firewall loaded a policy", "policy_version", reg.Engine.Version())
	}
	if reg.fileIgnored {
		log.Warn("action-firewall ignores the policy file: it differs from the active release", "file", reg.PolicyPath,
			"to_use_the_file", "action-firewall policy use-file "+name+" -reason TEXT")
	}
	if base == nil {
		return
	}
	log.Warn("action-firewall uses a policy release with another definition, limits or inspection than it was validated with")
	// Every process finds this out, but it is one event: they all make the same id.
	id := sha256.Sum256([]byte(name + "\x00" + strconv.FormatUint(reg.seq, 10) + "\x00" + base.deployed))
	ev := policyEvent("policy.base_changed", name, s.executorID, s.clock(), map[string]any{
		"release_id": reg.releaseID, "seq": reg.seq, "validated_base": base.validated, "deployed_base": base.deployed})
	ev.EventID, ev.PolicyVersion = "evt_"+hex.EncodeToString(id[:16]), reg.Engine.Version()
	ctx, cancel := detached(ctx, noteTimeout)
	defer cancel()
	switch err := s.store.AppendAudit(ctx, ev); {
	case errors.Is(err, ports.ErrInvalidInput): // somebody else was first
	case err != nil:
		s.onAuditError(ev, err)
	default:
		s.mirror(ev)
	}
}

// policyEvent is an event in the chain of the policies of a tool.
func policyEvent(eventType, tool, by string, now time.Time, details map[string]any) audit.Event {
	return audit.Event{EventID: newEventID(), OccurredAt: now, EventType: eventType, TenantID: release.AuditTenant,
		ActionID: release.AuditAction(tool), ActorID: by, Tool: tool, Details: details}
}

// LoadPolicies loads the policy of every tool. serve calls it once before it accepts
// work. The error names every tool that would be unavailable. Then no version was
// announced: a process that does not start must not become the current one.
func (s *Service) LoadPolicies(ctx context.Context) error {
	if err := s.loadGates(ctx); err != nil {
		return err
	}
	heads, err := s.store.PolicyHeads(ctx, s.tools.names())
	if err != nil {
		return fmt.Errorf("read the policy heads: %w", err)
	}
	var broken []ActionRegistration
	for _, head := range heads {
		t, files, _, _ := s.tools.view(head.ToolName)
		reg, base, err := s.compiled(ctx, files, head)
		if err != nil {
			return err
		}
		if reg.broken != nil {
			s.tools.swap(t, reg)
			s.reportLoad(ctx, head.ToolName, reg, base)
			broken = append(broken, reg)
		}
	}
	if len(broken) > 0 {
		return unusable(broken)
	}
	if err := s.refreshPolicies(ctx); err != nil {
		return err
	}
	s.refreshWatches(ctx)
	return unusable(s.tools.all()) // if a release was activated meanwhile
}

func unusable(regs []ActionRegistration) error {
	var errs []error
	for _, reg := range regs {
		if reg.broken != nil {
			errs = append(errs, fmt.Errorf("%w; deploy files that fit to it, or go back to the policy file with: action-firewall policy use-file %s -reason TEXT",
				reg.broken, reg.Engine.Definition().Tool.Name))
		}
	}
	return errors.Join(errs...)
}

// refreshPolicies is one poll.
func (s *Service) refreshPolicies(ctx context.Context) error {
	if err := s.loadGates(ctx); err != nil {
		return err
	}
	names := s.tools.watched()
	if len(names) == 0 {
		return nil
	}
	heads, err := s.store.PolicyHeads(ctx, names)
	if err != nil {
		return fmt.Errorf("read the policy heads: %w", err)
	}
	var errs []error
	for _, head := range heads {
		t, _, live, loaded := s.tools.view(head.ToolName)
		if t == nil {
			s.elsewhere(head)
			continue
		}
		if !loaded || !live.follows(head) || head.Current == "" && live.broken == nil && !s.withoutWorker {
			_, err := s.load(ctx, head.ToolName)
			errs = append(errs, err)
			continue
		}
		if live.broken == nil {
			errs = append(errs, s.watchCurrent(ctx, &t.watch, head, live.Engine.Version()))
		}
	}
	s.refreshWatches(ctx)
	return errors.Join(append(errs, s.refreshShadows(ctx))...)
}

// watchCurrent keeps the current version alive if it is the one of this process, and takes
// over if nobody else does that for the version of others. A process without a worker does
// neither.
func (s *Service) watchCurrent(ctx context.Context, w *watch, head release.Head, own string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := s.now()
	w.look(head, now)
	if head.Current == own {
		w.noticed, w.unannounced, w.apart, w.told = "", false, time.Time{}, false
		if s.withoutWorker || now.Sub(w.first) < renewAfter {
			return nil
		}
		// If another process was faster the next look shows its sign.
		// A locked row must not take the time of the other tools.
		ctx, cancel := context.WithTimeout(ctx, renewTimeout)
		defer cancel()
		if _, err := s.store.RenewCurrentVersion(ctx, head.ToolName, w.sign); err != nil {
			return fmt.Errorf("renew the current policy version of %s: %w", head.ToolName, err)
		}
		return nil
	}
	if w.noticed != head.Current { // once
		w.noticed = head.Current
		if w.apart.IsZero() || !w.told { // still apart if the workers have changed to another one
			w.apart = now
		}
		if !s.withoutWorker {
			slog.Warn("action-firewall leaves waiting actions of other policy versions alone: another process has announced its version later. "+
				"If all processes with that version are gone, this one takes over", "tool", head.ToolName, "current", head.Current, "own", own, "takes_over_after", deadAfter.String())
		}
	}
	if s.withoutWorker {
		if head.Current == "" { // no worker has started yet
			w.told = false
		} else if !w.told && now.Sub(w.apart) >= apartAfter {
			w.told = true
			slog.Warn("action-firewall has another policy version than the workers: they evaluate again what this process has decided, and it can approve nothing that they have evaluated. "+
				"Deploy the same files to all processes", "tool", head.ToolName, "workers", head.Current, "own", own)
		}
		return nil
	}
	in := ports.CurrentVersionInput{ToolName: head.ToolName, PolicySeq: head.Seq, Version: own, Now: s.clock()}
	dead := now.Sub(w.steady) >= deadAfter
	if !w.unannounced {
		in.Stale = &w.sign
	}
	if !w.unannounced && !dead || now.Before(w.retry) {
		return nil
	}
	_, changed, err := s.store.SetCurrentVersion(ctx, in)
	w.unannounced = w.unannounced && err != nil
	switch {
	case errors.Is(err, ports.ErrPolicyBusy), errors.Is(err, ports.ErrPolicyMoved):
		w.retry = now.Add(renewAfter)
		return nil
	case err != nil:
		return fmt.Errorf("take over the current policy version of %s: %w", head.ToolName, err)
	case changed && in.Stale != nil:
		slog.Warn("action-firewall evaluates waiting actions from now on: no process with the former policy version has given a sign of life",
			"tool", head.ToolName, "former", head.Current, "own", own, "waited", deadAfter.String())
	}
	return nil
}

func (w *watch) mayTry(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.unannounced || !now.Before(w.retry)
}

// tried notes the outcome of an announcement.
func (w *watch) tried(now time.Time, busy bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.unannounced = busy; busy {
		w.retry = now.Add(renewAfter)
	}
}

// RunPolicies follows the activations of other processes and evaluates releases in
// shadow until ctx ends. Every process that serves requests or executes needs it.
func (s *Service) RunPolicies(ctx context.Context) {
	ticker := time.NewTicker(PolicyPoll)
	defer ticker.Stop()
	defer func() {
		last, cancel := detached(ctx, noteTimeout)
		defer cancel()
		s.shadows.flush(last, s)
	}()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-s.shadows.jobs:
			s.shadows.evaluate(ctx, job, s.clock())
		case <-ticker.C:
			s.shadows.flush(ctx, s)
			pollCtx, cancel := context.WithTimeout(ctx, 2*PolicyPoll)
			err := s.refreshPolicies(pollCtx)
			cancel()
			if err != nil && !failed && ctx.Err() == nil {
				slog.Error("action-firewall could not look for policy activations", "error", redact.Text(err.Error()))
			}
			failed = err != nil
		}
	}
}

// UnavailableTools says for each tool that this process cannot use why, in words that
// are safe for everybody.
func (s *Service) UnavailableTools() map[string]string {
	out := map[string]string{}
	for _, reg := range s.tools.all() {
		if reg.broken != nil {
			out[reg.Engine.Definition().Tool.Name] = "policy release " + reg.releaseID + " does not fit to the deployed files"
		}
	}
	return out
}

// mayReplace tells whether the evaluation of a waiting action is outdated. If it is, only
// a process with the current version may evaluate it again: the error is
// ports.ErrVersionNotCurrent for any other one, and ports.ErrPolicyMoved if this process
// has to load the head first.
func (s *Service) mayReplace(ctx context.Context, reg ActionRegistration, tool, version string) (outdated bool, err error) {
	if reg.Engine.Accepts(version) {
		return false, nil
	}
	heads, err := s.store.PolicyHeads(ctx, []string{tool})
	switch {
	case err != nil:
		return true, err
	case !reg.follows(heads[0]) || heads[0].Current == "":
		return true, &ports.PolicyMovedError{ToolName: tool, Seq: heads[0].Seq}
	case heads[0].Current != reg.Engine.Version():
		return true, ports.ErrVersionNotCurrent
	}
	return true, nil
}

func (g *registry) names() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return slices.Clone(g.order)
}

// watched are the names of all tools whose heads this process has to look at.
func (g *registry) watched() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return slices.AppendSeq(slices.Clone(g.order), maps.Keys(g.strangers))
}
