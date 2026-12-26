package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/anchor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/metrics"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
)

const (
	maxToolLabels = 200
	// A scrape never costs the database more than this: a query has a limit of rows and of
	// time, and scrapes that come sooner get the same answer again.
	censusLimit = 10_000
	censusTime  = 3 * time.Second
	censusKept  = 10 * time.Second
)

var (
	decisions = []string{"allow", "approve", "quarantine", "deny"}
	// waitingStates are those that somebody has to end. The others may have any number of actions.
	waitingStates = []staging.State{staging.PendingApproval, staging.Approved, staging.Rechecking, staging.Executing, staging.Unknown, staging.Quarantined}

	// executionBuckets go up to the longest execution timeout.
	executionBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600}
)

// gatewayMetrics is what a process tells about itself (ADR 0001 section 11, "Metrics").
// It is a firewall.Meter. With a nil registry nothing is counted.
type gatewayMetrics struct {
	registry *metrics.Registry
	names    map[string]bool // of all metrics, for the test of the alert rules
	tools    atomic.Pointer[map[string]bool]

	submissions, reviews, reevaluations, executions, reconciliations, leases, expired, escalations *metrics.Counter
	deliveries, repeated, shadow, failures, watchEvalErrors                                        *metrics.Counter
	duration                                                                                       *metrics.Histogram

	actions, oldestAction                                                        *metrics.Gauge
	messages, oldestMessage, watchMaterializeOpen                                *metrics.Gauge
	anchored, verifiedAt, verifiedBreaks, verifiedComplete                       *metrics.Gauge
	policyActive, policyLoaded, policyUnavailable, policyFromRelease, filesApart *metrics.Gauge
}

func newGatewayMetrics(registry *metrics.Registry) *gatewayMetrics {
	m := &gatewayMetrics{registry: registry, names: map[string]bool{"action_firewall_metrics_source_up": true}}
	tool := metrics.Capped("tool", maxToolLabels)
	counter := func(name, help string, labels ...metrics.Label) *metrics.Counter {
		m.names[name] = true
		return registry.Counter(name, help, labels...)
	}
	gauge := func(name, help string, labels ...metrics.Label) *metrics.Gauge {
		m.names[name] = true
		return registry.Gauge(name, help, labels...)
	}
	m.submissions = counter("action_firewall_submissions_total", "Submissions by the decision of the policy, or replayed.", tool, metrics.Closed("decision", append([]string{"replayed"}, decisions...)...))
	m.reviews = counter("action_firewall_reviews_total", "What people decided.", tool, metrics.Closed("review", "approved", "rejected", "reassigned", "quarantine_reviewed", "unknown_resolved"))
	m.reevaluations = counter("action_firewall_reevaluations_total", "Waiting actions that were evaluated under a new policy version.", tool, metrics.Closed("decision", decisions...))
	m.executions = counter("action_firewall_executions_total", "Requests to a downstream by their outcome, and those that failed before anything was sent.", tool, metrics.Closed("outcome", "succeeded", "failed", "unknown", "not_sent"))
	m.reconciliations = counter("action_firewall_reconciliations_total", "Steps after an unknown result. exhausted means that a person has to look.", tool, metrics.Closed("result", "resolved", "deferred", "exhausted"))
	m.leases = counter("action_firewall_leases_expired_total", "Work that a worker did not finish in time, by the kind of work.", tool, metrics.Closed("work", "recheck", "execution"))
	m.expired = counter("action_firewall_actions_expired_total", "Actions that nobody approved or executed in time.", tool)
	m.escalations = counter("action_firewall_escalations_total", "Reminders about actions that wait for approval.", tool)
	m.deliveries = counter("action_firewall_deliveries_total", "Tries to deliver a message.",
		metrics.Closed("kind", firewall.MessageApproval, firewall.MessageResult, firewall.MessageChannel, firewall.MessageWatchMaterialize, firewall.MessageWatchChannel, anchor.Message), metrics.Closed("result", "sent", "dropped", "retry", "dead"))
	m.repeated = counter("action_firewall_transactions_repeated_total", "Transactions that ran again after a deadlock, a lock wait or a lost race.")
	m.shadow = counter("action_firewall_shadow_evaluations_total", "Evaluations of a release in shadow, by whether it decided like the active policy.", tool, metrics.Closed("result", "same", "different"))
	m.failures = counter("action_firewall_job_failures_total", "Failed rounds of the jobs of a worker.", metrics.Closed("task", "anchors", "verification", "retention"))
	m.watchEvalErrors = counter("action_firewall_watch_eval_errors_total", "Watch evaluation errors during initial submissions, by closed error reason.",
		tool, metrics.Closed("reason", "evaluation_error", "rule_cost_exceeded", "total_cost_exceeded", "timeout", "panic", "invalid_arguments"))
	m.names["action_firewall_execution_duration_seconds"] = true
	m.duration = registry.Histogram("action_firewall_execution_duration_seconds", "How long a downstream took for an execution.", executionBuckets, tool)

	states := make([]string, len(waitingStates))
	for i, s := range waitingStates {
		states[i] = string(s)
	}
	m.actions = gauge("action_firewall_actions", fmt.Sprintf("Actions that are not finished, by state. %d means that many or more.", censusLimit), metrics.Closed("state", states...))
	m.oldestAction = gauge("action_firewall_oldest_action_age_seconds",
		"How long the action that waits longest has been waiting in this state: since its permit, since its round of approvals began, or since its last change.", metrics.Closed("state", states...))
	m.messages = gauge("action_firewall_outbox_messages", fmt.Sprintf("Messages that were not delivered: open, or dead after too many tries. %d means that many or more.", censusLimit), metrics.Closed("status", "open", "dead"))
	m.oldestMessage = gauge("action_firewall_outbox_oldest_open_age_seconds", "Age of the oldest message that still has to be delivered, 0 without one.")
	m.watchMaterializeOpen = gauge("action_firewall_watch_materialize_open", fmt.Sprintf("Watch materialization seeds waiting to be materialized into action_alerts. %d means that many or more.", censusLimit))
	m.anchored = gauge("action_firewall_audit_anchored_until_timestamp_seconds", "End of the last hour that has an audit anchor.")
	m.verifiedAt = gauge("action_firewall_audit_verified_timestamp_seconds", "When the last verification of the audit log ended.")
	m.verifiedBreaks = gauge("action_firewall_audit_breaks", "What the last verification of the audit log found.")
	m.verifiedComplete = gauge("action_firewall_audit_verification_complete", "1 if the last verification could check everything.")
	m.policyActive = gauge("action_firewall_policy_active_seq", "Number of the last activation of a policy that is stored for the tool.", tool)
	m.policyLoaded = gauge("action_firewall_policy_loaded_seq", "Number of the activation that this process uses.", tool)
	m.policyUnavailable = gauge("action_firewall_policy_unavailable", "1 if this process cannot use the active policy of the tool and refuses its actions.", tool)
	m.policyFromRelease = gauge("action_firewall_policy_release_active", "1 if the tool uses a release from the console, 0 for its policy file.", tool)
	m.filesApart = gauge("action_firewall_policy_files_apart", "1 if this process has other files for the tool than the workers.", tool)
	return m
}

// known makes the tools of this process the only values of the label tool: some names come
// from callers. Their counters start at 0, or a monitoring system would not notice the
// first event of each.
func (m *gatewayMetrics) known(svc *firewall.Service) {
	tools := map[string]bool{}
	for _, def := range svc.Definitions() {
		tools[def.Tool.Name] = true
	}
	m.tools.Store(&tools)
	for name := range tools {
		for _, outcome := range []string{"succeeded", "failed", "unknown", "not_sent"} {
			m.executions.Add(0, name, outcome)
		}
		for _, result := range []string{"resolved", "deferred", "exhausted"} {
			m.reconciliations.Add(0, name, result)
		}
		for _, work := range []string{"recheck", "execution"} {
			m.leases.Add(0, name, work)
		}
		m.expired.Add(0, name)
	}
}

func (m *gatewayMetrics) tool(name string) string {
	if tools := m.tools.Load(); tools != nil && (*tools)[name] {
		return name
	}
	return metrics.Other
}

func (m *gatewayMetrics) Submitted(tool, decision string) { m.submissions.Inc(m.tool(tool), decision) }
func (m *gatewayMetrics) Reviewed(tool, what string)      { m.reviews.Inc(m.tool(tool), what) }
func (m *gatewayMetrics) Reevaluated(tool, decision string) {
	m.reevaluations.Inc(m.tool(tool), decision)
}
func (m *gatewayMetrics) Reconciled(tool, result string) { m.reconciliations.Inc(m.tool(tool), result) }
func (m *gatewayMetrics) Expired(tool string)            { m.expired.Inc(m.tool(tool)) }
func (m *gatewayMetrics) Escalated(tool string)          { m.escalations.Inc(m.tool(tool)) }
func (m *gatewayMetrics) Delivered(kind, result string)  { m.deliveries.Inc(kind, result) }
func (m *gatewayMetrics) WatchEvalError(tool, reason string) {
	if m == nil || m.watchEvalErrors == nil {
		return
	}
	m.watchEvalErrors.Inc(m.tool(tool), reason)
}
func (m *gatewayMetrics) jobFailed(job string) { m.failures.Inc(job) }

func (m *gatewayMetrics) Executed(tool string, outcome staging.State, sent bool, took time.Duration) {
	label := "unknown"
	switch {
	case !sent:
		label = "not_sent"
	case outcome == staging.Succeeded:
		label = "succeeded"
	case outcome == staging.Failed:
		label = "failed"
	}
	m.executions.Inc(m.tool(tool), label)
	if sent {
		m.duration.Observe(took.Seconds(), m.tool(tool))
	}
}

func (m *gatewayMetrics) LeaseExpired(tool string, to staging.State) {
	work := "recheck"
	if to == staging.Unknown {
		work = "execution"
	}
	m.leases.Inc(m.tool(tool), work)
}

// shadowCounter counts what the service stores about a release in shadow.
type shadowCounter struct {
	ports.Store
	m *gatewayMetrics
}

func (s shadowCounter) AddShadowCounts(ctx context.Context, counts []ports.ShadowCount) error {
	err := s.Store.AddShadowCounts(ctx, counts)
	if err != nil {
		return err
	}
	for _, c := range counts {
		result := "same"
		if c.Active != c.Shadow {
			result = "different"
		}
		s.m.shadow.Add(float64(c.Evaluations), s.m.tool(c.ToolName), result)
	}
	return nil
}

// repeatCounter counts how often a transaction ran again.
type repeatCounter struct {
	lifecycle.DB
	repeated *metrics.Counter
}

func (r repeatCounter) InTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	return r.DB.InTx(ctx, r.counted(fn))
}

func (r repeatCounter) InPolicyTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	return r.DB.InPolicyTx(ctx, r.counted(fn))
}

func (r repeatCounter) counted(fn func(lifecycle.Tx) error) func(lifecycle.Tx) error {
	runs := 0
	return func(tx lifecycle.Tx) error {
		if runs++; runs > 1 {
			r.repeated.Inc()
		}
		return fn(tx)
	}
}

// ---------------------------------------------------------------------------
// What the database knows

// waitingCount is a number of rows and since when the oldest of them has been waiting.
type waitingCount struct {
	n      int64
	oldest time.Time // zero without rows
}

type census struct {
	actions map[staging.State]waitingCount
}

type backlog struct{ open, dead, watchMaterialize waitingCount }

// countRows never looks at more than censusLimit rows. MySQL ends the query itself, too:
// it does not notice that nobody waits for the answer any more.
func countRows(ctx context.Context, db *sql.DB, since, from string, args ...any) (waitingCount, error) {
	var c waitingCount
	var oldest sql.NullTime
	query := fmt.Sprintf(`SELECT /*+ MAX_EXECUTION_TIME(%d) */ COUNT(*), MIN(since) FROM (SELECT %s AS since FROM %s LIMIT %d) t`,
		(censusTime - time.Second).Milliseconds(), since, from, censusLimit)
	err := db.QueryRowContext(ctx, query, args...).Scan(&c.n, &oldest)
	if oldest.Valid {
		c.oldest = oldest.Time
	}
	return c, err
}

func countActions(ctx context.Context, db *sql.DB) (census, error) {
	c := census{actions: map[staging.State]waitingCount{}}
	for _, state := range waitingStates {
		since := "updated_at"
		switch state {
		case staging.Approved:
			since = "COALESCE(next_run_at, created_at)"
		case staging.PendingApproval:
			since = "COALESCE(round_started_at, created_at)"
		}
		n, err := countRows(ctx, db, since, "action_intents WHERE state = ?", string(state))
		if err != nil {
			return census{}, fmt.Errorf("count the actions: %w", err)
		}
		c.actions[state] = n
	}
	return c, nil
}

func countMessages(ctx context.Context, db *sql.DB) (b backlog, err error) {
	if b.open, err = countRows(ctx, db, "created_at", "outbox_events WHERE delivered_at IS NULL AND dead_at IS NULL"); err == nil {
		if b.dead, err = countRows(ctx, db, "dead_at", "outbox_events WHERE delivered_at IS NULL AND dead_at IS NOT NULL"); err == nil {
			b.watchMaterialize, err = countRows(ctx, db, "created_at", "outbox_events WHERE kind = ? AND delivered_at IS NULL AND dead_at IS NULL", firewall.MessageWatchMaterialize)
		}
	}
	if err != nil {
		return backlog{}, fmt.Errorf("count the messages: %w", err)
	}
	return b, nil
}

// kept remembers an answer, also an error, for censusKept.
type kept[T any] struct {
	read func(context.Context) (T, error)
	now  func() time.Time

	mu  sync.Mutex
	at  time.Time
	v   T
	err error
}

func (k *kept[T]) get(ctx context.Context) (T, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := k.now(); k.at.IsZero() || now.Sub(k.at).Abs() >= censusKept {
		k.v, k.err = k.read(ctx)
		k.at = now
	}
	return k.v, k.err
}

// auditState is what the audit jobs have reached.
type auditState struct {
	anchor           ports.Anchor
	verified         ports.Verification
	hasAnchor, isRun bool
}

// observe adds the gauges that are read from the database when somebody asks.
func (m *gatewayMetrics) observe(store ports.Store, svc *firewall.Service, now func() time.Time,
	actions func(context.Context) (census, error), messages func(context.Context) (backlog, error)) {
	if m.registry == nil {
		return
	}
	age := func(t time.Time) float64 {
		if t.IsZero() {
			return 0
		}
		return max(0, now().Sub(t).Seconds())
	}
	keptActions := &kept[census]{read: actions, now: now}
	m.registry.Source("actions", censusTime, func(ctx context.Context, out *metrics.Reading) error {
		c, err := keptActions.get(ctx)
		for state, n := range c.actions {
			out.Set(m.actions, float64(n.n), string(state))
			out.Set(m.oldestAction, age(n.oldest), string(state))
		}
		return err
	}, m.actions, m.oldestAction)

	keptMessages := &kept[backlog]{read: messages, now: now}
	m.registry.Source("outbox", censusTime, func(ctx context.Context, out *metrics.Reading) error {
		b, err := keptMessages.get(ctx)
		out.Set(m.messages, float64(b.open.n), "open")
		out.Set(m.messages, float64(b.dead.n), "dead")
		out.Set(m.oldestMessage, age(b.open.oldest))
		out.Set(m.watchMaterializeOpen, float64(b.watchMaterialize.n))
		return err
	}, m.messages, m.oldestMessage, m.watchMaterializeOpen)

	keptAudit := &kept[auditState]{now: now, read: func(ctx context.Context) (s auditState, err error) {
		if s.anchor, s.hasAnchor, err = store.LatestAnchor(ctx); err == nil {
			s.verified, s.isRun, err = store.LastVerification(ctx)
		}
		return s, err
	}}
	m.registry.Source("audit", censusTime, func(ctx context.Context, out *metrics.Reading) error {
		s, err := keptAudit.get(ctx)
		if s.hasAnchor {
			out.Set(m.anchored, float64(s.anchor.Hour.Add(time.Hour).Unix()))
		}
		if s.isRun {
			complete := 0.0
			if s.verified.Complete {
				complete = 1
			}
			out.Set(m.verifiedAt, float64(s.verified.FinishedAt.Unix()))
			out.Set(m.verifiedBreaks, float64(s.verified.Breaks))
			out.Set(m.verifiedComplete, complete)
		}
		return err
	}, m.anchored, m.verifiedAt, m.verifiedBreaks, m.verifiedComplete)

	keptHeads := &kept[map[string]uint64]{now: now, read: func(ctx context.Context) (map[string]uint64, error) {
		var tools []string
		for _, def := range svc.Definitions() {
			tools = append(tools, def.Tool.Name)
		}
		heads, err := store.PolicyHeads(ctx, tools)
		out := map[string]uint64{}
		for _, h := range heads {
			out[h.ToolName] = h.Seq
		}
		return out, err
	}}
	m.registry.Source("policies", censusTime, func(ctx context.Context, out *metrics.Reading) error {
		for name, apart := range svc.FilesApart() {
			value := 0.0
			if apart {
				value = 1
			}
			out.Set(m.filesApart, value, m.tool(name))
		}
		heads, err := keptHeads.get(ctx)
		for name, seq := range heads {
			reg, ok := svc.Registration(name)
			if !ok {
				continue
			}
			p, unavailable, released := reg.Policy(), 0.0, 0.0
			if p.Unavailable != nil {
				unavailable = 1
			}
			if p.ReleaseID != "" {
				released = 1
			}
			out.Set(m.policyActive, float64(seq), m.tool(name))
			out.Set(m.policyLoaded, float64(p.Seq), m.tool(name))
			out.Set(m.policyUnavailable, unavailable, m.tool(name))
			out.Set(m.policyFromRelease, released, m.tool(name))
		}
		return err
	}, m.policyActive, m.policyLoaded, m.policyUnavailable, m.policyFromRelease, m.filesApart)
}

// serveMetrics opens the listener for a monitoring system. It has no sign-in and offers
// /metrics only, so that it can be kept apart from the API.
func serveMetrics(addr string, registry *metrics.Registry) (address string, stop func(), err error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("ACTION_FIREWALL_METRICS_ADDR: listen: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", registry.Handler())
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	go func() {
		if err := srv.Serve(ln); err != http.ErrServerClosed {
			slog.Error("action-firewall offers no metrics any more", "error", err)
		}
	}()
	return ln.Addr().String(), func() { _ = srv.Close() }, nil
}
