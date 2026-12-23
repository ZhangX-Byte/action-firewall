package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/memory"
	"action-firewall/internal/storage/mysql"
)

const rigDefinition = `
tool: {name: run_change, version: "1"}
target_type: database
arguments:
  required: [amount]
  properties:
    amount: {type: integer, minimum: 1}
idempotency:
  key_arguments: [amount]
facts:
  requested: [risky]
approval_ttl: 30m
`

const rigPolicy = `
tool: {name: run_change, version: "1"}
policies:
  - id: risky
    condition: 'facts["risky"] == true'
    decision: quarantine
    reason_code: RISKY
  - id: large
    condition: 'action.arguments["amount"] > 100'
    decision: approve
    reason_code: LARGE
    approval_route: ops
  - id: small
    condition: 'action.arguments["amount"] <= 100'
    decision: allow
    reason_code: SMALL
`

// strictStore behaves like a database driver: every call fails once its
// context is done. onTransition can inject an error before (committed=false)
// or after (committed=true) the row was changed.
type strictStore struct {
	Store
	mu           sync.Mutex
	transitions  []mysql.TransitionInput
	onTransition func(call int, in mysql.TransitionInput, committed bool) error
}

func (s *strictStore) CreateIntent(ctx context.Context, in mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	if err := ctx.Err(); err != nil {
		return staging.Intent{}, staging.DecisionContext{}, err
	}
	return s.Store.CreateIntent(ctx, in)
}

func (s *strictStore) GetIntent(ctx context.Context, tenantID, actionID string) (staging.Intent, error) {
	if err := ctx.Err(); err != nil {
		return staging.Intent{}, err
	}
	return s.Store.GetIntent(ctx, tenantID, actionID)
}

func (s *strictStore) Transition(ctx context.Context, in mysql.TransitionInput) (staging.Intent, error) {
	if err := ctx.Err(); err != nil {
		return staging.Intent{}, err
	}
	s.mu.Lock()
	s.transitions = append(s.transitions, in)
	call, hook := len(s.transitions), s.onTransition
	s.mu.Unlock()
	if hook != nil {
		if err := hook(call, in, false); err != nil {
			return staging.Intent{}, err
		}
	}
	out, err := s.Store.Transition(ctx, in)
	if err == nil && hook != nil {
		if err := hook(call, in, true); err != nil {
			return staging.Intent{}, err
		}
	}
	return out, err
}

func (s *strictStore) ListGrants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.Store.ListGrants(ctx, tenantID, actionID)
}

func (s *strictStore) settlements() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, in := range s.transitions {
		if in.From == staging.Executing {
			n++
		}
	}
	return n
}

type execFunc func(context.Context, executor.Request) (json.RawMessage, error)

func (f execFunc) Execute(ctx context.Context, r executor.Request) (json.RawMessage, error) {
	return f(ctx, r)
}

type factFunc func(context.Context, facts.Query) (facts.Snapshot, error)

func (f factFunc) Fetch(ctx context.Context, q facts.Query) (facts.Snapshot, error) { return f(ctx, q) }

func rigFacts(risky func() bool) factFunc {
	return func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		if err := ctx.Err(); err != nil {
			return facts.Snapshot{}, err
		}
		return facts.Snapshot{
			TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"risky": risky()},
			SourceVersion: "v1", ObservedAt: time.Now().UTC(),
		}, nil
	}
}

type rig struct {
	svc    *Service
	store  *strictStore
	audit  *audit.Memory
	tokens map[string]string
}

func newRig(t *testing.T, exec executor.Executor, fp facts.Provider, tweak func(*Config)) *rig {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(rigDefinition), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(rigPolicy), def)
	if err != nil {
		t.Fatal(err)
	}
	if fp == nil {
		fp = rigFacts(func() bool { return false })
	}
	r := &rig{store: &strictStore{Store: memory.New()}, audit: &audit.Memory{}, tokens: map[string]string{}}
	cfg := Config{
		Store: r.store, Audit: r.audit,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ApprovalHook: func(_ context.Context, d ApprovalDispatch) error {
			r.tokens[d.Intent.ActionID] = d.Tokens["ops"]
			return nil
		},
	}
	if tweak != nil {
		tweak(&cfg)
	}
	if r.svc, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.RegisterAction(ActionRegistration{Engine: engine, Facts: fp, Executor: exec}); err != nil {
		t.Fatal(err)
	}
	return r
}

func rigRequest(target, amount string) SubmitRequest {
	return SubmitRequest{
		ActionID: "act_" + target,
		Binding: identity.Binding{
			TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"},
			Subject: &envelope.Principal{Type: "user", ID: "customer_7"},
		},
		Action: envelope.UntrustedAction{
			Tool: envelope.ToolRef{Name: "run_change"}, Target: envelope.TargetRef{Type: "database", ID: target},
			Arguments: json.RawMessage(`{"amount":` + amount + `}`),
		},
	}
}

func (r *rig) intent(t *testing.T, actionID string) staging.Intent {
	t.Helper()
	it, err := r.store.Store.GetIntent(context.Background(), "acme", actionID)
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func (r *rig) events(eventType string) []audit.Event {
	var out []audit.Event
	for _, ev := range r.audit.Events() {
		if ev.EventType == eventType {
			out = append(out, ev)
		}
	}
	return out
}

func TestCallerDisconnectDuringExecutionStillStoresResult(t *testing.T) {
	ctx, disconnect := context.WithCancel(context.Background())
	exec := execFunc(func(ctx context.Context, _ executor.Request) (json.RawMessage, error) {
		disconnect()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return json.RawMessage(`{"status":"SUCCEEDED","receipt":"r_1"}`), nil
	})
	r := newRig(t, exec, nil, nil)

	sub, err := r.svc.Submit(ctx, rigRequest("db1", "10"))
	if err != nil {
		t.Fatalf("a disconnected caller must not fail the execution: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("test did not cancel the request context")
	}
	stored := r.intent(t, "act_db1")
	if sub.Intent.State != staging.Succeeded || stored.State != staging.Succeeded {
		t.Fatalf("state = %s (stored %s), want SUCCEEDED", sub.Intent.State, stored.State)
	}
	if string(stored.ResultPayload) != `{"receipt":"r_1","status":"SUCCEEDED"}` {
		t.Fatalf("downstream result was not stored: %s", stored.ResultPayload)
	}
}

// The approval is already recorded, so nobody else would pick the action up:
// the recheck has to finish as well.
func TestCallerDisconnectDuringRecheckStillExecutes(t *testing.T) {
	ctx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	calls := 0
	base := rigFacts(func() bool { return false })
	fp := factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		if calls++; calls == 2 {
			disconnect()
		}
		return base(ctx, q)
	})
	exec := &countingExec{}
	r := newRig(t, exec, fp, nil)
	if _, err := r.svc.Submit(ctx, rigRequest("db1", "500")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.ApproveAndExecute(ctx, ApprovalCallback{
		TenantID: "acme", ActionID: "act_db1", ApprovedBy: "bob", Token: r.tokens["act_db1"],
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if got := r.intent(t, "act_db1"); got.State != staging.Succeeded || exec.calls != 1 {
		t.Fatalf("state = %s reason = %s calls = %d, want SUCCEEDED and 1", got.State, got.FailureReason, exec.calls)
	}
}

type failingAudit struct {
	audit.Memory
	failOn string
	before func()
}

func (a *failingAudit) Append(ev audit.Event) error {
	if ev.EventType == a.failOn {
		if a.before != nil {
			a.before()
		}
		return errors.New("write /var/log/audit.jsonl: no space left on device")
	}
	return a.Memory.Append(ev)
}

func TestAuditFailureAfterDisconnectClosesIntentAsNotExecuted(t *testing.T) {
	for _, tc := range []struct{ name, amount, failOn string }{
		{"submit", "10", "action.evaluated"},
		{"approved", "500", "recheck.allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, disconnect := context.WithCancel(context.Background())
			defer disconnect()
			exec := &countingExec{}
			sink := &failingAudit{failOn: tc.failOn, before: disconnect}
			r := newRig(t, exec, nil, func(c *Config) { c.Audit = sink })
			_, err := r.svc.Submit(ctx, rigRequest("db1", tc.amount))
			if tc.name == "approved" {
				if err != nil {
					t.Fatal(err)
				}
				_, err = r.svc.ApproveAndExecute(ctx, ApprovalCallback{
					TenantID: "acme", ActionID: "act_db1", ApprovedBy: "bob", Token: r.tokens["act_db1"],
				})
			}
			if err == nil || exec.calls != 0 {
				t.Fatalf("audit failure must fail closed: err=%v calls=%d", err, exec.calls)
			}
			got := r.intent(t, "act_db1")
			if got.State != staging.Failed || got.FailureClass != staging.FailurePreExecution || got.FailureReason != "AUDIT_UNAVAILABLE" {
				t.Fatalf("intent stuck: state=%s class=%s reason=%s", got.State, got.FailureClass, got.FailureReason)
			}
		})
	}
}

func succeed(context.Context, executor.Request) (json.RawMessage, error) {
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

func TestExecutionTimeoutIsIndependentOfTheRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exec := execFunc(func(ctx context.Context, _ executor.Request) (json.RawMessage, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		r := newRig(t, exec, nil, func(c *Config) { c.ExecutionTimeout = 45 * time.Second })
		// A deadline on the request must not shorten the call either.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		sub, err := r.svc.Submit(ctx, rigRequest("db1", "10"))
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != 45*time.Second {
			t.Fatalf("downstream call lasted %s, want the configured 45s", took)
		}
		if sub.Intent.State != staging.Unknown || sub.Intent.FailureReason != "DOWNSTREAM_TIMEOUT" || !sub.Executed {
			t.Fatalf("state=%s reason=%s executed=%v", sub.Intent.State, sub.Intent.FailureReason, sub.Executed)
		}
		if r.svc.ExecutionBudget() != 55*time.Second {
			t.Fatalf("budget = %s", r.svc.ExecutionBudget())
		}
	})
}

func TestWriteBackRetries(t *testing.T) {
	connLost := errors.New("invalid connection")
	for _, tc := range []struct {
		name      string
		fail      func(settlement int, committed bool) error
		wantCalls int
		wantErr   bool
		wantState staging.State
	}{
		{"transient errors are retried", func(n int, committed bool) error {
			if n <= 2 && !committed {
				return connLost
			}
			return nil
		}, 3, false, staging.Succeeded},
		{"a lost acknowledgement is not a conflict", func(n int, committed bool) error {
			if n == 1 && committed {
				return connLost
			}
			return nil
		}, 2, false, staging.Succeeded},
		{"retries are bounded", func(_ int, committed bool) error {
			if !committed {
				return connLost
			}
			return nil
		}, 4, true, staging.Executing},
		{"permanent errors are not retried", func(_ int, committed bool) error {
			if !committed {
				return mysql.ErrNotFound
			}
			return nil
		}, 1, true, staging.Executing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sent := 0
				r := newRig(t, execFunc(func(ctx context.Context, req executor.Request) (json.RawMessage, error) {
					sent++
					return succeed(ctx, req)
				}), nil, nil)
				r.store.onTransition = func(call int, _ mysql.TransitionInput, committed bool) error { return tc.fail(call, committed) }
				start := time.Now()
				_, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
				if (err != nil) != tc.wantErr {
					t.Fatalf("err = %v, want error %v", err, tc.wantErr)
				}
				if took := time.Since(start); took > writeBackTimeout {
					t.Fatalf("write-back took %s", took)
				}
				if got := r.intent(t, "act_db1").State; got != tc.wantState || r.store.settlements() != tc.wantCalls || sent != 1 {
					t.Fatalf("state=%s settlements=%d sent=%d, want %s %d 1", got, r.store.settlements(), sent, tc.wantState, tc.wantCalls)
				}
				if lost := r.events("action.result_not_stored"); (len(lost) == 1) != tc.wantErr {
					t.Fatalf("result_not_stored events = %d", len(lost))
				} else if tc.wantErr && lost[0].Details["result"] != `{"status":"SUCCEEDED"}` {
					t.Fatalf("the downstream answer is lost: %v", lost[0].Details)
				}
			})
		})
	}
}

// A hanging database connection must leave time for another attempt.
func TestWriteBackSurvivesAHangingConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, execFunc(succeed), nil, nil)
		hang := &hangingStore{strictStore: r.store}
		r.svc.store = hang
		if _, err := r.svc.Submit(context.Background(), rigRequest("db1", "10")); err != nil {
			t.Fatal(err)
		}
		if got := r.intent(t, "act_db1").State; got != staging.Succeeded || hang.calls != 2 {
			t.Fatalf("state=%s calls=%d", got, hang.calls)
		}
	})
}

type hangingStore struct {
	*strictStore
	calls int
}

func (h *hangingStore) Transition(ctx context.Context, in mysql.TransitionInput) (staging.Intent, error) {
	if h.calls++; h.calls == 1 {
		<-ctx.Done()
		return staging.Intent{}, ctx.Err()
	}
	return h.strictStore.Transition(ctx, in)
}

func TestLateResultNeverOverwritesAndIsKeptAsEvidence(t *testing.T) {
	var r *rig
	r = newRig(t, execFunc(func(ctx context.Context, req executor.Request) (json.RawMessage, error) {
		it := r.intent(t, "act_db1")
		if _, err := r.store.Store.Transition(ctx, mysql.TransitionInput{
			TenantID: "acme", ActionID: "act_db1", From: staging.Executing, To: staging.Unknown,
			ExpectedVersion: it.Version, ActionHash: it.ActionHash, PolicyVersion: it.PolicyVersion,
			FailureClass: staging.FailureDownstreamTimeout, FailureReason: "EXECUTION_INTERRUPTED",
		}); err != nil {
			t.Fatal(err)
		}
		return succeed(ctx, req)
	}), nil, nil)
	sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.intent(t, "act_db1"); got.State != staging.Unknown || sub.Intent.State != staging.Unknown || r.store.settlements() != 1 {
		t.Fatalf("stored=%s returned=%s settlements=%d, want UNKNOWN and no retry", got.State, sub.Intent.State, r.store.settlements())
	}
	late := r.events("action.late_result")
	if len(late) != 1 || late[0].State != string(staging.Succeeded) || late[0].Details["stored_state"] != string(staging.Unknown) {
		t.Fatalf("late result evidence = %+v", late)
	}
	if len(r.events("action.executed")) != 0 {
		t.Fatal("a result that was not stored is audited as stored")
	}
}

// The sweeper counts from the EXECUTING commit. An execution that starts so
// late that it could outlive the threshold must not be sent at all.
func TestExecutionThatStartsTooLateIsNotSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exec := &countingExec{}
		r := newRig(t, exec, nil, func(c *Config) {
			c.Audit = slowAudit{Sink: c.Audit, delay: maxStartDelay + time.Second}
		})
		sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
		if err != nil {
			t.Fatal(err)
		}
		if exec.calls != 0 || sub.Executed || sub.Intent.State != staging.Failed ||
			sub.Intent.FailureClass != staging.FailurePreExecution || sub.Intent.FailureReason != "EXECUTION_START_DELAYED" {
			t.Fatalf("calls=%d executed=%v intent=%+v", exec.calls, sub.Executed, sub.Intent)
		}
		if len(r.events("action.not_sent")) != 1 || len(r.events("action.executed")) != 0 {
			t.Fatal("the skipped execution is not audited as not sent")
		}
	})
}

type slowAudit struct {
	audit.Sink
	delay time.Duration
}

func (a slowAudit) Append(ev audit.Event) error {
	time.Sleep(a.delay)
	return a.Sink.Append(ev)
}

// A slow fact provider runs before the action is claimed, so it must not make
// the claim look old.
func TestSlowFactsDoNotAgeTheClaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := rigFacts(func() bool { return false })
		slow := factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
			snap, err := base(ctx, q)
			time.Sleep(20 * time.Second)
			return snap, err
		})
		var claimed time.Duration
		start := time.Now()
		var r *rig
		r = newRig(t, execFunc(func(ctx context.Context, req executor.Request) (json.RawMessage, error) {
			claimed = r.intent(t, "act_db1").UpdatedAt.Sub(start)
			return succeed(ctx, req)
		}), slow, nil)
		sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
		if err != nil || sub.Intent.State != staging.Succeeded {
			t.Fatalf("state=%s err=%v", sub.Intent.State, err)
		}
		if claimed != 20*time.Second {
			t.Fatalf("claim is stamped %s after the request, want 20s", claimed)
		}
	})
}

// Outside net/http, as in an MCP session, an escaping panic would end the
// process together with every other running execution.
func TestPanickingExecutorLeavesAnUnknownResult(t *testing.T) {
	logs := logBuffer(t)
	r := newRig(t, execFunc(func(context.Context, executor.Request) (json.RawMessage, error) {
		panic("nil map in custom executor, password=hunter2")
	}), nil, nil)
	sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
	if err != nil {
		t.Fatal(err)
	}
	got := r.intent(t, "act_db1")
	if got.State != staging.Unknown || got.FailureReason != "DOWNSTREAM_AMBIGUOUS" || !sub.Executed {
		t.Fatalf("state=%s reason=%s executed=%v", got.State, got.FailureReason, sub.Executed)
	}
	if !strings.Contains(logs.String(), "nil map in custom executor") || strings.Contains(logs.String(), "hunter2") {
		t.Fatalf("the panic is not logged safely:\n%s", logs)
	}
}

func TestDrainWaitsForRunningExecutions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, execFunc(func(ctx context.Context, req executor.Request) (json.RawMessage, error) {
			time.Sleep(20 * time.Second)
			return succeed(ctx, req)
		}), nil, nil)
		if err := r.svc.Drain(context.Background()); err != nil {
			t.Fatalf("idle drain: %v", err)
		}
		ctx, disconnect := context.WithCancel(context.Background())
		go func() { _, _ = r.svc.Submit(ctx, rigRequest("db1", "10")) }()
		synctest.Wait()
		disconnect()

		short, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.svc.Drain(short); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("drain gave up early or ignored its deadline: %v", err)
		}
		if err := r.svc.Drain(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := r.intent(t, "act_db1").State; got != staging.Succeeded {
			t.Fatalf("drain returned while the action was %s", got)
		}
	})
}

func TestStoredSelfApprovalRestrictionFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		forbidden     bool
	}{
		{"restricted", `{"decision":"approve","self_approval_disallowed":{"ops":true}}`, true},
		{"redacted value", `{"decision":"approve","self_approval_disallowed":{"ops":"[REDACTED]"}}`, true},
		{"unexpected value", `{"decision":"approve","self_approval_disallowed":{"ops":null}}`, true},
		{"redacted map", `{"decision":"approve","self_approval_disallowed":"[REDACTED]"}`, true},
		{"redacted payload", `"[REDACTED]"`, true},
		{"not JSON", `{"decision":`, true},
		{"missing payload", ``, true},
		{"not an evaluation", `{"status":"SUCCEEDED"}`, true},
		{"explicitly open", `{"decision":"approve","self_approval_disallowed":{"ops":false}}`, false},
		{"no restriction", `{"decision":"approve","approval_routes":["ops"]}`, false},
		{"only another route", `{"decision":"approve","self_approval_disallowed":{"secret_ops":"[REDACTED]"}}`, false},
	} {
		if got := isSelfApprovalDisallowed(json.RawMessage(tc.payload), "ops"); got != tc.forbidden {
			t.Errorf("%s: forbidden = %v, want %v", tc.name, got, tc.forbidden)
		}
	}
}

func TestUnclassifiedErrorsAreNeverBlamedOnTheCaller(t *testing.T) {
	for _, err := range []error{errors.New("boom"), context.Canceled, mysql.ErrTokenReused, ErrRecheckFailed} {
		if kind, code := ClassifySubmitError(err); kind != ErrorInternal || code != "temporarily_unavailable" {
			t.Errorf("%v -> %v %s", err, kind, code)
		}
	}
}

func TestSubjectScopedActionNeedsASubject(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(rigDefinition), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	def.Idempotency.Scope = envelope.ScopeSubject
	engine, err := policy.Compile([]byte(rigPolicy), def)
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, &countingExec{}, nil, nil)
	if err := r.svc.RegisterAction(ActionRegistration{
		Engine: engine, Facts: rigFacts(func() bool { return false }), Executor: &countingExec{},
	}); err != nil {
		t.Fatal(err)
	}
	req := rigRequest("db1", "10")
	req.Binding.Subject = nil
	_, err = r.svc.Submit(context.Background(), req)
	if kind, code := ClassifySubmitError(err); kind != ErrorInvalid || code != "subject_required" {
		t.Fatalf("%v -> %v %s", err, kind, code)
	}
}
