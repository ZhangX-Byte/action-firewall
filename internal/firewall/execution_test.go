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

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

const rigDefinition = `
tool: {name: run_change, version: "1"}
target_type: database
arguments:
  required: [amount]
  properties:
    amount: {type: integer, minimum: 1, maximum: 1000000}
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

// strictStore behaves like a database driver: every call fails once its context
// is done. hook can inject an error before (committed=false) or after
// (committed=true) the n-th call of a method that changes an action.
type strictStore struct {
	Store
	mu    sync.Mutex
	calls map[string]int
	hook  func(method string, n int, committed bool) error
}

func strict[In, Out any](s *strictStore, ctx context.Context, method string, in In, call func(context.Context, In) (Out, error)) (Out, error) {
	var none Out
	if err := ctx.Err(); err != nil {
		return none, err
	}
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[method]++
	n, hook := s.calls[method], s.hook
	s.mu.Unlock()
	if hook != nil {
		if err := hook(method, n, false); err != nil {
			return none, err
		}
	}
	out, err := call(ctx, in)
	if err == nil && hook != nil {
		if err := hook(method, n, true); err != nil {
			return none, err
		}
	}
	return out, err
}

func (s *strictStore) count(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[method]
}

func (s *strictStore) GetIntent(ctx context.Context, tenantID, actionID string) (staging.Intent, error) {
	if err := ctx.Err(); err != nil {
		return staging.Intent{}, err
	}
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls["GetIntent"]++
	s.mu.Unlock()
	return s.Store.GetIntent(ctx, tenantID, actionID)
}

func (s *strictStore) ListGrants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.Store.ListGrants(ctx, tenantID, actionID)
}

func (s *strictStore) StageIntent(ctx context.Context, in ports.StageInput) (ports.StageResult, error) {
	return strict(s, ctx, "StageIntent", in, s.Store.StageIntent)
}

func (s *strictStore) ClaimNext(ctx context.Context, in ports.ClaimInput) ([]staging.Intent, error) {
	return strict(s, ctx, "ClaimNext", in, s.Store.ClaimNext)
}

func (s *strictStore) ClaimIntent(ctx context.Context, in ports.ClaimIntentInput) (staging.Intent, error) {
	return strict(s, ctx, "ClaimIntent", in, s.Store.ClaimIntent)
}

func (s *strictStore) FinishRecheck(ctx context.Context, in ports.FinishRecheckInput) (staging.Intent, error) {
	return strict(s, ctx, "FinishRecheck", in, s.Store.FinishRecheck)
}

func (s *strictStore) BeginExecution(ctx context.Context, in ports.BeginInput) (staging.Intent, error) {
	return strict(s, ctx, "BeginExecution", in, s.Store.BeginExecution)
}

func (s *strictStore) SettleExecution(ctx context.Context, in ports.SettleInput) (staging.Intent, error) {
	return strict(s, ctx, "SettleExecution", in, s.Store.SettleExecution)
}

func (s *strictStore) RecordLateResult(ctx context.Context, in ports.SettleInput) (staging.Intent, error) {
	return strict(s, ctx, "RecordLateResult", in, s.Store.RecordLateResult)
}

func (s *strictStore) ReevaluateIntent(ctx context.Context, in ports.ReevaluateInput) (staging.Intent, error) {
	return strict(s, ctx, "ReevaluateIntent", in, s.Store.ReevaluateIntent)
}

func (s *strictStore) ReturnClaim(ctx context.Context, in ports.ReturnClaimInput) (staging.Intent, error) {
	return strict(s, ctx, "ReturnClaim", in, s.Store.ReturnClaim)
}

func (s *strictStore) ActivateRelease(ctx context.Context, in ports.ActivateInput) (ports.Activated, error) {
	return strict(s, ctx, "ActivateRelease", in, s.Store.ActivateRelease)
}

func (s *strictStore) SetCurrentVersion(ctx context.Context, in ports.CurrentVersionInput) (head release.Head, changed bool, err error) {
	changed, err = strict(s, ctx, "SetCurrentVersion", in, func(ctx context.Context, in ports.CurrentVersionInput) (changed bool, err error) {
		head, changed, err = s.Store.SetCurrentVersion(ctx, in)
		return changed, err
	})
	return head, changed, err
}

func (s *strictStore) RenewCurrentVersion(ctx context.Context, tool string, seen ports.SignOfLife) (bool, error) {
	return strict(s, ctx, "RenewCurrentVersion", seen, func(ctx context.Context, seen ports.SignOfLife) (bool, error) {
		return s.Store.RenewCurrentVersion(ctx, tool, seen)
	})
}

func (s *strictStore) GrantApproval(ctx context.Context, in ports.GrantInput) (ports.ApproveResult, error) {
	return strict(s, ctx, "GrantApproval", in, s.Store.GrantApproval)
}

func (s *strictStore) SettleReconciliation(ctx context.Context, in ports.ReconcileInput) (staging.Intent, error) {
	return strict(s, ctx, "SettleReconciliation", in, s.Store.SettleReconciliation)
}

func (s *strictStore) ExpireOverdue(ctx context.Context, in ports.SweepInput) ([]staging.Intent, error) {
	return strict(s, ctx, "ExpireOverdue", in, s.Store.ExpireOverdue)
}

func (s *strictStore) ReleaseExpiredLeases(ctx context.Context, in ports.LeaseSweepInput) ([]staging.Intent, error) {
	return strict(s, ctx, "ReleaseExpiredLeases", in, s.Store.ReleaseExpiredLeases)
}

func (s *strictStore) ReassignRoute(ctx context.Context, in ports.ReassignInput) (staging.Intent, error) {
	return strict(s, ctx, "ReassignRoute", in, s.Store.ReassignRoute)
}

func (s *strictStore) EscalateWaiting(ctx context.Context, in ports.EscalateInput) ([]staging.Intent, error) {
	return strict(s, ctx, "EscalateWaiting", in, s.Store.EscalateWaiting)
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
	r := &rig{store: &strictStore{Store: memory.New()}, audit: &audit.Memory{}, tokens: map[string]string{}}
	if fp == nil {
		fp = factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
			snap, err := rigFacts(func() bool { return false })(ctx, q)
			snap.ObservedAt = r.svc.clock() // which a test may have moved
			return snap, err
		})
	}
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
	if cfg.Queued {
		cfg.ApprovalHook = nil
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

// The audit events are part of the transaction, so a store that cannot write them
// leaves the action as it was.
func TestAuditFailureNeverExecutes(t *testing.T) {
	for _, tc := range []struct{ name, amount, failOn string }{
		{"submit", "10", "StageIntent"},
		{"claim", "10", "ClaimIntent"},
		{"execution", "10", "BeginExecution"},
		{"approved", "500", "BeginExecution"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, disconnect := context.WithCancel(context.Background())
			defer disconnect()
			exec := &countingExec{}
			r := newRig(t, exec, nil, nil)
			r.store.hook = func(method string, _ int, committed bool) error {
				if method == tc.failOn && !committed {
					disconnect()
					return errors.New("insert audit event: the table is full")
				}
				return nil
			}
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
		})
	}
}

// Nobody knows whether a failed commit was stored, so nothing may be sent.
func TestFailedCommitOfTheExecutionIsNotSent(t *testing.T) {
	exec := &countingExec{}
	r := newRig(t, exec, nil, nil)
	r.store.hook = func(method string, _ int, committed bool) error {
		if method == "BeginExecution" && committed {
			return errors.New("invalid connection")
		}
		return nil
	}
	if _, err := r.svc.Submit(context.Background(), rigRequest("db1", "10")); err == nil || exec.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, exec.calls)
	}
	if got := r.intent(t, "act_db1").State; got != staging.Executing {
		t.Fatalf("state = %s, the lease has to end it", got)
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
				return ports.ErrNotFound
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
				r.store.hook = func(method string, n int, committed bool) error {
					if method != "SettleExecution" {
						return nil
					}
					return tc.fail(n, committed)
				}
				start := time.Now()
				_, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
				if (err != nil) != tc.wantErr {
					t.Fatalf("err = %v, want error %v", err, tc.wantErr)
				}
				if took := time.Since(start); took > writeBackTimeout {
					t.Fatalf("write-back took %s", took)
				}
				if got := r.intent(t, "act_db1").State; got != tc.wantState || r.store.count("SettleExecution") != tc.wantCalls || sent != 1 {
					t.Fatalf("state=%s settlements=%d sent=%d, want %s %d 1", got, r.store.count("SettleExecution"), sent, tc.wantState, tc.wantCalls)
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

func (h *hangingStore) SettleExecution(ctx context.Context, in ports.SettleInput) (staging.Intent, error) {
	if h.calls++; h.calls == 1 {
		<-ctx.Done()
		return staging.Intent{}, ctx.Err()
	}
	return h.strictStore.SettleExecution(ctx, in)
}

// A result that arrives after the lease is evidence. It may resolve UNKNOWN but
// never replaces what a person decided.
func TestLateResults(t *testing.T) {
	timeout := func(context.Context, executor.Request) (json.RawMessage, error) {
		return nil, executor.ErrUnknownResult
	}
	reject := func(context.Context, executor.Request) (json.RawMessage, error) {
		return json.RawMessage(`{"status":"REJECTED"}`), executor.ErrRejected
	}
	for _, tc := range []struct {
		name       string
		exec       execFunc
		resolvedAs ports.Resolution
		want       staging.State
		evidence   bool
	}{
		{"success resolves", succeed, "", staging.Succeeded, true},
		{"refusal resolves", reject, "", staging.Failed, true},
		{"unknown stays", timeout, "", staging.Unknown, false},
		{"a person was faster", succeed, ports.ResolvedFailed, staging.Failed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r *rig
			r = newRig(t, execFunc(func(ctx context.Context, req executor.Request) (json.RawMessage, error) {
				r.svc.now = func() time.Time { return time.Now().Add(time.Minute) }
				r.svc.Sweep(ctx)
				if got := r.intent(t, "act_db1"); got.State != staging.Unknown || got.FailureReason != ports.ReasonExecutionLeaseExpired {
					t.Errorf("the sweep left %s %s", got.State, got.FailureReason)
				}
				if tc.resolvedAs != "" {
					if _, err := r.svc.ResolveUnknown(ctx, "acme", "act_db1", tc.resolvedAs, "bob", "checked", "ticket_1"); err != nil {
						t.Error(err)
					}
				}
				return tc.exec(ctx, req)
			}), nil, nil)
			sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
			if err != nil {
				t.Fatal(err)
			}
			got := r.intent(t, "act_db1")
			if got.State != tc.want || sub.Intent.State != tc.want || r.store.count("SettleExecution") != 1 {
				t.Fatalf("stored=%s returned=%s settlements=%d, want %s and no retry", got.State, sub.Intent.State, r.store.count("SettleExecution"), tc.want)
			}
			if has := got.ManualResolveEvidenceRef == ports.LateResultEvidence+got.ExecutionAttemptID; has != tc.evidence {
				t.Fatalf("evidence = %q", got.ManualResolveEvidenceRef)
			}
			late := r.events("action.late_result")
			if len(late) != 1 || late[0].State != string(tc.want) || late[0].Details["outcome"] == nil {
				t.Fatalf("late result event = %+v", late)
			}
			if len(r.events("action.executed")) != 0 {
				t.Fatal("a late result is audited as stored in time")
			}
		})
	}
}

// The lease runs from the EXECUTING commit. An execution that starts so late that
// it could outlive the lease must not be sent at all.
func TestExecutionThatStartsTooLateIsNotSent(t *testing.T) {
	for _, tc := range []struct {
		reason string
		tweak  func(*Config)
	}{
		{"EXECUTION_START_DELAYED", nil},
		{"CREDENTIAL_EXPIRED", func(c *Config) { c.CredentialTTL = 2 * time.Second }},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exec := &countingExec{}
				r := newRig(t, exec, nil, tc.tweak)
				r.store.hook = func(method string, _ int, committed bool) error {
					if method == "BeginExecution" && committed {
						time.Sleep(maxStartDelay + time.Second) // the answer of the commit is slow
					}
					return nil
				}
				sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10"))
				if err != nil {
					t.Fatal(err)
				}
				// The write-back budget starts after the check, so the slow commit fits.
				if exec.calls != 0 || sub.Executed || sub.Intent.State != staging.Failed ||
					sub.Intent.FailureClass != staging.FailurePreExecution || sub.Intent.FailureReason != tc.reason {
					t.Fatalf("calls=%d executed=%v intent=%+v", exec.calls, sub.Executed, sub.Intent)
				}
				if len(r.events("action.not_sent")) != 1 || len(r.events("action.executed")) != 0 {
					t.Fatal("the skipped execution is not audited as not sent")
				}
			})
		})
	}
}

// Slow facts must not use up the lease of the execution, which starts after them.
func TestSlowFactsDoNotAgeTheExecution(t *testing.T) {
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
		if claimed != 40*time.Second { // once for the decision, once for the recheck
			t.Fatalf("the execution is stamped %s after the request, want 40s", claimed)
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
	for _, err := range []error{errors.New("boom"), context.Canceled, ports.ErrTokenReused, ErrRecheckFailed} {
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
