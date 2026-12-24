package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

func quiet(t *testing.T) {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(previous) })
}

func start(t *testing.T, cfg Config) (stop func()) {
	t.Helper()
	w, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	return func() { cancel(); <-done }
}

// ---------------------------------------------------------------------------
// The loops, with an engine that only counts

type fakeEngine struct {
	mu                                    sync.Mutex
	queue                                 []staging.Intent
	claims, sweeps, busy, maxBusy, worked int
	rounds                                int
	reevaluate                            func(context.Context)
	limits                                []int
	claimErr                              error
	work                                  func(staging.Intent)
	actions, messages                     chan struct{}
	outbox                                []ports.OutboxEvent
	deliver                               func(ports.OutboxEvent)
}

func newFake(items int) *fakeEngine {
	return &fakeEngine{queue: make([]staging.Intent, items), actions: make(chan struct{}, 1), messages: make(chan struct{}, 1),
		work: func(staging.Intent) { time.Sleep(time.Second) }}
}

func (e *fakeEngine) Claim(_ context.Context, limit int) ([]staging.Intent, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.claims++
	e.limits = append(e.limits, limit)
	if e.claimErr != nil {
		return nil, e.claimErr
	}
	n := min(limit, len(e.queue))
	out := e.queue[:n]
	e.queue = e.queue[n:]
	return out, nil
}

func (e *fakeEngine) Process(ctx context.Context, it staging.Intent) (firewall.Submission, error) {
	e.mu.Lock()
	e.busy++
	e.maxBusy = max(e.maxBusy, e.busy)
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.busy--
	}()
	e.work(it)
	if ctx.Err() != nil {
		return firewall.Submission{}, ctx.Err()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.worked++
	return firewall.Submission{}, nil
}

func (e *fakeEngine) ClaimReconciliations(context.Context, int) ([]ports.Reconciliation, error) {
	return nil, nil
}
func (e *fakeEngine) Reconcile(context.Context, ports.Reconciliation) error { return nil }
func (e *fakeEngine) ClaimMessages(_ context.Context, kind string, limit int) (out []ports.OutboxEvent, _ error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.outbox = slices.DeleteFunc(e.outbox, func(m ports.OutboxEvent) bool {
		take := m.Kind == kind && len(out) < limit
		if take {
			out = append(out, m)
		}
		return take
	})
	return out, nil
}
func (e *fakeEngine) Deliver(_ context.Context, m ports.OutboxEvent) error {
	if e.deliver != nil {
		e.deliver(m)
	}
	return nil
}
func (e *fakeEngine) Sweep(context.Context) { e.mu.Lock(); e.sweeps++; e.mu.Unlock() }
func (e *fakeEngine) Reevaluate(ctx context.Context) {
	e.mu.Lock()
	e.rounds++
	round := e.reevaluate
	e.mu.Unlock()
	if round != nil {
		round(ctx)
	}
}
func (e *fakeEngine) Due() (actions, messages <-chan struct{}) { return e.actions, e.messages }

func TestConcurrencyLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newFake(20)
		stop := start(t, Config{Engine: e, Concurrency: 3})
		began := time.Now()
		time.Sleep(6900 * time.Millisecond)
		synctest.Wait()
		stop()
		if e.maxBusy != 3 || e.worked != 20 {
			t.Fatalf("max %d at once, %d done after %s", e.maxBusy, e.worked, time.Since(began))
		}
		for _, limit := range e.limits {
			if limit < 1 || limit > 3 {
				t.Fatalf("claimed up to %d actions with 3 workers", limit)
			}
		}
	})
}

func TestStopFinishesWhatRunsAndClaimsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newFake(5)
		e.work = func(staging.Intent) { time.Sleep(20 * time.Second) }
		stop := start(t, Config{Engine: e, Concurrency: 2})
		time.Sleep(time.Second)
		began := time.Now()
		stop()
		if e.worked != 2 || len(e.queue) != 3 || time.Since(began) != 19*time.Second {
			t.Fatalf("%d finished, %d left, stopped after %s", e.worked, len(e.queue), time.Since(began))
		}
	})
}

func TestClaimErrorsBackOff(t *testing.T) {
	quiet(t)
	synctest.Test(t, func(t *testing.T) {
		e := newFake(1)
		e.claimErr = errors.New("connection refused")
		stop := start(t, Config{Engine: e})
		e.actions <- struct{}{} // must not turn into a busy loop
		time.Sleep(5 * time.Minute)
		e.mu.Lock()
		claims := e.claims
		e.claimErr = nil
		e.mu.Unlock()
		if claims < 6 || claims > 20 {
			t.Fatalf("%d claims in 5 minutes", claims)
		}
		time.Sleep(time.Minute)
		stop()
		if e.worked != 1 {
			t.Fatal("the worker did not recover")
		}
	})
}

func TestPanicsDoNotStopTheWorker(t *testing.T) {
	quiet(t)
	synctest.Test(t, func(t *testing.T) {
		e := newFake(3)
		e.work = func(staging.Intent) { panic("bug") }
		stop := start(t, Config{Engine: e, Concurrency: 1})
		time.Sleep(10 * time.Second)
		e.mu.Lock()
		e.work = func(staging.Intent) {}
		e.queue = make([]staging.Intent, 2)
		e.mu.Unlock()
		time.Sleep(10 * time.Second)
		stop()
		if e.worked != 2 || e.busy != 0 {
			t.Fatalf("worked=%d busy=%d", e.worked, e.busy)
		}
	})
}

func TestSweepsAtOnceAndThenRegularly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newFake(0)
		stop := start(t, Config{Engine: e})
		time.Sleep(31 * time.Second)
		stop()
		if e.sweeps != 3 {
			t.Fatalf("%d sweeps in 31s, want one at once and then every 15s", e.sweeps)
		}
	})
}

// A fact provider that hangs holds up nothing but other evaluations.
func TestReevaluationsDoNotHoldUpSweeps(t *testing.T) {
	quiet(t)
	synctest.Test(t, func(t *testing.T) {
		e := newFake(0)
		finished := false
		e.reevaluate = func(context.Context) { time.Sleep(25 * time.Second); finished = true }
		stop := start(t, Config{Engine: e})
		time.Sleep(16 * time.Second)
		e.mu.Lock()
		sweeps, rounds := e.sweeps, e.rounds
		e.mu.Unlock()
		if sweeps != 2 || rounds != 1 {
			t.Errorf("%d sweeps and %d rounds after 16s", sweeps, rounds)
		}
		began := time.Now()
		stop()
		if !finished || time.Since(began) != 9*time.Second {
			t.Errorf("stopped after %s, the round has ended: %v", time.Since(began), finished)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		e := newFake(0)
		e.reevaluate = func(context.Context) { panic("bug") }
		stop := start(t, Config{Engine: e})
		time.Sleep(16 * time.Second)
		stop()
		if e.rounds != 2 || e.sweeps != 2 {
			t.Errorf("%d rounds and %d sweeps after a panic", e.rounds, e.sweeps)
		}
	})
}

// People learn that an action waits for them, whatever becomes of the other messages. If a
// receiver of results, a chat or the store of anchors hangs, the action would expire unseen.
func TestAHangingReceiverHoldsUpOnlyItsOwnKind(t *testing.T) {
	kinds := []string{firewall.MessageApproval, firewall.MessageResult, firewall.MessageChannel, "anchor"}
	for _, hanging := range kinds {
		t.Run(hanging, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newFake(0)
				for range 200 {
					e.outbox = append(e.outbox, ports.OutboxEvent{Kind: hanging})
				}
				var mu sync.Mutex
				arrived := map[string]time.Time{}
				busy, most := 0, 0
				e.deliver = func(m ports.OutboxEvent) {
					mu.Lock()
					arrived[m.Kind] = time.Now()
					if m.Kind != hanging {
						mu.Unlock()
						return
					}
					busy++
					most = max(most, busy)
					mu.Unlock()
					time.Sleep(15 * time.Second) // until the timeout of a delivery
					mu.Lock()
					busy--
					mu.Unlock()
				}
				stop := start(t, Config{Engine: e, Deliver: map[string]func(context.Context, ports.OutboxEvent) error{"anchor": e.Deliver}})
				defer stop()
				time.Sleep(40 * time.Second)
				for _, wake := range []bool{false, true} {
					added := time.Now()
					e.mu.Lock()
					for _, kind := range append(kinds, "of a later version") {
						if kind != hanging {
							e.outbox = append(e.outbox, ports.OutboxEvent{Kind: kind})
						}
					}
					e.mu.Unlock()
					longest := defaultPoll
					if wake {
						e.messages <- struct{}{}
						longest = 0
					}
					time.Sleep(longest)
					synctest.Wait()
					mu.Lock()
					for _, kind := range kinds {
						if took := arrived[kind].Sub(added); kind != hanging && (took < 0 || took > longest) {
							t.Errorf("a message of the kind %s was not delivered within %s (signal: %v)", kind, longest, wake)
						}
					}
					if _, sent := arrived["of a later version"]; sent {
						t.Error("an unknown message was taken from the process that knows it")
					}
					mu.Unlock()
					time.Sleep(time.Second + time.Millisecond)
				}
				if most != deliverConcurrency {
					t.Errorf("%d deliveries at once, want %d", most, deliverConcurrency)
				}
			})
		})
	}
}

func TestConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no engine": {}, "concurrency": {Engine: newFake(0), Concurrency: -1}, "poll": {Engine: newFake(0), Poll: -1},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---------------------------------------------------------------------------
// The whole path, with the real service

type downstream func(context.Context, executor.Request) (json.RawMessage, error)

func (d downstream) Execute(ctx context.Context, r executor.Request) (json.RawMessage, error) {
	return d(ctx, r)
}

type factSource struct{ mood atomic.Value }

func (f *factSource) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	mood := f.mood.Load().(string)
	if mood == "broken" {
		return facts.Snapshot{}, errors.New("fact service is down")
	}
	return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"mood": mood}, SourceVersion: "v1", ObservedAt: time.Now()}, nil
}

func newService(t *testing.T, store firewall.Store, source *factSource, down downstream) *firewall.Service {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: run_change, version: "1"}
target_type: database
arguments: {required: [amount], properties: {amount: {type: integer, minimum: 1}}}
idempotency: {key_arguments: [amount]}
facts: {requested: [mood]}
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool: {name: run_change, version: "1"}
policies:
  - {id: risky, condition: 'facts["mood"] == "risky"', decision: quarantine, reason_code: RISKY}
  - {id: large, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: LARGE, approval_route: ops}
  - {id: small, condition: 'action.arguments["amount"] <= 100', decision: allow, reason_code: SMALL}
`), def)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := firewall.New(firewall.Config{Store: store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"), Queued: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Facts: source, Executor: down}); err != nil {
		t.Fatal(err)
	}
	return svc
}

func calm() *factSource {
	f := &factSource{}
	f.mood.Store("calm")
	return f
}

func succeeds(took time.Duration) downstream {
	return func(context.Context, executor.Request) (json.RawMessage, error) {
		time.Sleep(took)
		return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
	}
}

func change(target, amount string) firewall.SubmitRequest {
	return firewall.SubmitRequest{
		ActionID: "act_" + target,
		Binding:  identity.Binding{TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{Tool: envelope.ToolRef{Name: "run_change"}, Target: envelope.TargetRef{Type: "database", ID: target},
			Arguments: json.RawMessage(`{"amount":` + amount + `}`)},
	}
}

func approve(t *testing.T, svc *firewall.Service, actionID string) (firewall.Submission, error) {
	t.Helper()
	token, err := svc.IssueApprovalToken(t.Context(), "acme", actionID, "ops")
	if err != nil {
		t.Fatal(err)
	}
	return svc.ApproveAndExecute(t.Context(), firewall.ApprovalCallback{TenantID: "acme", ActionID: actionID, ApprovedBy: "bob", Token: token})
}

func TestCallsReturnTheResultOfTheWorkerAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := calm()
		svc := newService(t, memory.New(), source, succeeds(100*time.Millisecond))
		stop := start(t, Config{Engine: svc, Poll: time.Hour}) // only the signal can be this fast
		defer stop()
		synctest.Wait()

		began := time.Now()
		sub, err := svc.Submit(t.Context(), change("db1", "10"))
		if err != nil || sub.Intent.State != staging.Succeeded || !sub.Executed || string(sub.ExecutionResult) != `{"status":"SUCCEEDED"}` ||
			sub.Evaluation.Reason != "SMALL" || time.Since(began) != 100*time.Millisecond {
			t.Fatalf("submission = %+v, %v after %s", sub, err, time.Since(began))
		}

		if sub, err = svc.Submit(t.Context(), change("db2", "500")); err != nil || sub.Intent.State != staging.PendingApproval {
			t.Fatalf("submission = %+v, %v", sub, err)
		}
		if sub, err = approve(t, svc, "act_db2"); err != nil || sub.Intent.State != staging.Succeeded || !sub.Executed {
			t.Fatalf("approval = %+v, %v", sub, err)
		}

		source.mood.Store("risky")
		if sub, err = svc.Submit(t.Context(), change("db3", "10")); err != nil || sub.Intent.State != staging.Quarantined {
			t.Fatalf("submission = %+v, %v", sub, err)
		}
		source.mood.Store("broken")
		sub, err = svc.ReleaseQuarantine(t.Context(), firewall.QuarantineReview{TenantID: "acme", ActionID: "act_db3", Mode: "recheck", ReviewedBy: "bob", Reason: "checked"})
		if !errors.Is(err, firewall.ErrRecheckFailed) || sub.Intent.State != staging.Quarantined || sub.Intent.FailureReason != "RECHECK_FACT_PROVIDER_ERROR" {
			t.Fatalf("release = %+v, %v", sub, err)
		}
		source.mood.Store("risky")
		if sub, err = svc.ReleaseQuarantine(t.Context(), firewall.QuarantineReview{TenantID: "acme", ActionID: "act_db3", Mode: "recheck", ReviewedBy: "bob", Reason: "checked"}); err != nil || sub.Intent.State != staging.Succeeded {
			t.Fatalf("release = %+v, %v", sub, err)
		}
	})
}

// The API and the worker may run in different processes.
func TestResultsOfAnotherProcessAreNoticed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := memory.New()
		api, back := newService(t, store, calm(), succeeds(0)), newService(t, store, calm(), succeeds(0))
		stop := start(t, Config{Engine: back})
		defer stop()
		synctest.Wait()
		began := time.Now()
		sub, err := api.Submit(t.Context(), change("db1", "10"))
		if err != nil || sub.Intent.State != staging.Succeeded || !sub.Executed {
			t.Fatalf("submission = %+v, %v", sub, err)
		}
		if took := time.Since(began); took > 1500*time.Millisecond {
			t.Fatalf("noticed after %s", took)
		}
	})
}

// Waiting is only a convenience: neither its end nor a caller who leaves may stop
// the worker.
func TestWaitingEndsButTheExecutionGoesOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newService(t, memory.New(), calm(), succeeds(29*time.Second+500*time.Millisecond))
		stop := start(t, Config{Engine: svc})
		defer stop()
		synctest.Wait()

		short, leave := 2*time.Second, 5*time.Second
		began := time.Now()
		req := change("db1", "10")
		req.Wait = &short
		sub, err := svc.Submit(t.Context(), req)
		if err != nil || !sub.Running() || sub.Executed || sub.Message == "" || time.Since(began) != short {
			t.Fatalf("submission = %+v, %v after %s", sub, err, time.Since(began))
		}
		// A repeated submission waits for the same execution.
		if sub, err = svc.Submit(t.Context(), change("db1", "10")); err != nil || !sub.Replayed || sub.Intent.State != staging.Succeeded {
			t.Fatalf("replay = %+v, %v", sub, err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), leave)
		defer cancel()
		began = time.Now()
		if sub, err = svc.Submit(ctx, change("db2", "10")); err != nil || !sub.Running() || time.Since(began) != leave {
			t.Fatalf("submission = %+v, %v after %s", sub, err, time.Since(began))
		}
		time.Sleep(time.Minute)
		if sub, err = svc.Status(t.Context(), change("db2", "10").Binding, "act_db2"); err != nil || sub.Intent.State != staging.Succeeded {
			t.Fatalf("status = %+v, %v", sub, err)
		}
	})
}

// A crash between claim and execution costs time but nothing else.
func TestWorkerTakesOverAbandonedActions(t *testing.T) {
	quiet(t)
	synctest.Test(t, func(t *testing.T) {
		store := memory.New()
		dead := newService(t, store, calm(), succeeds(0))
		var sent atomic.Int32
		alive := newService(t, store, calm(), func(context.Context, executor.Request) (json.RawMessage, error) {
			sent.Add(1)
			return json.RawMessage(`{}`), nil
		})
		none := time.Duration(0)
		req := change("db1", "10")
		req.Wait = &none
		if _, err := dead.Submit(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if claimed, err := dead.Claim(t.Context(), 1); err != nil || len(claimed) != 1 {
			t.Fatalf("claimed %v, %v", claimed, err)
		}
		stop := start(t, Config{Engine: alive})
		time.Sleep(50 * time.Second)
		stop()
		if it, err := store.GetIntent(t.Context(), "acme", "act_db1"); err != nil || it.State != staging.Succeeded || it.ClaimCount != 2 || sent.Load() != 1 {
			t.Fatalf("state=%s claims=%d sent=%d err=%v", it.State, it.ClaimCount, sent.Load(), err)
		}
	})
}

// Replicas compete for the same rows of a real database. Every action must be sent
// exactly once, whoever took the submission and whoever claimed it.
func TestReplicasShareOneDatabase(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	const replicas, actions = 3, 60
	var mu sync.Mutex
	sent := map[string]int{}
	var services []*firewall.Service
	for range replicas {
		db, err := mysql.Open(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		db.SetMaxOpenConns(8) // the server may be shared
		svc := newService(t, mysql.New(db), calm(), func(_ context.Context, r executor.Request) (json.RawMessage, error) {
			mu.Lock()
			defer mu.Unlock()
			sent[r.Envelope.ActionID]++
			return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
		})
		services = append(services, svc)
		t.Cleanup(start(t, Config{Engine: svc, Poll: 20 * time.Millisecond}))
	}
	var calls sync.WaitGroup
	for i := range actions {
		for n := range 2 { // every action is submitted twice, to different replicas
			calls.Go(func() {
				req := change(fmt.Sprintf("%d_%d", i, n), "10")
				req.Action.Target.ID = fmt.Sprintf("db_%d", i)
				sub, err := services[(i+n)%replicas].Submit(t.Context(), req)
				if err != nil || sub.Intent.State != staging.Succeeded || string(sub.ExecutionResult) == "" {
					t.Errorf("action %d: %s %s, %v", i, sub.Intent.State, sub.Intent.FailureReason, err)
				}
			})
		}
	}
	calls.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != actions {
		t.Errorf("%d actions were sent, want %d", len(sent), actions)
	}
	for id, n := range sent {
		if n != 1 {
			t.Errorf("%s was sent %d times", id, n)
		}
	}
}
