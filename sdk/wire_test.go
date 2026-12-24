package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
	"github.com/ZhangX-Byte/action-firewall/sdk"
)

// The tests here let the real code of the gateway talk to the handlers of this package.
// The formats exist twice, and this is what keeps them the same.

const (
	oldSecret = "old-secret-0123456789-0123456789-0123"
	newSecret = "new-secret-0123456789-0123456789-0123"
	factToken = "fact-token-0123456789"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ring(t *testing.T, current, previous string) *keys.Ring {
	t.Helper()
	r, err := keys.NewRing([]byte(current), []byte(previous))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The package may be imported by anybody: it needs the standard library only, which also
// means that no internal type can be in it.
func TestOnlyTheStandardLibrary(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(out)); len(got) != 1 || !strings.HasSuffix(got[0], "/sdk") {
		t.Errorf("not in the standard library: %v", got)
	}
}

// fields lists the JSON fields of a struct with their kinds.
func fields(v any) map[string]string {
	out := map[string]string{}
	var add func(reflect.Type)
	add = func(typ reflect.Type) {
		for i := range typ.NumField() {
			f := typ.Field(i)
			tag, isJSON := f.Tag.Lookup("json")
			if f.Anonymous && !isJSON {
				add(f.Type)
			} else if tag != "-" {
				kind := f.Type.Kind().String()
				if f.Type == reflect.TypeFor[json.RawMessage]() {
					kind = "any" // the gateway has any where a schema is made of it
				}
				if f.Type.Kind() == reflect.Interface {
					kind = "any"
				}
				out[tag] = kind
			}
		}
	}
	add(reflect.TypeOf(v))
	return out
}

func TestTheTypesHaveTheFieldsOfTheGateway(t *testing.T) {
	for name, pair := range map[string][2]any{
		"status":     {sdk.ActionStatus{}, firewall.ActionStatus{}},
		"submission": {sdk.Action{}, envelope.UntrustedAction{}},
		"tool":       {sdk.Tool{}, envelope.ToolRef{}},
		"target":     {sdk.Target{}, envelope.TargetRef{}},
		"result":     {sdk.ResultMessage{}, firewall.ResultMessage{}},
		"approval":   {sdk.ApprovalMessage{}, firewall.ApprovalRequest{}},
		"route":      {sdk.ApprovalRoute{}, firewall.ApprovalRoute{}},
	} {
		if ours, theirs := fields(pair[0]), fields(pair[1]); !reflect.DeepEqual(ours, theirs) {
			t.Errorf("%s:\n%v\n%v", name, ours, theirs)
		}
	}
	for ours, theirs := range map[sdk.State]staging.State{
		sdk.StateCreated: staging.Created, sdk.StatePendingApproval: staging.PendingApproval, sdk.StateApproved: staging.Approved,
		sdk.StateRechecking: staging.Rechecking, sdk.StateExecuting: staging.Executing, sdk.StateSucceeded: staging.Succeeded,
		sdk.StateFailed: staging.Failed, sdk.StateRejected: staging.Rejected, sdk.StateExpired: staging.Expired,
		sdk.StateQuarantined: staging.Quarantined, sdk.StateUnknown: staging.Unknown,
	} {
		if string(ours) != string(theirs) {
			t.Errorf("%s is not %s", ours, theirs)
		}
	}
}

func TestKeysAreThoseOfTheGateway(t *testing.T) {
	k := must(sdk.NewKeys(newSecret, oldSecret))
	theirs := ring(t, newSecret, oldSecret).Keys()
	if ids := k.IDs(); len(ids) != 2 || ids[0] != theirs[0].ID() || ids[1] != theirs[1].ID() {
		t.Errorf("ids = %v", ids)
	}
	if s := fmt.Sprintf("%v %+v %#v %s", k, k, k, sdk.Executor{Keys: k}.Keys); strings.Contains(s, "secret-") || !strings.Contains(s, theirs[0].ID()) {
		t.Errorf("printed as %s", s)
	}
	for _, pair := range [][2]string{{"", ""}, {"short", ""}, {newSecret, "short"}, {newSecret, newSecret}} {
		if _, err := sdk.NewKeys(pair[0], pair[1]); err == nil {
			t.Errorf("%q is accepted", pair)
		}
	}
}

func TestFactsForTheRealProvider(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	var asked sdk.FactsRequest
	var known sdk.Facts
	var failure error
	h := must(sdk.FactProvider{Token: factToken, Now: func() time.Time { return now }, Logger: quiet, Lookup: func(_ context.Context, q sdk.FactsRequest) (sdk.Facts, error) {
		asked = q
		return known, failure
	}}.Handler())
	srv := httptest.NewServer(h)
	defer srv.Close()
	provider := facts.HTTPProvider{Endpoint: srv.URL, Token: factToken, Protocol: facts.ProtocolV2, SendArguments: []string{"reason"},
		Rules: facts.Rules{MaxAge: time.Minute, MaxSkew: 5 * time.Second, RequireAll: true}, Now: func() time.Time { return now }}
	q := facts.Query{TenantID: "shop", Target: envelope.TargetRef{Type: "customer", ID: "cust_1"}, RequestedFacts: []string{"active", "orders"},
		ActionID: "act_1", ActionHash: "hash_1", Tool: envelope.ToolRef{Name: "send_voucher", Version: "1"}, Arguments: json.RawMessage(`{"amount":80,"reason":"<late>"}`)}

	known = sdk.Facts{Version: "7", Values: map[string]any{"active": true, "orders": 3, "email": "not requested"}}
	snap, err := facts.Fetch(t.Context(), provider, q)
	if err != nil {
		t.Fatal(err)
	}
	if snap.SourceVersion != "7" || !reflect.DeepEqual(snap.Facts, map[string]any{"active": true, "orders": int64(3)}) || !snap.ObservedAt.Equal(now) {
		t.Errorf("snapshot = %+v", snap)
	}
	var arguments map[string]string
	if err := json.Unmarshal(asked.Arguments, &arguments); err != nil || arguments["reason"] != "<late>" || len(arguments) != 1 {
		t.Errorf("arguments = %s", asked.Arguments)
	}
	if asked.TenantID != "shop" || asked.Target != (sdk.Target{Type: "customer", ID: "cust_1"}) || asked.ActionID != "act_1" || asked.ActionHash != "hash_1" ||
		asked.Tool != (sdk.Tool{Name: "send_voucher", Version: "1"}) || !reflect.DeepEqual(asked.Requested, q.RequestedFacts) {
		t.Errorf("asked = %+v", asked)
	}

	for name, tc := range map[string]struct {
		facts sdk.Facts
		err   error
		want  string
	}{
		"missing fact":  {facts: sdk.Facts{Version: "7", Values: map[string]any{"active": true}}, want: "HTTP 500"},
		"no version":    {facts: sdk.Facts{Values: known.Values}, want: "HTTP 500"},
		"no header":     {facts: sdk.Facts{Version: "a\nb", Values: known.Values}, want: "HTTP 500"},
		"no JSON":       {facts: sdk.Facts{Version: "7", Values: map[string]any{"active": func() {}, "orders": 1}}, want: "HTTP 500"},
		"stale":         {facts: sdk.Facts{Version: "7", Values: known.Values, ObservedAt: now.Add(-time.Hour)}, want: "stale"},
		"not found":     {err: fmt.Errorf("customer: %w", sdk.ErrNotFound), want: "HTTP 404"},
		"broken lookup": {err: errors.New("database is down"), want: "HTTP 500"},
	} {
		known, failure = tc.facts, tc.err
		if _, err := facts.Fetch(t.Context(), provider, q); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	known, failure = sdk.Facts{Version: "7", Values: map[string]any{"active": true, "orders": 3}}, nil
	other := provider
	other.Token = "another-token"
	if _, err := facts.Fetch(t.Context(), other, q); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong token: %v", err)
	}
	other = provider
	other.Protocol, other.SendArguments = facts.ProtocolV1, nil
	if _, err := facts.Fetch(t.Context(), other, q); err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("facts/v1: %v", err)
	}
}

// service is an executor behind real HTTP, with a clock and a ledger that can fail.
type service struct {
	t       *testing.T
	ledger  *brokenLedger
	effects atomic.Int32
	do      func(context.Context, sdk.Execution) (any, error)
	offset  atomic.Int64 // of the clock
	to      executor.HTTPQueryExecutor
	got     sdk.Execution
}

type brokenLedger struct {
	*sdk.MemoryLedger
	begin, finish, find error
	afterBegin          func()
}

func (l *brokenLedger) Begin(ctx context.Context, r sdk.Record) (sdk.Record, bool, error) {
	if l.begin != nil {
		return sdk.Record{}, false, l.begin
	}
	if l.afterBegin != nil {
		defer l.afterBegin()
	}
	return l.MemoryLedger.Begin(ctx, r)
}

func (l *brokenLedger) Finish(ctx context.Context, r sdk.Record) error {
	if l.finish != nil {
		return l.finish
	}
	return l.MemoryLedger.Finish(ctx, r)
}

func (l *brokenLedger) Find(ctx context.Context, tenant, key string) (sdk.Record, bool, error) {
	if l.find != nil {
		return sdk.Record{}, false, l.find
	}
	return l.MemoryLedger.Find(ctx, tenant, key)
}

func (s *service) now() time.Time { return time.Now().Add(time.Duration(s.offset.Load())) }

func newService(t *testing.T, k *sdk.Keys) *service {
	t.Helper()
	s := &service{t: t, ledger: &brokenLedger{MemoryLedger: sdk.NewMemoryLedger()}}
	s.do = func(context.Context, sdk.Execution) (any, error) {
		return map[string]any{"code": 7, "error": "in the result"}, nil
	}
	execute, query, err := sdk.Executor{Keys: k, Ledger: s.ledger, Now: s.now, Logger: quiet, Execute: func(ctx context.Context, e sdk.Execution) (any, error) {
		s.effects.Add(1)
		s.got = e
		return s.do(ctx, e)
	}}.Handlers()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/execute", execute)
	mux.Handle("/query", query)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s.to = executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: srv.URL + "/execute"}, QueryEndpoint: srv.URL + "/query", VerifiesCredential: true}
	return s
}

// attempt is one attempt of one action as the gateway makes it.
type attempt struct {
	id, hash, key string
	expires       time.Time
}

func at(id string) attempt {
	return attempt{id: id, hash: "hash_1", key: "key_1", expires: time.Now().Add(time.Minute)}
}

func (a attempt) scope(purpose string) executor.CredentialScope {
	return executor.CredentialScope{TenantID: "shop", ActionID: "act_" + a.id, AttemptID: "att_" + a.id, Tool: "send_voucher",
		Target: envelope.TargetRef{Type: "customer", ID: "cust_1"}, ActionHash: a.hash, ExpiresAt: a.expires, Purpose: purpose}
}

func (s *service) request(r *keys.Ring, a attempt, purpose string) executor.Request {
	s.t.Helper()
	credential, keyID, err := executor.IssueCredentialWith(r, a.scope(purpose))
	if err != nil {
		s.t.Fatal(err)
	}
	return executor.Request{ActionHash: a.hash, IdempotencyKey: a.key, FactSourceVersion: "7", AttemptID: "att_" + a.id, Credential: credential, CredentialKeyID: keyID,
		Envelope: envelope.ActionEnvelope{ActionID: "act_" + a.id, TrustedContext: envelope.TrustedContext{TenantID: "shop", Actor: envelope.Principal{Type: "user", ID: "mia"}},
			Action: envelope.UntrustedAction{Tool: envelope.ToolRef{Name: "send_voucher", Version: "1"}, Target: envelope.TargetRef{Type: "customer", ID: "cust_1"}, Arguments: json.RawMessage(`{"amount":80}`)}}}
}

func (s *service) execute(r *keys.Ring, a attempt) executor.Outcome {
	s.t.Helper()
	return executor.Run(s.t.Context(), s.to, s.request(r, a, executor.PurposeExecute))
}

func (s *service) query(r *keys.Ring, a attempt) executor.QueryResult {
	s.t.Helper()
	scope := a.scope(executor.PurposeQuery)
	scope.ExpiresAt = s.now().Add(time.Minute)
	credential, keyID, err := executor.IssueCredentialWith(r, scope)
	if err != nil {
		s.t.Fatal(err)
	}
	return executor.RunQuery(s.t.Context(), s.to, executor.QueryRequest{TenantID: "shop", ActionID: "act_" + a.id, AttemptID: "att_" + a.id,
		IdempotencyKey: a.key, ActionHash: a.hash, Credential: credential, CredentialKeyID: keyID})
}

func (s *service) want(name string, out executor.Outcome, state staging.State, reason string, effects int32) {
	s.t.Helper()
	if out.State != state || out.FailureReason != reason || s.effects.Load() != effects {
		s.t.Errorf("%s: %s %s %s after %d effects, want %s %s after %d", name, out.State, out.FailureReason, out.Result, s.effects.Load(), state, reason, effects)
	}
}

func (s *service) wantQuery(name string, got executor.QueryResult, status executor.QueryStatus) {
	s.t.Helper()
	if got.Status != status {
		s.t.Errorf("%s: %s %s, want %s", name, got.Status, got.Reason, status)
	}
}

func TestAnExecutionIsAppliedOnceAndRepeated(t *testing.T) {
	r := ring(t, newSecret, "")
	s := newService(t, must(sdk.NewKeys(newSecret, "")))
	a := at("1")
	s.wantQuery("before", s.query(r, a), executor.QueryNotApplied)
	first := s.execute(r, a)
	s.want("first", first, staging.Succeeded, "", 1)
	if want := (sdk.Execution{TenantID: "shop", ActionID: "act_1", AttemptID: "att_1", IdempotencyKey: "key_1", ActionHash: "hash_1", ActorID: "mia", FactVersion: "7",
		Tool: sdk.Tool{Name: "send_voucher", Version: "1"}, Target: sdk.Target{Type: "customer", ID: "cust_1"}, Arguments: json.RawMessage(`{"amount":80}`)}); !reflect.DeepEqual(s.got, want) {
		t.Errorf("execution = %+v", s.got)
	}
	again := s.execute(r, a)
	s.want("again", again, staging.Succeeded, "", 1)
	if string(first.Result) != string(again.Result) || !strings.Contains(string(first.Result), "in the result") {
		t.Errorf("receipts: %s and %s", first.Result, again.Result)
	}
	s.want("another attempt", s.execute(r, at("2")), staging.Succeeded, "", 1)
	other := at("3")
	other.hash = "hash_2"
	s.want("another action with this key", s.execute(r, other), staging.Failed, "DOWNSTREAM_VERSION_CONFLICT", 1)
	if q := s.query(r, a); q.Status != executor.QueryApplied || !strings.Contains(string(q.Detail), "in the result") {
		t.Errorf("query = %+v", q)
	}
	s.wantQuery("query for another action", s.query(r, other), executor.QueryIndeterminate)

	// A proxy may repeat a request late. A refusal would mean that nothing has happened.
	s.offset.Store(int64(2 * time.Minute))
	s.want("again after the expiry", s.execute(r, a), staging.Succeeded, "", 1)
}

func TestRefusalsAndUnknownResults(t *testing.T) {
	r := ring(t, newSecret, "")
	s := newService(t, must(sdk.NewKeys(newSecret, "")))
	s.do = func(context.Context, sdk.Execution) (any, error) {
		return nil, fmt.Errorf("wrapped: %w", sdk.Refuse("customer is blocked"))
	}
	refused := s.execute(r, at("1"))
	s.want("refused", refused, staging.Failed, "DOWNSTREAM_REJECTED", 1)
	if !strings.Contains(string(refused.Result), "customer is blocked") {
		t.Errorf("result = %s", refused.Result)
	}
	s.want("the refusal again", s.execute(r, at("1")), staging.Failed, "DOWNSTREAM_REJECTED", 1)
	s.wantQuery("refused", s.query(r, at("1")), executor.QueryRejected)
	s.wantQuery("the next attempt before it arrives", s.query(r, at("2")), executor.QueryNotApplied)

	s.do = func(context.Context, sdk.Execution) (any, error) { return nil, sdk.ErrVersionConflict }
	s.want("stale", s.execute(r, at("2")), staging.Failed, "DOWNSTREAM_VERSION_CONFLICT", 2)
	s.want("stale again", s.execute(r, at("2")), staging.Failed, "DOWNSTREAM_VERSION_CONFLICT", 2)

	s.do = func(context.Context, sdk.Execution) (any, error) {
		return nil, errors.New("connection to the bank lost")
	}
	s.want("nobody knows", s.execute(r, at("3")), staging.Unknown, "DOWNSTREAM_TIMEOUT", 3)
	s.wantQuery("nobody knows", s.query(r, at("3")), executor.QueryInProgress)
	s.want("the same again", s.execute(r, at("3")), staging.Unknown, "DOWNSTREAM_PENDING", 3)
	s.want("another attempt", s.execute(r, at("4")), staging.Unknown, "DOWNSTREAM_PENDING", 3)
	s.wantQuery("another attempt", s.query(r, at("4")), executor.QueryIndeterminate)
	// This one was not applied, whatever became of the other one.
	late := at("4")
	late.expires = time.Now().Add(-time.Second)
	s.want("another attempt after its expiry", s.execute(r, late), staging.Failed, "DOWNSTREAM_REJECTED", 3)

	panics := at("5")
	panics.key = "key_5"
	s.do = func(context.Context, sdk.Execution) (any, error) { panic(http.ErrAbortHandler) }
	s.want("panic", s.execute(r, panics), staging.Unknown, "DOWNSTREAM_TIMEOUT", 4)
	s.wantQuery("panic", s.query(r, panics), executor.QueryInProgress)

	huge := at("6")
	huge.key = "key_6"
	s.do = func(context.Context, sdk.Execution) (any, error) { return strings.Repeat("<", 60<<10), nil }
	out := s.execute(r, huge)
	s.want("a result that is too large", out, staging.Succeeded, "", 5)
	if q := s.query(r, huge); len(out.Result) > 200 || q.Status != executor.QueryApplied || len(q.Detail) > 200 {
		t.Errorf("a result that is too large was kept: %d bytes, then %d", len(out.Result), len(q.Detail))
	}
}

func TestAFailingLedger(t *testing.T) {
	r, broken := ring(t, newSecret, ""), errors.New("database is down")
	s := newService(t, must(sdk.NewKeys(newSecret, "")))
	s.ledger.begin = broken
	s.want("begin", s.execute(r, at("1")), staging.Unknown, "DOWNSTREAM_TIMEOUT", 0)
	s.ledger.begin, s.ledger.find = nil, broken
	s.wantQuery("find", s.query(r, at("1")), executor.QueryIndeterminate)
	expired := at("1")
	expired.expires = time.Now().Add(-time.Second)
	s.want("find for an expired credential", s.execute(r, expired), staging.Unknown, "DOWNSTREAM_TIMEOUT", 0)
	s.ledger.find, s.ledger.finish = nil, broken
	s.want("finish", s.execute(r, at("1")), staging.Succeeded, "", 1)
	s.want("a repetition that knows nothing of the end", s.execute(r, at("1")), staging.Unknown, "DOWNSTREAM_PENDING", 1)
}

func TestCredentialsOfTheGateway(t *testing.T) {
	r := ring(t, newSecret, "")
	s := newService(t, must(sdk.NewKeys(newSecret, oldSecret)))
	expired := at("1")
	expired.expires = time.Now().Add(-time.Second)
	s.want("expired", s.execute(r, expired), staging.Failed, "DOWNSTREAM_REJECTED", 0)
	s.want("unknown secret", s.execute(ring(t, "another-"+newSecret, ""), at("1")), staging.Failed, "DOWNSTREAM_REJECTED", 0)
	for name, edit := range map[string]func(*executor.Request){
		"query credential": func(q *executor.Request) { *q = s.request(r, at("1"), executor.PurposeQuery) },
		"none":             func(q *executor.Request) { q.Credential = "" },
		"another action":   func(q *executor.Request) { q.Envelope.ActionID = "act_9" },
		"another target":   func(q *executor.Request) { q.Envelope.Action.Target.ID = "cust_9" },
		"another tool":     func(q *executor.Request) { q.Envelope.Action.Tool.Name = "refund_order" },
		"another hash":     func(q *executor.Request) { q.ActionHash = "hash_9" },
		"changed":          func(q *executor.Request) { q.Credential = "A" + q.Credential },
		"wrong key id":     func(q *executor.Request) { q.CredentialKeyID = "0123456789abcdef" },
		"no key":           func(q *executor.Request) { q.IdempotencyKey = "" },
	} {
		q := s.request(r, at("1"), executor.PurposeExecute)
		edit(&q)
		s.want(name, executor.Run(t.Context(), s.to, q), staging.Failed, "DOWNSTREAM_REJECTED", 0)
	}
	// The header is what a proxy or a framework may look at, so it has to say the same.
	for name, header := range map[string][]string{"no header": nil, "another header": {"key_9"}} {
		to := s.to
		to.Client = &http.Client{Transport: roundTripper(func(q *http.Request) (*http.Response, error) {
			q = q.Clone(q.Context())
			q.Header["Idempotency-Key"] = header
			return http.DefaultTransport.RoundTrip(q)
		})}
		s.want(name, executor.Run(t.Context(), to, s.request(r, at("1"), executor.PurposeExecute)), staging.Failed, "DOWNSTREAM_REJECTED", 0)
	}
	s.wantQuery("query with another secret", s.query(ring(t, "another-"+newSecret, ""), at("1")), executor.QueryIndeterminate)
	s.wantQuery("nothing was recorded", s.query(r, at("1")), executor.QueryNotApplied)

	// Both secrets count while one is replaced, also those of gateways that send no key id.
	s.want("previous secret", s.execute(ring(t, oldSecret, ""), at("1")), staging.Succeeded, "", 1)
	old := at("2")
	old.key = "key_2"
	q := s.request(ring(t, oldSecret, ""), old, executor.PurposeExecute)
	q.CredentialKeyID = ""
	s.want("no key id", executor.Run(t.Context(), s.to, q), staging.Succeeded, "", 2)
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNothingIsAppliedAfterTheExpiry(t *testing.T) {
	r := ring(t, newSecret, "")
	s := newService(t, must(sdk.NewKeys(newSecret, "")))
	s.ledger.afterBegin = func() { s.offset.Store(int64(2 * time.Minute)) }
	s.want("begin was slow", s.execute(r, at("1")), staging.Failed, "DOWNSTREAM_REJECTED", 0)
	s.wantQuery("begin was slow", s.query(r, at("1")), executor.QueryRejected)
	s.ledger.afterBegin = nil
	s.offset.Store(0)
	s.want("the next attempt", s.execute(r, at("2")), staging.Succeeded, "", 1)
}

func TestTheGatewayHangsUpAndTheRequestComesTwice(t *testing.T) {
	r := ring(t, newSecret, "")
	s := newService(t, must(sdk.NewKeys(newSecret, "")))
	started, goOn := make(chan struct{}), make(chan struct{})
	s.do = func(ctx context.Context, _ sdk.Execution) (any, error) {
		close(started)
		<-goOn
		return "done", ctx.Err()
	}
	ctx, hangUp := context.WithCancel(t.Context())
	result := make(chan executor.Outcome)
	go func() { result <- executor.Run(ctx, s.to, s.request(r, at("1"), executor.PurposeExecute)) }()
	<-started
	var same sync.WaitGroup
	for range 5 {
		same.Go(func() { s.want("meanwhile", s.execute(r, at("1")), staging.Unknown, "DOWNSTREAM_PENDING", 1) })
	}
	same.Wait()
	s.wantQuery("meanwhile", s.query(r, at("1")), executor.QueryInProgress)
	hangUp()
	if out := <-result; out.State != staging.Unknown {
		t.Errorf("hung up: %+v", out)
	}
	close(goOn)
	deadline := time.Now().Add(5 * time.Second)
	for s.query(r, at("1")).Status != executor.QueryApplied {
		if time.Now().After(deadline) {
			t.Fatal("the execution ended with the request")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.want("afterwards", s.execute(r, at("1")), staging.Succeeded, "", 1)
}

func TestMessagesOfTheRealSender(t *testing.T) {
	var got []sdk.Message
	var failure error
	now := time.Now()
	h := must(sdk.WebhookReceiver{Keys: must(sdk.NewKeys(newSecret, oldSecret)), Now: func() time.Time { return now }, Logger: quiet, Receive: func(_ context.Context, m sdk.Message) error {
		got = append(got, m)
		return failure
	}}.Handler())
	srv := httptest.NewServer(h)
	defer srv.Close()
	body := must(json.Marshal(firewall.ResultMessage{EventID: "evt_1", Notification: firewall.Notification{ActionID: "act_1", State: staging.Succeeded}}))
	send := func(secret string) error {
		return must(webhook.New(webhook.Config{URL: srv.URL, Secret: []byte(secret)})).Send(t.Context(), "evt_1", body)
	}
	for _, secret := range []string{newSecret, oldSecret} {
		if err := send(secret); err != nil {
			t.Error(err)
		}
	}
	var m sdk.ResultMessage
	if len(got) != 2 || got[0].EventID != "evt_1" || json.Unmarshal(got[0].Body, &m) != nil || m.ActionID != "act_1" || m.State != sdk.StateSucceeded {
		t.Errorf("got %+v, %+v", got, m)
	}
	failure = errors.New("disk full")
	if err := send(newSecret); err == nil || webhook.IsPermanent(err) {
		t.Errorf("a message that was not dealt with: %v", err)
	}
	failure, got = nil, nil
	if err := send("another-" + newSecret); !webhook.IsPermanent(err) {
		t.Errorf("another secret: %v", err)
	}
	now = now.Add(6 * time.Minute)
	if err := send(newSecret); err == nil {
		t.Error("an old message was accepted")
	}
	now = time.Now()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
	req.Header.Set("X-AF-Event-Id", "evt_1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || len(got) != 0 {
		t.Errorf("unsigned: %d, %d messages", rec.Code, len(got))
	}
}

func TestClientErrorsAndWaiting(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/actions/moved":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case r.URL.Path == "/v2/actions/gone":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"IDEMPOTENCY_CONFLICT","action_id":"act_2"}`)
		case calls.Add(1) == 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"temporarily_unavailable","trace_id":"t1"}`)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"action_id": "act_1", "state": "UNKNOWN", "terminal": calls.Load() > 2 && r.URL.Path != "/v2/actions/waits"})
		}
	}))
	defer srv.Close()
	c := must(sdk.NewClient(srv.URL+"/", "token", nil))
	var e *sdk.Error
	if _, err := c.Submit(t.Context(), sdk.Action{}); !errors.As(err, &e) || e.Code != "IDEMPOTENCY_CONFLICT" || e.ActionID != "act_2" || e.HTTPStatus != 409 {
		t.Errorf("conflict: %v", err)
	}
	if s, err := c.Wait(t.Context(), "act_1"); err != nil || !s.Terminal || calls.Load() != 3 {
		t.Errorf("wait = %+v, %v after %d calls", s, err, calls.Load())
	}
	for _, id := range []string{"gone", "moved"} {
		if _, err := c.Wait(t.Context(), id); !errors.As(err, &e) {
			t.Errorf("%s: %v", id, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	if s, err := c.Wait(ctx, "waits"); !errors.Is(err, context.DeadlineExceeded) || s.State != sdk.StateUnknown {
		t.Errorf("a wait that ends early = %+v, %v", s, err)
	}
	for _, address := range []string{"", "firewall:8080", "ftp://x", "http://"} {
		if _, err := sdk.NewClient(address, "token", nil); err == nil {
			t.Errorf("%q is accepted", address)
		}
	}
}
