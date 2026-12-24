package loadgen

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
)

func TestCheckFindsBrokenPromises(t *testing.T) {
	entry := func(names ...string) (out []demobackend.Execution) {
		for _, name := range names {
			out = append(out, demobackend.Execution{TargetID: name})
		}
		return out
	}
	one := func(name string, st staging.State, tweak func(*order)) *order {
		o := &order{refund: refund{order: name, amount: 100}, states: map[string]staging.State{"act_" + name: st}}
		if tweak != nil {
			tweak(o)
		}
		return o
	}
	good := one("good", staging.Succeeded, nil)
	for _, c := range []struct {
		name     string
		order    *order
		received []string
		applied  []string
		limit    int64
		want     string // "" is no problem
	}{
		{"rejected", one("a", staging.Rejected, nil), nil, nil, 1000, ""},
		{"refused, then executed", one("a", staging.Rejected, func(o *order) { o.states["act_2"] = staging.Succeeded }), []string{"a"}, []string{"a"}, 1000, ""},
		{"approved", one("a", staging.Succeeded, func(o *order) { o.approval, o.approved = true, true }), []string{"a"}, []string{"a"}, 1000, ""},
		{"sent twice", one("a", staging.Succeeded, nil), []string{"a", "a"}, []string{"a"}, 1000, "a was sent 2 times"},
		{"applied twice", one("a", staging.Succeeded, nil), []string{"a", "a"}, []string{"a", "a"}, 1000, "a was applied 2 times"},
		{"applied and rejected", one("a", staging.Rejected, nil), []string{"a"}, []string{"a"}, 1000, "a was applied 1 times, but"},
		{"succeeded without effect", one("a", staging.Succeeded, nil), []string{"a"}, nil, 1000, "a was applied 0 times, but"},
		{"two successes", one("a", staging.Succeeded, func(o *order) { o.states["act_2"] = staging.Succeeded }), []string{"a"}, []string{"a"}, 1000, "a was applied 1 times, but"},
		{"no approval", one("a", staging.Succeeded, func(o *order) { o.approval = true }), []string{"a"}, []string{"a"}, 1000, "without an approval"},
		{"undecided", one("a", staging.Unknown, nil), []string{"a"}, []string{"a"}, 1000, "no final state"},
		{"never answered", one("a", "", func(o *order) { clear(o.states) }), nil, nil, 1000, "no final state"},
		{"over the limit", one("a", staging.Succeeded, nil), []string{"a"}, []string{"a"}, 199, "more than the limit of 199"},
		{"unknown order", one("a", staging.Rejected, nil), []string{"x"}, nil, 1000, "x was sent, but nobody"},
	} {
		seen := demobackend.Journal{Received: entry(append(c.received, "good")...), Applied: entry(append(c.applied, "good")...)}
		got := strings.Join(check([]*order{good, c.order}, seen, c.limit), "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := check([]*order{one("a", staging.Rejected, nil)}, demobackend.Journal{}, 1); len(got) != 1 {
		t.Errorf("a run without any execution = %v", got)
	}
}

func TestLatency(t *testing.T) {
	var all []time.Duration
	for i := 100; i > 0; i-- {
		all = append(all, time.Duration(i)*time.Millisecond)
	}
	if l := latencyOf(all); l.P50 != 50*time.Millisecond || l.P99 != 99*time.Millisecond || l.Max != 100*time.Millisecond || l.Count != 100 {
		t.Errorf("%+v", l)
	}
	if l := latencyOf(all[:1]); l.P50 != l.Max || latencyOf(nil) != (Latency{}) {
		t.Errorf("%+v", l)
	}
}

func TestOnlyThisMachineAndOwnDatabases(t *testing.T) {
	for address, ok := range map[string]bool{
		"http://127.0.0.1:8080": true, "http://localhost:1": true, "[::1]:3306": true, "127.0.0.1:3306": true,
		"http://10.0.0.1:8080": false, "https://gateway.example": false, "mysql:3306": false, "0.0.0.0:80": false, ":8090": false, "": false,
		"http://localhost.example": false, "http://127.0.0.1@example.com": false,
	} {
		if err := CheckLoopback(address); (err == nil) != ok {
			t.Errorf("%q: %v", address, err)
		}
	}
	for _, name := range []string{"", "action_firewall", "af_load_", "af_load_A", "xaf_load_1", "af_load_`x"} {
		// Refused before anything is connected.
		if err := OwnDatabase(t.Context(), "u:p@tcp(192.0.2.1:1)/"+name); err == nil || !strings.Contains(err.Error(), "one of its own") {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestDumpPosition(t *testing.T) {
	for _, text := range []string{
		"--\n-- CHANGE REPLICATION SOURCE TO SOURCE_LOG_FILE='binlog.000007', SOURCE_LOG_POS=1234;\n",
		"-- CHANGE MASTER TO MASTER_LOG_FILE='binlog.000007', MASTER_LOG_POS=1234;\n",
	} {
		if p, err := dumpPosition([]byte(text)); err != nil || p != (position{"binlog.000007", 1234}) {
			t.Errorf("%+v, %v", p, err)
		}
	}
	if _, err := dumpPosition([]byte("CREATE TABLE x")); err == nil {
		t.Error("a dump without a position was accepted")
	}
}

func newSetup(t *testing.T, callers int, limit int64) (Setup, *Downstream, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSetup("http://"+ln.Addr().String(), callers, limit)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := s.ServeBackend(ln)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.Close)
	dir := t.TempDir()
	if err := s.Write(dir); err != nil {
		t.Fatal(err)
	}
	if back, err := ReadSetup(dir); err != nil || back.Secret != s.Secret || back.ActorLimit != limit {
		t.Fatalf("ReadSetup = %+v, %v", back, err)
	}
	return s, backend, dir
}

// The gateway of this test runs in the same process and forgets everything.
func TestRunAgainstAGateway(t *testing.T) {
	s, backend, dir := newSetup(t, 4, 2000)
	bundles, err := bundle.Load(filepath.Join(dir, "actions"), bundle.Options{})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := firewall.New(firewall.Config{
		Store: memory.New(), Queued: true, SyncWait: -1,
		IdempotencySecret: []byte(s.secret("idempotency")), ApprovalSecret: []byte(s.secret("approval")), CredentialSecret: s.credentials(),
	})
	if err != nil {
		t.Fatal(err)
	}
	b := bundles[0]
	provider := facts.HTTPProvider{Endpoint: b.Facts.Endpoint, Token: s.secret("facts"), Protocol: b.Facts.Protocol, SendArguments: b.Facts.SendArguments,
		Rules: facts.Rules{MaxAge: time.Minute, MaxSkew: time.Second, RequireAll: true}}
	send := executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: b.Executor.Endpoint}, QueryEndpoint: b.Executor.QueryEndpoint, VerifiesCredential: true}
	if err := svc.RegisterBundle(b, provider, send, nil); err != nil {
		t.Fatal(err)
	}
	callers := map[string]identity.Binding{}
	for i := range s.Callers {
		callers[s.callerToken(i)] = identity.Binding{TenantID: tenant, Actor: envelope.Principal{Type: "user", ID: callerID(i)}}
	}
	callerAuth, err := identity.NewStaticAPIKeys(callers)
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		s.approverToken(): {ApproverID: approver, TenantID: tenant, AllowedRoutes: []string{"finance"}, CanManage: true}})
	if err != nil {
		t.Fatal(err)
	}
	server, err := api.New(api.Options{Service: svc, CallerAuth: callerAuth, ApproverAuth: approverAuth})
	if err != nil {
		t.Fatal(err)
	}
	gateway := httptest.NewServer(server.Handler())
	defer gateway.Close()
	work, err := worker.New(worker.Config{Engine: svc, Poll: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	go work.Run(t.Context())

	l := Load{Gateways: []string{gateway.URL}, Clients: 8, Actions: 80, Approvals: 0.3, Repeats: 0.4, Hot: 0.3, Settle: 20 * time.Second, Seed: 3}
	rep, err := Run(t.Context(), s, l, backend.Backend)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Problems) > 0 || len(rep.Errors) > 0 {
		t.Errorf("problems %q, errors %v", rep.Problems, rep.Errors)
	}
	if rep.Succeeded == 0 || rep.Limited == 0 || rep.Rejected == 0 || rep.Replays == 0 || rep.Undecided != 0 || rep.Approve.Count == 0 || rep.PerSecond <= 0 {
		t.Errorf("the load did not do everything: %+v", rep)
	}
	if n := len(backend.Journal().Applied); n != rep.Succeeded {
		t.Errorf("%d applied, %d succeeded", n, rep.Succeeded)
	}

	if err := (Load{}).check(); err == nil {
		t.Error("an empty load was accepted")
	}
}

// An action that ended without an effect does not block its repetition, any other does.
func TestWhatMayBeAcceptedAgain(t *testing.T) {
	for _, c := range []struct {
		name string
		ids  []string // of the answers to the three submissions
		ends map[string]staging.State
		want string // "" is no problem
	}{
		{"a replay", []string{"a", "a", "a"}, map[string]staging.State{"a": staging.Succeeded}, ""},
		{"after a success", []string{"a", "a", "b"}, map[string]staging.State{"a": staging.Succeeded, "b": staging.Succeeded}, "was accepted again as b"},
		{"while nobody knows", []string{"a", "a", "b"}, map[string]staging.State{"a": staging.Unknown, "b": staging.Succeeded}, "was accepted again as b"},
		{"not sent in time", []string{"a", "a", "b"}, map[string]staging.State{"a": staging.Failed, "b": staging.Succeeded}, ""},
		{"expired", []string{"a", "a", "b"}, map[string]staging.State{"a": staging.Expired, "b": staging.Succeeded}, ""},
		{"two at once", []string{"a", "b", "b"}, map[string]staging.State{"a": staging.Succeeded, "b": staging.Succeeded}, "was accepted as two actions"},
		{"the second after the first had failed", []string{"a", "b", "b"}, map[string]staging.State{"a": staging.Failed, "b": staging.Succeeded}, ""},
	} {
		var mu sync.Mutex
		submissions := 0
		gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			id, state, replayed := filepath.Base(req.URL.Path), staging.Approved, false
			if req.Method == http.MethodPost {
				id = c.ids[submissions]
				replayed = slices.Contains(c.ids[:submissions], id)
				submissions++
			} else {
				state = c.ends[id]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"action_id": id, "state": state, "replayed": replayed})
		}))
		r := &run{Load: Load{Gateways: []string{gateway.URL}, Settle: 5 * time.Second}, client: newClient(Setup{}, 1), errors: map[string]int{}}
		r.live(t.Context(), &order{refund: refund{order: "o"}, repeat: true, states: map[string]staging.State{}})
		gateway.Close()
		if got := strings.Join(r.problems, "\n"); (c.want == "") != (got == "") || !strings.Contains(got, c.want) || submissions != 3 {
			t.Errorf("%s: %q after %d submissions, want %q", c.name, got, submissions, c.want)
		}
	}
}

func TestTheUnguardedErrorIsRecognized(t *testing.T) {
	r := Rehearsal{Backend: &Downstream{Backend: demobackend.New("t", nil)}}
	if err := r.verify([]string{"x"}); err == nil || errors.Is(err, ErrSentTwice) {
		t.Errorf("an order without an effect = %v", err)
	}
}

func TestSetupFilesArePrivate(t *testing.T) {
	_, _, dir := newSetup(t, 1, 1)
	raw, err := os.ReadFile(filepath.Join(dir, "gateway.env"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(raw)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); !ok || name == "" || value == "" {
			t.Errorf("gateway.env has the line %q", line)
		}
	}
	if !strings.Contains(string(raw), fmt.Sprintf("ACTION_FIREWALL_ACTIONS_DIR=%s", filepath.Join(dir, "actions"))) {
		t.Error("gateway.env does not name the bundles")
	}
}
