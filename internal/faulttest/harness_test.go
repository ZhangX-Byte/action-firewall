// Package faulttest proves that actions survive crashes. It runs the real binary as
// separate processes against MySQL and breaks them at chosen points: processes are
// killed or suspended, connections to MySQL cut, answers lost. Whatever happened,
// verify then checks the invariants of ADR 0001 section 1 from the outside, that is
// by what the downstream received, what the database holds and what was delivered.
package faulttest

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

const (
	root       = "../.."
	migrations = root + "/migrations"
	tenant     = demobackend.WorkspaceCommerce

	// The settings of every process. An execution lease is its timeout plus 20s.
	executionTimeout = 3 * time.Second
	credentialTTL    = 13 * time.Second

	// recoveryTime covers the longest way back: an execution lease (23s), the wait
	// for the first query (30s) and the polls and sweeps in between.
	recoveryTime = 80 * time.Second
)

func TestMain(m *testing.M) {
	code := m.Run()
	if built.dir != "" {
		_ = os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

var built struct {
	once      sync.Once
	dir, path string
	err       error
}

func program(t *testing.T) string {
	t.Helper()
	built.once.Do(func() {
		if built.dir, built.err = os.MkdirTemp("", "faulttest"); built.err != nil {
			return
		}
		built.path = filepath.Join(built.dir, "action-firewall"+exeSuffix)
		if out, err := exec.Command("go", "build", "-o", built.path, root+"/cmd/action-firewall").CombinedOutput(); err != nil {
			built.err = fmt.Errorf("build: %w\n%s", err, out)
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	return built.path
}

// install is one installation: a database, a downstream, a receiver of webhooks
// and the processes that a test starts.
type install struct {
	t       *testing.T
	dsn     string
	db      *sql.DB
	store   *mysql.Store
	backend *demobackend.Backend
	inbox   *inbox
	url     string // of the downstream
	env     []string
	config  []string         // the arguments that name the tool
	most    map[string]int64 // no sum of a limit may exceed it; nil without a bundle
	secrets []string         // for idempotency keys, all that were ever used
	present []string         // those of them that new processes get
	files   []string         // policy versions of all files that were deployed
	queries *queries
}

// newInstall skips the test without a database. settings are NAME=value pairs that
// all processes get. The tool is a bundle unless useFiles changes that.
func newInstall(t *testing.T, r rules, settings ...string) *install {
	t.Helper()
	in := &install{t: t, dsn: mysqltest.Database(t, migrations), most: map[string]int64{}}
	var err error
	if in.db, err = mysql.Open(t.Context(), in.dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.db.Close() })
	in.store = mysql.New(in.db)
	for _, statement := range observers {
		if _, err := in.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	factToken, credentialSecret, webhookSecret := rand.Text(), rand.Text()+rand.Text(), rand.Text()+rand.Text()
	in.backend = demobackend.New(factToken, []byte(credentialSecret))
	in.queries = &queries{next: in.backend.Handler()}
	downstream := httptest.NewServer(in.queries)
	t.Cleanup(downstream.Close)
	in.url = downstream.URL
	in.inbox = newInbox(t, []byte(webhookSecret))

	callers, approvers := map[string]any{}, map[string]any{}
	for i := range callerCount {
		callers[callerToken(i)] = map[string]any{"tenant_id": tenant, "actor": map[string]string{"type": "user", "id": caller(i)}}
	}
	for _, a := range []struct{ id, route string }{{"fin_1", "finance"}, {"fin_2", "finance"}, {"sec_1", "security"}} {
		approvers[approverToken(a.id)] = map[string]any{"approver_id": a.id, "tenant_id": tenant, "allowed_routes": []string{a.route}, "can_manage": true}
	}
	for _, id := range []string{"ann", "ben"} {
		approvers[approverToken(id)] = map[string]any{"approver_id": id, "tenant_id": tenant, "policy_admin": true}
	}
	in.env = append(os.Environ(),
		"ACTION_FIREWALL_DEMO_MODE=false", "ACTION_FIREWALL_AUTO_MIGRATE=false", "ACTION_FIREWALL_NOTIFY_CHANNELS=",
		"ACTION_FIREWALL_APPROVAL_SECRET="+rand.Text()+rand.Text(),
		"ACTION_FIREWALL_CREDENTIAL_SECRET="+credentialSecret, "ACTION_FIREWALL_FACT_TOKEN="+factToken,
		"ACTION_FIREWALL_APPROVAL_WEBHOOK_URL="+in.inbox.url, "ACTION_FIREWALL_RESULT_WEBHOOK_URL="+in.inbox.url,
		"ACTION_FIREWALL_WEBHOOK_SECRET="+webhookSecret,
		"ACTION_FIREWALL_CALLER_TOKENS="+toJSON(callers), "ACTION_FIREWALL_APPROVER_TOKENS="+toJSON(approvers),
		"ACTION_FIREWALL_EXECUTION_TIMEOUT="+executionTimeout.String(), "ACTION_FIREWALL_CREDENTIAL_TTL="+credentialTTL.String(),
		"ACTION_FIREWALL_WORKER_POLL=100ms", "ACTION_FIREWALL_SWEEP_INTERVAL=500ms", "ACTION_FIREWALL_SYNC_WAIT=20s",
	)
	in.env = append(in.env, settings...)
	in.useSecrets(rand.Text()+rand.Text(), "")
	in.deploy(r)
	return in
}

func toJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

const callerCount = 30

func caller(i int) string            { return fmt.Sprintf("user_%d", i) }
func callerToken(i int) string       { return fmt.Sprintf("caller-token-0123456789-%d", i) }
func approverToken(id string) string { return "approver-token-0123456789-" + id }

// ---------------------------------------------------------------------------
// Processes

type process struct {
	cmd    *exec.Cmd
	base   string // URL
	logs   *lockedBuffer
	exited chan struct{}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// launch starts the program. It is killed after the test.
func launch(t *testing.T, name string, env []string, args ...string) *process {
	t.Helper()
	p := &process{cmd: exec.Command(program(t), args...), logs: &lockedBuffer{}, exited: make(chan struct{})}
	p.cmd.Env, p.cmd.Stdout, p.cmd.Stderr = env, p.logs, p.logs
	ownGroup(p.cmd)
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(p.exited)
		_ = p.cmd.Wait()
	}()
	t.Cleanup(func() {
		p.kill()
		if t.Failed() {
			t.Logf("%s (pid %d):\n%s", name, p.cmd.Process.Pid, p.logs)
		}
	})
	return p
}

// serve starts a server and waits until it is ready. A proxy, if not nil, stands
// between it and MySQL.
func (in *install) serve(role string, through *proxy, settings ...string) *process {
	in.t.Helper()
	p := in.begin(role, through, settings...)
	eventually(in.t, 20*time.Second, role+" is ready", p.ready)
	return p
}

// begin starts a server and does not wait for it.
func (in *install) begin(role string, through *proxy, settings ...string) *process {
	in.t.Helper()
	dsn := in.dsn
	if through != nil {
		dsn = through.dsn(in.t, dsn)
	}
	env := append(append(in.env[:len(in.env):len(in.env)], "ACTION_FIREWALL_MYSQL_DSN="+dsn), settings...)
	args := append([]string{"serve", "-role", role, "-addr", "127.0.0.1:0", "-audit", "off"}, in.config...)
	return launch(in.t, role, env, args...)
}

func (p *process) ready() error {
	_, rest, ok := strings.Cut(p.logs.String(), "listening on ")
	address, _, complete := strings.Cut(rest, " ")
	if !ok || !complete {
		return errors.New(p.logs.String())
	}
	p.base = "http://" + address
	res, err := http.Get(p.base + "/readyz")
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}

// kill ends the process without giving it a chance to do anything.
func (p *process) kill() {
	_ = p.cmd.Process.Kill()
	<-p.exited
}

func eventually(t *testing.T, limit time.Duration, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("not within %s: %s: %v", limit, what, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func happens(t *testing.T, what string, c <-chan struct{}) {
	t.Helper()
	happensWithin(t, 20*time.Second, what, c)
}

func happensWithin(t *testing.T, limit time.Duration, what string, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(limit):
		t.Fatalf("%s did not happen", what)
	}
}

// ---------------------------------------------------------------------------
// Requests

type answer struct {
	status int
	body   map[string]any
}

func (a answer) id() string    { s, _ := a.body["action_id"].(string); return s }
func (a answer) state() string { s, _ := a.body["state"].(string); return s }

func request(ctx context.Context, method, url, token, prefer, body string) (answer, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if prefer != "" {
		req.Header.Set("Prefer", prefer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return answer{}, err
	}
	a := answer{status: res.StatusCode}
	if err := json.Unmarshal(raw, &a.body); err != nil {
		return a, fmt.Errorf("%s %s = %d %q", method, url, res.StatusCode, raw)
	}
	return a, nil
}

// refund is one business action: a caller refunds an order of his own once.
type refund struct {
	order  string
	amount int
	by     int // caller
}

func (in *install) order(name string, amount, by int) refund {
	in.backend.AddOrder(name, caller(by), 10_000)
	return refund{name, amount, by}
}

func (r refund) body() string {
	return fmt.Sprintf(`{"tool":{"name":"refund_order"},"target":{"type":"order","id":%q},"arguments":{"amount":%d,"currency":"CNY"}}`, r.order, r.amount)
}

func (r refund) submit(ctx context.Context, api *process, wait int) (answer, error) {
	return request(ctx, "POST", api.base+"/v2/actions", callerToken(r.by), fmt.Sprintf("wait=%d", wait), r.body())
}

func (r refund) mustSubmit(t *testing.T, api *process, wait, status int) answer {
	t.Helper()
	a, err := r.submit(t.Context(), api, wait)
	if err != nil || a.status != status {
		t.Fatalf("submit %s = %+v (%v), want %d", r.order, a, err, status)
	}
	return a
}

func approve(ctx context.Context, api *process, id, approver, route string) (answer, error) {
	return request(ctx, "POST", api.base+"/api/v1/intents/"+id+"/approve", approverToken(approver), "", fmt.Sprintf(`{"route_id":%q}`, route))
}

func (in *install) cancel(ctx context.Context, api *process, r refund, id string) (answer, error) {
	return request(ctx, "POST", api.base+"/v2/actions/"+id+"/cancel", callerToken(r.by), "", "")
}

// review is a decision of a person of the finance route: reject or release-quarantine.
func review(ctx context.Context, api *process, id, what string) (answer, error) {
	body := `{"reason":"checked"}`
	if what == "release-quarantine" {
		body = `{"mode":"recheck","reason":"checked"}`
	}
	return request(ctx, "POST", api.base+"/api/v1/intents/"+id+"/"+what, approverToken("fin_1"), "", body)
}

// ---------------------------------------------------------------------------
// Database

func (in *install) intent(id string) staging.Intent {
	in.t.Helper()
	it, err := in.store.GetIntent(context.Background(), tenant, id)
	if err != nil {
		in.t.Fatalf("intent %s: %v", id, err)
	}
	return it
}

func (in *install) attempts(id string) []ports.Attempt {
	in.t.Helper()
	all, err := in.store.ListAttempts(context.Background(), tenant, id)
	if err != nil {
		in.t.Fatal(err)
	}
	return all
}

func (in *install) number(query string, args ...any) (n int) {
	in.t.Helper()
	if err := in.db.QueryRow(query, args...).Scan(&n); err != nil {
		in.t.Fatal(err)
	}
	return n
}

// settle waits until no worker has anything left to do.
func (in *install) settle(limit time.Duration) {
	in.t.Helper()
	eventually(in.t, limit, "everything is settled", func() error {
		intents := in.number(`SELECT COUNT(*) FROM action_intents WHERE state IN ('APPROVED', 'RECHECKING', 'EXECUTING', 'UNKNOWN')`)
		messages := in.number(`SELECT COUNT(*) FROM outbox_events WHERE delivered_at IS NULL AND dead_at IS NULL`)
		if intents+messages > 0 {
			var left sql.NullString
			if err := in.db.QueryRow(`SELECT GROUP_CONCAT(state, ' ', action_id, ' ', action_payload SEPARATOR ', ')
FROM action_intents WHERE state IN ('APPROVED', 'RECHECKING', 'EXECUTING', 'UNKNOWN')`).Scan(&left); err != nil {
				return err
			}
			return fmt.Errorf("%d messages and %d actions are left: %s", messages, intents, left.String)
		}
		return nil
	})
}

// ---------------------------------------------------------------------------
// Webhooks

// inbox receives approval and result webhooks and counts them by event id.
type inbox struct {
	url string

	mu     sync.Mutex
	keys   *keys.Ring
	sees   func(body []byte) // every acceptable message; may be nil
	got    map[string]int
	bad    []string
	refuse func(eventID string, times int) bool // answers 503; may be nil
	block  func(eventID string) <-chan struct{} // answers when it is closed; may be nil
}

func newInbox(t *testing.T, secret []byte) *inbox {
	b := &inbox{keys: ringOf(t, string(secret), ""), got: map[string]int{}}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	b.url = srv.URL
	return b
}

func (b *inbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return // the sender died
	}
	b.mu.Lock()
	id, err := webhook.VerifyWith(b.keys, r.Header, body, time.Now(), 0)
	if err != nil {
		b.bad = append(b.bad, err.Error())
		b.mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if b.sees != nil {
		b.sees(body)
	}
	b.got[id]++
	refused := b.refuse != nil && b.refuse(id, b.got[id])
	var wait <-chan struct{}
	if b.block != nil {
		wait = b.block(id)
	}
	b.mu.Unlock()
	if wait != nil {
		<-wait
	}
	if refused {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (b *inbox) times(eventID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.got[eventID]
}

// queries stands before the downstream and lets a test decide about each question what
// became of an execution.
type queries struct {
	next http.Handler
	mu   sync.Mutex
	// sees gets the action of a question. If it returns false the connection breaks. It may
	// be nil.
	sees func(action string) bool
}

func (q *queries) watch(sees func(action string) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.sees = sees
}

func (q *queries) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/query" {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var asked struct {
			ActionID string `json:"action_id"`
		}
		_ = json.Unmarshal(body, &asked)
		q.mu.Lock()
		sees := q.sees
		q.mu.Unlock()
		if sees != nil && !sees(asked.ActionID) {
			panic(http.ErrAbortHandler)
		}
	}
	q.next.ServeHTTP(w, r)
}
