package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"action-firewall/internal/identity"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/memory"
	"action-firewall/internal/storage/mysql"

	driver "github.com/go-sql-driver/mysql"
)

// RunSweeper finds these methods with a type assertion, so a changed signature
// would silently turn the sweeper off. Here it breaks the build instead.
var (
	_ sweepStore = (*mysql.Store)(nil)
	_ sweepStore = (*memory.Store)(nil)
)

// privateMySQL returns a store in a database of its own: a sweep touches every
// tenant and would disturb other tests in a shared one.
func privateMySQL(t *testing.T) Store {
	t.Helper()
	dsn := mysqlDSN(t)
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name, err := identity.RandomID("af_sweep_")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	admin, err := mysql.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE `"+name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE `"+name+"`"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	cfg.DBName = name
	db, err := mysql.Open(ctx, cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := mysql.AutoMigrate(ctx, db, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	return mysql.New(db)
}

func mysqlDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
	if dsn == "" {
		if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
			t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
		}
		t.Skip("ACTION_FIREWALL_MYSQL_DSN is not set")
	}
	return dsn
}

func unique(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestSweeperClosesWhatACrashLeftBehind(t *testing.T) {
	logBuffer(t)
	for name, open := range map[string]func(*testing.T) Store{
		"memory": func(*testing.T) Store { return memory.New() },
		"mysql":  privateMySQL,
	} {
		t.Run(name, func(t *testing.T) {
			store := open(t)
			r := newRig(t, &countingExec{}, nil, nil)
			r.svc.store = store
			now := time.Now().UTC()
			// create writes a row the way Submit does, as if the process had
			// died right after the commit, age ago.
			create := func(actionID string, state staging.State, age, ttl time.Duration) {
				t.Helper()
				at := now.Add(-age)
				in := mysql.CreateIntentInput{
					Intent: staging.Intent{
						TenantID: "acme", ActionID: actionID, IdempotencyKey: unique(actionID), NonceHash: unique("nonce " + actionID),
						ActorID: "alice", SubjectID: "customer_7", ToolName: "run_change",
						ActionHash: strings.Repeat("a", 64), ActionPayload: json.RawMessage(`{"trusted_context":{"trace_id":"trc_1"}}`),
						PolicyVersion: strings.Repeat("b", 64), ExpiresAt: at.Add(ttl),
					},
					Now: at,
					Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
						d := staging.InitialDecision{State: state, ResultPayload: json.RawMessage(`{"decision":"allow"}`), ClaimSlot: true}
						if state == staging.Executing {
							d.ExecutorID, d.AttemptID = "replica_1", "att_"+actionID
						} else {
							d.RequiredRoutes = []string{"ops"}
						}
						return d, nil
					},
				}
				if _, _, err := store.CreateIntent(context.Background(), in); err != nil {
					t.Fatalf("create %s: %v", actionID, err)
				}
			}
			limit := r.svc.staleAfter()
			create("act_dead", staging.Executing, limit+5*time.Second, time.Hour)
			create("act_live", staging.Executing, limit-20*time.Second, time.Hour)
			create("act_overdue", staging.PendingApproval, 2*time.Minute, time.Minute)
			create("act_waiting", staging.PendingApproval, 2*time.Minute, time.Hour)

			stop := startSweeper(r.svc, time.Hour)
			want := map[string]staging.State{
				"act_dead": staging.Unknown, "act_live": staging.Executing,
				"act_overdue": staging.Expired, "act_waiting": staging.PendingApproval,
			}
			deadline := time.Now().Add(10 * time.Second)
			for len(r.events("action.execution_interrupted")) == 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			stop()
			for id, state := range want {
				if it, err := store.GetIntent(context.Background(), "acme", id); err != nil || it.State != state {
					t.Errorf("%s = %s (%v), want %s", id, it.State, err, state)
				}
			}
			events := r.events("action.execution_interrupted")
			if len(events) != 1 {
				t.Fatalf("got %d events, want 1", len(events))
			}
			if ev := events[0]; ev.ActionID != "act_dead" || ev.State != "UNKNOWN" || ev.Reason != "EXECUTION_INTERRUPTED" ||
				ev.TraceID != "trc_1" || ev.Details["attempt_id"] != "att_act_dead" {
				t.Fatalf("event = %+v", ev)
			}
		})
	}
}
