package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
	driver "github.com/go-sql-driver/mysql"
)

var testTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func note(after staging.Intent) (ports.Effects, error) {
	return ports.Effects{
		Audit: []audit.Event{{TenantID: after.TenantID, ActionID: after.ActionID, EventType: "test.changed", State: string(after.State),
			ActorID: after.ActorID, Tool: after.ToolName, OccurredAt: after.UpdatedAt}},
		Outbox: []ports.OutboxMessage{{Kind: "test", Payload: json.RawMessage(`{}`)}},
	}, nil
}

// stageInput is a new action, permitted at once or waiting for the route "ops".
func stageInput(t *testing.T, at time.Time, permitted bool) ports.StageInput {
	return ports.StageInput{
		Intent: staging.Intent{TenantID: "tenant_a", ActionID: "act_" + randomHex(t, 8), ActorID: "alice", ToolName: "refund", IdempotencyKey: randomHex(t, 32),
			ActionHash: strings.Repeat("b", 64), PolicyVersion: "p1", ActionPayload: json.RawMessage(`{}`), ExpiresAt: at.Add(time.Minute)},
		Now: at, Effects: note,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			d := staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ClaimSlot: true, ApprovalRules: &staging.ApprovalRules{}}
			if permitted {
				d.State, d.RequiredRoutes, d.PermitUntil = staging.Approved, nil, at.Add(time.Minute)
			}
			return d, nil
		},
	}
}

func stageRow(t *testing.T, s *Store, permitted bool) staging.Intent {
	t.Helper()
	res, err := s.StageIntent(t.Context(), stageInput(t, testTime, permitted))
	if err != nil {
		t.Fatal(err)
	}
	return res.Intent
}

// execute takes the only claimable action to EXECUTING.
func execute(t *testing.T, s *Store) staging.Intent {
	t.Helper()
	got, err := s.ClaimNext(t.Context(), ports.ClaimInput{WorkerID: "w1", Lease: 30 * time.Second, Limit: 1, Now: testTime, Effects: note})
	if err != nil || len(got) != 1 {
		t.Fatalf("claim = %v, %v", got, err)
	}
	it, err := s.BeginExecution(t.Context(), beginInput(t, got[0], testTime))
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func beginInput(t *testing.T, it staging.Intent, at time.Time) ports.BeginInput {
	return ports.BeginInput{Ref: ports.RefOf(it), WorkerID: "w1", ExecutorID: "e1", AttemptID: "att_" + randomHex(t, 8), Lease: 30 * time.Second, Now: at,
		Effects: with(ports.AttemptChange{Start: &ports.AttemptStart{WorkerID: "w1", CredentialExpiresAt: at.Add(time.Minute)}})}
}

func with(c ports.AttemptChange) ports.EffectsFunc {
	return func(after staging.Intent) (ports.Effects, error) {
		fx, err := note(after)
		if after.State != staging.Expired {
			fx.Attempt = &c
		}
		return fx, err
	}
}

func TestStorableJSONMatchesMySQL(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	exec(t, db, `CREATE TABLE j (v JSON)`)
	arrays := func(n int, inner string) string { return strings.Repeat("[", n) + inner + strings.Repeat("]", n) }
	objects := func(n int, inner string) string { return strings.Repeat(`{"a":`, n) + inner + strings.Repeat("}", n) }
	for _, doc := range []string{`{}`, `null`, `"x"`, `1`, arrays(99, "1"), arrays(100, ""), arrays(100, "1"), arrays(101, ""), arrays(99, `{}`), arrays(99, `{"a":1}`),
		objects(99, "1"), objects(100, "1"), objects(99, "[]"), objects(100, "[]"), `1e308`, `1e309`, `-1e999`, `1e-999`, `123456789012345678901234567890`, `[1.50E+3]`,
		`"\ud800"`, `"\u0000"`, "\"\\\\ud800\"", `"\ud83d\ude00"`, `"\ude00\ud83d"`, `{"a":1,"a":2}`, `[1`, ``} {
		_, err := db.Exec(`INSERT INTO j VALUES (?)`, doc)
		if got := columns.StorableJSON(json.RawMessage(doc)); got != (err == nil) {
			t.Errorf("StorableJSON(%.60s) = %v, MySQL says %v", doc, got, err)
		}
	}
	// MySQL would replace the invalid byte.
	if columns.StorableJSON(json.RawMessage("\"\xff\"")) {
		t.Error("invalid UTF-8 was accepted")
	}
}

func TestInTxRepeatsRolledBackTransactions(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	ctx := t.Context()
	attempts := func(failures int, failure error) (int, error) {
		n := 0
		err := database{store}.InTx(ctx, func(lifecycle.Tx) error {
			if n++; n <= failures {
				return fmt.Errorf("wrapped: %w", failure)
			}
			return nil
		})
		return n, err
	}
	deadlock, timeout := &driver.MySQLError{Number: 1213}, &driver.MySQLError{Number: 1205}
	for _, tc := range []struct {
		name     string
		failures int
		failure  error
		want     int
		ok       bool
	}{
		{"deadlock", 3, deadlock, 4, true},
		{"endless deadlock", 1000, deadlock, 1 + maxDeadlockRetries, false},
		{"lock wait timeout", 1, timeout, 2, true},
		{"long lock wait", 1000, timeout, maxLockWaits, false},
		{"sequence number", 2, errSeqTaken, 3, true},
		{"constraint", 1000, &driver.MySQLError{Number: 3819}, 1, false},
		{"lost connection", 1000, driver.ErrInvalidConn, 1, false},
		{"conflict", 1000, ports.ErrConflict, 1, false},
	} {
		if n, err := attempts(tc.failures, tc.failure); n != tc.want || (err == nil) != tc.ok || !tc.ok && !errors.Is(err, tc.failure) {
			t.Errorf("%s: %d attempts, %v, want %d", tc.name, n, err, tc.want)
		}
	}
}

// Without an action there is no row that would let one event wait for the other, so all but
// one lose the race for the next number. None of them may give up for that.
func TestManyEventsOfOneUnknownAction(t *testing.T) {
	store := New(NewMigratedDB(t))
	const writers, each = 16, 4
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range each {
				if err := store.AppendAudit(t.Context(), audit.Event{TenantID: "tenant_a", ActionID: "act_unknown", EventType: "noise", OccurredAt: testTime}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if events, err := store.AuditChain(t.Context(), "tenant_a", "act_unknown", 0, 100); err != nil || len(events) != writers*each {
		t.Errorf("%d events, %v, want %d", len(events), err, writers*each)
	}
	t.Logf("repeated transactions: %d", store.repeats.Load())
}

// The server may have committed before the connection broke, so running the
// callbacks again could execute something twice.
func TestAFailedCommitIsNotRepeated(t *testing.T) {
	db := NewMigratedDB(t)
	runs := 0
	err := database{New(db)}.InTx(t.Context(), func(lt lifecycle.Tx) error {
		runs++
		var id int64
		if err := lt.(tx).QueryRowContext(t.Context(), `SELECT CONNECTION_ID()`).Scan(&id); err != nil {
			return err
		}
		_, err := db.Exec(fmt.Sprintf(`KILL %d`, id))
		return err
	})
	if err == nil || runs != 1 {
		t.Fatalf("%d runs, %v, want one run and an error", runs, err)
	}
}

// A deadlock ends the whole transaction, not only the row of a batch that ran
// into it. The next statements would otherwise be committed one by one.
func TestARealDeadlockRepeatsTheBatch(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	ctx := t.Context()
	first, second := stageRow(t, store, false), stageRow(t, store, false)
	exec(t, db, `CREATE TABLE side (id INT PRIMARY KEY, n INT NOT NULL)`)
	exec(t, db, `INSERT INTO side VALUES (1, 0), (2, 0)`)

	runs, crossed := 0, make(chan error, 1)
	var rowErrs []error
	err := database{store}.InTx(ctx, func(lt lifecycle.Tx) error {
		runs++
		rowErrs = nil
		run := runs
		mine := lt.(tx)
		for _, it := range []staging.Intent{first, second} {
			rowErr, err := lt.Savepoint(ctx, func() error {
				if _, err := mine.ExecContext(ctx, `UPDATE action_intents SET subject_id = ? WHERE action_id = ?`, fmt.Sprintf("run_%d", run), it.ActionID); err != nil {
					return err
				}
				if run > 1 || it.ActionID != first.ActionID {
					return nil
				}
				if _, err := mine.ExecContext(ctx, `UPDATE side SET n = n + 1 WHERE id = 1`); err != nil {
					return err
				}
				other, err := db.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				// The other transaction has changed more rows, so MySQL picks ours.
				if _, err := other.ExecContext(ctx, `INSERT INTO side VALUES (10, 0), (11, 0), (12, 0), (13, 0), (14, 0), (15, 0), (16, 0), (17, 0)`); err != nil {
					return err
				}
				if _, err := other.ExecContext(ctx, `UPDATE side SET n = n + 1 WHERE id = 2`); err != nil {
					return err
				}
				go func() {
					_, err := other.ExecContext(ctx, `UPDATE side SET n = n + 1 WHERE id = 1`)
					crossed <- errors.Join(err, other.Commit())
				}()
				_, err = mine.ExecContext(ctx, `UPDATE side SET n = n + 1 WHERE id = 2`)
				return err
			})
			if err != nil {
				return err
			}
			rowErrs = append(rowErrs, rowErr)
		}
		return nil
	})
	if err != nil || runs != 2 || errors.Join(rowErrs...) != nil {
		t.Fatalf("%d runs, %v, %v, want a second run", runs, err, rowErrs)
	}
	if err := <-crossed; err != nil {
		t.Fatal(err)
	}
	for _, it := range []staging.Intent{first, second} {
		if got, err := store.GetIntent(ctx, it.TenantID, it.ActionID); err != nil || got.SubjectID != "run_2" {
			t.Errorf("subject = %q, %v, want run_2", got.SubjectID, err)
		}
	}
}

// batchCases call every method that picks rows itself.
func batchCases(s *Store) map[string]struct {
	due  lifecycle.Due
	rows func(t *testing.T) staging.Intent
	run  func(ctx context.Context, limit int) (int, error)
} {
	late := testTime.Add(time.Hour)
	sweep := func(limit int) ports.SweepInput { return ports.SweepInput{Limit: limit, Now: late, Effects: note} }
	count := func(list []staging.Intent, err error) (int, error) { return len(list), err }
	executing := func(t *testing.T) staging.Intent { stageRow(t, s, true); return execute(t, s) }
	return map[string]struct {
		due  lifecycle.Due
		rows func(t *testing.T) staging.Intent
		run  func(ctx context.Context, limit int) (int, error)
	}{
		"ClaimNext": {lifecycle.Due{Kind: lifecycle.Claimable, Now: testTime}, func(t *testing.T) staging.Intent { return stageRow(t, s, true) },
			func(ctx context.Context, limit int) (int, error) {
				return count(s.ClaimNext(ctx, ports.ClaimInput{WorkerID: "w1", Lease: time.Minute, Limit: limit, Now: testTime, Effects: note}))
			}},
		"ExpireOverdue": {lifecycle.Due{Kind: lifecycle.Overdue, Now: late}, func(t *testing.T) staging.Intent { return stageRow(t, s, false) },
			func(ctx context.Context, limit int) (int, error) { return count(s.ExpireOverdue(ctx, sweep(limit))) }},
		"ReleaseExpiredLeases": {lifecycle.Due{Kind: lifecycle.LeaseExpired, Now: late}, executing, func(ctx context.Context, limit int) (int, error) {
			return count(s.ReleaseExpiredLeases(ctx, ports.LeaseSweepInput{SweepInput: sweep(limit), LegacyExecutionLease: time.Minute}))
		}},
		"ClaimReconciliations": {lifecycle.Due{Kind: lifecycle.Queryable, Now: late}, func(t *testing.T) staging.Intent {
			it := executing(t)
			it, err := s.SettleExecution(t.Context(), ports.SettleInput{Ref: ports.RefOf(it), AttemptID: it.ExecutionAttemptID, To: staging.Unknown,
				FailureClass: staging.FailureDownstreamTimeout, FailureReason: "TIMEOUT", NextRunAt: testTime.Add(time.Second), Now: testTime,
				Effects: with(ports.AttemptChange{Finish: &ports.AttemptFinish{}})})
			if err != nil {
				t.Fatal(err)
			}
			return it
		}, func(ctx context.Context, limit int) (int, error) {
			list, err := s.ClaimReconciliations(ctx, ports.ReconcileClaim{Lease: time.Minute, Limit: limit, Now: late})
			return len(list), err
		}},
		"ClaimOutdated": {lifecycle.Due{Kind: lifecycle.Outdated, Now: testTime, ToolName: "refund", Accepted: []string{"p2"}},
			func(t *testing.T) staging.Intent { return stageRow(t, s, false) }, func(ctx context.Context, limit int) (int, error) {
				return count(s.ClaimOutdated(ctx, ports.OutdatedInput{ToolName: "refund", Accepted: []string{"p2"}, RetryAt: late, Limit: limit, Now: testTime}))
			}},
	}
}

func TestBatchesNeverWaitForLockedRows(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	for name := range batchCases(store) {
		t.Run(name, func(t *testing.T) {
			db := NewMigratedDB(t)
			tc := batchCases(New(db))[name]
			locked := tc.rows(t)
			tc.rows(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			other, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Rollback()
			if _, err := getIntent(ctx, other, locked.TenantID, locked.ActionID, true); err != nil {
				t.Fatal(err)
			}
			if n, err := tc.run(ctx, 10); err != nil || n != 1 {
				t.Fatalf("next to a locked row: %d rows, %v, want 1", n, err)
			}
			if err := other.Rollback(); err != nil {
				t.Fatal(err)
			}
			if n, err := tc.run(ctx, 10); err != nil || n != 1 {
				t.Fatalf("after the lock was released: %d rows, %v, want 1", n, err)
			}
		})
	}
	t.Run("ClaimOutbox", func(t *testing.T) {
		stageRow(t, store, true)
		stageRow(t, store, true)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var id string
		var total int
		if err := db.QueryRowContext(ctx, `SELECT MIN(event_id), COUNT(*) FROM outbox_events`).Scan(&id, &total); err != nil {
			t.Fatal(err)
		}
		err := database{store}.InTx(ctx, func(lt lifecycle.Tx) error {
			if _, err := lt.Message(ctx, id, true); err != nil {
				return err
			}
			if got, err := store.ClaimOutbox(ctx, "test", testTime.Add(time.Hour), time.Minute, 100); err != nil || len(got) != total-1 {
				t.Errorf("next to a locked message: %d, %v, want %d", len(got), err, total-1)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

// A grant that uses a delegation is stored before its end or not at all (ADR 0001 section 11),
// so it waits for an end that is about to be committed.
func TestAGrantWaitsForTheEndOfItsDelegation(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	if _, err := store.CreateDelegation(t.Context(), ports.CreateDelegationInput{TenantID: "tenant_a", DelegationID: "dlg_1", RouteID: "ops", Delegator: "bob", Delegate: "dave",
		EndsAt: testTime.Add(time.Hour), Now: testTime, Audit: func(d staging.Delegation) ([]audit.Event, error) {
			return []audit.Event{{TenantID: d.TenantID, ActionID: ports.DelegationAudit(d.ID), EventType: "delegation.created", OccurredAt: testTime}}, nil
		}}); err != nil {
		t.Fatal(err)
	}
	it := stageRow(t, store, false)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	end, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer end.Rollback()
	if _, err := end.ExecContext(ctx, `UPDATE approval_delegations SET ended_at = ?, ended_by = 'bob'`, testTime); err != nil {
		t.Fatal(err)
	}
	granted := make(chan error, 1)
	go func() {
		_, err := store.GrantApproval(ctx, ports.GrantInput{Ref: ports.RefOf(it), RouteID: "ops", Round: 1, ApprovedBy: "dave", For: ports.ActingFor{DelegationID: "dlg_1", Person: "bob"},
			TokenID: "apr_" + randomHex(t, 16), TokenHash: randomHex(t, 32), TokenExpires: testTime.Add(time.Minute), PermitUntil: testTime.Add(time.Minute), Now: testTime, Effects: note})
		granted <- err
	}()
	select {
	case err := <-granted:
		t.Fatalf("the grant did not wait: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := end.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-granted; !errors.Is(err, ports.ErrDelegationEnded) {
		t.Errorf("a grant after the end: %v", err)
	}
}

func TestBatchesLockOnlyWhatTheyReturn(t *testing.T) {
	var db *sql.DB
	var store *Store
	ctx := t.Context()
	const rows, limit = 12, 3
	for name := range batchCases(nil) {
		db = NewMigratedDB(t)
		store = New(db)
		tc := batchCases(store)[name]
		if name == "ClaimNext" { // overdue rows come first in the index and are not returned
			for range rows {
				if _, err := store.StageIntent(ctx, stageInput(t, testTime.Add(-time.Hour), true)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if name == "ClaimOutdated" { // neither are those with an accepted version, or overdue ones
			for i := range 2 * rows {
				in := stageInput(t, testTime, false)
				if in.Intent.PolicyVersion = "p2"; i%2 == 0 {
					in = stageInput(t, testTime.Add(-time.Hour), false)
				}
				if _, err := store.StageIntent(ctx, in); err != nil {
					t.Fatal(err)
				}
			}
		}
		if name == "ExpireOverdue" { // neither are those with reservations
			for range rows {
				in := limited(t, 1)
				in.Decide = stageInput(t, testTime.Add(-time.Second), false).Decide
				in.Intent.ExpiresAt = testTime.Add(time.Second)
				if _, err := store.StageIntent(ctx, in); err != nil {
					t.Fatal(err)
				}
			}
		}
		for range rows {
			tc.rows(t)
		}
		due := tc.due
		err := database{store}.InTx(ctx, func(lt lifecycle.Tx) error {
			got, err := lt.DueIntents(ctx, due, limit)
			if err != nil {
				return err
			}
			var free int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT action_id FROM action_intents FORCE INDEX (PRIMARY) FOR UPDATE SKIP LOCKED) f`).Scan(&free); err != nil {
				return err
			}
			var all int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_intents`).Scan(&all); err != nil {
				return err
			}
			if len(got) != limit || all-free != limit {
				t.Errorf("%s returned %d rows and locked %d, want %d", name, len(got), all-free, limit)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	err := database{store}.InTx(ctx, func(lt lifecycle.Tx) error {
		if _, err := lt.DueMessages(ctx, "test", testTime, limit); err != nil {
			return err
		}
		var locked int
		if err := db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM outbox_events) - (SELECT COUNT(*) FROM (SELECT event_id FROM outbox_events FORCE INDEX (PRIMARY) FOR UPDATE SKIP LOCKED) f)`).Scan(&locked); err != nil {
			return err
		}
		if locked != limit {
			t.Errorf("DueMessages locked %d rows, want %d", locked, limit)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// planOf runs EXPLAIN and returns "table:key" of each step and all remarks.
func planOf(t *testing.T, db *sql.DB, query string, args ...any) (keys []string, remarks string) {
	t.Helper()
	rows, err := db.Query(`EXPLAIN `+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, table, access, key, extra, other sql.NullString
		if err := rows.Scan(&id, &other, &table, &other, &access, &other, &key, &other, &other, &other, &other, &extra); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, access.String+":"+key.String)
		remarks += extra.String + "; "
	}
	return keys, remarks
}

func TestQueriesFollowAnIndex(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	for range 30 {
		stageRow(t, store, true)
		stageRow(t, store, false)
	}
	for i := range 30 {
		in := limited(t, 1)
		in.Limits[0].Principal = fmt.Sprintf("user/%d", i)
		if _, err := store.StageIntent(t.Context(), in); err != nil {
			t.Fatal(err)
		}
	}
	exec(t, db, `ANALYZE TABLE action_intents, audit_events, outbox_events, usage_ledger`)
	at := testTime
	page := func(q audit.Query) (string, []any) {
		where, args, err := auditFilter(q)
		if err != nil {
			t.Fatal(err)
		}
		return `SELECT ` + auditColumns + ` FROM audit_events ` + auditIndex(q) + ` WHERE ` + where + newestFirst, append(args, 100)
	}
	searchQuery, searchArgs := page(audit.Query{TenantID: "tenant_a", ActorID: "alice"})
	countQuery := `SELECT COUNT(*) FROM audit_events FORCE INDEX (ix_audit_time) WHERE tenant_id = ? AND actor_id = ?`
	usageKey := []any{"tenant_a", "refund", "day_amount", "s1", "user/1", at.Truncate(24 * time.Hour)}
	oneQuery, oneArgs := page(audit.Query{TenantID: "tenant_a", ActionID: "act_1"})
	for _, tc := range []struct {
		name  string
		key   string
		sorts bool
		query string
		args  []any
	}{
		{"claim", "range:ix_intents_next_run", false, claimableQuery, []any{at, at, 10}},
		{"reconcile", "range:ix_intents_next_run", false, queryableQuery, []any{at, 10}},
		{"leases", "range:ix_intents_lease", false, leaseExpiredQuery, []any{"EXECUTING", at, at, 10}},
		{"overdue", "range:ix_intents_state", false, fmt.Sprintf(overdueQuery, ", ?", "NOT"), []any{"tenant_a", "tenant_b", at, 10}},
		{"overdue with reservations", "range:ix_intents_state", false, fmt.Sprintf(overdueQuery, ", ?", ""), []any{"tenant_a", "tenant_b", at, 10}},
		{"outbox", "range:ix_outbox_kind_due", false, dueMessagesQuery, []any{"test", at, 10}},
		{"lock usage", "const:PRIMARY", false, lockUsageQuery, usageKey},
		{"change usage", "range:PRIMARY", false, updateUsageQuery, append([]any{1, 0, at}, usageKey...)},
		{"search", "ref:ix_audit_time", false, searchQuery, searchArgs},
		{"count", "ref:ix_audit_time", false, countQuery, searchArgs[:2]},
		{"search one action", "ref:PRIMARY", true, oneQuery, oneArgs},
		{"heads", "range:PRIMARY", true, // the page, not the table
			auditHeadsQuery, []any{"tenant_a", "tenant_a", "act_1", 10}},
	} {
		keys, remarks := planOf(t, db, tc.query, tc.args...)
		if !slices.Contains(keys, tc.key) || strings.Contains(remarks, "filesort") != tc.sorts {
			t.Errorf("%s: %v %s, want %s, sorting %v", tc.name, keys, remarks, tc.key, tc.sorts)
		}
		if tc.name == "count" && !strings.Contains(remarks, "Using index;") {
			t.Errorf("counting reads the wide rows: %s", remarks)
		}
	}
}

// The other tests let a callback or a unique key fail. Here the database refuses a
// row that Go considers fine.
func TestConstraintErrorsLeaveNoTrace(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	ctx := t.Context()
	pending := stageRow(t, store, false)
	stageRow(t, store, true)
	executing := execute(t, store)
	dump := func() string {
		var out strings.Builder
		for _, table := range []string{"idempotency_slots", "action_intents", "approval_grants", "execution_attempts", "audit_events", "outbox_events"} {
			var checksum sql.NullString
			var name string
			if err := db.QueryRowContext(ctx, `CHECKSUM TABLE `+table).Scan(&name, &checksum); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%s=%s ", table, checksum.String)
		}
		return out.String()
	}
	refused := func(after staging.Intent) (ports.Effects, error) {
		fx, err := note(after)
		fx.Audit[0].EventType, fx.Outbox[0].Kind = "refused", "refused"
		return fx, err
	}
	calls := map[string]func() error{
		"stage": func() error {
			in := stageInput(t, testTime, true)
			in.Effects = refused
			_, err := store.StageIntent(ctx, in)
			return err
		},
		"grant": func() error {
			_, err := store.GrantApproval(ctx, ports.GrantInput{Ref: ports.RefOf(pending), RouteID: "ops", ApprovedBy: "bob", TokenID: "apr_1",
				TokenExpires: testTime.Add(time.Minute), PermitUntil: testTime.Add(time.Minute), Now: testTime, Effects: refused})
			return err
		},
		"settle": func() error {
			_, err := store.SettleExecution(ctx, ports.SettleInput{Ref: ports.RefOf(executing), AttemptID: executing.ExecutionAttemptID, To: staging.Succeeded, Now: testTime,
				Effects: func(after staging.Intent) (ports.Effects, error) {
					fx, err := refused(after)
					fx.Attempt = &ports.AttemptChange{Finish: &ports.AttemptFinish{}}
					return fx, err
				}})
			return err
		},
		"sweep": func() error {
			got, err := store.ExpireOverdue(ctx, ports.SweepInput{Limit: 10, Now: testTime.Add(time.Hour), Effects: refused})
			if len(got) != 0 {
				t.Errorf("the sweep returned %d rows", len(got))
			}
			return err
		},
	}
	for _, check := range [][2]string{{"audit_events", "event_type"}, {"outbox_events", "kind"}} {
		exec(t, db, `ALTER TABLE `+check[0]+` ADD CONSTRAINT chk_refused CHECK (`+check[1]+` <> 'refused')`)
		before := dump()
		for name, call := range calls {
			if err := call(); !mysqlError(err, 3819) {
				t.Errorf("%s = %v, want the check constraint of %s", name, err, check[0])
			}
			if after := dump(); after != before {
				t.Errorf("%s left a trace after an error in %s:\n%s\n%s", name, check[0], before, after)
			}
		}
		exec(t, db, `ALTER TABLE `+check[0]+` DROP CHECK chk_refused`)
	}
	for name, call := range calls { // without the constraints the same calls work
		if name != "sweep" {
			if err := call(); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

// Nobody can tell whether the missing holder was executed, so the key stays closed.
func TestASlotWithAMissingHolderIsNotReused(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	in := stageInput(t, testTime, true)
	exec(t, db, `INSERT INTO idempotency_slots (tenant_id, idempotency_key, current_action_id, generation, created_at, updated_at)
VALUES ('tenant_a', '`+in.Intent.IdempotencyKey+`', 'act_gone', 1, NOW(6), NOW(6))`)
	if _, err := store.StageIntent(t.Context(), in); err == nil {
		t.Fatal("the slot of a missing action was given away")
	}
	if _, err := store.GetIntent(t.Context(), "tenant_a", in.Intent.ActionID); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("the refused action was stored: %v", err)
	}
}

func TestAuditChainReportsEditedSearchColumns(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	it := stageRow(t, store, true)
	read := func() error {
		_, err := store.AuditChain(t.Context(), it.TenantID, it.ActionID, 0, 10)
		return err
	}
	if err := read(); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"actor_id", "tool", "state", "decision"} {
		exec(t, db, `UPDATE audit_events SET `+column+` = CONCAT(COALESCE(`+column+`, ''), 'x')`)
		var broken *audit.BreakError
		if err := read(); !errors.As(err, &broken) || broken.Seq != 1 {
			t.Errorf("an edited %s = %v, want a broken chain", column, err)
		}
		exec(t, db, `UPDATE audit_events SET `+column+` = NULLIF(LEFT(`+column+`, CHAR_LENGTH(`+column+`) - 1), '')`)
	}
	if err := read(); err != nil {
		t.Fatal(err)
	}
}
