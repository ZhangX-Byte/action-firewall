package mysql

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/storetest"
)

// stress lets many callers do everything at once to few actions. Time is a
// counter that every call moves on, so all deadlines are met and missed often.
type stress struct {
	*testing.T
	s     *Store
	clock atomic.Int64 // milliseconds after testTime

	mu    sync.Mutex
	ids   []string                     // of recent actions
	seen  map[string]map[uint64]string // state by action and version, as told to callers
	begun map[string]int
	calls map[string]int

	governance
}

func (x *stress) now() time.Time {
	return testTime.Add(time.Duration(x.clock.Add(rand.Int64N(200))) * time.Millisecond)
}

func (x *stress) saw(it staging.Intent) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.seen[it.ActionID] == nil {
		x.seen[it.ActionID] = map[uint64]string{}
	}
	x.seen[it.ActionID][it.Version] = string(it.State)
}

// done records the answer of one call. Losing a race is fine, anything else is not.
func (x *stress) done(name string, it staging.Intent, err error) bool {
	for _, expected := range []error{ports.ErrConflict, ports.ErrExpired, ports.ErrCredentialLive, ports.ErrGrantMismatch, ports.ErrInvalidRoute, ports.ErrNotFound,
		ports.ErrPolicyMoved, ports.ErrVersionNotCurrent} {
		if errors.Is(err, expected) {
			if errors.Is(err, ports.ErrExpired) {
				x.saw(it)
			}
			return false
		}
	}
	if err != nil {
		x.Errorf("%s: %v", name, err)
		return false
	}
	x.mu.Lock()
	x.calls[name]++
	x.mu.Unlock()
	if it.ActionID != "" {
		x.saw(it)
	}
	return true
}

func (x *stress) pick() (staging.Intent, bool) {
	x.mu.Lock()
	id := ""
	if n := len(x.ids); n > 0 {
		id = x.ids[n-1-rand.IntN(min(n, 20))]
	}
	x.mu.Unlock()
	if id == "" {
		return staging.Intent{}, false
	}
	it, err := x.s.GetIntent(x.Context(), "tenant_a", id)
	if err != nil {
		x.Errorf("GetIntent: %v", err)
	}
	return it, err == nil
}

func versioned(c *ports.AttemptChange) ports.EffectsFunc {
	return func(after staging.Intent) (ports.Effects, error) {
		fx, err := note(after)
		fx.Audit[0].Details = map[string]any{"version": after.Version}
		if after.State != staging.Expired {
			fx.Attempt = c
		}
		return fx, err
	}
}

func (x *stress) submit() {
	at := x.now()
	in := stageInput(x.T, at, rand.IntN(3) > 0)
	allowed := in.Decide
	x.rotation.RLock()
	defer x.rotation.RUnlock()
	in.Intent.SubjectID = fmt.Sprint("business_", rand.IntN(256))
	keys := x.keys(in.Intent.SubjectID)
	in.Intent.IdempotencyKey, in.KeyID = keys[0].Key, keys[0].KeyID
	if len(keys) == 2 {
		in.Previous = keys[1]
	}
	in.Intent.ActionHash = strings.Repeat(string("ab"[rand.IntN(2)]), 64)
	in.Intent.NonceHash = randomHex(x.T, 32)
	in.Intent.ExpiresAt = at.Add([]time.Duration{5 * time.Second, time.Minute}[rand.IntN(2)]) // some live until the policy changes
	in.Effects = versioned(nil)
	in.Intent.ActorID = fmt.Sprintf("actor_%d", rand.IntN(8))
	if rand.IntN(3) == 0 { // TestUsageUnderLoad has more of this
		in.Counters = []staging.CounterSpec{{Name: "recent", Dimension: staging.DimensionActor, Window: time.Minute}}
		in.Limits = []staging.LimitReservation{{Name: "amount", Spec: "s1", Principal: "user/" + in.Intent.ActorID, WindowStart: at.Truncate(10 * time.Minute), Amount: rand.Int64N(10)}}
	}
	in.Decide = func(dc staging.DecisionContext) (staging.InitialDecision, error) {
		if dc.KeySeen {
			return staging.InitialDecision{State: staging.Rejected, FailureReason: "DUPLICATE"}, nil
		}
		if len(dc.Usage) != len(in.Limits) || dc.Usage["amount"] > mostAmount {
			return staging.InitialDecision{State: staging.Rejected, FailureReason: "TOO_MUCH"}, nil
		}
		return allowed(dc)
	}
	var res ports.StageResult
	err := x.decide(func(h release.Head) (err error) {
		in.PolicySeq, in.Intent.PolicyVersion = h.Seq, cmp.Or(h.Current, "p1")
		res, err = x.s.StageIntent(x.Context(), in)
		return err
	})
	x.submitted.Add(1)
	if x.done("submit", res.Intent, err) && res.Intent.State != staging.Rejected {
		x.mu.Lock()
		x.ids = append(x.ids, res.Intent.ActionID)
		x.mu.Unlock()
	}
}

func (x *stress) people() {
	it, ok := x.pick()
	if !ok {
		return
	}
	ctx, at, ref, fx := x.Context(), x.now(), ports.RefOf(it), versioned(nil)
	switch it.State {
	case staging.PendingApproval:
		if rand.IntN(8) == 0 {
			got, err := x.s.DenyApproval(ctx, ports.DenyInput{Ref: ref, DeniedBy: "bob", Now: at, Effects: fx})
			x.done("deny", got, err)
			return
		}
		res, err := x.s.GrantApproval(ctx, ports.GrantInput{Ref: ref, RouteID: "ops", Round: it.ApprovalRound, ApprovedBy: "bob", TokenID: "apr_" + randomHex(x.T, 16),
			TokenExpires: at.Add(time.Minute), PermitUntil: at.Add(10 * time.Second), Now: at, Effects: fx})
		x.done("approve", res.Intent, err)
	case staging.Approved:
		if rand.IntN(4) == 0 {
			got, err := x.s.CancelIntent(ctx, ports.CancelInput{Ref: ref, Now: at, Effects: fx})
			x.done("cancel", got, err)
		}
	case staging.Quarantined:
		in := ports.QuarantineInput{Ref: ref, ReviewedBy: "bob", Reason: "checked", PermitUntil: at.Add(10 * time.Second), Now: at, Effects: fx}
		review := x.s.ReleaseQuarantine
		if rand.IntN(2) == 0 {
			review = x.s.CloseQuarantine
		}
		got, err := review(ctx, in)
		x.done("review", got, err)
	case staging.Unknown:
		if rand.IntN(4) == 0 {
			got, err := x.s.ResolveManually(ctx, ports.ResolveInput{Ref: ref, Outcome: ports.ResolvedNotApplied, ResolvedBy: "bob", EvidenceRef: "call", Now: at, Effects: fx})
			x.done("resolve", got, err)
		}
	}
	if err := x.s.AppendAudit(ctx, audit.Event{TenantID: "tenant_a", ActionID: it.ActionID, EventType: "noise", OccurredAt: at},
		audit.Event{TenantID: "tenant_a", ActionID: it.ActionID, EventType: "noise", OccurredAt: at}); err != nil {
		x.Errorf("AppendAudit: %v", err)
	}
	if err := x.s.AppendAudit(ctx, audit.Event{TenantID: "tenant_a", ActionID: "act_unknown", EventType: "noise", OccurredAt: at}); err != nil {
		x.Errorf("AppendAudit without a row: %v", err)
	}
}

func (x *stress) work() {
	ctx := x.Context()
	claimed, err := x.s.ClaimNext(ctx, ports.ClaimInput{WorkerID: "w1", Lease: 2 * time.Second, Limit: 3, Now: x.now(), Effects: versioned(nil)})
	x.done("claim", staging.Intent{}, err)
	for _, it := range claimed {
		x.saw(it)
		ref, at := ports.RefOf(it), x.now()
		finish := func(name string, in ports.FinishRecheckInput) {
			var got staging.Intent
			err := x.decide(func(h release.Head) (err error) {
				if in.PolicySeq = h.Seq; h.Current != it.PolicyVersion {
					in.NewVersion = h.Current
				}
				got, err = x.s.FinishRecheck(ctx, in)
				return err
			})
			x.done(name, got, err)
		}
		switch rand.IntN(7) {
		case 0:
			continue // the worker died
		case 1:
			finish("ask again", ports.FinishRecheckInput{Ref: ref, To: staging.PendingApproval, RequiredRoutes: []string{"ops"},
				ApprovalRules: &staging.ApprovalRules{}, ExpiresAt: at.Add(5 * time.Second), Now: at, Effects: versioned(nil)})
			continue
		case 2:
			finish("quarantine", ports.FinishRecheckInput{Ref: ref, To: staging.Quarantined, FailureReason: "RISKY", Now: at, Effects: versioned(nil)})
			continue
		case 3:
			got, err := x.s.ReturnClaim(ctx, ports.ReturnClaimInput{Ref: ref, NextRunAt: at.Add(time.Second), Now: at, Effects: versioned(nil)})
			x.done("return claim", got, err)
			continue
		}
		in := beginInput(x.T, it, at)
		in.Effects = versioned(&ports.AttemptChange{Start: &ports.AttemptStart{WorkerID: "w1", CredentialExpiresAt: at.Add(time.Second)}})
		in.Lease = 2 * time.Second
		running, err := x.begin(it, in)
		if !x.done("begin", running, err) {
			continue
		}
		x.mu.Lock()
		x.begun[it.ActionID]++
		x.mu.Unlock()
		if rand.IntN(4) == 0 {
			continue
		}
		at = x.now()
		settle := ports.SettleInput{Ref: ports.RefOf(running), AttemptID: running.ExecutionAttemptID, To: staging.Succeeded, Now: at,
			Effects: versioned(&ports.AttemptChange{Finish: &ports.AttemptFinish{SentAt: at}})}
		switch rand.IntN(8) {
		case 0:
			settle.To, settle.FailureClass, settle.FailureReason, settle.NextRunAt = staging.Unknown, staging.FailureDownstreamTimeout, "TIMEOUT", at.Add(time.Second)
		case 1, 2, 3, 4, 5:
			settle.To, settle.FailureClass, settle.FailureReason = staging.Failed, staging.FailureDownstreamRejected, "NO"
		}
		got, err := x.s.SettleExecution(ctx, settle)
		if x.done("settle", got, err); errors.Is(err, ports.ErrConflict) {
			got, err = x.s.RecordLateResult(ctx, settle)
			x.done("late result", got, err)
		}
	}
}

func (x *stress) begin(it staging.Intent, in ports.BeginInput) (running staging.Intent, err error) {
	x.rotation.RLock()
	defer x.rotation.RUnlock()
	keys := x.keys(it.SubjectID)
	if len(keys) == 2 && slices.ContainsFunc(keys, func(k ports.SlotKey) bool { return k.Key == it.IdempotencyKey }) {
		in.Slots = keys
	}
	err = x.decide(func(h release.Head) (err error) {
		if in.PolicySeq = h.Seq; h.Current != it.PolicyVersion {
			in.NewVersion = h.Current
		}
		running, err = x.s.BeginExecution(x.Context(), in)
		return err
	})
	return running, err
}

func (x *stress) sweep() {
	ctx := x.Context()
	in := ports.SweepInput{Limit: 10, Now: x.now(), Effects: versioned(nil)}
	expired, err := x.s.ExpireOverdue(ctx, in)
	x.done("expire", staging.Intent{}, err)
	in.Now = x.now()
	released, err := x.s.ReleaseExpiredLeases(ctx, ports.LeaseSweepInput{SweepInput: in, LegacyExecutionLease: time.Minute})
	x.done("release leases", staging.Intent{}, err)
	for _, it := range append(expired, released...) {
		x.saw(it)
	}
	at := x.now()
	due, err := x.s.ClaimReconciliations(ctx, ports.ReconcileClaim{Lease: time.Second, Limit: 3, Now: at})
	x.done("claim reconciliations", staging.Intent{}, err)
	for _, r := range due {
		query := versioned(&ports.AttemptChange{Query: &ports.AttemptQuery{Result: "ANSWER"}})
		if rand.IntN(3) == 0 {
			got, err := x.s.DeferReconciliation(ctx, ports.DeferInput{Ref: ports.RefOf(r.Intent), NextRunAt: at.Add(time.Second), Now: at, Effects: query})
			x.done("defer", got, err)
			continue
		}
		got, err := x.s.SettleReconciliation(ctx, ports.ReconcileInput{Ref: ports.RefOf(r.Intent), To: staging.Failed, FailureClass: staging.FailureNotApplied,
			FailureReason: "NOT_APPLIED", EvidenceRef: "query:1", Now: x.now(), Effects: query})
		x.done("reconcile", got, err)
	}
}

func (x *stress) deliver() {
	ctx, at := x.Context(), x.now()
	messages, err := x.s.ClaimOutbox(ctx, "test", at, time.Second, 10)
	x.done("claim outbox", staging.Intent{}, err)
	for _, m := range messages {
		switch rand.IntN(10) {
		case 0:
			err = x.s.RescheduleOutbox(ctx, ports.DeliveryFailure{EventID: m.ID, Attempts: m.Attempts, Error: "no"}, at.Add(time.Second))
		case 1:
			err = x.s.MarkDead(ctx, ports.DeliveryFailure{EventID: m.ID, Attempts: m.Attempts, Error: "no"}, at,
				audit.Event{TenantID: m.TenantID, ActionID: m.ActionID, EventType: "dead", OccurredAt: at})
		default:
			err = x.s.MarkDelivered(ctx, m.ID, at)
		}
		x.done("deliver", staging.Intent{}, err)
	}
}

// legal says whether a chain may go from one state to the next.
func legal(from, to staging.State) bool {
	if from == staging.Unknown {
		return to == staging.Unknown || to == staging.Succeeded || to == staging.Failed
	}
	return staging.CanTransition(from, to) || staging.ValidateQuarantineReview(from, to) == nil || from == to && from == staging.PendingApproval
}

func (x *stress) check(db *sql.DB) {
	holders := map[string][]string{}
	rows, err := db.Query(`SELECT action_id FROM action_intents`)
	if err != nil {
		x.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			x.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		x.Fatal(err)
	}
	for _, id := range append(ids, "act_unknown") {
		var records []audit.Record
		for {
			var after uint64
			if len(records) > 0 {
				after = records[len(records)-1].Seq
			}
			page, err := x.s.AuditChain(x.Context(), "tenant_a", id, after, ports.MaxBatch)
			if err != nil {
				x.Fatal(err)
			}
			if records = append(records, page...); len(page) < ports.MaxBatch {
				break
			}
		}
		if _, err := audit.VerifyChain(audit.ChainHead{}, records); err != nil {
			x.Errorf("chain of %s: %v", id, err)
		}
		if id == "act_unknown" {
			continue
		}
		it, err := x.s.GetIntent(x.Context(), "tenant_a", id)
		if err != nil {
			x.Fatal(err)
		}
		// Each version is announced by one event, except that of a reconciliation
		// claim. Anything else would be a lost or an unrecorded update.
		stored, last := map[uint64]string{}, staging.State("")
		for _, r := range records {
			ev, err := r.Event()
			if err != nil {
				x.Fatal(err)
			}
			if ev.State == "" {
				continue
			}
			version, err := ev.Details["version"].(json.Number).Int64()
			if err != nil {
				x.Fatal(err)
			}
			if state, again := stored[uint64(version)]; again && state != ev.State {
				x.Errorf("%s: version %d was %s and %s", id, version, state, ev.State)
			}
			if last != "" && last != staging.State(ev.State) && !legal(last, staging.State(ev.State)) {
				x.Errorf("%s went from %s to %s", id, last, ev.State)
			}
			stored[uint64(version)], last = ev.State, staging.State(ev.State)
		}
		if last != it.State || uint64(len(stored))+uint64(it.ReconcileCount) != it.Version+1 {
			x.Errorf("%s is %s version %d with %d queries, its chain has %d versions and ends with %s", id, it.State, it.Version, it.ReconcileCount, len(stored), last)
		}
		for version, state := range x.seen[id] {
			// A replay may show the version of a reconciliation claim.
			if told, ok := stored[version]; told != state && (ok || state != string(staging.Unknown)) {
				x.Errorf("%s: a caller was told %s for version %d, the chain says %q", id, state, version, stored[version])
			}
		}
		if n := x.begun[id]; n > 1 {
			x.Errorf("%s was sent %d times", id, n)
		}
		if !staging.ReleasesIdempotencySlot(it.State, it.FailureClass) {
			holders[it.SubjectID] = append(holders[it.SubjectID], id)
			if holder, held, err := x.s.SlotHolder(x.Context(), "tenant_a", it.IdempotencyKey, ""); err != nil || !held || holder.ActionID != id {
				x.Errorf("the slot of %s points to %+v, %v", id, holder, err)
			}
		}
	}
	for business, list := range holders {
		if len(list) > 1 {
			x.Errorf("%s has the actions %v at the same time", business, list)
		}
	}
}

// mostAmount is reached at times: succeeded actions use it up.
const mostAmount = 300

// TestStoreUnderLoad runs for two seconds, or for ACTION_FIREWALL_STRESS.
func TestStoreUnderLoad(t *testing.T) {
	db := NewMigratedDB(t)
	duration := 2 * time.Second
	if v := os.Getenv("ACTION_FIREWALL_STRESS"); v != "" {
		var err error
		if duration, err = time.ParseDuration(v); err != nil {
			t.Fatal(err)
		}
	}
	x := &stress{T: t, s: New(db), seen: map[string]map[uint64]string{}, begun: map[string]int{}, calls: map[string]int{}}
	x.refresh()
	end := time.Now().Add(duration)
	var wg sync.WaitGroup
	for i := range 29 {
		role := []func(){x.submit, x.submit, x.people, x.work, x.sweep, x.deliver}[i%6]
		if i >= 24 {
			role = []func(){x.rotate, x.govern}[min(i-24, 1)]
		}
		wg.Go(func() {
			for time.Now().Before(end) && !t.Failed() {
				role()
			}
		})
	}
	wg.Wait()
	x.check(db)
	x.checkGovernance(db)
	storetest.CheckLedger(t, x.s, "tenant_a")
	t.Log(fmt.Sprint(x.calls), "repeated transactions:", x.s.repeats.Load())
	for _, call := range []string{"submit", "approve", "claim", "begin", "settle", "expire", "cancel", "reconcile", "deliver",
		"activate", "set version", "claim outdated", "reevaluate", "return claim", "rekey", "rotate"} {
		if x.calls[call] == 0 {
			t.Errorf("%s never succeeded", call)
		}
	}
}
