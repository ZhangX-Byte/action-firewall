package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// The tests in this file are part of Run. They cover races between two
// callers and input that only one kind of store would refuse by itself.

func testStageLeavesARunningRecheck(f fixture) {
	holder := f.claimed()
	late := f.at(holder.ExpiresAt.Sub(f.now))
	res := must(f.s.StageIntent(f.ctx, late.input(late.allow(), again(holder))))(f.T)
	if !res.Replayed || res.Intent.ActionID != holder.ActionID {
		f.Errorf("a submission during a recheck = %+v, want a replay", res)
	}
	q := ports.ReplayQuery{TenantID: holder.TenantID, IdempotencyKey: holder.IdempotencyKey, ActionHash: holder.ActionHash, ActorID: holder.ActorID, Now: late.now}
	if _, ok, err := f.s.FindReplay(f.ctx, q); !ok || err != nil {
		f.Errorf("FindReplay during a recheck = %v, %v", ok, err)
	}
	f.wantUnchanged("a submission during a recheck", holder)
}

func testStageIsOneTransaction(f fixture) {
	holder := f.stage(ask("ops"))
	late := f.at(holder.ExpiresAt.Sub(f.now))
	boom := errors.New("boom")
	in := late.input(late.allow(), again(holder), func(in *ports.StageInput) {
		in.Effects = func(after staging.Intent) (ports.Effects, error) {
			if after.State == staging.Expired {
				return note(after)
			}
			return ports.Effects{}, boom
		}
	})
	if _, err := f.s.StageIntent(f.ctx, in); !errors.Is(err, boom) {
		f.Errorf("got %v, want %v", err, boom)
	}
	f.wantUnchanged("a failed submission", holder)
	if n := len(f.chain(holder.TenantID, holder.ActionID)); n != 1 {
		f.Errorf("the overdue holder has %d events, want 1", n)
	}
	res := must(f.s.StageIntent(f.ctx, late.input(late.allow(), again(holder))))(f.T)
	if res.Context.Holder == nil || res.Context.Holder.State != staging.Expired || res.Context.KeySeen {
		f.Errorf("Decide saw %+v", res.Context)
	}
}

func testMalformedIdsAreInvalidInput(f fixture) {
	const bad, control = "审批人", "bob\x00"
	unknown := f.unknown()
	pending, waiting, quarantined := f.stage(ask("ops")), f.stage(f.allow()), f.stage(quarantine())
	grant := f.grantInput(ports.RefOf(pending), "ops", control, note)
	grantToken := f.grantInput(ports.RefOf(pending), "ops", "bob", note)
	grantToken.TokenHash = "short"
	claim := f.claimInput(1)
	claim.WorkerID = bad
	review := f.quarantineInput(ports.RefOf(quarantined), note)
	review.ReviewedBy = strings.Repeat("审", 129)

	resolve := f.resolveInput(ports.RefOf(unknown), ports.ResolvedFailed, note)
	resolve.ResolvedBy = "bob\xff"

	claimed := must(f.s.ClaimNext(f.ctx, f.claimInput(1)))(f.T)[0]
	badFacts, sameAttempt := f.beginInput(ports.RefOf(claimed), note), f.beginInput(ports.RefOf(claimed), note)
	badFacts.Facts.SourceVersion = strings.Repeat("v", 257)
	sameAttempt.AttemptID = unknown.ExecutionAttemptID

	for name, call := range map[string]func() error{
		"approver":        func() error { _, err := f.s.GrantApproval(f.ctx, grant); return err },
		"token hash":      func() error { _, err := f.s.GrantApproval(f.ctx, grantToken); return err },
		"worker":          func() error { _, err := f.s.ClaimNext(f.ctx, claim); return err },
		"reviewer":        func() error { _, err := f.s.CloseQuarantine(f.ctx, review); return err },
		"resolver":        func() error { _, err := f.s.ResolveManually(f.ctx, resolve); return err },
		"source version":  func() error { _, err := f.s.BeginExecution(f.ctx, badFacts); return err },
		"used attempt id": func() error { _, err := f.s.BeginExecution(f.ctx, sameAttempt); return err },
		"chain page":      func() error { _, err := f.s.AuditChain(f.ctx, "tenant_a", "act_1", 0, 0); return err },
		"heads page":      func() error { _, err := f.s.AuditHeads(f.ctx, audit.ChainHead{}, ports.MaxBatch+1); return err },
		"action payload": func() error {
			return f.stageError(func(in *ports.StageInput) { in.Intent.ActionPayload = nested(101) })
		},
		"huge number": func() error {
			return f.stageError(func(in *ports.StageInput) { in.Intent.ActionPayload = json.RawMessage(`{"n":1e999}`) })
		},
		"payload encoding": func() error {
			return f.stageError(func(in *ports.StageInput) { in.Intent.ActionPayload = json.RawMessage("\"\xff\"") })
		},
		"fact hash": func() error { return f.stageError(func(in *ports.StageInput) { in.Intent.FactSnapshotHash = "short" }) },
	} {
		if err := call(); !errors.Is(err, ports.ErrInvalidInput) {
			f.Errorf("%s: got %v, want ErrInvalidInput", name, err)
		}
	}
	for _, it := range []staging.Intent{pending, quarantined, unknown, claimed} {
		f.wantUnchanged("a malformed call", it)
	}
	// A malformed id cannot name anything, so nothing is found.
	for name, err := range map[string]error{
		"GetIntent":     second(f.s.GetIntent(f.ctx, "tenant_a", bad)),
		"MarkDelivered": f.s.MarkDelivered(f.ctx, bad, f.now),
		"CancelIntent":  second(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.Ref{TenantID: "tenant_a", ActionID: bad, ActionHash: bad, PolicyVersion: bad}, Now: f.now, Effects: note})),
	} {
		if !errors.Is(err, ports.ErrNotFound) {
			f.Errorf("%s = %v, want ErrNotFound", name, err)
		}
	}
	list, n, err := f.s.ListIntents(f.ctx, ports.ListIntentsFilter{TenantID: "tenant_a", ToolName: bad})
	if err != nil || n != 0 || len(list)+len(must(f.s.ListGrants(f.ctx, "tenant_a", bad))(f.T))+len(must(f.s.ListAttempts(f.ctx, "tenant_a", bad))(f.T))+
		len(must(f.s.AuditChain(f.ctx, "tenant_a", bad, 0, 10))(f.T)) != 0 {
		f.Errorf("reads with a malformed id found something: %d, %v", n, err)
	}
	if claimed.ActionID != waiting.ActionID {
		f.Errorf("claimed %s, want %s", claimed.ActionID, waiting.ActionID)
	}
}

func (f fixture) stageError(edit func(*ports.StageInput)) error {
	_, err := f.s.StageIntent(f.ctx, f.input(f.allow(), edit))
	return err
}

func nested(depth int) json.RawMessage {
	return json.RawMessage(strings.Repeat(`[`, depth) + strings.Repeat(`]`, depth))
}

// The downstream chooses its answer. No answer may keep the result from being
// stored: the action would be interrupted and end as UNKNOWN.
func testOddJSONIsStored(f fixture) {
	for name, answer := range map[string]string{"deep": string(nested(500)), "huge number": `{"n":1e999}`, "no JSON": "<html>\xff\xfe", "encoding": "{\"a\":\"\xff\"}",
		"surrogate": `{"a":"\ud800"}`, "zero byte": `{"a\u0000":"\u0000"}`} {
		it := f.executing()
		in := f.settleInput(ports.RefOf(it), it.ExecutionAttemptID, staging.Succeeded, "", note)
		in.Result = json.RawMessage(answer)
		in.Effects = adding(note, ports.AttemptChange{Finish: &ports.AttemptFinish{Detail: json.RawMessage(answer)}})
		got, err := f.s.SettleExecution(f.ctx, in)
		if err != nil || got.State != staging.Succeeded || !json.Valid(got.ResultPayload) || show(got) != show(f.reload(it)) {
			f.Errorf("%s: %s, %v", name, show(got), err)
		}
	}
}

func testAbortedCallsLeaveNoTrace(f fixture) {
	it := f.stage(ask("ops"))
	deny := ports.DenyInput{Ref: ports.RefOf(it), DeniedBy: "bob", Now: f.now, Effects: note}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if _, err := f.s.DenyApproval(ctx, deny); !errors.Is(err, context.Canceled) {
		f.Errorf("a cancelled call = %v", err)
	}
	func() {
		defer func() {
			if recover() == nil {
				f.Error("the panic of a callback was swallowed")
			}
		}()
		panics := deny
		panics.Effects = func(staging.Intent) (ports.Effects, error) { panic("boom") }
		_, _ = f.s.DenyApproval(f.ctx, panics)
	}()
	f.wantUnchanged("an aborted call", it)
	must(f.s.DenyApproval(f.ctx, deny))(f.T) // no lock was left behind
}

func testConcurrentGrantsOfOneRoute(f fixture) {
	for range 5 {
		it := f.stage(ask("ops", "finance"))
		var won atomic.Int32
		inputs := []ports.GrantInput{f.grantInput(ports.RefOf(it), "ops", "bob", note), f.grantInput(ports.RefOf(it), "ops", "dave", note)}
		parallel(len(inputs), func(i int) {
			_, err := f.s.GrantApproval(f.ctx, inputs[i])
			if err == nil {
				won.Add(1)
			} else if !errors.Is(err, ports.ErrConflict) {
				f.Error(err)
			}
		})
		if grants := must(f.s.ListGrants(f.ctx, it.TenantID, it.ActionID))(f.T); won.Load() != 1 || len(grants) != 1 {
			f.Errorf("%d approvers won, %d grants, want one", won.Load(), len(grants))
		}
		// The loser may use its token for the other route.
		it = f.reload(it)
		loser := inputs[0]
		if it.Version != 1 {
			f.Fatalf("version = %d, want 1", it.Version)
		}
		if must(f.s.ListGrants(f.ctx, it.TenantID, it.ActionID))(f.T)[0].ApprovedBy == loser.ApprovedBy {
			loser = inputs[1]
		}
		loser.Ref, loser.RouteID = ports.RefOf(it), "finance"
		if res := must(f.s.GrantApproval(f.ctx, loser))(f.T); !res.FullyApproved {
			f.Errorf("both routes = %+v", res)
		}
	}
}

func testATokenIsUsedOnce(f fixture) {
	it := f.stage(ask("ops", "finance"))
	in := f.grantInput(ports.RefOf(it), "ops", "bob", note)
	in.TokenHash = "" // one reference is enough
	in.Ref = ports.RefOf(must(f.s.GrantApproval(f.ctx, in))(f.T).Intent)
	if _, err := f.s.GrantApproval(f.ctx, in); !errors.Is(err, ports.ErrTokenReused) {
		f.Errorf("the same click again = %v, want ErrTokenReused", err)
	}
	// Two actions at once.
	inputs := []ports.GrantInput{f.grantInput(ports.RefOf(f.stage(ask("ops"))), "ops", "bob", note), f.grantInput(ports.RefOf(f.stage(ask("ops"))), "ops", "bob", note)}
	inputs[1].TokenID, inputs[1].TokenHash = inputs[0].TokenID, inputs[0].TokenHash
	var won atomic.Int32
	parallel(len(inputs), func(i int) {
		if _, err := f.s.GrantApproval(f.ctx, inputs[i]); err == nil {
			won.Add(1)
		} else if !errors.Is(err, ports.ErrTokenReused) {
			f.Error(err)
		}
	})
	if won.Load() != 1 {
		f.Errorf("one token approved %d actions", won.Load())
	}
}

func testReconciliationOfV03(f fixture) {
	for name, attemptID := range map[string]string{"with an attempt id": "att_v03", "without": ""} {
		it := f.input(f.allow()).Intent
		it.State, it.FailureClass, it.FailureReason = staging.Unknown, staging.FailureDownstreamTimeout, "TIMEOUT"
		it.ExecutionAttemptID, it.CreatedAt, it.UpdatedAt = attemptID, f.now, f.now
		f.putV03(f.T, it, true)
		// No row says when the credential expires, so only a person can say "not applied".
		late := f.at(time.Hour)
		query := adding(note, ports.AttemptChange{Query: &ports.AttemptQuery{Result: "NOT_APPLIED"}})
		if _, err := f.s.SettleReconciliation(f.ctx, late.reconcileInput(ports.RefOf(f.reload(it)), staging.Failed, staging.FailureNotApplied, query)); !errors.Is(err, ports.ErrCredentialLive) {
			f.Errorf("%s: NOT_APPLIED = %v, want ErrCredentialLive", name, err)
		}
		deferred, err := f.s.DeferReconciliation(f.ctx, ports.DeferInput{Ref: ports.RefOf(f.reload(it)), Now: late.now, Effects: query})
		if err != nil {
			f.Errorf("%s: DeferReconciliation: %v", name, err)
			continue
		}
		if _, err := f.s.SettleReconciliation(f.ctx, late.reconcileInput(ports.RefOf(deferred), staging.Succeeded, "", query)); err != nil {
			f.Errorf("%s: SettleReconciliation: %v", name, err)
		}
		if n := len(must(f.s.ListAttempts(f.ctx, it.TenantID, it.ActionID))(f.T)); n != 0 {
			f.Errorf("%s: a query created %d attempts", name, n)
		}
	}
}

func testNotAppliedAllowsANewAction(f fixture) {
	late := f.at(time.Minute + ports.CredentialSkew + time.Microsecond)
	for name, resolve := range map[string]func(ports.Ref) (staging.Intent, error){
		"query": func(ref ports.Ref) (staging.Intent, error) {
			return f.s.SettleReconciliation(f.ctx, late.reconcileInput(ref, staging.Failed, staging.FailureNotApplied, note))
		},
		"person": func(ref ports.Ref) (staging.Intent, error) {
			return f.s.ResolveManually(f.ctx, late.resolveInput(ref, ports.ResolvedNotApplied, note))
		},
	} {
		old := f.unknown()
		if res := must(f.s.StageIntent(f.ctx, late.input(late.allow(), again(old))))(f.T); !res.Replayed {
			f.Errorf("%s: an UNKNOWN action did not block: %s", name, show(res.Intent))
		}
		must(resolve(ports.RefOf(old)))(f.T)
		res := must(f.s.StageIntent(f.ctx, late.input(late.allow(), again(old))))(f.T)
		if res.Replayed || res.Intent.State != staging.Approved || res.Intent.ActionID == old.ActionID || !f.slotHeld(res.Intent) {
			f.Errorf("%s: a new submission = %+v", name, res)
		}
		// The new action can be executed; the old one cannot come back.
		it := must(f.s.ClaimNext(f.ctx, late.claimInput(2)))(f.T)
		if len(it) != 1 || it[0].ActionID != res.Intent.ActionID {
			f.Fatalf("%s: claim = %v", name, ids(it))
		}
		must(f.s.BeginExecution(f.ctx, late.beginInput(ports.RefOf(it[0]), note)))(f.T)
	}
}

func testAuditPayloadsKeepTheirBytes(f fixture) {
	ev := f.event("tenant_a", "act_bytes", "test.bytes", f.now.Add(123456789*time.Nanosecond))
	ev.EventID, ev.ActorID, ev.Reason = "evt_bytes", "审批人🏥", "line\nbreak \u2028 <b>&</b> \x00 \\ \""
	ev.Details = map[string]any{
		"emoji": "👩‍⚕️🧾", "rare": "𠮷野家", "key 🏥": true, "combining": "e\u0301", "bom": "\ufeff",
		"big": json.Number("123456789012345678901234567890"), "exact": json.Number("0.10000000000000000000001"), "spelled": json.Number("1.50E+3"), "huge": json.Number("1e999"),
		"int64":  int64(9223372036854775807),
		"nested": map[string]any{"z": []any{map[string]any{"b": 1, "a": nil}, []any{}}, "a": map[string]any{}, "actor_id": "nobody"},
		"spaces": "  trailing  ",
	}
	want := must(audit.Canonical(ev))(f.T)
	if err := f.s.AppendAudit(f.ctx, f.event("tenant_a", "act_bytes", "test.first", f.now), ev); err != nil {
		f.Fatal(err)
	}
	records := f.chain("tenant_a", "act_bytes")
	if len(records) != 2 {
		f.Fatalf("%d records", len(records))
	}
	first, r := records[0], records[1]
	if string(r.Payload) != string(want) {
		f.Errorf("payload changed:\n%s\n%s", want, r.Payload)
	}
	if first.Seq != 1 || first.PrevHash != audit.ZeroHash || r.Seq != 2 || r.PrevHash != first.EventHash ||
		r.EventHash != audit.ChainHash(r.FormatVersion, r.PrevHash, want) || r.EventID != "evt_bytes" || !r.OccurredAt.Equal(f.now.Add(123456*time.Microsecond)) {
		f.Errorf("records = %+v", records)
	}
	// The event is still found next to numbers that MySQL cannot parse.
	events, total, err := f.s.SearchAudit(f.ctx, audit.Query{TenantID: "tenant_a", ActorID: ev.ActorID})
	if err != nil || total != 1 || len(events) != 1 || events[0].Reason != ev.Reason || asJSON(events[0].Details["big"]) != "123456789012345678901234567890" {
		f.Errorf("search = %+v, %d, %v", events, total, err)
	}

	if err := f.s.AppendAudit(f.ctx, ev); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("a used event id = %v, want ErrInvalidInput", err)
	}
	if n := len(f.chain("tenant_a", "act_bytes")); n != 2 {
		f.Errorf("%d records after a refused append", n)
	}
}

func testSearchAuditOddities(f fixture) {
	long := strings.Repeat("长", 200)
	for _, ev := range []audit.Event{
		{ActorID: long, State: "refused", Details: map[string]any{"actor_id": "hidden", "tool": "hidden"}},
		{ActorID: "alice ", Tool: "it's 100%"},
		{ActorID: "alice"},
	} {
		ev.TenantID, ev.ActionID, ev.EventType, ev.OccurredAt = "租户甲", "act_1", "odd", f.now
		if err := f.s.AppendAudit(f.ctx, ev); err != nil {
			f.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		q    audit.Query
		want int
	}{
		"long actor":         {audit.Query{ActorID: long}, 1},
		"nested field":       {audit.Query{ActorID: "hidden"}, 0},
		"nested tool":        {audit.Query{Tool: "hidden"}, 0},
		"trailing space":     {audit.Query{ActorID: "alice "}, 1},
		"without the space":  {audit.Query{ActorID: "alice"}, 1},
		"quote and wildcard": {audit.Query{Tool: "it's 100%"}, 1},
		"foreign alphabet":   {audit.Query{ActionID: "动作"}, 0},
		"invalid encoding":   {audit.Query{ActorID: "\xff"}, 0},
		"negative page":      {audit.Query{Limit: -1, Offset: -5}, 3},
	} {
		tc.q.TenantID = "租户甲"
		events, total, err := f.s.SearchAudit(f.ctx, tc.q)
		if err != nil || total != tc.want || len(events) != tc.want {
			f.Errorf("%s: %d events, total %d, %v, want %d", name, len(events), total, err, tc.want)
		}
	}
	// More than one page, with many events at the same instant.
	want := 0
	for i := range 12 {
		batch := make([]audit.Event, 100)
		for j := range batch {
			batch[j] = f.event("tenant_a", "act_"+string(rune('a'+i%6)), "bulk", f.now.Add(time.Duration(j%3)*time.Second))
		}
		if err := f.s.AppendAudit(f.ctx, batch...); err != nil {
			f.Fatal(err)
		}
		want += len(batch)
	}
	seen := map[string]bool{}
	var order []string
	if err := f.s.ExportAudit(f.ctx, audit.Query{TenantID: "tenant_a"}, func(ev audit.Event) error {
		seen[ev.EventID] = true
		order = append(order, ev.OccurredAt.Format(time.RFC3339Nano)+ev.ActionID)
		return nil
	}); err != nil {
		f.Fatal(err)
	}
	if len(seen) != want || len(order) != want || !slices.IsSortedFunc(order, func(a, b string) int { return strings.Compare(b, a) }) {
		f.Errorf("export returned %d events, %d of them different, want %d in order", len(order), len(seen), want)
	}
}

func testOutboxRefusesMistakes(f fixture) {
	it := f.post(ports.OutboxMessage{ID: "msg_1", Kind: "result", Payload: json.RawMessage(`{}`)})
	for _, bad := range []ports.OutboxMessage{{Kind: "结果", Payload: json.RawMessage(`{}`)}, {ID: "消息", Kind: "x", Payload: json.RawMessage(`{}`)}, {Kind: "x", Payload: json.RawMessage("\"\xff\"")}} {
		err := f.stageError(func(in *ports.StageInput) {
			in.Effects = func(after staging.Intent) (ports.Effects, error) {
				fx, err := note(after)
				fx.Outbox = []ports.OutboxMessage{bad}
				return fx, err
			}
		})
		if !errors.Is(err, ports.ErrInvalidEffects) {
			f.Errorf("%+v = %v, want ErrInvalidEffects", bad, err)
		}
	}
	for name, err := range map[string]error{
		"no limit": second(f.s.ClaimOutbox(f.ctx, "x", f.now, time.Minute, 0)), "no lease": second(f.s.ClaimOutbox(f.ctx, "x", f.now, 0, 1)), "no time": second(f.s.ClaimOutbox(f.ctx, "x", time.Time{}, time.Minute, 1)),
		"no kind":       second(f.s.ClaimOutbox(f.ctx, "", f.now, time.Minute, 1)),
		"no next time":  f.s.RescheduleOutbox(f.ctx, ports.DeliveryFailure{EventID: "msg_1"}, time.Time{}),
		"foreign event": f.s.MarkDead(f.ctx, ports.DeliveryFailure{EventID: "msg_1"}, f.now, f.event(it.TenantID, "act_other", "outbox.dead", f.now)),
	} {
		if !errors.Is(err, ports.ErrInvalidInput) {
			f.Errorf("%s = %v, want ErrInvalidInput", name, err)
		}
	}
	got := f.messages(f.now, time.Minute, 10)
	if len(got) != 1 || got[0].Attempts != 1 {
		f.Fatalf("claim = %+v", got)
	}
	// Rescheduling to the same time changes nothing in the row and still succeeds.
	failure := ports.DeliveryFailure{EventID: "msg_1", Attempts: 1}
	for range 2 {
		if err := f.s.RescheduleOutbox(f.ctx, failure, got[0].NextAt); err != nil {
			f.Error(err)
		}
	}
	if err := f.s.RescheduleOutbox(f.ctx, ports.DeliveryFailure{EventID: "msg_none"}, f.now); !errors.Is(err, ports.ErrNotFound) {
		f.Errorf("an unknown message = %v, want ErrNotFound", err)
	}
	if err := f.s.MarkDelivered(f.ctx, "msg_1", f.now); err != nil {
		f.Error(err)
	}
	if err := f.s.MarkDead(f.ctx, failure, f.now, f.event(it.TenantID, it.ActionID, "outbox.dead", f.now)); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("a delivered message was given up: %v", err)
	}
}

func second[T any](_ T, err error) error { return err }
