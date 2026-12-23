package worker

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

// A job that hangs, fails or panics holds up neither the sweep nor another job.
func TestJobsHaveTheirOwnLoops(t *testing.T) {
	quiet(t)
	synctest.Test(t, func(t *testing.T) {
		e := newFake(0)
		var panics, fails int // each belongs to one loop
		stop := start(t, Config{Engine: e, Jobs: []Job{
			{Name: "hangs", Every: time.Minute, Run: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
			{Name: "panics", Every: time.Minute, Run: func(context.Context) error { panics++; panic("no") }},
			{Name: "fails", Every: time.Minute, Run: func(context.Context) error { fails++; return errors.New("no") }},
		}})
		time.Sleep(10*time.Minute + time.Second)
		stop()
		if panics != 11 || fails != 11 {
			t.Errorf("%d and %d rounds", panics, fails)
		}
		if e.sweeps != 41 {
			t.Errorf("%d sweeps", e.sweeps)
		}
	})
}

func TestAJobNeedsItsParts(t *testing.T) {
	run := func(context.Context) error { return nil }
	for _, j := range []Job{{Every: 1, Run: run}, {Name: "x", Run: run}, {Name: "x", Every: 1}} {
		if _, err := New(Config{Engine: newFake(0), Jobs: []Job{j}}); err == nil {
			t.Errorf("accepted %+v", j)
		}
	}
}

func TestMessagesGoToTheirDeliverer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newFake(0)
		e.outbox = []ports.OutboxEvent{{ID: "1", Kind: "anchor"}, {ID: "2", Kind: "result"}}
		var anchors, others []string // each belongs to one pool
		e.deliver = func(m ports.OutboxEvent) { others = append(others, m.ID) }
		stop := start(t, Config{Engine: e, Deliver: map[string]func(context.Context, ports.OutboxEvent) error{
			"anchor": func(_ context.Context, m ports.OutboxEvent) error { anchors = append(anchors, m.ID); return nil },
		}})
		time.Sleep(time.Second)
		stop()
		if !slices.Equal(anchors, []string{"1"}) || !slices.Equal(others, []string{"2"}) {
			t.Errorf("anchors %v, others %v", anchors, others)
		}
	})
}

type fakeRetention struct {
	messages, windows int
	outbox            []ports.PurgeOutboxInput
	usage             []ports.PurgeUsageInput
	err               error
}

func (f *fakeRetention) PurgeOutbox(_ context.Context, in ports.PurgeOutboxInput) (int, error) {
	f.outbox = append(f.outbox, in)
	n := min(in.Limit, f.messages)
	f.messages -= n
	return n, f.err
}

func (f *fakeRetention) PurgeUsage(_ context.Context, in ports.PurgeUsageInput) (int, error) {
	f.usage = append(f.usage, in)
	n := min(in.Limit, f.windows)
	f.windows -= n
	return n, nil
}

func TestRetentionWorksInSmallBatches(t *testing.T) {
	quiet(t)
	synctest.Test(t, func(t *testing.T) {
		f := &fakeRetention{messages: 2*purgeBatch + 1, windows: 3}
		r := Retention{Store: f, Outbox: 48 * time.Hour, Now: time.Now}
		began := time.Now()
		if err := r.Run(t.Context()); err != nil || f.messages+f.windows != 0 || len(f.outbox) != 3 || len(f.usage) != 1 {
			t.Fatalf("%+v, %v", f, err)
		}
		if first := f.outbox[0]; first.Limit != purgeBatch || !first.DeliveredBefore.Equal(began.Add(-48*time.Hour)) {
			t.Errorf("asked for %+v", first)
		}
		if took := time.Since(began); took != 2*purgePause {
			t.Errorf("paused for %s", took)
		}

		// A round has an end, whatever is left, and one table does not keep the other waiting.
		f = &fakeRetention{messages: 1 << 30, windows: 3}
		if err := (Retention{Store: f, Outbox: time.Hour, Now: time.Now}).Run(t.Context()); err != nil || len(f.outbox) != maxPurgeBatches || f.windows != 0 {
			t.Errorf("%d batches, %v", len(f.outbox), err)
		}
		f = &fakeRetention{windows: 3, err: errors.New("no")}
		if err := (Retention{Store: f, Outbox: time.Hour, Now: time.Now}).Run(t.Context()); err == nil || f.windows != 0 {
			t.Errorf("%+v, %v", f, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		f = &fakeRetention{messages: 1 << 30}
		_ = (Retention{Store: f, Outbox: time.Hour, Now: time.Now}).Run(ctx)
		if len(f.outbox) != 1 {
			t.Errorf("%d batches after the stop", len(f.outbox))
		}
	})
}
