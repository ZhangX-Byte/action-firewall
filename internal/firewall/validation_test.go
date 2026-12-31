package firewall

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// drafted is a release to validate.
func (r *rig) drafted(t *testing.T, policyYAML string) ReleaseStep {
	t.Helper()
	rel, err := r.svc.CreateRelease(t.Context(), "run_change", policyYAML, ann)
	if err != nil {
		t.Fatal(err)
	}
	return ReleaseStep{Tool: "run_change", ReleaseID: rel.ID, Revision: rel.Revision, By: ann}
}

func reportOf(t *testing.T, rel release.Release) release.Report {
	t.Helper()
	report, err := release.ParseReport(rel.Report)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestAReportTellsWhatWasReplayed(t *testing.T) {
	risky := false
	r := newQueuedRig(t, &countingExec{}, rigFacts(func() bool { return risky }))
	r.submit(t, "db1", "5")
	r.submit(t, "db2", "5")
	r.submit(t, "db3", "500")
	r.submit(t, "db4", "500")
	if _, err := r.svc.Reject(t.Context(), "acme", "act_db4", "bob", "no"); err != nil {
		t.Fatal(err)
	}
	r.submit(t, "db5", "500")
	if err := r.approve(t, "act_db5", "ops", "bob"); err != nil {
		t.Fatal(err)
	}
	r.work(t)
	risky = true
	r.submit(t, "db6", "5")
	rel, err := r.svc.ValidateRelease(t.Context(), r.drafted(t, smallDenied))
	if err != nil {
		t.Fatal(err)
	}
	report := reportOf(t, rel)
	want := map[string]release.Former{"allow": {Found: 2, Replayed: 2}, "approve": {Found: 3, Replayed: 3}, "quarantine": {Found: 1, Replayed: 1}}
	if fmt.Sprint(report.Former) != fmt.Sprint(want) || report.Replayed != 6 || report.OutOfTime || len(report.Findings()) != 0 {
		t.Errorf("former = %v, findings %v, report %+v", report.Former, report.Findings(), report)
	}
}

// slowPages answers the first page of a replay. The others hang.
type slowPages struct {
	Store
	pages int
}

func (s *slowPages) GetIntents(ctx context.Context, ids []ports.IntentID) ([]staging.Intent, error) {
	if s.pages++; s.pages > 1 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.Store.GetIntents(ctx, ids)
}

func TestAValidationHasLimitedTime(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newQueuedRig(t, &countingExec{}, nil)
		for i := range replayPage + 30 {
			r.submit(t, fmt.Sprint("db", i), "5")
		}
		step := r.drafted(t, smallDenied)
		slow := &slowPages{Store: r.store}
		r.svc.store = slow
		began := time.Now()
		rel, err := r.svc.ValidateRelease(t.Context(), step)
		if err != nil {
			t.Fatal(err)
		}
		report := reportOf(t, rel)
		if time.Since(began) != release.ReplayBudget || !report.OutOfTime || report.Replayed != replayPage || report.Skipped[release.SkipOutOfTime] != 30 ||
			report.Former["allow"] != (release.Former{Found: replayPage + 30, Replayed: replayPage}) || !slices.Equal(report.Findings(), []string{release.FoundPartial}) {
			t.Errorf("after %s: %+v, findings %v", time.Since(began), report, report.Findings())
		}

		// The request ends first: that is no report.
		slow.pages = 0
		step.Revision = rel.Revision
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := r.svc.ValidateRelease(ctx, step); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
		if after, err := r.store.GetRelease(t.Context(), "run_change", rel.ID); err != nil || after.Revision != rel.Revision {
			t.Errorf("revision %d, %v", after.Revision, err)
		}
	})
}

func TestOneValidationAtATime(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newQueuedRig(t, &countingExec{}, nil)
		r.submit(t, "db1", "5")
		step := r.drafted(t, smallDenied)
		r.svc.store = &slowPages{Store: r.store, pages: 1}
		done := make(chan error)
		go func() { _, err := r.svc.ValidateRelease(t.Context(), step); done <- err }()
		synctest.Wait()
		began := time.Now()
		if _, err := r.svc.ValidateRelease(t.Context(), step); !errors.Is(err, ErrValidationRunning) || time.Since(began) != 0 {
			t.Errorf("after %s: %v", time.Since(began), err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
		step.Revision++
		if _, err := r.svc.ValidateRelease(t.Context(), step); err != nil {
			t.Errorf("the next one: %v", err)
		}
	})
}

type blockedPreviewStore struct {
	Store
	started chan ports.RecentFilter
}

func (s blockedPreviewStore) RecentDecisions(ctx context.Context, f ports.RecentFilter) ([]ports.RecentDecision, error) {
	if f.TenantID == "" {
		return s.Store.RecentDecisions(ctx, f)
	}
	s.started <- f
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestInteractivePreviewDoesNotBlockReleaseValidation(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newQueuedRig(t, &countingExec{}, nil)
		r.submit(t, "db1", "5")
		step := r.drafted(t, smallDenied)
		reg := r.reg()
		candidate, err := reg.Engine.Draft([]byte(smallDenied))
		if err != nil {
			t.Fatal(err)
		}
		started := make(chan ports.RecentFilter)
		r.svc.store = blockedPreviewStore{r.store, started}
		done := make(chan error, 1)
		began := time.Now()
		go func() {
			rep, err := r.svc.PreviewImpact(t.Context(), "other", reg, candidate)
			if err == nil && !rep.OutOfTime {
				err = errors.New("preview omitted timeout")
			}
			done <- err
		}()
		if f := <-started; f.TenantID != "other" || f.Limit != 500 {
			t.Errorf("unexpected preview scope: %+v", f)
		}
		rel, err := r.svc.ValidateRelease(t.Context(), step)
		if err != nil || time.Since(began) != 0 || reportOf(t, rel).Replayed != 1 {
			t.Errorf("validation blocked or incomplete: %v", err)
		}
		if err := <-done; err != nil || time.Since(began) != 4*time.Second {
			t.Errorf("preview after %s: %v", time.Since(began), err)
		}
	})
}
