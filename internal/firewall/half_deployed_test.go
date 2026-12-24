package firewall

import (
	"errors"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// A process without a worker executes nothing and evaluates nothing again. If its version
// became the current one while the workers have other files, for example because their part
// of a deployment is stuck, what it permits would expire.
func TestAnAPIAloneDoesNotKeepAVersionAlive(t *testing.T) {
	f := newFleet(t)
	log := logBuffer(t)
	worker := f.add(newQueuedRig(t, &countingExec{}, nil))
	worker.load(t)
	worker.submit(t, "waits", "500")
	files := strings.Replace(rigPolicy, "reason_code: SMALL", "reason_code: SMALLER", 1)
	api := f.add(worker.another(t, files, &countingExec{}))
	api.svc.withoutWorker = true
	api.load(t)
	f.want("an API has started with other files", worker)
	api.submit(t, "permitted", "5")
	api.submit(t, "asks", "500")
	for range 180 { // 15 minutes
		f.run(PolicyPoll, api, worker)
		worker.sweep(t)
		worker.work(t)
	}
	f.want("after 15 minutes", worker)
	if !api.svc.FilesApart()["run_change"] || worker.svc.FilesApart()["run_change"] {
		t.Errorf("files apart: %v in the API, %v in the worker", api.svc.FilesApart(), worker.svc.FilesApart())
	}
	own := worker.reg().Engine.Version()
	if it := worker.intent(t, "act_permitted"); it.State != staging.Succeeded || it.PolicyVersion != own {
		t.Errorf("what the API has permitted is %s %s under %s", it.State, it.FailureReason, it.PolicyVersion)
	}
	for id, round := range map[string]uint32{"act_waits": 1, "act_asks": 2} {
		if it := worker.intent(t, id); it.State != staging.PendingApproval || it.PolicyVersion != own || it.ApprovalRound != round {
			t.Errorf("%s is %s in round %d under %s", id, it.State, it.ApprovalRound, it.PolicyVersion)
		}
		if err := api.approve(t, id, "ops", "bob"); !errors.Is(err, ErrPolicyChanged) {
			t.Errorf("%s, approved by a process with other files: %v", id, err)
		}
	}
	if n := strings.Count(log.String(), "another policy version than the workers"); n != 1 {
		t.Errorf("the log says %d times that the files differ", n)
	}

	// The deployment goes on.
	next := f.add(worker.another(t, files, &countingExec{}))
	next.load(t)
	f.want("a worker has the new files", api)
	for range 24 {
		f.run(PolicyPoll, api, next)
		next.sweep(t)
	}
	if apart, known := api.svc.FilesApart()["run_change"]; apart || !known {
		t.Error("the files are still apart after the deployment")
	}
	for _, id := range []string{"act_waits", "act_asks"} {
		if err := api.approve(t, id, "ops", "bob"); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// Without any worker there is no current version, and an activation needs none.
func TestAnAPIAloneIsNeverCurrent(t *testing.T) {
	f := newFleet(t)
	log := logBuffer(t)
	api := f.add(newQueuedRig(t, &countingExec{}, nil))
	api.svc.withoutWorker = true
	api.load(t)
	api.submit(t, "waits", "500")
	f.run(5*deadAfter, api)
	if version, _ := f.current(api); version != "" {
		t.Errorf("the current version is %q", version)
	}
	if err := api.approve(t, "act_waits", "ops", "bob"); err != nil {
		t.Error(err)
	}
	if strings.Contains(log.String(), "WARN") {
		t.Errorf("logged:\n%s", log)
	}
}
