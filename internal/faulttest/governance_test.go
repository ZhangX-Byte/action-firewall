package faulttest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const releases = "/api/v1/policies/releases"

// policyText is the policy that the bundle of these rules has.
func (in *install) policyText(r rules) string {
	in.t.Helper()
	config, most := in.config, map[string]int64{}
	for k, v := range in.most {
		most[k] = v
	}
	in.deploy(r)
	text := in.read(filepath.Join(in.config[1], "refund", "policy.yaml"))
	in.config, in.most = config, most
	return text
}

type policyRelease struct {
	in         *install
	path, hash string
	revision   int
}

func (in *install) admin(api *process, who, path, body string) answer {
	in.t.Helper()
	a, err := request(in.t.Context(), "POST", api.base+releases+path, approverToken(who), "", body)
	if err != nil || a.status/100 != 2 {
		in.t.Fatalf("%s %s = %+v, %v", path, body, a, err)
	}
	return a
}

func (r *policyRelease) took(a answer) {
	view, _ := a.body["release"].(map[string]any)
	id, _ := view["release_id"].(string)
	revision, _ := view["revision"].(float64)
	r.hash, _ = view["report_hash"].(string)
	r.path, r.revision = "/refund_order/"+id, int(revision)
}

func (r *policyRelease) step(api *process, who, do, more string) {
	r.in.t.Helper()
	r.took(r.in.admin(api, who, r.path+"/"+do, fmt.Sprintf(`{"expected_revision":%d%s}`, r.revision, more)))
}

// draft creates and validates a release.
func (in *install) draft(api *process, text string) *policyRelease {
	in.t.Helper()
	r := &policyRelease{in: in}
	r.took(in.admin(api, "ann", "", toJSON(map[string]string{"tool": "refund_order", "yaml": text})))
	r.step(api, "ann", "validate", "")
	return r
}

func (in *install) command(args ...string) (string, int) {
	in.t.Helper()
	return in.commandOn(in.dsn, args...)
}

func (in *install) commandOn(dsn string, args ...string) (string, int) {
	in.t.Helper()
	cmd := exec.Command(program(in.t), args...)
	cmd.Env = append(in.env[:len(in.env):len(in.env)], "ACTION_FIREWALL_MYSQL_DSN="+dsn)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		in.t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// asked counts the approval requests of an action.
func (in *install) asked(id string) int {
	return in.number(`SELECT COUNT(*) FROM outbox_events WHERE action_id = ? AND kind = 'approval'`, id)
}

func (in *install) reachesRound(id string, round uint32) {
	in.t.Helper()
	eventually(in.t, 30*time.Second, fmt.Sprintf("%s is in round %d", id, round), func() error {
		if it := in.intent(id); it.State != staging.PendingApproval || it.ApprovalRound != round {
			return fmt.Errorf("%s in round %d", it.State, it.ApprovalRound)
		}
		return nil
	})
}

// Two API processes and two workers live through everything that can happen to a policy,
// while actions are submitted, wait and are executed.
func TestPolicyReleases(t *testing.T) {
	t.Parallel()
	files := rules{perActor: 100_000}
	in := newInstall(t, files, "ACTION_FIREWALL_SYNC_WAIT=0")
	// Above 50 somebody has to approve; and another daily sum.
	strict, stricter := in.policyText(rules{perActor: 100_000, free: 50}), in.policyText(rules{perActor: 100_000, free: 20})
	apis := []*process{in.serve("api", nil), in.serve("api", nil)}
	workers := []*process{in.serve("worker", nil), in.serve("worker", nil)}

	// Traffic of 30 each from callers of their own, which no policy here denies.
	ctx, stopTraffic := context.WithCancel(t.Context())
	defer stopTraffic()
	var traffic sync.WaitGroup
	sent := make([]int, 3)
	var targets [2]atomic.Pointer[process]
	targets[0].Store(apis[0])
	targets[1].Store(apis[1])
	for i := range sent {
		traffic.Go(func() {
			for ; ctx.Err() == nil; sent[i]++ {
				r := in.order(fmt.Sprintf("order_t%d_%d", i, sent[i]), 30, 20+i)
				for try := sent[i]; ctx.Err() == nil; try++ {
					a, err := r.submit(ctx, targets[try%2].Load(), 0)
					if err == nil && a.status != 202 && a.body["replayed"] != true {
						t.Errorf("submit %s = %+v", r.order, a)
					}
					if err == nil {
						break
					}
					// This process is being replaced. The caller asks the other one.
					time.Sleep(20 * time.Millisecond)
				}
				time.Sleep(60 * time.Millisecond)
			}
		})
	}
	restart := func(i int) {
		t.Helper()
		apis[i].kill()
		apis[i] = in.serve("api", nil)
		targets[i].Store(apis[i])
	}

	large := in.order("order_large", 600, 1)
	waiting := large.mustSubmit(t, apis[0], 0, 202).id()
	in.reachesRound(waiting, 1)
	odd := in.order("order_odd", 66, 2).mustSubmit(t, apis[1], 0, 202).id()
	in.order("order_first", 100, 3).mustSubmit(t, apis[0], 0, 202)

	first := in.draft(apis[0], strict)
	first.step(apis[1], "ann", "shadow", "")
	eventually(t, 30*time.Second, "the shadow is counted", func() error {
		if n := in.number(`SELECT COALESCE(SUM(evaluations), 0) FROM policy_shadow_stats`); n < 10 {
			return fmt.Errorf("%d", n)
		}
		return nil
	})
	if a, err := request(t.Context(), "POST", apis[0].base+releases+first.path+"/approve", approverToken("ann"), "", fmt.Sprintf(`{"expected_revision":%d}`, first.revision)); err != nil || a.status != http.StatusForbidden {
		t.Errorf("approved by the author: %+v, %v", a, err)
	}
	acknowledge := func(r *policyRelease, more string) string {
		return fmt.Sprintf(`,"acknowledged_report":%q%s`, r.hash, more)
	}
	first.step(apis[1], "ben", "approve", acknowledge(first, ""))
	in.admin(apis[0], "ben", first.path+"/activate", `{"replaces_seq":0}`)

	// The other process has not looked yet, and nobody waits for it.
	changed := time.Now()
	fresh := in.order("order_fresh", 60, 4)
	if a := fresh.mustSubmit(t, apis[1], 0, 202); a.state() != "PENDING_APPROVAL" {
		t.Errorf("decided under the old policy: %+v", a)
	}
	in.reachesRound(waiting, 2)
	in.decided("release", http.StatusOK)(review(t.Context(), apis[1], odd, "release-quarantine"))
	in.reaches(odd, 20*time.Second, staging.Quarantined) // the same rule in another version
	in.decided("release", http.StatusOK)(review(t.Context(), apis[0], odd, "release-quarantine"))
	in.reachesRound(odd, 2) // 66 is above 50, too

	second := in.draft(apis[1], stricter)
	second.step(apis[0], "ben", "approve", acknowledge(second, `,"reason":"urgent"`))
	in.admin(apis[1], "ann", second.path+"/activate", `{"replaces_seq":1}`)
	in.reachesRound(waiting, 3)
	in.admin(apis[0], "ben", first.path+"/rollback", `{"replaces_seq":2,"reason":"too many approvals"}`)
	in.reachesRound(waiting, 4)
	if a, err := request(t.Context(), "POST", apis[0].base+releases+second.path+"/rollback", approverToken("ben"), "", `{"replaces_seq":2,"reason":"x"}`); err != nil || a.status != http.StatusConflict {
		t.Errorf("an old seq: %+v, %v", a, err)
	}

	out, code := in.command("policy", "use-file", "refund_order", "-reason", "back to the files", "-by", "night shift")
	if code != 0 || !strings.Contains(out, "activation 4") {
		t.Fatalf("use-file = %d %s", code, out)
	}
	if a := in.order("order_files", 60, 5).mustSubmit(t, apis[0], 0, 202); a.state() != "APPROVED" {
		t.Errorf("not decided under the files: %+v", a)
	}
	in.reachesRound(waiting, 5)
	if out, code := in.command("policy", "use-file", "refund_order", "-reason", "again"); code == 0 || !strings.Contains(out, "uses its policy file already") {
		t.Errorf("use-file again = %d %s", code, out)
	}

	// A rolling restart with other files, one process after the other. The old processes
	// go on, and nobody is asked more than once about it.
	in.deploy(rules{perActor: 100_000, free: 40})
	restart(0)
	workers[0].kill()
	workers[0] = in.serve("worker", nil)
	in.reachesRound(waiting, 6)
	time.Sleep(7 * time.Second) // more than one poll and many sweeps of everybody
	in.reachesRound(waiting, 6)
	in.decided("approve in an old process", http.StatusConflict)(approve(t.Context(), apis[1], waiting, "fin_1", "finance"))
	restart(1)
	workers[1].kill()
	in.serve("worker", nil)
	time.Sleep(2 * time.Second)
	in.reachesRound(waiting, 6)
	if n := in.asked(waiting); n != 6 {
		t.Errorf("%d approval requests in 6 rounds", n)
	}

	stopTraffic()
	traffic.Wait()
	in.decided("approve", http.StatusOK)(approve(t.Context(), apis[1], waiting, "fin_1", "finance"))
	in.reaches(waiting, 20*time.Second, staging.Succeeded)
	in.settle(recoveryTime)
	in.verify()

	// Whatever began after the first activation was answered had another version than that
	// of the first files.
	var before string
	if err := in.db.QueryRow(`SELECT policy_version FROM policy_versions ORDER BY current_since LIMIT 1`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if n := in.number(`SELECT COUNT(*) FROM execution_attempts a JOIN action_intents i USING (tenant_id, action_id)
WHERE a.created_at > ? AND i.policy_version = ? AND a.created_at < (SELECT activated_at FROM policy_activations WHERE seq = 4)`, changed.UTC(), before); n > 0 {
		t.Errorf("%d actions were sent under a policy that had been replaced", n)
	}
	if n := sent[0] + sent[1] + sent[2]; n < 50 {
		t.Errorf("only %d submissions next to it", n)
	}
}
