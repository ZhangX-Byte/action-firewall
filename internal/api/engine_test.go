package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
)

func (r *errorRig) submit(t *testing.T, target, limit string, status int) restSubmitResponse {
	t.Helper()
	rec := r.do("POST", "/v1/actions/submit", errCaller, submitBody(target, limit))
	var out restSubmitResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != status {
		t.Fatalf("submit = %d %s, want %d", rec.Code, rec.Body, status)
	}
	return out
}

func TestARepeatedSubmissionReturnsTheOriginal(t *testing.T) {
	r := newErrorRig(t, nil)
	first := r.submit(t, "a1", "10", http.StatusOK)
	again := r.submit(t, "a1", "10", http.StatusOK)
	if first.Replayed || !again.Replayed || again.ActionID != first.ActionID || again.Status != "SUCCEEDED" || r.exec.calls != 1 {
		t.Fatalf("first = %+v, again = %+v, %d executions", first, again, r.exec.calls)
	}
}

// Without a worker nothing executes the action. The answer says so and offers
// the id to ask for.
func TestAnUnfinishedSubmissionIsAccepted(t *testing.T) {
	r := newErrorRig(t, nil, func(cfg *firewall.Config, _ *firewall.ActionRegistration) { cfg.Queued, cfg.SyncWait = true, -1 })
	out := r.submit(t, "a1", "10", http.StatusAccepted)
	if out.Status != "APPROVED" || out.ActionID == "" || out.Executed || out.Decision != "allow" || out.Message == "" || out.ExpiresAt != "" || r.exec.calls != 0 {
		t.Fatalf("submission = %+v, %d executions", out, r.exec.calls)
	}
	if again := r.submit(t, "a1", "10", http.StatusAccepted); !again.Replayed || again.ActionID != out.ActionID {
		t.Fatalf("replay = %+v", again)
	}
}

func TestOneApproverPerRoute(t *testing.T) {
	r := newErrorRig(t, nil, func(_ *firewall.Config, reg *firewall.ActionRegistration) { reg.DistinctApprovers = true })
	out := r.submit(t, "a1", "9000", http.StatusAccepted)
	path := "/api/v1/intents/" + out.ActionID + "/approve"
	if rec := r.do("POST", path, errReviewer, `{"route_id":"finance"}`); rec.Code != http.StatusOK {
		t.Fatalf("first route: %d %s", rec.Code, rec.Body)
	}
	rec := r.do("POST", path, errReviewer, `{"route_id":"security"}`)
	if rec.Code != http.StatusForbidden || rec.Body.String() != "{\"error\":\"SAME_APPROVER_FORBIDDEN\"}\n" {
		t.Fatalf("second route: %d %s", rec.Code, rec.Body)
	}
	if r.exec.calls != 0 {
		t.Fatal("executed with one approver")
	}
}

func TestResolveUnknownAsNotApplied(t *testing.T) {
	now := time.Now()
	r := newErrorRig(t, executorFunc(func(context.Context, executor.Request) (json.RawMessage, error) {
		return nil, errors.New("connection reset")
	}), func(cfg *firewall.Config, _ *firewall.ActionRegistration) { cfg.Now = func() time.Time { return now } })
	out := r.submit(t, "a1", "10", http.StatusOK)
	if out.Status != "UNKNOWN" {
		t.Fatalf("submission = %+v", out)
	}
	path := "/api/v1/intents/" + out.ActionID + "/resolve-unknown"
	body := `{"outcome":"NOT_APPLIED","reason":"not in the ledger","evidence_ref":"ledger_1"}`

	if rec := r.do("POST", path, errRequester, body); rec.Code != http.StatusForbidden {
		t.Fatalf("by the requester: %d %s", rec.Code, rec.Body)
	}
	if rec := r.do("POST", path, errReviewer, body); rec.Code != http.StatusConflict || rec.Body.String() != "{\"error\":\"execution_may_still_be_applied\"}\n" {
		t.Fatalf("with a live credential: %d %s", rec.Code, rec.Body)
	}
	now = now.Add(time.Hour)
	if rec := r.do("POST", path, errReviewer, `{"outcome":"MAYBE","reason":"x","evidence_ref":"y"}`); rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown outcome: %d %s", rec.Code, rec.Body)
	}
	if rec := r.do("POST", path, errReviewer, body); rec.Code != http.StatusOK {
		t.Fatalf("NOT_APPLIED: %d %s", rec.Code, rec.Body)
	}
	// Known not to have happened, so the caller may try again.
	if again := r.submit(t, "a1", "10", http.StatusOK); again.Replayed || again.ActionID == out.ActionID {
		t.Fatalf("a new attempt = %+v", again)
	}
}

// A console page or a repeated request may be older than the action it decides
// about. It says what it has shown, and anything newer is a conflict.
func TestReviewsNameWhatWasSeen(t *testing.T) {
	r := newErrorRig(t, nil, func(cfg *firewall.Config, _ *firewall.ActionRegistration) { cfg.Queued, cfg.SyncWait = true, -1 })
	stale := func(path, body, state string) {
		t.Helper()
		if rec := r.do("POST", path, errReviewer, body); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"error":"state_conflict"`) ||
			!strings.Contains(rec.Body.String(), `"current_state":"`+state+`"`) {
			t.Fatalf("%s %s: %d %s", path, body, rec.Code, rec.Body)
		}
	}
	pending := r.submit(t, "a1", "900", http.StatusAccepted)
	path := "/api/v1/intents/" + pending.ActionID + "/approve"
	stale(path, `{"route_id":"finance","expected_round":2}`, "PENDING_APPROVAL")
	if rec := r.do("POST", path, errReviewer, `{"route_id":"finance","expected_round":1}`); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}

	r.facts.risk = true
	held := r.submit(t, "a2", "10", http.StatusOK)
	path = "/api/v1/intents/" + held.ActionID + "/release-quarantine"
	// The first version is 0, which is not the same as none.
	if rec := r.do("GET", "/api/v1/intents/"+held.ActionID, errReviewer, ""); !strings.Contains(rec.Body.String(), `"version":0,`) {
		t.Fatalf("quarantined = %s", rec.Body)
	}
	stale(path, `{"mode":"recheck","reason":"checked","expected_version":7}`, "QUARANTINED")
	if rec := r.do("POST", path, errReviewer, `{"mode":"recheck","reason":"checked","expected_version":0}`); rec.Code != http.StatusOK {
		t.Fatalf("release: %d %s", rec.Code, rec.Body)
	}
}

// What a reviewer writes about an unknown result is meant for colleagues. The
// caller may submit the action again and must not find it in the answer.
func TestAReplayKeepsTheNotesOfTheReviewer(t *testing.T) {
	r := newErrorRig(t, executorFunc(func(context.Context, executor.Request) (json.RawMessage, error) {
		return nil, errors.New("connection reset")
	}))
	out := r.submit(t, "a1", "10", http.StatusOK)
	if out.Status != "UNKNOWN" || out.FailureReason == "" {
		t.Fatalf("submission = %+v", out)
	}
	body := `{"outcome":"FAILED","reason":"alice is under investigation","evidence_ref":"case_1"}`
	if rec := r.do("POST", "/api/v1/intents/"+out.ActionID+"/resolve-unknown", errReviewer, body); rec.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", rec.Code, rec.Body)
	}
	rec := r.do("POST", "/v1/actions/submit", errCaller, submitBody("a1", "10"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"replayed":true`) || strings.Contains(rec.Body.String(), "investigation") {
		t.Fatalf("replay: %d %s", rec.Code, rec.Body)
	}
}

// The approval is stored, but nobody could check the facts again. "Try again
// later" would be wrong: the action waits in quarantine now.
func TestApprovalWhoseRecheckFails(t *testing.T) {
	r := newErrorRig(t, nil)
	out := r.submit(t, "a1", "900", http.StatusAccepted)
	r.facts.err = errors.New(rawLeak)
	rec := r.do("POST", "/api/v1/intents/"+out.ActionID+"/approve", errReviewer, `{"route_id":"finance"}`)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"error":"recheck_failed"`) ||
		!strings.Contains(rec.Body.String(), `"state":"QUARANTINED"`) || strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
}
