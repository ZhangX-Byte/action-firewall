package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

type actionView struct {
	ActionID       string          `json:"action_id"`
	State          string          `json:"state"`
	Decision       string          `json:"decision"`
	Reason         string          `json:"reason_code"`
	Replayed       *bool           `json:"replayed"`
	Terminal       *bool           `json:"terminal"`
	ApprovalRoutes []string        `json:"approval_routes"`
	ExpiresAt      *time.Time      `json:"expires_at"`
	Result         json.RawMessage `json:"result"`
	FailureClass   string          `json:"failure_class"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

func (r *errorRig) call(t *testing.T, method, path, token, prefer, body string, status int) (actionView, *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if prefer != "" {
		req.Header.Set("Prefer", prefer)
	}
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Fatalf("%s %s = %d %s, want %d", method, path, rec.Code, rec.Body, status)
	}
	var out actionView
	if status < 300 {
		dec := json.NewDecoder(strings.NewReader(rec.Body.String()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out); err != nil || out.Replayed == nil || out.Terminal == nil || out.CreatedAt.IsZero() || out.UpdatedAt.IsZero() {
			t.Fatalf("%s %s: %s, %v", method, path, rec.Body, err)
		}
	}
	return out, rec
}

func queued(cfg *firewall.Config, _ *firewall.ActionRegistration) { cfg.Queued = true }

// work does what a worker does with everything that is permitted.
func (r *errorRig) work(t *testing.T) {
	t.Helper()
	claimed, err := r.svc.Claim(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range claimed {
		if _, err := r.svc.Process(t.Context(), it); err != nil {
			t.Fatal(err)
		}
	}
}

func TestV2Lifecycle(t *testing.T) {
	r := newErrorRig(t, nil, queued)
	out, rec := r.call(t, "POST", "/v2/actions", errCaller, "", submitBody("a1", "10"), http.StatusAccepted)
	if out.State != "APPROVED" || *out.Terminal || *out.Replayed || out.Decision != "allow" || out.Reason != "OK" || out.ExpiresAt == nil || r.exec.calls != 0 {
		t.Fatalf("submission = %s", rec.Body)
	}
	path := "/v2/actions/" + out.ActionID
	if rec.Header().Get("Location") != path || rec.Header().Get("Preference-Applied") != "" {
		t.Fatalf("headers = %v", rec.Header())
	}
	r.work(t)
	out, rec = r.call(t, "GET", path, errCaller, "", "", http.StatusOK)
	if out.State != "SUCCEEDED" || !*out.Terminal || *out.Replayed || string(out.Result) != `{"status":"SUCCEEDED"}` || out.Reason != "" || out.ExpiresAt != nil {
		t.Fatalf("status = %s", rec.Body)
	}
	again, rec := r.call(t, "POST", "/v2/actions", errCaller, "", submitBody("a1", "10"), http.StatusOK)
	if !*again.Replayed || again.ActionID != out.ActionID || again.State != "SUCCEEDED" || r.exec.calls != 1 {
		t.Fatalf("replay = %s, %d executions", rec.Body, r.exec.calls)
	}
}

func TestV2Cancel(t *testing.T) {
	r := newErrorRig(t, nil, queued)
	out, rec := r.call(t, "POST", "/v2/actions", errCaller, "wait=30", submitBody("a1", "900"), http.StatusAccepted)
	if out.State != "PENDING_APPROVAL" || *out.Terminal || out.Decision != "approve" || len(out.ApprovalRoutes) != 1 || out.ApprovalRoutes[0] != "finance" || out.ExpiresAt == nil {
		t.Fatalf("submission = %s", rec.Body)
	}
	path := "/v2/actions/" + out.ActionID
	for _, step := range []struct{ method, path string }{{"GET", path}, {"POST", path + "/cancel"}, {"GET", "/v2/actions/act_none"}, {"POST", "/v2/actions/act_none/cancel"}} {
		if _, rec := r.call(t, step.method, step.path, errStranger, "", "", http.StatusNotFound); rec.Body.String() != "{\"error\":\"not_found\"}\n" {
			t.Fatalf("%s %s by somebody else: %s", step.method, step.path, rec.Body)
		}
	}
	out, rec = r.call(t, "POST", path+"/cancel", errCaller, "", "", http.StatusOK)
	if out.State != "REJECTED" || !*out.Terminal || out.Reason != "CALLER_CANCELLED" {
		t.Fatalf("cancelled = %s", rec.Body)
	}
	_, rec = r.call(t, "POST", path+"/cancel", errCaller, "", "", http.StatusConflict)
	if !strings.Contains(rec.Body.String(), `"error":"state_conflict"`) || !strings.Contains(rec.Body.String(), `"current_state":"REJECTED"`) {
		t.Fatalf("cancelled twice = %s", rec.Body)
	}

	r.facts.risk = true
	out, _ = r.call(t, "POST", "/v2/actions", errCaller, "", submitBody("a2", "10"), http.StatusAccepted)
	if out.State != "QUARANTINED" || *out.Terminal || out.Reason != "HIGH_RISK" {
		t.Fatalf("quarantined = %+v", out)
	}
	r.call(t, "POST", "/v2/actions/"+out.ActionID+"/cancel", errCaller, "", "", http.StatusConflict)
}

func TestV2ConflictDoesNotRevealTheHolder(t *testing.T) {
	r := newErrorRig(t, nil)
	held, _ := r.call(t, "POST", "/v2/actions", errCaller, "", submitBody("a1", "10"), http.StatusOK)
	_, rec := r.call(t, "POST", "/v2/actions", errStranger, "", submitBody("a1", "10"), http.StatusConflict)
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body) != 2 || body["error"] != "IDEMPOTENCY_CONFLICT" || body["action_id"] == "" {
		t.Fatalf("conflict = %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), held.ActionID) || strings.Contains(rec.Body.String(), "alice") || rec.Header().Get("Location") != "" {
		t.Fatalf("the holder is disclosed: %s %v", rec.Body, rec.Header())
	}
	// The refused request is on record under its own id.
	if out, _ := r.call(t, "GET", "/v2/actions/"+body["action_id"], errStranger, "", "", http.StatusOK); out.State != "REJECTED" || out.Reason != "DUPLICATE_ACTION" {
		t.Fatalf("refused request = %+v", out)
	}
	if r.exec.calls != 1 {
		t.Fatalf("%d executions", r.exec.calls)
	}
}

func TestV2WaitsAsLongAsPreferred(t *testing.T) {
	for _, tc := range []struct {
		prefer, applied string
		waits           time.Duration
	}{
		{"", "", 0}, {"wait=5", "wait=5", 5 * time.Second}, {`respond-async, Wait = "7" ; x=1`, "wait=7", 7 * time.Second},
		{"wait=600", "wait=30", 30 * time.Second}, {"wait=0", "wait=0", 0}, {"wait=-1", "", 0}, {"wait=soon", "", 0},
		{"wait=3, wait=9", "wait=3", 3 * time.Second}, {"handling=lenient", "", 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			r := newErrorRig(t, nil, queued)
			began := time.Now()
			_, rec := r.call(t, "POST", "/v2/actions", errCaller, tc.prefer, submitBody("a1", "10"), http.StatusAccepted)
			if waited := time.Since(began); waited != tc.waits || rec.Header().Get("Preference-Applied") != tc.applied {
				t.Errorf("Prefer: %q waited %s, applied %q", tc.prefer, waited, rec.Header().Get("Preference-Applied"))
			}
		})
	}
	synctest.Test(t, func(t *testing.T) {
		r := newErrorRig(t, nil, queued)
		go func() { time.Sleep(2 * time.Second); r.work(t) }()
		began := time.Now()
		out, _ := r.call(t, "POST", "/v2/actions", errCaller, "wait=20", submitBody("a1", "10"), http.StatusOK)
		if out.State != "SUCCEEDED" || time.Since(began) != 2*time.Second {
			t.Errorf("%s after %s", out.State, time.Since(began))
		}
	})
}

func TestV2Mistakes(t *testing.T) {
	r := newErrorRig(t, nil)
	for _, tc := range []struct {
		method, path, token, body, code string
		status                          int
	}{
		{"POST", "/v2/actions", "unknown-caller-token-0123", submitBody("a1", "10"), "unauthorized", 401},
		{"GET", "/v2/actions/act_1", errReviewer, "", "unauthorized", 401},
		{"POST", "/v2/actions/act_1/cancel", "unknown-caller-token-0123", "", "unauthorized", 401},
		{"POST", "/v2/actions", errCaller, `{"tool":{"name":"update_limit"},"tenant_id":"t2"}`, "invalid_action_body", 400},
		{"POST", "/v2/actions", errCaller, submitBody("a1", "0"), "invalid_arguments", 400},
		{"POST", "/v2/actions", errCaller, strings.Replace(submitBody("a1", "1"), "update_limit", "other", 1), "unknown_tool", 404},
	} {
		if _, rec := r.call(t, tc.method, tc.path, tc.token, "", tc.body, tc.status); !strings.Contains(rec.Body.String(), `"error":"`+tc.code+`"`) {
			t.Errorf("%s %s: %s, want %s", tc.method, tc.path, rec.Body, tc.code)
		}
	}
	logs := captureLogs(t)
	r.store.get = errLeak
	_, rec := r.call(t, "GET", "/v2/actions/act_1", errCaller, "", "", http.StatusServiceUnavailable)
	assertUnavailable(t, rec, logs)
}

// The answers of approve and release-quarantine keep their shape although a
// worker executes the action.
func TestReviewsWaitForTheWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newErrorRig(t, nil, queued)
		later := func() { time.Sleep(3 * time.Second); r.work(t) }
		type answer struct {
			Intent   intentSummary   `json:"intent"`
			Executed bool            `json:"executed"`
			Result   json.RawMessage `json:"execution_result"`
		}
		review := func(id, action, body string) (out answer) {
			go later()
			began := time.Now()
			rec := r.do("POST", "/api/v1/intents/"+id+"/"+action, errReviewer, body)
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || time.Since(began) != 3*time.Second {
				t.Fatalf("%s: %d %s after %s", action, rec.Code, rec.Body, time.Since(began))
			}
			return out
		}
		pending, _ := r.call(t, "POST", "/v2/actions", errCaller, "", submitBody("a1", "900"), http.StatusAccepted)
		if out := review(pending.ActionID, "approve", `{"route_id":"finance"}`); out.Intent.State != staging.Succeeded || !out.Executed || string(out.Result) != `{"status":"SUCCEEDED"}` {
			t.Errorf("approved = %+v", out)
		}
		r.facts.risk = true
		held, _ := r.call(t, "POST", "/v2/actions", errCaller, "", submitBody("a2", "10"), http.StatusAccepted)
		if out := review(held.ActionID, "release-quarantine", `{"mode":"recheck","reason":"checked by phone"}`); out.Intent.State != staging.Succeeded || !out.Executed {
			t.Errorf("released = %+v", out)
		}

		r.facts.risk = false
		// Nobody works: the answer says what is known after the configured wait.
		pending, _ = r.call(t, "POST", "/v2/actions", errCaller, "", submitBody("a3", "900"), http.StatusAccepted)
		began := time.Now()
		rec := r.do("POST", "/api/v1/intents/"+pending.ActionID+"/approve", errReviewer, `{"route_id":"finance"}`)
		var out answer
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || out.Intent.State != staging.Approved || out.Executed || time.Since(began) != 30*time.Second {
			t.Errorf("without a worker: %d %s after %s", rec.Code, rec.Body, time.Since(began))
		}
	})
}
