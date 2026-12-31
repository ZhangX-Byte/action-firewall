package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	"github.com/ZhangX-Byte/action-firewall/sdk"
	"go.yaml.in/yaml/v3"
)

// Run the actual GitHub commands, including bash -e and no pipefail, against
// protected files and a real gateway, with no Git hosting credentials.
func TestTeamCIGate(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	clearSettings(t)
	bin := teamBinary(t, ".")
	const root = "../../examples/ci-gate/"
	read := func(name string) []byte {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Run  string
				With map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(read(root+"github-actions-pr-gate.yml"), &workflow); err != nil {
		t.Fatal(err)
	}
	const caller = "test-ci-actor-0123456789"
	runGate := func(job, rawURL, number, head, input string, want int) {
		t.Helper()
		steps := workflow.Jobs[job].Steps
		if len(steps) != 2 || steps[0].With["ref"] != "${{ github.event.pull_request.base.sha }}" || steps[1].Run == "" {
			t.Fatal("untrusted CI baseline")
		}
		cmd := exec.Command("bash", "-e", "-c", steps[1].Run)
		cmd.Dir = "../.."
		cmd.Env = []string{"PATH=" + filepath.Dir(bin) + string(os.PathListSeparator) + os.Getenv("PATH"), "TARGET_ID=pr_" + number,
			"HEAD_SHA=" + head, "BASE_BRANCH=main", "PR_FACTS_JSONL=" + input, "AF_URL=" + rawURL, "AF_CALLER_TOKEN=" + caller}
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || bytes.Contains(out, []byte(caller)) || bytes.Contains(out, []byte("execution_result")) {
			t.Fatalf("%s #%s expected %d: %v %s", job, number, want, cmd.ProcessState, out)
		}
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := bytes.Split(bytes.TrimSpace(read(root+"pr-cases.jsonl")), []byte("\n"))
	for i, code := range []int{0, 0, 12, 12, 10, 10, 11} {
		runGate("offline-eval", "", fmt.Sprint(101+i), strings.Repeat(fmt.Sprint(1+i), 40), write("trusted.jsonl", cases[i]), code)
	}
	sha := strings.Repeat("1", 40)
	for _, bad := range [][]byte{nil, []byte("{"), append(bytes.Clone(cases[0]), cases[1]...),
		bytes.Replace(cases[0], []byte(`"ci_passed":true,`), nil, 1),
		bytes.Replace(cases[0], []byte(`"ci_passed":true`), []byte(`"ci_passed":false,"ci_passed":true`), 1)} {
		runGate("offline-eval", "", "101", sha, write("invalid.jsonl", bad), 20)
	}
	runGate("offline-eval", "", "101", sha, filepath.Join(dir, "missing"), 20)
	runGate("offline-eval", "", "101", strings.Repeat("a", 40), write("old.jsonl", cases[0]), 20)
	factToken, key := randomSecret(t, 24), randomSecret(t, 32)
	facts, err := (sdk.FactProvider{Token: factToken, Lookup: func(_ context.Context, q sdk.FactsRequest) (sdk.Facts, error) {
		f := map[string]any{"ci_passed": q.Target.ID != "pr_103", "security_scan_passed": true, "ai_authored": true,
			"touches_sensitive_path": q.Target.ID == "pr_105", "changed_lines": 42, "recent_merges_1h": 0}
		if q.Target.ID == "pr_107" {
			f["recent_merges_1h"] = 10
		}
		if q.Target.ID == "pr_108" {
			delete(f, "ci_passed")
		}
		return sdk.Facts{Version: sha, Values: f}, nil
	}}).Handler()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sdk.NewKeys(key, "")
	if err != nil {
		t.Fatal(err)
	}
	var executions, deliveries atomic.Int32
	execCheck, query, err := (sdk.Executor{Keys: keys, Ledger: sdk.NewMemoryLedger(), Execute: func(_ context.Context, e sdk.Execution) (any, error) {
		executions.Add(1)
		if e.Target.ID == "pr_109" {
			return nil, fmt.Errorf("test result unknown")
		}
		head := sha
		if e.Target.ID == "pr_102" {
			head = strings.Repeat("2", 40)
		}
		return map[string]any{"target_id": e.Target.ID, "base_branch": "main", "head_sha": head, "check_passed": true}, nil
	}}).Handlers()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/facts", facts)
	mux.Handle("/execute", execCheck)
	mux.Handle("/query", query)
	mux.HandleFunc("/notify", func(w http.ResponseWriter, r *http.Request) {
		var note map[string]any
		if json.NewDecoder(r.Body).Decode(&note) == nil {
			deliveries.Add(1)
		}
		// A failed notification must never re-execute the check.
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	service := httptest.NewServer(mux)
	defer service.Close()
	if err := os.MkdirAll(filepath.Join(dir, "actions", "ci"), 0700); err != nil {
		t.Fatal(err)
	}
	write("actions/ci/definition.yaml", read(root+"action-definition.yaml"))
	write("actions/ci/policy.yaml", read("../../blueprints/ci-merge-gate.yaml"))
	write("actions/ci/bundle.yaml", []byte(fmt.Sprintf(`apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access: {tenants: [engineering], callers: [ci]}
facts: {protocol: facts/v2, endpoint: "%[1]s/facts", token_env: ACTION_FIREWALL_FACT_TOKEN, max_age: 30s, send_arguments: [head_sha, base_branch]}
executor: {protocol: exec/v2, endpoint: "%[1]s/execute", query_endpoint: "%[1]s/query", verifies_credential: true}
`, service.URL)))
	setenv(t, map[string]string{
		"ACTION_FIREWALL_MYSQL_DSN": dsn, "ACTION_FIREWALL_ACTIONS_DIR": filepath.Join(dir, "actions"),
		"ACTION_FIREWALL_NOTIFY_CHANNELS":    `{"team-ci-alerts":{"type":"generic","url":"` + service.URL + `/notify"}}`,
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 32), "ACTION_FIREWALL_APPROVAL_SECRET": randomSecret(t, 32),
		"ACTION_FIREWALL_CREDENTIAL_SECRET": key, "ACTION_FIREWALL_FACT_TOKEN": factToken,
		"ACTION_FIREWALL_CALLER_TOKENS":   `{"` + caller + `":{"tenant_id":"engineering","actor":{"type":"user","id":"ci"}}}`,
		"ACTION_FIREWALL_APPROVER_TOKENS": `{"reviewer-of-ci-0123456789":{"tenant_id":"engineering","approver_id":"bob","allowed_routes":["code_owner","tech_lead"]}}`,
	})
	// A non-zero exit alone is not evidence that the scenario exercised the
	// intended branch. Observe the one gateway response without resubmitting.
	checkGateway := func(base string) func(number, want string, shadow bool, code int) {
		origin, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		proxy := httputil.NewSingleHostReverseProxy(origin)
		type receipt struct {
			Status string `json:"status"`
			Shadow bool   `json:"shadow_mode"`
			Error  string `json:"error"`
		}
		response := make(chan receipt, 2)
		proxy.ModifyResponse = func(r *http.Response) error {
			b, err := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if err != nil {
				return err
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			var got receipt
			if err := json.Unmarshal(b, &got); err != nil {
				return err
			}
			response <- got
			return nil
		}
		listener := httptest.NewServer(proxy)
		t.Cleanup(listener.Close)
		return func(number, want string, shadow bool, code int) {
			t.Helper()
			runGate("check", listener.URL, number, sha, "", code)
			if len(response) != 1 {
				t.Fatalf("PR %s sent %d requests", number, len(response))
			}
			got := <-response
			if got.Status != want || got.Shadow != shadow {
				t.Errorf("PR %s expected %s shadow=%t, got %+v", number, want, shadow, got)
			}
		}
	}
	base, stop := startGateway(t, bin)
	check := checkGateway(base)
	check("101", "SUCCEEDED", false, 0)
	for deadline := time.Now().Add(6 * time.Second); deliveries.Load() == 0; time.Sleep(30 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no notification for allowed revision")
		}
	}
	if executions.Load() != 1 {
		t.Fatal("notification failure changed execution")
	}
	check("102", "SUCCEEDED", false, 20) // receipt is for another revision
	check("109", "UNKNOWN", false, 20)
	check("103", "REJECTED", false, 20)
	check("105", "PENDING_APPROVAL", false, 20)
	check("107", "QUARANTINED", false, 20)
	check("108", "REJECTED", false, 20) // missing required fact
	runGate("check", base, "110", "invalid", "", 20)
	stop()
	runGate("check", base, "111", sha, "", 20)
	if executions.Load() != 3 {
		t.Fatalf("unexpected executions: %d", executions.Load())
	}
	// Reset only the test database selection, not the immutable policy: the
	// previous requests would otherwise trigger the frequency limit in shadow.
	t.Setenv("ACTION_FIREWALL_MYSQL_DSN", mysqltest.Database(t, "../../migrations"))
	base, stop = startGateway(t, bin, "-shadow-mode")
	checkGateway(base)("112", "REJECTED", true, 20)
	stop()
	if executions.Load() != 3 {
		t.Fatal("shadow executed")
	}
}
