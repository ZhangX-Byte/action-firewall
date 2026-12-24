package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
)

// offlineCase is one line of an -input file for a tool of the example bundles.
func offlineCase(name, tool, target, agent, arguments, rest string) string {
	return fmt.Sprintf(`{"case":%q,"envelope":{"contract_version":"0.1","request_id":"r1","action_id":"a1","trusted_context":{"tenant_id":"shop","actor":{"type":"user","id":"mia"},`+
		`"agent":{"type":"agent","id":%q},"nonce":"n1","expires_at":"2020-01-01T00:00:00Z"},"untrusted_action":{"tool":{"name":%q,"version":"1"},"target":{"type":%q,"id":"o1"},"arguments":%s}},`+
		`"counters":{},"idempotency_key_seen":false,%s}`+"\n", name, agent, tool, target, arguments, rest)
}

func refundCase(name string, amount int, usage string) string {
	return offlineCase(name, "refund_order", "order", "support-agent", fmt.Sprintf(`{"amount":%d,"currency":"CNY"}`, amount),
		`"facts":{"owner_id":"mia","return_received":true,"amount_refundable":true}`+usage)
}

func sqlCase(name, sql string) string {
	return offlineCase(name, "run_sql", "database", "coding-agent", fmt.Sprintf(`{"sql":%q}`, sql),
		`"facts":{"database_write_allowed":true,"row_estimate_available":true,"estimated_rows":1}`)
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEvalWithABundle(t *testing.T) {
	clearSettings(t) // no token is needed
	for _, tc := range []struct {
		tool, cases string
		want        []string
	}{
		{"refund_order", refundCase("small", 100, `,"usage":{"actor_day_amount":0}`) + refundCase("many", 100, `,"usage":{"actor_day_amount":1950}`) +
			refundCase("too many", 100, `,"usage":{"actor_day_amount":9950}`) + refundCase("not told", 100, ""),
			[]string{"small allow SMALL_REFUND", "many approve LARGE_REFUND", "too many deny DAILY_AMOUNT_EXCEEDED", "not told deny MISSING_OR_INVALID_USAGE"}},
		{"run_sql", sqlCase("one row", "UPDATE orders SET status = 'x' WHERE id = 1") + sqlCase("some rows", "DELETE FROM orders WHERE status = 'x'") +
			sqlCase("another table", "DELETE FROM customers WHERE id = 1") + sqlCase("no SQL", "DELETE orders, please"),
			[]string{"one row allow ROWS_NAMED_BY_ID", "some rows approve ROWS_NOT_NAMED", "another table deny SQL_TABLE_NOT_ALLOWED", "no SQL deny SQL_UNPARSEABLE"}},
	} {
		dir, input := filepath.Join(exampleActions, tc.tool), writeFile(t, "cases.jsonl", tc.cases)
		var out, piped bytes.Buffer
		if err := run([]string{"eval", "-bundle", dir, "-input", input}, nil, &out); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"eval", "-bundle", dir, "-input", "-"}, strings.NewReader(tc.cases), &piped); err != nil || piped.String() != out.String() {
			t.Errorf("%s from stdin: %v\n%s", tc.tool, err, &piped)
		}
		var got []string
		for line := range strings.Lines(out.String()) {
			var row struct {
				Case, Decision string
				Reason         string `json:"reason_code"`
			}
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				t.Fatal(err)
			}
			got = append(got, row.Case+" "+row.Decision+" "+row.Reason)
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: %v, want %v", tc.tool, got, tc.want)
		}
		var exit *exitError
		if err := run([]string{"eval", "-bundle", dir, "-input", input, "-ci-exit-code"}, nil, &out); !errors.As(err, &exit) || exit.code != ciExitDeny {
			t.Errorf("%s: exit code %v", tc.tool, err)
		}
	}
}

func TestReplayAndBenchWithABundle(t *testing.T) {
	clearSettings(t)
	dir := filepath.Join(exampleActions, "refund_order")
	text, err := os.ReadFile(filepath.Join(dir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	higher := writeFile(t, "higher.yaml", strings.Replace(string(text), "> 10000", "> 20000", 1))
	input := writeFile(t, "cases.jsonl", refundCase("below", 100, `,"usage":{"actor_day_amount":0}`)+refundCase("above", 100, `,"usage":{"actor_day_amount":9950}`))
	var out bytes.Buffer
	if err := run([]string{"replay", "-bundle", dir, "-compare", higher, "-input", input}, nil, &out); err != nil {
		t.Fatal(err)
	}
	var report policy.ReplayReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || report.Changed != 1 || report.Results[0].Changed || report.Results[1].Baseline.Reason != "DAILY_AMOUNT_EXCEEDED" || report.Results[1].Candidate.Decision != policy.Approve {
		t.Errorf("replay: %s", &out)
	}
	// The other policy has to fit the limits of the bundle.
	unlimited := writeFile(t, "unlimited.yaml", "tool: {name: refund_order, version: \"1\"}\npolicies: [{id: a, condition: 'true', decision: allow, reason_code: A}]\n")
	if err := run([]string{"replay", "-bundle", dir, "-compare", unlimited, "-input", input}, nil, &out); err == nil || !strings.Contains(err.Error(), "candidate policy rejected") || !strings.Contains(err.Error(), "actor_day_amount") {
		t.Errorf("a policy that ignores the limit: %v", err)
	}
	// The clock of Windows may stand still for longer than one compilation takes.
	for try := 1; ; try++ {
		out.Reset()
		if err := run([]string{"bench", "-bundle", dir, "-n", "50", "-input", input}, nil, &out); err != nil || !strings.Contains(out.String(), `"rules":6`) {
			t.Fatalf("bench: %v\n%s", err, &out)
		}
		if !strings.Contains(out.String(), `"compile_us":0,`) {
			break
		}
		if try == 100 {
			t.Fatalf("bench does not measure the compilation: %s", &out)
		}
	}
}

func TestWrongUseOfABundle(t *testing.T) {
	clearSettings(t)
	dir, input := filepath.Join(exampleActions, "refund_order"), writeFile(t, "cases.jsonl", refundCase("a", 1, ""))
	broken := copyActions(t, [3]string{"refund_order/bundle.yaml", "exec/v2", "exec/v9"})
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"with a policy":            {[]string{"-bundle", dir, "-input", input, "-policy", "../../policies/refund.yaml"}, "-policy"},
		"with a definition":        {[]string{"-bundle", dir, "-input", input, "-definition", "x"}, "-definition"},
		"without cases":            {[]string{"-bundle", dir}, "-input"},
		"without a directory":      {[]string{"-bundle", "", "-input", input}, "-bundle needs"},
		"a directory of bundles":   {[]string{"-bundle", exampleActions, "-input", input}, "no bundle.yaml"},
		"a directory without one":  {[]string{"-bundle", t.TempDir(), "-input", input}, "no bundle.yaml"},
		"the file":                 {[]string{"-bundle", filepath.Join(dir, "bundle.yaml"), "-input", input}, "not a directory"},
		"nothing there":            {[]string{"-bundle", filepath.Join(dir, "x"), "-input", input}, "refund_order"},
		"a mistake in the bundle":  {[]string{"-bundle", filepath.Join(broken, "refund_order"), "-input", input}, "executor.protocol"},
		"a second bundle directly": {[]string{"-bundle", dir, "-input", input, exampleActions}, "unexpected arguments"},
	} {
		for _, command := range []string{"eval", "bench", "replay"} {
			var out bytes.Buffer
			err := run(append([]string{command}, tc.args...), nil, &out)
			if err == nil || !strings.Contains(filepath.ToSlash(err.Error()), tc.want) || out.Len() > 0 {
				t.Errorf("%s, %s: %v, want %q\n%s", command, name, err, tc.want, &out)
			}
		}
		var exit *exitError
		if err := run(append([]string{"eval", "-ci-exit-code"}, tc.args...), nil, new(bytes.Buffer)); !errors.As(err, &exit) || exit.code != ciExitError {
			t.Errorf("%s: a CI job takes this for a decision: %v", name, err)
		}
	}
}

// The mistakes of its neighbours and the variables of its secrets do not concern a
// policy that somebody only tries.
func TestABundleIsTriedByItself(t *testing.T) {
	clearSettings(t)
	dir := copyActions(t, [3]string{"run_sql/bundle.yaml", "sql/mysql", "sql/oracle"},
		[3]string{"refund_order/bundle.yaml", "verifies_credential: true", "verifies_credential: true\n  secret_env: NOT_SET_ANYWHERE"})
	input := writeFile(t, "cases.jsonl", refundCase("a", 1, `,"usage":{"actor_day_amount":0}`))
	var out bytes.Buffer
	if err := run([]string{"eval", "-bundle", filepath.Join(dir, "refund_order"), "-input", input}, nil, &out); err != nil || !strings.Contains(out.String(), "SMALL_REFUND") {
		t.Errorf("%v\n%s", err, &out)
	}
}
