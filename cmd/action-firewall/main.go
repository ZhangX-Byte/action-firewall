package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"action-firewall/internal/envelope"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitError) Unwrap() error { return e.err }

const (
	ciExitAllow      = 0
	ciExitApprove    = 10
	ciExitQuarantine = 11
	ciExitDeny       = 12
	ciExitError      = 20
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

const usage = `Usage: action-firewall demo|serve|bundle check|migrate|audit verify|eval|bench|replay|version [flags]
  demo     Run the zero-dependency in-memory trial mode (no Docker/MySQL required, not for production).
  serve    Run the Action Firewall daemon backed by MySQL 8.4 (/healthz, /readyz, /mcp, /v1, /v2, /api/v1). With -role api or
           -role worker a process only answers requests or only executes actions; both need the same settings.
           -actions-dir DIR loads the bundles DIR/*/bundle.yaml instead of one -definition and -policy.
  bundle check DIR
           Check the bundles of a directory like serve does, but without a database. A variable for a token that is not set
           is only a note.
  migrate  Apply the SQL migrations and exit, for a deployment job (-migrations).
  audit verify
           Recompute the audit hash chains of all tenants or of one (-tenant, -action). Exit code 1 means that a chain is
           broken, 2 that the check could not be completed.
  eval     Evaluate offline JSONL fixtures (-definition, -policy, -input, -case).
  bench    Measure policy compilation and warm evaluations (-n 10000).
  replay   Compare two policy files on offline JSONL fixtures (-policy, -compare, -output).
  version  Print Action Firewall build version information.`

func run(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(out, usage)
		return nil
	}
	cmd := args[0]
	switch cmd {
	case "version":
		fmt.Fprintf(out, "action-firewall %s (commit: %s, built: %s)\n", version, commit, buildDate)
		return nil
	case "demo":
		return runDemo(args[1:], out)
	case "serve":
		return runServe(args[1:], out)
	case "migrate":
		return runMigrate(args[1:], out)
	case "audit":
		return runAudit(args[1:], out)
	case "bundle":
		return runBundle(args[1:], out)
	}
	if cmd != "eval" && cmd != "bench" && cmd != "replay" {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	defPath := flags.String("definition", "examples/refund-demo/action-definition.yaml", "action definition YAML")
	policyPath := flags.String("policy", "policies/refund.yaml", "policy YAML file")
	comparePath := flags.String("compare", "", "candidate policy YAML file for replay diff")
	inputPath := flags.String("input", "examples/refund-demo/cases.jsonl", "offline JSONL fixtures (- for stdin)")
	outputPath := flags.String("output", "", "write JSON output to file instead of stdout")
	caseName := flags.String("case", "", "evaluate only this fixture")
	n := flags.Int("n", 10000, "number of benchmark evaluations")
	ciExitCode := flags.Bool("ci-exit-code", false, "return deterministic CI exit codes for eval (0=allow, 10=approve, 11=quarantine, 12=deny, 20=error)")
	hasCIExitArg := cmd == "eval" && hasCIExitFlag(args[1:])
	wrapCIErr := func(err error) error {
		if err != nil && cmd == "eval" && (*ciExitCode || hasCIExitArg) {
			return &exitError{code: ciExitError, err: err}
		}
		return err
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return wrapCIErr(err)
	}
	if flags.NArg() != 0 || *n < 1 || *n > 1_000_000 {
		return wrapCIErr(errors.New("unexpected arguments or -n outside 1..1000000"))
	}

	defBytes, err := readBounded(*defPath, 64<<10)
	if err != nil {
		return wrapCIErr(err)
	}
	def, err := envelope.LoadActionDefinition(defBytes, staging.IsKnownCounter)
	if err != nil {
		return wrapCIErr(fmt.Errorf("action definition rejected: %w", err))
	}
	polBytes, err := readBounded(*policyPath, policy.MaxPolicyBytes)
	if err != nil {
		return wrapCIErr(err)
	}
	start := time.Now()
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		return wrapCIErr(fmt.Errorf("policy rejected: %w", err))
	}
	compileTime := time.Since(start)

	var candidate *policy.Engine
	if cmd == "replay" && *comparePath != "" {
		candBytes, err := readBounded(*comparePath, policy.MaxPolicyBytes)
		if err != nil {
			return err
		}
		candidate, err = policy.Compile(candBytes, def)
		if err != nil {
			return fmt.Errorf("candidate policy rejected: %w", err)
		}
	}

	if *inputPath != "-" {
		f, err := os.Open(*inputPath)
		if err != nil {
			return wrapCIErr(err)
		}
		defer f.Close()
		stdin = f
	}
	if *outputPath != "" {
		f, err := os.Create(*outputPath)
		if err != nil {
			return wrapCIErr(err)
		}
		defer f.Close()
		out = f
	}

	fixtures, err := policy.LoadReplayFixtures(stdin, *caseName)
	if err != nil {
		return wrapCIErr(err)
	}
	ctx := context.Background()
	enc := json.NewEncoder(out)
	switch cmd {
	case "eval":
		maxCode := ciExitAllow
		for _, f := range fixtures {
			res := engine.Evaluate(ctx, f.EvaluationInput)
			if err := enc.Encode(struct {
				Name string `json:"case"`
				policy.Result
			}{f.Name, res}); err != nil {
				return wrapCIErr(err)
			}
			if code := decisionCIExitCode(res.Decision); code > maxCode {
				maxCode = code
			}
		}
		if *ciExitCode && maxCode != ciExitAllow {
			return &exitError{code: maxCode}
		}
		return nil
	case "bench":
		if len(fixtures) > 1000 {
			return errors.New("at most 1000 benchmark cases")
		}
		samples := make([]policy.EvaluationInput, len(fixtures))
		for i := range fixtures {
			samples[i] = fixtures[i].EvaluationInput
		}
		return benchmark(ctx, enc, engine, compileTime, samples, *n)
	default:
		return enc.Encode(policy.Replay(ctx, engine, candidate, fixtures))
	}
}

func hasCIExitFlag(args []string) bool {
	for _, a := range args {
		if a == "-ci-exit-code" || a == "--ci-exit-code" ||
			a == "-ci-exit-code=true" || a == "--ci-exit-code=true" ||
			a == "-ci-exit-code=1" || a == "--ci-exit-code=1" {
			return true
		}
		if strings.HasPrefix(a, "-ci-exit-code=") || strings.HasPrefix(a, "--ci-exit-code=") {
			return false
		}
	}
	return false
}

func decisionCIExitCode(d policy.Decision) int {
	switch d {
	case policy.Allow:
		return ciExitAllow
	case policy.Approve:
		return ciExitApprove
	case policy.Quarantine:
		return ciExitQuarantine
	default:
		return ciExitDeny
	}
}

func readBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes+1))
}

// benchmarkTarget is what 95% of the evaluations have to stay below. An evaluation that
// takes longer is slow, but not refused.
const benchmarkTarget = 50 * time.Millisecond

func benchmark(ctx context.Context, enc *json.Encoder, engine *policy.Engine, compileTime time.Duration,
	cases []policy.EvaluationInput, n int) error {
	for _, in := range cases {
		if result := engine.Evaluate(ctx, in); result.Cost == 0 || result.Reason == "EVALUATION_ERROR" ||
			result.Reason == "COST_LIMIT_EXCEEDED" || result.Reason == "EVALUATION_TIMEOUT" {
			return fmt.Errorf("benchmark warmup failed: %s", result.Reason)
		}
	}
	latencies := make([]time.Duration, n)
	var peakCost uint64
	var overruns int
	for i := range latencies {
		input := cases[i%len(cases)]
		start := time.Now()
		res := engine.Evaluate(ctx, input)
		latencies[i] = time.Since(start)
		peakCost = max(peakCost, res.Cost)
		if res.Reason == "EVALUATION_ERROR" || res.Reason == "COST_LIMIT_EXCEEDED" || res.Reason == "EVALUATION_TIMEOUT" {
			overruns++
		}
	}
	slices.Sort(latencies)
	percentile := func(p int) float64 { return float64(latencies[(p*n+99)/100-1]) / 1000 }
	if err := enc.Encode(map[string]any{
		"rules": engine.Count(), "cases": len(cases), "iterations": n,
		"compile_us": compileTime.Microseconds(), "p50_us": percentile(50),
		"p95_us": percentile(95), "p99_us": percentile(99), "evaluation_errors": overruns,
		"max_cel_cost": peakCost, "cost_limit": policy.TotalCostLimit,
		"rule_cost_limit": policy.RuleCostLimit, "budget_ms": benchmarkTarget.Milliseconds(),
	}); err != nil {
		return err
	}
	if overruns > 0 || percentile(95) >= float64(benchmarkTarget.Microseconds()) {
		return errors.New("benchmark exceeded the policy evaluation budget")
	}
	return nil
}
