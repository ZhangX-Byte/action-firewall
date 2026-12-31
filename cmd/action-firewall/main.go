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

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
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

const usage = `Usage: action-firewall init|skill|local|hooks|inspect|plan|validate|apply|handoff|demo|serve|mcp|bundle check|conformance|migrate|audit verify|policy use-file|watch|secrets rekey-slots|eval|bench|replay|version [flags]
  init     Choose where to install the bundled assistant skill. No model or gateway needed.
  skill    List, install, update, export or remove the bundled skill.
  local    Run personal local activity records and reminders (loopback only, no Docker/MySQL/Demo data).
  hooks    Preview, install, inspect, pause, resume or remove Codex and Claude Code observation hooks.
  inspect, plan, validate, apply
           Preview and save project plans offline. See "action-firewall plan --help" for opt-in gateway operations.
  handoff  Preview or export the portable intentions of one local action. No network access.
  demo     Run the zero-dependency in-memory trial mode (no Docker/MySQL required, not for production).
  mcp      Connect an MCP client to a running gateway. See "action-firewall mcp --help".
  serve    Run the Action Firewall daemon backed by MySQL 8.4 (/healthz, /readyz, /mcp, /v1, /v2, /api/v1). With -role api or
           -role worker a process only answers requests or only executes actions; both need the same settings.
           -actions-dir DIR loads the bundles DIR/*/bundle.yaml instead of one -definition and -policy.
  bundle check DIR
           Check the bundles of a directory like serve does, but without a database. A variable for a token that is not set
           is only a note.
  conformance -bundle DIR -target ID -arguments JSON -this-is-a-test-system
           Call the running service behind a tool like the gateway does and say what is right and wrong. It really applies the
           action, so it is for test systems only. Exit code 1 means that something is wrong, 2 that nothing was tested.
  migrate  Apply the SQL migrations and exit, for a deployment job (-migrations).
  audit verify
           Recompute the audit hash chains of all tenants or of one (-tenant, -action), and without -tenant the hourly anchors,
           which show that events or whole chains are gone. -anchors DIR also compares these with the copy in
           ACTION_FIREWALL_ANCHOR_DIR. Exit code 1 means that something is broken, 2 that the check could not be completed.
  policy use-file TOOL -reason TEXT [-by NAME]
           Let a tool use its policy file again instead of the release that was activated in the console, also if serve does not
           start because the release does not fit to the deployed files. Running processes follow within seconds.
  watch use-file -tenant TENANT TOOL -reason TEXT [-by NAME]
           Revert a tenant's active online Watch release back to its deployed watches.yaml file.
  watch reconcile -tenant TENANT [-limit N]
           Idempotently backfill missing action_alerts from sealed action.evaluated audit watch_hits.
  secrets rekey-slots
           The last step before ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS is removed: make every action that blocks a repeated
           submission findable with the current secret. It needs the settings of serve, may run next to it and be repeated.
           Exit code 1 means that some slots could not be converted, 2 that it was not completed.
  eval     Evaluate offline JSONL fixtures (-definition, -policy, -input, -case).
  bench    Measure policy compilation and warm evaluations (-n 10000).
  replay   Compare two policy files on offline JSONL fixtures (-policy, -compare, -output).
           With -bundle DIR, eval, bench and replay take definition, policy, limits and inspection from the bundle in DIR
           (needs -input). The fixtures then have the sums of the limits in "usage".
  version  Print Action Firewall build version information.`

func run(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(out, usage)
		return nil
	}
	cmd := args[0]
	switch cmd {
	case "skill", "init":
		return runSkill(args, stdin, out)
	case "local":
		return runLocal(args[1:], out)
	case "hooks":
		return runHooks(args[1:], stdin, out)
	case "inspect", "plan", "validate", "apply", "handoff":
		return runSetup(args, stdin, out)
	case "version":
		fmt.Fprintf(out, "action-firewall %s (commit: %s, built: %s)\n", version, commit, buildDate)
		return nil
	case "demo":
		return runDemo(args[1:], out)
	case "mcp":
		return runMCP(args[1:], stdin, out)
	case "serve":
		return runServe(args[1:], out)
	case "migrate":
		return runMigrate(args[1:], out)
	case "audit":
		return runAudit(args[1:], out)
	case "policy":
		return runPolicy(args[1:], out)
	case "watch":
		return runWatch(args[1:], out)
	case "secrets":
		return runSecrets(args[1:], out)
	case "bundle":
		return runBundle(args[1:], out)
	case "conformance":
		return runConformance(args[1:], out)
	}
	if cmd != "eval" && cmd != "bench" && cmd != "replay" {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	defPath := flags.String("definition", "examples/refund-demo/action-definition.yaml", "action definition YAML")
	policyPath := flags.String("policy", "policies/refund.yaml", "policy YAML file")
	watchesPath := flags.String("watches", "", "optional watches YAML file")
	bundleDir := flags.String("bundle", "", "directory of one action bundle, which replaces -definition and -policy; needs -input")
	comparePath := flags.String("compare", "", "candidate policy YAML file for replay diff")
	compareWatchesPath := flags.String("compare-watches", "", "candidate watches YAML file for dual-track watch replay diff")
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

	var bundleWatches *watch.Engine
	load := func() (*policy.Engine, time.Duration, error) { return compileFiles(*defPath, *policyPath) }
	if given := givenFlags(flags); given["bundle"] {
		if err := checkBundleFlags(given, *bundleDir); err != nil {
			return wrapCIErr(err)
		}
		load = func() (*policy.Engine, time.Duration, error) {
			eng, wt, dur, err := compileBundleWithWatches(*bundleDir)
			bundleWatches = wt
			return eng, dur, err
		}
	}
	engine, compileTime, err := load()
	if err != nil {
		return wrapCIErr(err)
	}

	watchOpts := watch.Options{
		Limits:         engine.Limits(),
		Inspector:      engine.Inspector(),
		AllowMandatory: true,
	}
	watchEngine := bundleWatches
	if strings.TrimSpace(*watchesPath) != "" {
		wBytes, err := readBounded(*watchesPath, watch.MaxWatchBytes)
		if err != nil {
			return wrapCIErr(err)
		}
		watchEngine, err = watch.CompileWith(wBytes, engine.Definition(), watchOpts)
		if err != nil {
			return wrapCIErr(fmt.Errorf("watches rejected: %w", err))
		}
	}

	var candidate *policy.Engine
	if cmd == "replay" && *comparePath != "" {
		candBytes, err := readBounded(*comparePath, policy.MaxPolicyBytes)
		if err != nil {
			return err
		}
		candidate, err = engine.Draft(candBytes)
		if err != nil {
			return fmt.Errorf("candidate policy rejected: %w", err)
		}
	}

	var candWatchBytes []byte
	var candWatch *watch.Engine
	if cmd == "replay" && strings.TrimSpace(*compareWatchesPath) != "" {
		var err error
		candWatchBytes, err = readBounded(*compareWatchesPath, watch.MaxWatchBytes)
		if err != nil {
			return err
		}
		candOpts := watchOpts
		if watchEngine != nil {
			candOpts.BaseMandatory = watchEngine.MandatoryRules()
		}
		candWatch, err = watch.CompileWith(candWatchBytes, engine.Definition(), candOpts)
		if err != nil {
			return fmt.Errorf("candidate watches rejected: %w", err)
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
			var watchOut *watch.Result
			if watchEngine != nil {
				seen := false
				if f.EvaluationInput.IdempotencyKeySeen != nil {
					seen = *f.EvaluationInput.IdempotencyKeySeen
				}
				wr := watchEngine.Evaluate(ctx, watch.EvaluationInput{
					Envelope:           f.EvaluationInput.Envelope,
					Facts:              f.EvaluationInput.Facts,
					FactsAvailable:     f.EvaluationInput.Facts != nil,
					Counters:           f.EvaluationInput.Counters,
					IdempotencyKeySeen: seen,
					Usage:              f.EvaluationInput.Usage,
					Inspection:         res.Inspection,
				})
				watchOut = &wr
			}
			if err := enc.Encode(struct {
				Name string `json:"case"`
				policy.Result
				Watch *watch.Result `json:"watch,omitempty"`
			}{f.Name, res, watchOut}); err != nil {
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
		if candWatch != nil || (watchEngine != nil && *comparePath == "") {
			if watchEngine == nil {
				var err error
				watchEngine, err = watch.EmptyEngine(engine.Definition(), watchOpts)
				if err != nil {
					return err
				}
			}
			if candWatch == nil {
				candWatch = watchEngine
			}
			samples := make([]watch.ReplaySample, len(fixtures))
			for i, f := range fixtures {
				samples[i] = watch.ReplaySample{Name: f.Name, Policy: f.EvaluationInput}
			}
			rep, err := watch.Replay(ctx, watch.ReplayInput{
				PolicyEngine:  engine,
				BaseWatch:     watchEngine,
				CandWatch:     candWatch,
				CandidateYAML: candWatchBytes,
				Samples:       samples,
			})
			if err != nil {
				return err
			}
			return enc.Encode(rep)
		}
		return enc.Encode(policy.Replay(ctx, engine, candidate, fixtures))
	}
}

func givenFlags(flags *flag.FlagSet) map[string]bool {
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	return given
}

func checkBundleFlags(given map[string]bool, dir string) error {
	switch {
	case strings.TrimSpace(dir) == "":
		return errors.New("-bundle needs a directory")
	case given["definition"] || given["policy"] || given["watches"]:
		return errors.New("-definition and -policy (or -watches) cannot be used with -bundle, which has its own files")
	case !given["input"]:
		return errors.New("-bundle needs -input: the default cases are for another tool")
	}
	return nil
}

// compileFiles also returns how long the policy took.
func compileFiles(defPath, policyPath string) (*policy.Engine, time.Duration, error) {
	defBytes, err := readBounded(defPath, 64<<10)
	if err != nil {
		return nil, 0, err
	}
	def, err := envelope.LoadActionDefinition(defBytes, staging.IsKnownCounter)
	if err != nil {
		return nil, 0, fmt.Errorf("action definition rejected: %w", err)
	}
	polBytes, err := readBounded(policyPath, policy.MaxPolicyBytes)
	if err != nil {
		return nil, 0, err
	}
	start := time.Now()
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		return nil, 0, fmt.Errorf("policy rejected: %w", err)
	}
	return engine, time.Since(start), nil
}

// compileBundle takes the limits and the inspection from the bundle, too. Nothing is
// asked, sent or signed, so the variables of its token and its secret do not matter.
func compileBundleWithWatches(dir string) (*policy.Engine, *watch.Engine, time.Duration, error) {
	b, err := bundle.LoadDir(dir, bundle.Options{Inspectors: inspectors(), CheckSecret: func(string) error { return nil }})
	if err != nil {
		return nil, nil, 0, err
	}
	start := time.Now()
	engine, err := b.Engine.Draft(b.PolicyYAML) // once more, to measure only this
	return engine, b.Watches, time.Since(start), err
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
