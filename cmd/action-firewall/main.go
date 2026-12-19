package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"action-firewall/internal/envelope"
	"action-firewall/internal/facts"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
)

const usage = `Usage: action-firewall eval|bench|replay [flags]
  eval    Evaluate offline JSONL fixtures (-definition, -policy, -input, -case).
  bench   Measure policy compilation and warm evaluations (-n 10000).
  replay  Compare two policy files on offline JSONL fixtures (-policy, -compare, -output).`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type fixture struct {
	Name string `json:"case"`
	policy.EvaluationInput
}

func run(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(out, usage)
		return nil
	}
	cmd := args[0]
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
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *n < 1 || *n > 1_000_000 {
		return errors.New("unexpected arguments or -n outside 1..1000000")
	}

	defBytes, err := readBounded(*defPath, 64<<10)
	if err != nil {
		return err
	}
	def, err := envelope.LoadActionDefinition(defBytes, staging.IsKnownCounter)
	if err != nil {
		return fmt.Errorf("action definition rejected: %w", err)
	}
	polBytes, err := readBounded(*policyPath, policy.MaxPolicyBytes)
	if err != nil {
		return err
	}
	start := time.Now()
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		return fmt.Errorf("policy rejected: %w", err)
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
			return err
		}
		defer f.Close()
		stdin = f
	}
	if *outputPath != "" {
		f, err := os.Create(*outputPath)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}

	fixtures, err := loadFixtures(stdin, *caseName)
	if err != nil {
		return err
	}
	ctx := context.Background()
	enc := json.NewEncoder(out)
	switch cmd {
	case "eval":
		for _, f := range fixtures {
			if err := enc.Encode(struct {
				Name string `json:"case"`
				policy.Result
			}{f.Name, engine.Evaluate(ctx, f.EvaluationInput)}); err != nil {
				return err
			}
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
		return replay(ctx, enc, engine, candidate, fixtures)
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

func loadFixtures(r io.Reader, only string) ([]fixture, error) {
	var out []fixture
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var f fixture
		dec := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		dec.DisallowUnknownFields()
		dec.UseNumber()
		if err := dec.Decode(&f); err != nil || dec.More() || f.Name == "" {
			return nil, fmt.Errorf("invalid fixture on line %d", line)
		}
		var err error
		if f.Facts != nil {
			if f.Facts, err = facts.Normalize(f.Facts); err != nil {
				return nil, fmt.Errorf("invalid facts on line %d: %w", line, err)
			}
		}
		if only != "" && f.Name != only {
			continue
		}
		out = append(out, f)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no matching fixtures")
	}
	return out, nil
}

func replay(ctx context.Context, enc *json.Encoder, base, cand *policy.Engine, fixtures []fixture) error {
	type diffEntry struct {
		Case      string         `json:"case"`
		Baseline  policy.Result  `json:"baseline"`
		Candidate *policy.Result `json:"candidate,omitempty"`
		Changed   bool           `json:"changed"`
	}
	var diffs []diffEntry
	var changedCount int
	for _, f := range fixtures {
		bRes := base.Evaluate(ctx, f.EvaluationInput)
		entry := diffEntry{Case: f.Name, Baseline: bRes}
		if cand != nil {
			cRes := cand.Evaluate(ctx, f.EvaluationInput)
			entry.Candidate = &cRes
			entry.Changed = bRes.Decision != cRes.Decision || bRes.Reason != cRes.Reason ||
				!slices.Equal(bRes.ApprovalRoutes, cRes.ApprovalRoutes)
			if entry.Changed {
				changedCount++
			}
		}
		diffs = append(diffs, entry)
	}
	return enc.Encode(map[string]any{
		"total":   len(fixtures),
		"changed": changedCount,
		"results": diffs,
	})
}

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
		"rule_cost_limit": policy.RuleCostLimit, "budget_ms": policy.Budget.Milliseconds(),
	}); err != nil {
		return err
	}
	if overruns > 0 || percentile(95) >= float64(policy.Budget.Microseconds()) {
		return errors.New("benchmark exceeded the policy evaluation budget")
	}
	return nil
}
