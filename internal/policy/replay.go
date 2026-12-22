package policy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"action-firewall/internal/envelope"
	"action-firewall/internal/facts"
)

// ReplayFixture is one offline JSONL fixture row.
type ReplayFixture struct {
	Name string `json:"case"`
	EvaluationInput
}

// ReplayDiffEntry compares baseline vs candidate policy evaluation on one case.
type ReplayDiffEntry struct {
	Case      string  `json:"case"`
	Baseline  Result  `json:"baseline"`
	Candidate *Result `json:"candidate,omitempty"`
	Changed   bool    `json:"changed"`
}

// ReplayReport is the structured result of Replay.
type ReplayReport struct {
	Total   int               `json:"total"`
	Changed int               `json:"changed"`
	Results []ReplayDiffEntry `json:"results"`
}

// LoadReplayFixtures parses JSONL fixtures strictly, normalizing JSON numbers
// inside facts so CEL sees stable int64/float64 types.
func LoadReplayFixtures(r io.Reader, onlyCase string) ([]ReplayFixture, error) {
	var out []ReplayFixture
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for line := 1; scanner.Scan(); line++ {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var f ReplayFixture
		dec := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		dec.DisallowUnknownFields()
		dec.UseNumber()
		if err := dec.Decode(&f); err != nil || dec.More() || f.Name == "" {
			return nil, fmt.Errorf("invalid fixture on line %d", line)
		}
		if f.Facts != nil {
			norm, err := facts.Normalize(f.Facts)
			if err != nil {
				return nil, fmt.Errorf("invalid facts on line %d: %w", line, err)
			}
			f.Facts = norm
		}
		if onlyCase != "" && f.Name != onlyCase {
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

// Replay evaluates baseline (and optional candidate) across every fixture and
// returns per-case diffs.
func Replay(ctx context.Context, base, cand *Engine, fixtures []ReplayFixture) ReplayReport {
	report := ReplayReport{Total: len(fixtures), Results: make([]ReplayDiffEntry, 0, len(fixtures))}
	for _, f := range fixtures {
		bRes := base.Evaluate(ctx, f.EvaluationInput)
		entry := ReplayDiffEntry{Case: f.Name, Baseline: bRes}
		if cand != nil {
			cRes := cand.Evaluate(ctx, f.EvaluationInput)
			entry.Candidate = &cRes
			entry.Changed = bRes.Decision != cRes.Decision || bRes.Reason != cRes.Reason ||
				!slices.Equal(bRes.ApprovalRoutes, cRes.ApprovalRoutes) ||
				!maps.Equal(bRes.SelfApprovalDisallowed, cRes.SelfApprovalDisallowed) ||
				!slices.Equal(bRes.NotifyChannels, cRes.NotifyChannels)
			if entry.Changed {
				report.Changed++
			}
		}
		report.Results = append(report.Results, entry)
	}
	return report
}

// ValidateDraft compiles candidate YAML against def without mutating live engines.
func ValidateDraft(yamlBytes []byte, def envelope.ActionDefinition) (*Engine, error) {
	return Compile(yamlBytes, def)
}
