package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvalCIExitCodes(t *testing.T) {
	defPath := filepath.Join("..", "..", "examples", "ci-gate", "action-definition.yaml")
	polPath := filepath.Join("..", "..", "blueprints", "ci-merge-gate.yaml")
	inputPath := filepath.Join("..", "..", "examples", "ci-gate", "pr-cases.jsonl")

	tests := []struct {
		name         string
		args         []string
		wantExitCode int
		wantDecision string
		wantJSON     bool
	}{
		{
			name: "allow returns 0 with JSON",
			args: []string{
				"eval", "-definition", defPath, "-policy", polPath, "-input", inputPath,
				"-case", "small-green-pr-allow", "--ci-exit-code",
			},
			wantExitCode: 0,
			wantDecision: "allow",
			wantJSON:     true,
		},
		{
			name: "approve returns 10 with JSON",
			args: []string{
				"eval", "-definition", defPath, "-policy", polPath, "-input", inputPath,
				"-case", "sensitive-path-approve", "--ci-exit-code",
			},
			wantExitCode: 10,
			wantDecision: "approve",
			wantJSON:     true,
		},
		{
			name: "quarantine returns 11 with JSON",
			args: []string{
				"eval", "-definition", defPath, "-policy", polPath, "-input", inputPath,
				"-case", "high-frequency-quarantine", "--ci-exit-code",
			},
			wantExitCode: 11,
			wantDecision: "quarantine",
			wantJSON:     true,
		},
		{
			name: "deny returns 12 with JSON",
			args: []string{
				"eval", "-definition", defPath, "-policy", polPath, "-input", inputPath,
				"-case", "ci-failed-deny", "--ci-exit-code",
			},
			wantExitCode: 12,
			wantDecision: "deny",
			wantJSON:     true,
		},
		{
			name: "all fixtures highest risk is deny (12)",
			args: []string{
				"eval", "-definition", defPath, "-policy", polPath, "-input", inputPath,
				"--ci-exit-code",
			},
			wantExitCode: 12,
			wantJSON:     true,
		},
		{
			name: "without --ci-exit-code preserves exit 0 on deny",
			args: []string{
				"eval", "-definition", defPath, "-policy", polPath, "-input", inputPath,
				"-case", "ci-failed-deny",
			},
			wantExitCode: 0,
			wantDecision: "deny",
			wantJSON:     true,
		},
		{
			name: "missing policy file returns exit 20 with --ci-exit-code",
			args: []string{
				"eval", "-definition", defPath, "-policy", "/nonexistent/policy.yaml", "-input", inputPath,
				"--ci-exit-code",
			},
			wantExitCode: 20,
			wantJSON:     false,
		},
		{
			name: "invalid flag returns exit 20 with --ci-exit-code",
			args: []string{
				"eval", "--ci-exit-code", "--no-such-flag",
			},
			wantExitCode: 20,
			wantJSON:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := run(tc.args, strings.NewReader(""), &out)
			gotCode := 0
			if err != nil {
				var ee *exitError
				if errors.As(err, &ee) {
					gotCode = ee.code
				} else {
					gotCode = 1
				}
			}
			if gotCode != tc.wantExitCode {
				t.Fatalf("exit code = %d (err=%v), want %d; stdout=%s", gotCode, err, tc.wantExitCode, out.String())
			}
			if tc.wantJSON {
				lines := strings.Split(strings.TrimSpace(out.String()), "\n")
				if len(lines) == 0 || lines[0] == "" {
					t.Fatalf("expected machine-readable JSON output, got empty stdout")
				}
				for _, line := range lines {
					var row struct {
						Case     string `json:"case"`
						Decision string `json:"decision"`
					}
					if err := json.Unmarshal([]byte(line), &row); err != nil {
						t.Fatalf("invalid JSON line %q: %v", line, err)
					}
					if tc.wantDecision != "" && row.Decision != tc.wantDecision {
						t.Fatalf("got decision %q, want %q", row.Decision, tc.wantDecision)
					}
				}
			}
		})
	}
}
