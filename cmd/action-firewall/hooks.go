//go:build !js

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/localhooks"
)

const hooksUsage = `Usage:
  action-firewall hooks plan    --client codex|claude-code [--project DIR] [--tools file,terminal,mcp] [--mcp-tools NAME,...] [--config FILE] [--data-dir DIR] [--json]
  action-firewall hooks install --client codex|claude-code [--project DIR] [--tools file,terminal,mcp] [--mcp-tools NAME,...] [--config FILE] [--data-dir DIR] [--confirm DIGEST | --apply] [--json]
  action-firewall hooks status  [--client codex|claude-code] [--project DIR] [--config FILE] [--data-dir DIR] [--json]
  action-firewall hooks pause   [--project DIR | --all] [--data-dir DIR] [--json]
  action-firewall hooks resume  [--project DIR | --all] [--data-dir DIR] [--json]
  action-firewall hooks remove  --client codex|claude-code [--project DIR] [--config FILE] [--data-dir DIR] [--confirm DIGEST | --apply] [--json]
  action-firewall hooks ingest  --source codex|claude-code [--project DIR] [--data-dir DIR]

Observation hooks record structured tool metadata locally (file edits, terminal calls,
selected MCP tools). Conversation prompts, transcripts, file contents, diffs, raw commands,
and credentials are never saved or uploaded.
Preview changes with "hooks plan" before writing with "--confirm DIGEST" or "--apply".`

func runHooks(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(out, hooksUsage)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "plan", "install", "remove":
		return runHooksChange(sub, rest, out)
	case "status":
		return runHooksStatus(rest, out)
	case "pause", "resume":
		return runHooksPause(sub == "pause", rest, out)
	case "ingest":
		return runHooksIngest(rest, stdin)
	default:
		return errors.New(hooksUsage)
	}
}

func runHooksChange(sub string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("hooks "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts localhooks.Options
	var toolsRaw, mcpRaw, confirm string
	var applyFlag, jsonOut bool
	fs.StringVar(&opts.Client, "client", "", "codex or claude-code")
	fs.StringVar(&opts.ProjectDir, "project", "", "target project directory (default current directory)")
	fs.StringVar(&opts.ConfigPath, "config", "", "override hook configuration file path")
	fs.StringVar(&opts.DataDir, "data-dir", "", "private local data directory")
	fs.StringVar(&toolsRaw, "tools", "", "comma-separated categories: file,terminal,mcp")
	fs.StringVar(&mcpRaw, "mcp-tools", "", "comma-separated MCP server or tool names")
	fs.StringVar(&confirm, "confirm", "", "confirmation digest returned by hooks plan")
	fs.BoolVar(&applyFlag, "apply", false, "write the previewed hook changes")
	fs.BoolVar(&jsonOut, "json", false, "emit JSON output")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, hooksUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return errors.New(hooksUsage)
	}
	if strings.TrimSpace(opts.Client) == "" {
		return errors.New("--client is required (codex or claude-code)")
	}
	if strings.TrimSpace(toolsRaw) != "" {
		opts.Tools = strings.Split(toolsRaw, ",")
	}
	if strings.TrimSpace(mcpRaw) != "" {
		for _, p := range strings.Split(mcpRaw, ",") {
			if t := strings.TrimSpace(p); t != "" {
				opts.MCPTools = append(opts.MCPTools, t)
			}
		}
	}

	applyNow := sub != "plan" && (applyFlag || strings.TrimSpace(confirm) != "")
	var (
		plan    *localhooks.Plan
		err     error
		applied bool
	)
	if applyNow {
		// Execute recovery, planning, single-config validation, config write,
		// store commit, and journal cleanup inside ONE cross-process hook.lock.
		op := "install"
		if sub == "remove" {
			op = "remove"
		}
		plan, err = localhooks.ExecuteChange(op, opts, strings.TrimSpace(confirm))
		if err != nil {
			return err
		}
		applied = true
	} else {
		if sub == "remove" {
			plan, err = localhooks.PlanRemove(opts)
		} else {
			plan, err = localhooks.PlanInstall(opts)
		}
		if err != nil {
			return err
		}
	}

	if jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"applied": applied,
			"plan":    plan,
		})
	}

	if applied {
		verb := "Installed"
		if sub == "remove" {
			verb = "Removed"
		}
		if !plan.WillChange {
			verb = "Unchanged"
		} else if !plan.FileWillChange && plan.AuthWillChange {
			if sub == "remove" {
				verb = "Revoked authorization for"
			} else {
				verb = "Authorized"
			}
		}
		fmt.Fprintf(out, "%s %s observation hooks for %s\n", verb, plan.Client, plan.ProjectPath)
		fmt.Fprintf(out, "Config file: %s\n", plan.ConfigPath)
		fmt.Fprintf(out, "Data dir:    %s\n", plan.DataDir)
		if sub != "remove" {
			fmt.Fprintf(out, "Events:      %s\n", strings.Join(plan.Events, ", "))
			fmt.Fprintf(out, "Undo:        %s\n", plan.UndoCommand)
			for _, note := range plan.ReloadNotes {
				fmt.Fprintf(out, "Note:        %s\n", note)
			}
		}
		return nil
	}

	fmt.Fprintf(out, "Preview (%s) — no files were modified.\n", plan.Operation)
	fmt.Fprintf(out, "Client:      %s\n", plan.Client)
	fmt.Fprintf(out, "Project:     %s (%s)\n", plan.ProjectPath, plan.ProjectID)
	fmt.Fprintf(out, "Config file: %s\n", plan.ConfigPath)
	fmt.Fprintf(out, "Data dir:    %s\n", plan.DataDir)
	fmt.Fprintf(out, "Events:      %s\n", strings.Join(plan.Events, ", "))
	fmt.Fprintf(out, "Privacy:     %s\n", plan.PrivacySummary)
	fmt.Fprintf(out, "Undo:        %s\n", plan.UndoCommand)
	fmt.Fprintf(out, "Confirm:     %s\n\n", plan.ConfirmDigest)
	fmt.Fprintln(out, plan.DiffPreview)
	if plan.WillChange && len(plan.Conflicts) == 0 {
		fmt.Fprintf(out, "To apply, re-run with: %s\n", plan.ApplyCommand)
	}
	return nil
}

func runHooksStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("hooks status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts localhooks.Options
	var jsonOut bool
	fs.StringVar(&opts.Client, "client", "", "optional client filter (codex or claude-code)")
	fs.StringVar(&opts.ProjectDir, "project", "", "target project directory (default current directory)")
	fs.StringVar(&opts.ConfigPath, "config", "", "override config file path")
	fs.StringVar(&opts.DataDir, "data-dir", "", "private local data directory")
	fs.BoolVar(&jsonOut, "json", false, "emit JSON output")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, hooksUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return errors.New(hooksUsage)
	}
	statuses, err := localhooks.InspectStatus(opts)
	if err != nil {
		return err
	}
	if jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"clients": statuses})
	}
	for _, st := range statuses {
		fmt.Fprintf(out, "%s (%s)\n", st.Client, st.ProjectPath)
		fmt.Fprintf(out, "  Client installed:    %v", st.ClientInstalled)
		if st.ClientVersion != "" {
			fmt.Fprintf(out, " (%s)", st.ClientVersion)
		}
		if st.ClientNote != "" {
			fmt.Fprintf(out, " — %s", st.ClientNote)
		}
		fmt.Fprintln(out)
		fmt.Fprintf(out, "  Config written:      %v (%s)\n", st.ConfigWritten, st.ConfigPath)
		fmt.Fprintf(out, "  Hook binary status:  %s\n", st.BinaryStatus)
		fmt.Fprintf(out, "  Project authorized:  %v (paused: %v)\n", st.ProjectAuthorized, st.Paused)
		fmt.Fprintf(out, "  Real events received: %d", st.RealEventsReceived)
		if st.LastEventAt != "" {
			fmt.Fprintf(out, " (last: %s)", st.LastEventAt)
		}
		fmt.Fprintln(out)
		if st.ClientReadyNote != "" {
			fmt.Fprintf(out, "  Client readiness:    %s\n", st.ClientReadyNote)
		}
		for _, c := range st.Conflicts {
			fmt.Fprintf(out, "  Conflict (%s): %s\n", c.Event, c.Reason)
		}
		if st.RepairCommand != "" {
			fmt.Fprintf(out, "  Repair:              %s\n", st.RepairCommand)
		}
		if st.CleanupCommand != "" {
			fmt.Fprintf(out, "  Cleanup:             %s\n", st.CleanupCommand)
		}
	}
	return nil
}

func runHooksPause(pause bool, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("hooks pause", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	projDir := fs.String("project", "", "project directory to pause/resume")
	all := fs.Bool("all", false, "pause/resume all local collection globally")
	dataDir := fs.String("data-dir", "", "private local data directory")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, hooksUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return errors.New(hooksUsage)
	}
	if err := localhooks.RecoverPending(*dataDir); err != nil {
		return err
	}
	st, err := local.Open(*dataDir)
	if err != nil {
		return err
	}
	target := ""
	if !*all {
		if strings.TrimSpace(*projDir) == "" {
			cwd, err := os.Getwd()
			if err != nil {
				return err
			}
			target = cwd
		} else {
			target = *projDir
		}
	}
	if err := st.SetPaused(target, pause); err != nil {
		return err
	}
	if *jsonOut {
		return json.NewEncoder(out).Encode(map[string]any{"paused": pause, "scope": target, "all": *all})
	}
	if pause {
		fmt.Fprintln(out, "Local activity collection paused.")
	} else {
		fmt.Fprintln(out, "Local activity collection resumed.")
	}
	return nil
}

// runHooksIngest is invoked by Codex or Claude Code hooks.
// In observation mode it NEVER blocks or fails the user's underlying tool call:
// it reads bounded stdin with a tight deadline, discards all sensitive raw
// content in memory, delivers via write-only local IPC or bounded spool, and
// records any drop/error cleanly in ingest-health.json.
func runHooksIngest(args []string, stdin io.Reader) error {
	if os.Getenv(local.IngestEnvGuard) == "1" {
		return nil
	}
	fs := flag.NewFlagSet("hooks ingest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	source := fs.String("source", "", "codex or claude-code")
	projectDir := fs.String("project", "", "fallback project directory")
	dataDir := fs.String("data-dir", "", "private local data directory")
	if err := fs.Parse(args); err != nil {
		return nil
	}
	if strings.TrimSpace(*dataDir) == "" {
		if d, err := local.DefaultDataDir(); err == nil {
			*dataDir = d
		}
	}

	// Enforce a strict 2-second processing budget so observation hooks never stall the client.
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, truncated, err := local.ReadBounded(stdin, local.MaxHookInputBytes)
		if err != nil {
			_ = local.RecordSpoolDrop(*dataDir, "stdin_read_error", err.Error())
			return
		}
		scope, err := local.LoadScope(*dataDir)
		if err != nil {
			if errors.Is(err, local.ErrPendingTransaction) {
				_ = local.RecordSpoolDrop(*dataDir, "pending_transaction", err.Error())
			} else if errors.Is(err, local.ErrScopeLockTimeout) {
				_ = local.RecordSpoolDrop(*dataDir, "scope_lock_timeout", err.Error())
			} else {
				_ = local.RecordSpoolDrop(*dataDir, "scope_read_error", err.Error())
			}
			return
		}
		res, err := local.SanitizeHookPayload(*source, *projectDir, raw, truncated, scope, time.Now().UTC())
		if err != nil {
			_ = local.RecordSpoolDrop(*dataDir, "invalid_payload", err.Error())
			return
		}
		if res.Ignored {
			if res.IgnoreCause == "truncated_unverified_project" || res.IgnoreCause == "truncated_unverified_tool" {
				_ = local.RecordSpoolDrop(*dataDir, res.IgnoreCause, "oversized hook payload missing verifiable top-level metadata")
			}
			return
		}
		if _, err := local.DeliverEvent(*dataDir, res.Event); err != nil {
			switch {
			case errors.Is(err, local.ErrSpoolFull):
				_ = local.RecordSpoolDrop(*dataDir, "spool_full", "local spool reached file or byte quota")
			case errors.Is(err, local.ErrPendingTransaction):
				_ = local.RecordSpoolDrop(*dataDir, "pending_transaction", err.Error())
			case errors.Is(err, local.ErrScopeLockTimeout):
				_ = local.RecordSpoolDrop(*dataDir, "scope_lock_timeout", err.Error())
			default:
				_ = local.RecordSpoolDrop(*dataDir, "deliver_error", err.Error())
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = local.RecordSpoolDrop(*dataDir, "ingest_timeout", "hook stdin exceeded 2s budget")
	}
	return nil
}
