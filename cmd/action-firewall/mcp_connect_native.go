//go:build !js

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpconnect"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runMCPConnectCommand(mode string, args []string, stdin io.Reader, out io.Writer) error {
	switch mode {
	case "discover":
		return runMCPDiscover(args, out)
	case "plan":
		return runMCPAttach(args, out, false)
	case "connect", "attach":
		return runMCPAttach(args, out, true)
	case "status":
		return runMCPStatus(args, out)
	case "detach", "disconnect":
		return runMCPDetach(args, out)
	case "proxy":
		return runMCPProxy(args, stdin, out)
	default:
		return errors.New(mcpUsage)
	}
}

func runMCPDiscover(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, mcpUsage)
		return nil
	}
	client, rest := args[0], args[1:]
	fs := flag.NewFlagSet("mcp discover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfgPath, dataDir, probeServer, upstreamTokenEnv string
	var allowLoopback, asJSON bool
	fs.StringVar(&cfgPath, "config", "", "override client config file")
	fs.StringVar(&dataDir, "data-dir", "", "local data directory")
	fs.StringVar(&probeServer, "probe", "", "explicitly connect and inspect tools for one server")
	fs.StringVar(&upstreamTokenEnv, "upstream-token-env", "", "env var name for Streamable HTTP upstream token")
	fs.BoolVar(&allowLoopback, "allow-loopback", false, "allow loopback HTTP upstream for local development")
	fs.BoolVar(&asJSON, "json", false, "print machine-readable JSON")
	if err := fs.Parse(rest); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, mcpUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return errors.New(mcpUsage)
	}

	servers, resolvedPath, err := mcpconnect.Discover(client, cfgPath, dataDir)
	if err != nil {
		return err
	}

	var probeRes *mcpconnect.ProbeResult
	if probeServer != "" {
		var target *mcpconnect.DiscoveredServer
		for i := range servers {
			if servers[i].ServerName == probeServer {
				target = &servers[i]
				break
			}
		}
		if target == nil {
			return fmt.Errorf("MCP server %q not found in %s", probeServer, resolvedPath)
		}
		if target.IsActionFirewall {
			return fmt.Errorf("%w: %q already invokes action-firewall", mcpconnect.ErrConfigLoop, target.ServerName)
		}
		if target.Transport == "http" && target.HasInlineURLSecrets {
			return fmt.Errorf("%w: server %q", mcpconnect.ErrInlineSecretURL, target.ServerName)
		}
		if !asJSON {
			if target.Transport == "stdio" {
				fmt.Fprintf(out, "Probing stdio server %q: %s %s (env names: %v)\n",
					target.ServerName, target.Command, strings.Join(target.DisplayArgs, " "), target.EnvNames)
			} else {
				fmt.Fprintf(out, "Probing HTTP server %q: %s (token env: %q)\n",
					target.ServerName, target.URL, upstreamTokenEnv)
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		res, err := mcpconnect.ProbeServer(ctx, mcpconnect.ProbeOptions{
			Transport:        target.Transport,
			Command:          target.Command,
			Args:             target.Args,
			AllowEnvNames:    target.EnvNames,
			URL:              target.URL,
			UpstreamTokenEnv: upstreamTokenEnv,
			AllowLoopback:    allowLoopback,
		})
		if err != nil {
			return err
		}
		probeRes = &res
	}

	if asJSON {
		// Emit redacted view (omit internal raw Args with potential secret values).
		type safeServer struct {
			Client           string   `json:"client"`
			ConfigPath       string   `json:"config_path"`
			ServerName       string   `json:"server_name"`
			Transport        string   `json:"transport"`
			Command          string   `json:"command,omitempty"`
			DisplayArgs      []string `json:"display_args,omitempty"`
			URL              string   `json:"url,omitempty"`
			EnvNames         []string `json:"env_names,omitempty"`
			HeaderNames      []string `json:"header_names,omitempty"`
			HasInlineSecrets bool     `json:"has_inline_secrets,omitempty"`
			IsActionFirewall bool     `json:"is_action_firewall,omitempty"`
			ManagedBindingID string   `json:"managed_binding_id,omitempty"`
		}
		safe := make([]safeServer, 0, len(servers))
		for _, s := range servers {
			safe = append(safe, safeServer{
				Client:           s.Client,
				ConfigPath:       s.ConfigPath,
				ServerName:       s.ServerName,
				Transport:        s.Transport,
				Command:          s.Command,
				DisplayArgs:      s.DisplayArgs,
				URL:              s.URL,
				EnvNames:         s.EnvNames,
				HeaderNames:      s.HeaderNames,
				HasInlineSecrets: s.HasInlineSecrets,
				IsActionFirewall: s.IsActionFirewall,
				ManagedBindingID: s.ManagedBindingID,
			})
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"client":      client,
			"config_path": resolvedPath,
			"servers":     safe,
			"probe":       probeRes,
		})
	}

	fmt.Fprintf(out, "Client: %s (%s)\n", client, resolvedPath)
	if len(servers) == 0 {
		fmt.Fprintln(out, "No MCP servers discovered.")
	}
	for _, s := range servers {
		target := s.URL
		if s.Transport == "stdio" {
			target = strings.TrimSpace(s.Command + " " + strings.Join(s.DisplayArgs, " "))
		}
		tag := "direct"
		if s.ManagedBindingID != "" {
			tag = "managed:" + s.ManagedBindingID
		} else if s.IsActionFirewall {
			tag = "action-firewall"
		}
		fmt.Fprintf(out, "  - %-20s [%s] (%s) %s\n", s.ServerName, s.Transport, tag, target)
		if len(s.EnvNames) > 0 {
			fmt.Fprintf(out, "      env names: %s (values hidden)\n", strings.Join(s.EnvNames, ", "))
		}
		if s.HasInlineSecrets {
			fmt.Fprintln(out, "      warning: inline credentials detected in client config (not displayed)")
		}
	}
	if probeRes != nil {
		fmt.Fprintf(out, "\nNegotiated MCP protocol: %s\n", probeRes.ProtocolVersion)
		if len(probeRes.UnsupportedFeatures) > 0 {
			fmt.Fprintf(out, "Unsupported server capabilities (will NOT be proxied): %s\n", strings.Join(probeRes.UnsupportedFeatures, ", "))
		}
		fmt.Fprintf(out, "Advertised tools (%d):\n", len(probeRes.Tools))
		for _, t := range probeRes.Tools {
			fmt.Fprintf(out, "  - %-24s contract=%s\n", t.Name, t.ContractSHA256[:16])
		}
	}
	return nil
}

func runMCPAttach(args []string, out io.Writer, allowApply bool) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, mcpUsage)
		return nil
	}
	client, rest := args[0], args[1:]
	fs := flag.NewFlagSet("mcp connect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfgPath, dataDir, serverName, gatewayURL, upstreamTokenEnv, managedName string
	var toolSpecs, gwToolSpecs, gwTargetSpecs multiStringFlag
	var gatewayDemo, allowLoopback, keepOriginal, passthroughOthers, probeFlag, apply, asJSON bool
	fs.StringVar(&cfgPath, "config", "", "override client config file")
	fs.StringVar(&dataDir, "data-dir", "", "local data directory")
	fs.StringVar(&serverName, "server", "", "existing MCP server name to attach")
	fs.Var(&toolSpecs, "tool", "tool selection in name=mode form (observe|notify|deny|controlled); repeatable")
	fs.StringVar(&gatewayURL, "gateway-url", "", "Action Firewall gateway /mcp URL for controlled tools")
	fs.BoolVar(&gatewayDemo, "demo", false, "use local Action Firewall demo gateway for controlled tools")
	fs.Var(&gwToolSpecs, "gateway-tool", "map upstream tool to gateway tool in upstream=gateway form; repeatable")
	fs.Var(&gwTargetSpecs, "gateway-target", "pin gateway target_id in tool=target_id form; repeatable")
	fs.StringVar(&upstreamTokenEnv, "upstream-token-env", "", "env var name for Streamable HTTP upstream token")
	fs.BoolVar(&allowLoopback, "allow-loopback", false, "allow loopback HTTP upstream/gateway for local development")
	fs.BoolVar(&keepOriginal, "keep-original", false, "keep original server entry and add a separate managed entry")
	fs.StringVar(&managedName, "managed-name", "", "managed server name when --keep-original is set")
	fs.BoolVar(&passthroughOthers, "passthrough-others", false, "expose non-selected tools as passthrough")
	fs.BoolVar(&probeFlag, "probe", false, "explicitly launch/contact server during preview to inspect tool schemas")
	fs.BoolVar(&apply, "apply", false, "write changes to client config and local store (implies explicit probe)")
	fs.BoolVar(&asJSON, "json", false, "print machine-readable JSON")
	if err := fs.Parse(rest); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, mcpUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return errors.New(mcpUsage)
	}
	if !allowApply {
		apply = false
	}

	toolModes, err := parseKeyValueFlags(toolSpecs)
	if err != nil {
		return fmt.Errorf("--tool: %w", err)
	}
	gwTools, err := parseKeyValueFlags(gwToolSpecs)
	if err != nil {
		return fmt.Errorf("--gateway-tool: %w", err)
	}
	gwTargets, err := parseKeyValueFlags(gwTargetSpecs)
	if err != nil {
		return fmt.Errorf("--gateway-target: %w", err)
	}

	if gatewayDemo && gatewayURL == "" {
		gatewayURL = demoMCPURL
	}
	if gatewayURL != "" {
		if err := checkMCPEndpoint(gatewayURL, gatewayDemo || allowLoopback); err != nil {
			return err
		}
	}

	servers, cfgResolved, err := mcpconnect.Discover(client, cfgPath, dataDir)
	if err != nil {
		return err
	}
	var target *mcpconnect.DiscoveredServer
	for i := range servers {
		if servers[i].ServerName == serverName {
			target = &servers[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("MCP server %q not found in %s", serverName, cfgResolved)
	}
	if target.IsActionFirewall {
		return fmt.Errorf("%w: %q already invokes action-firewall", mcpconnect.ErrConfigLoop, target.ServerName)
	}

	exe, err := os.Executable()
	if err != nil {
		exe = "action-firewall"
	}
	attachOpts := mcpconnect.AttachOptions{
		Client:            client,
		ConfigPath:        cfgPath,
		ServerName:        serverName,
		DataDir:           dataDir,
		BinaryPath:        exe,
		ToolModes:         toolModes,
		GatewayURL:        gatewayURL,
		GatewayDemo:       gatewayDemo,
		GatewayTools:      gwTools,
		GatewayTargets:    gwTargets,
		UpstreamTokenEnv:  upstreamTokenEnv,
		AllowLoopback:     allowLoopback,
		KeepOriginal:      keepOriginal,
		ManagedServerName: managedName,
		PassthroughOthers: passthroughOthers,
	}

	// P1-6: Always validate static safety rules BEFORE any probe or process spawn!
	staticPlan, err := mcpconnect.PlanAttachStatic(attachOpts)
	if err != nil {
		return err
	}
	if (probeFlag || apply) && target.HasInlineSecretArgs {
		return fmt.Errorf("%w: server %q", mcpconnect.ErrInlineSecretArgs, target.ServerName)
	}
	if (probeFlag || apply) && target.Transport == "http" && target.HasInlineURLSecrets {
		return fmt.Errorf("%w: server %q", mcpconnect.ErrInlineSecretURL, target.ServerName)
	}
	if (probeFlag || apply) && target.Transport == "http" && !keepOriginal && target.HasInlineHeaders {
		return fmt.Errorf("%w: server %q", mcpconnect.ErrInlineSecretHTTP, target.ServerName)
	}

	plan := staticPlan
	// P1-6: Default `mcp plan` (without --probe or --apply) is strictly static
	// and NEVER launches upstream commands or sends network requests.
	if probeFlag || apply {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		probe, err := mcpconnect.ProbeServer(ctx, mcpconnect.ProbeOptions{
			Transport:        target.Transport,
			Command:          target.Command,
			Args:             target.Args,
			AllowEnvNames:    target.EnvNames,
			URL:              target.URL,
			UpstreamTokenEnv: upstreamTokenEnv,
			AllowLoopback:    allowLoopback,
		})
		if err != nil {
			return err
		}
		plan, err = mcpconnect.PlanAttach(attachOpts, probe)
		if err != nil {
			return err
		}
	}

	var saved *local.MCPBinding
	if apply {
		b, err := mcpconnect.ApplyAttach(plan, dataDir)
		if err != nil {
			return err
		}
		sanitized := mcpconnect.SanitizeBindingForDisplay(b)
		saved = &sanitized
	}

	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{
			"applied": apply,
			"probed":  plan.Probed,
			"plan":    plan,
			"binding": saved,
		})
	}

	verb := "Static preview (no process launched; add --probe to inspect tool schemas, or use connect --apply)"
	if plan.Probed && !apply {
		verb = "Probed preview (use --apply to write)"
	} else if apply {
		verb = "Attached"
	}
	fmt.Fprintf(out, "%s: %s server %q in %s\n", verb, plan.Client, plan.TargetServerName, plan.ConfigPath)
	fmt.Fprintf(out, "  Binding ID: %s\n", plan.BindingID)
	if plan.Probed {
		fmt.Fprintf(out, "  Upstream:   [%s] %s (protocol %s)\n", plan.Transport, plan.UpstreamSummary, plan.ProtocolVersion)
	} else {
		fmt.Fprintf(out, "  Upstream:   [%s] %s (not probed yet)\n", plan.Transport, plan.UpstreamSummary)
	}
	fmt.Fprintln(out, "  Selected tools:")
	for _, tb := range plan.SelectedTools {
		digestPreview := "(pending --probe)"
		if len(tb.ContractSHA256) >= 16 {
			digestPreview = tb.ContractSHA256[:16]
		}
		fmt.Fprintf(out, "    - %-20s mode=%-10s contract=%s\n", tb.Name, tb.Mode, digestPreview)
	}
	if plan.NotifyAutoRule {
		fmt.Fprintln(out, "  Reminders:  built-in connection-scoped local in-app reminders are enabled for notify-mode tools; toggle in this connection's tool mode (desktop/external notifications stay off)")
	}
	if len(plan.UnsupportedFeatures) > 0 {
		fmt.Fprintf(out, "  Unsupported capabilities (not proxied): %s\n", strings.Join(plan.UnsupportedFeatures, ", "))
	}
	if len(plan.CoverageWarnings) > 0 {
		fmt.Fprintln(out, "  Coverage notices:")
		for _, w := range plan.CoverageWarnings {
			fmt.Fprintf(out, "    ! [%s] %s\n", w.Code, w.Message)
		}
	}
	fmt.Fprintf(out, "\nRedacted config entry:\n%s\n\nUndo command:\n  %s\n", plan.RedactedSnippet, plan.UndoCommand)
	return nil
}

func runMCPStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("mcp status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var dataDir string
	var asJSON bool
	fs.StringVar(&dataDir, "data-dir", "", "local data directory")
	fs.BoolVar(&asJSON, "json", false, "print machine-readable JSON")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, mcpUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return errors.New(mcpUsage)
	}
	statuses, err := mcpconnect.InspectBindings(dataDir)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"items": statuses})
	}
	if len(statuses) == 0 {
		fmt.Fprintln(out, "No Action Firewall MCP bindings registered.")
		return nil
	}
	for _, st := range statuses {
		health := "ok"
		if len(st.Issues) > 0 {
			health = "attention"
		}
		fmt.Fprintf(out, "- %s (%s / %s) [%s] status=%s gateway=%s\n",
			st.Binding.ID, st.Binding.Client, st.Binding.ServerName, st.Binding.Transport, health, st.GatewayStatus)
		fmt.Fprintf(out, "    config: %s\n", st.Binding.ConfigPath)
		if st.GatewayDemo {
			fmt.Fprintln(out, "    env:    demo gateway (not production)")
		}
		if st.GatewayCheckedAt != nil {
			note := ""
			if st.GatewayStatusNote != "" {
				note = " (" + st.GatewayStatusNote + ")"
			}
			fmt.Fprintf(out, "    check:  %s%s\n", st.GatewayCheckedAt.UTC().Format("2006-01-02T15:04:05Z"), note)
		} else if st.GatewayStatusNote != "" {
			fmt.Fprintf(out, "    check:  %s\n", st.GatewayStatusNote)
		}
		for _, tb := range st.Binding.SelectedTools {
			drift := ""
			if tb.RequiresReconfirm || tb.ContractVersion < mcpexec.ToolContractVersion {
				drift = " [DRIFT: RE-CONFIRM REQUIRED]"
			}
			shortDigest := tb.ContractSHA256
			if len(shortDigest) > 16 {
				shortDigest = shortDigest[:16]
			}
			fmt.Fprintf(out, "    tool:   %-20s mode=%-10s contract=%s%s\n", tb.Name, tb.Mode, shortDigest, drift)
		}
		for _, pb := range st.Binding.PassthroughBindings {
			if pb.RequiresReconfirm || pb.ContractVersion < mcpexec.ToolContractVersion {
				fmt.Fprintf(out, "    pass:   %-20s [DRIFT: RE-CONFIRM REQUIRED]\n", pb.Name)
			}
		}
		for _, issue := range st.Issues {
			fmt.Fprintf(out, "    issue:  %s\n", issue)
		}
		for _, w := range st.Binding.CoverageWarnings {
			fmt.Fprintf(out, "    notice: [%s] %s\n", w.Code, w.Message)
		}
	}
	return nil
}

func runMCPDetach(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, mcpUsage)
		return nil
	}
	client, rest := args[0], args[1:]
	fs := flag.NewFlagSet("mcp detach", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfgPath, dataDir, serverName string
	var apply, asJSON bool
	fs.StringVar(&cfgPath, "config", "", "override client config file")
	fs.StringVar(&dataDir, "data-dir", "", "local data directory")
	fs.StringVar(&serverName, "server", "", "managed MCP server name to detach")
	fs.BoolVar(&apply, "apply", false, "write changes and remove binding")
	fs.BoolVar(&asJSON, "json", false, "print machine-readable JSON")
	if err := fs.Parse(rest); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, mcpUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 || strings.TrimSpace(serverName) == "" {
		return errors.New(mcpUsage)
	}

	res, err := mcpconnect.Detach(client, cfgPath, serverName, dataDir, apply)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(out).Encode(res)
	}
	verb := "Preview detach (use --apply to restore)"
	if apply {
		verb = "Detached"
	}
	fmt.Fprintf(out, "%s: %s server %q in %s (binding %s)\n%s\n",
		verb, res.Client, res.ServerName, res.ConfigPath, res.BindingID, res.RedactedSnippet)
	return nil
}

func runMCPProxy(args []string, stdin io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("mcp proxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var bindingID, dataDir string
	fs.StringVar(&bindingID, "binding", "", "Action Firewall MCP binding ID")
	fs.StringVar(&dataDir, "data-dir", "", "local data directory")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, mcpUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 || strings.TrimSpace(bindingID) == "" {
		return errors.New(mcpUsage)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	callerToken := strings.TrimSpace(os.Getenv("AF_CALLER_TOKEN"))
	// If binding is in demo mode, supply Alice's synthetic demo token automatically.
	if snap, err := local.ReadStateReadOnly(dataDir); err == nil {
		for _, b := range snap.MCPBindings {
			if b.ID == bindingID && b.GatewayDemo {
				callerToken = companyToken(demoTokEngCallerAlice)
				break
			}
		}
	}
	var startupTimeout time.Duration
	if rawTimeout := strings.TrimSpace(os.Getenv("AF_MCP_PROXY_STARTUP_TIMEOUT")); rawTimeout != "" {
		if d, err := time.ParseDuration(rawTimeout); err == nil && d > 0 {
			startupTimeout = d
		}
	}
	return mcpconnect.RunProxy(ctx, stdin, out, mcpconnect.ProxyOptions{
		BindingID:      bindingID,
		DataDir:        dataDir,
		CallerToken:    callerToken,
		StartupTimeout: startupTimeout,
	})
}

func parseKeyValueFlags(specs []string) (map[string]string, error) {
	out := map[string]string{}
	for _, s := range specs {
		k, v, ok := strings.Cut(s, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("expected key=value, got %q", s)
		}
		out[k] = v
	}
	return out, nil
}
