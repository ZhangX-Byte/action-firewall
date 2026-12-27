package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ZhangX-Byte/action-firewall/internal/mcpclient"
)

const mcpUsage = `Usage:
  action-firewall mcp configure CLIENT [--demo | --url https://host/mcp] [--config FILE] [--apply] [--remove]
  action-firewall mcp stdio --demo [--url http://127.0.0.1:8080/mcp]
  action-firewall mcp stdio --url https://host/mcp

Clients: codex, claude-code, cursor, antigravity, workbuddy (Code CLI), opencode.
Configure previews the entry. Use --apply to write it and --remove --apply to undo it.
No URL in configure selects the local demo. Start "action-firewall demo" separately.
For a team gateway, pass --url and set AF_CALLER_TOKEN in the client's environment.
Use --demo --url for a demo on a different loopback port.`

const demoMCPURL = "http://127.0.0.1:8080/mcp"

func runMCP(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, mcpUsage)
		return nil
	}
	mode, args := args[0], args[1:]
	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var options mcpclient.Config
	var apply bool
	if mode == "configure" {
		if len(args) == 0 {
			return errors.New(mcpUsage)
		}
		if args[0] == "--help" || args[0] == "-h" {
			fmt.Fprintln(out, mcpUsage)
			return nil
		}
		options.Client, args = args[0], args[1:]
		flags.StringVar(&options.Path, "config", "", "override client config file")
		flags.BoolVar(&options.Remove, "remove", false, "remove this exact entry")
		flags.BoolVar(&apply, "apply", false, "write changes")
	} else if mode != "stdio" {
		return errors.New(mcpUsage)
	}
	flags.StringVar(&options.URL, "url", "", "gateway MCP endpoint")
	flags.BoolVar(&options.Demo, "demo", false, "use the loopback engineering demo")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, mcpUsage)
		return nil
	} else if err != nil || flags.NArg() != 0 {
		return errors.New(mcpUsage)
	}
	given := givenFlags(flags)
	if mode == "configure" && !given["url"] && !given["demo"] {
		options.Demo = true
	}
	if options.Demo && options.URL == "" {
		options.URL = demoMCPURL
	}
	if err := checkMCPEndpoint(options.URL, options.Demo); err != nil {
		return err
	}
	if mode == "configure" {
		exe, err := os.Executable()
		if err != nil {
			return errors.New("cannot locate action-firewall binary")
		}
		return options.Configure(exe, apply, out)
	}

	token := os.Getenv("AF_CALLER_TOKEN")
	if options.Demo {
		token = companyToken(demoTokEngCallerAlice)
	} else if token == "" || strings.ContainsAny(token, " \r\n\t") || strings.HasPrefix(token, "${") {
		return errors.New("set AF_CALLER_TOKEN to the caller token without the Bearer prefix")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mcpclient.Bridge(ctx, stdin, out, options.URL, token)
}

func checkMCPEndpoint(raw string, demo bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "/mcp" || u.RawPath != "" ||
		strings.ContainsAny(raw, "?#") || strings.HasSuffix(u.Host, ":") || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("expected --url https://host/mcp without credentials, query or fragment, or --demo")
	}
	host := u.Hostname()
	if !net.ParseIP(host).IsLoopback() && !strings.EqualFold(host, "localhost") && (demo || u.Scheme != "https") {
		return errors.New("demo and plain HTTP require a loopback gateway")
	}
	return nil
}
