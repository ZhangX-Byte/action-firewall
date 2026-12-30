//go:build !js

package mcpconnect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	proxyClientName    = "action-firewall-mcp-connect"
	proxyClientVersion = "1.8.0"
	maxToolListPages   = 32
)

// ProbedTool describes one tool returned by an explicitly probed MCP server
// along with its pinned canonical schema/capability SHA-256 digest.
type ProbedTool struct {
	Name           string `json:"name"`
	Description    string `json:"description,omitempty"`
	ContractSHA256 string `json:"contract_sha256"`
	ReadOnlyHint   bool   `json:"read_only_hint,omitempty"`
	Destructive    bool   `json:"destructive_hint,omitempty"`
	rawTool        *mcp.Tool
}

// ProbeResult captures negotiated protocol version, advertised tools, and
// capabilities that Action Firewall's proxy intentionally refuses to proxy.
type ProbeResult struct {
	ProtocolVersion     string       `json:"protocol_version"`
	ServerName          string       `json:"server_name,omitempty"`
	ServerVersion       string       `json:"server_version,omitempty"`
	Tools               []ProbedTool `json:"tools"`
	UnsupportedFeatures []string     `json:"unsupported_features,omitempty"`
	DuplicateToolNames  []string     `json:"duplicate_tool_names,omitempty"`
}

// ProbeOptions controls an explicit user-confirmed tool inspection against an
// existing stdio or Streamable HTTP MCP Server.
type ProbeOptions struct {
	Transport          string // "stdio" | "http"
	Command            string
	Args               []string
	AllowEnvNames      []string
	URL                string
	UpstreamTokenEnv   string
	AllowLoopback      bool
	Timeout            time.Duration
	OnToolsListChanged func()
}

// ProbeServer connects once to the configured MCP server, negotiates protocol
// capabilities, paginates tools/list, hashes each tool's canonical contract,
// and cleanly shuts down the connection/child process.
//
// Callers MUST ONLY invoke ProbeServer after explicit user confirmation
// (never during static Discover).
func ProbeServer(parent context.Context, opts ProbeOptions) (ProbeResult, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	session, capture, cleanup, err := connectUpstreamSession(ctx, ctx, opts)
	if err != nil {
		return ProbeResult{}, err
	}
	defer cleanup()

	initRes := session.InitializeResult()
	res := ProbeResult{}
	if initRes != nil {
		res.ProtocolVersion = initRes.ProtocolVersion
		if initRes.ServerInfo != nil {
			res.ServerName = initRes.ServerInfo.Name
			res.ServerVersion = initRes.ServerInfo.Version
		}
		if initRes.Capabilities != nil {
			if initRes.Capabilities.Resources != nil {
				res.UnsupportedFeatures = append(res.UnsupportedFeatures, "resources")
			}
			if initRes.Capabilities.Prompts != nil {
				res.UnsupportedFeatures = append(res.UnsupportedFeatures, "prompts")
			}
			if initRes.Capabilities.Logging != nil {
				res.UnsupportedFeatures = append(res.UnsupportedFeatures, "logging")
			}
			if initRes.Capabilities.Completions != nil {
				res.UnsupportedFeatures = append(res.UnsupportedFeatures, "completions")
			}
		}
	}

	exactTools, err := mcpexec.ListToolsExact(ctx, session, capture, maxToolListPages)
	if err != nil {
		return res, err
	}
	names := make([]string, 0, len(exactTools))
	for name := range exactTools {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		tool := exactTools[name]
		digest, err := mcpexec.ToolContractSHA256(tool)
		if err != nil {
			return ProbeResult{}, err
		}
		pt := ProbedTool{
			Name:           tool.Name,
			Description:    truncatePreview(tool.Description, 160),
			ContractSHA256: digest,
			rawTool:        tool,
		}
		if tool.Annotations != nil {
			pt.ReadOnlyHint = tool.Annotations.ReadOnlyHint
			if tool.Annotations.DestructiveHint != nil {
				pt.Destructive = *tool.Annotations.DestructiveHint
			}
		}
		res.Tools = append(res.Tools, pt)
	}
	return res, nil
}

var errUpstreamAuthFailed = errors.New("upstream MCP authentication failed")

type bearerRoundTripper struct {
	base        http.RoundTripper
	token       string
	toolCapture *mcpexec.ExactToolListCapture
}

func (b *bearerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}
	var listReqIDs map[string]struct{}
	if b.toolCapture != nil {
		listReqIDs = mcpexec.InspectHTTPListToolsRequest(req)
	}
	resp, err := b.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("upstream MCP redirect refused (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w (HTTP %d)", errUpstreamAuthFailed, resp.StatusCode)
	}
	if len(listReqIDs) > 0 && b.toolCapture != nil {
		if err := mcpexec.InterceptHTTPListToolsResponse(resp, listReqIDs, b.toolCapture); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// connectUpstreamSession separates lifeCtx (long-lived child/session lifetime,
// cancelled on proxy EOF or SIGINT/SIGTERM) from handshakeCtx (bounded initial
// handshake deadline) so startup timeouts never kill an already-connected
// healthy session.
func connectUpstreamSession(lifeCtx, handshakeCtx context.Context, opts ProbeOptions) (*mcp.ClientSession, *mcpexec.ExactToolListCapture, func(), error) {
	clientOpts := &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{},
	}
	if opts.OnToolsListChanged != nil {
		cb := opts.OnToolsListChanged
		clientOpts.ToolListChangedHandler = func(context.Context, *mcp.ToolListChangedRequest) {
			cb()
		}
	}
	client := mcp.NewClient(&mcp.Implementation{
		Name:    proxyClientName,
		Version: proxyClientVersion,
	}, clientOpts)
	capture := mcpexec.NewExactToolListCapture()

	switch opts.Transport {
	case "stdio":
		if strings.TrimSpace(opts.Command) == "" {
			return nil, nil, nil, errors.New("stdio upstream requires command")
		}
		if isActionFirewallCommand(opts.Command, opts.Args) {
			return nil, nil, nil, ErrConfigLoop
		}
		// Start child in an isolated OS process group (Unix) or Job Object
		// (Windows) governed by lifeCtx (NOT handshakeCtx!) so startup timeout
		// expiry never kills a healthy established session.
		proc, err := startManagedStdio(lifeCtx, opts.Command, opts.Args, SanitizedUpstreamEnv(opts.AllowEnvNames), defaultStdioGraceDuration)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("start stdio MCP server %q: %w", opts.Command, err)
		}
		ioTr := &mcp.IOTransport{
			Reader: managedStdioReader{p: proc},
			Writer: managedStdioWriter{p: proc},
		}
		transport := mcpexec.WrapStdioTransportForExactTools(ioTr, capture)

		// Abort stuck handshake promptly if handshakeCtx expires before Connect returns.
		connectDone := make(chan struct{})
		go func() {
			select {
			case <-handshakeCtx.Done():
				_ = proc.Close()
			case <-connectDone:
			}
		}()
		session, err := client.Connect(handshakeCtx, transport, nil)
		close(connectDone)
		if err != nil {
			_ = proc.Close()
			return nil, nil, nil, fmt.Errorf("connect stdio MCP server %q: %w", opts.Command, err)
		}
		return session, capture, func() {
			_ = session.Close()
			_ = proc.Close()
		}, nil

	case "http":
		_, expectLoopback, err := mcpexec.ValidateEndpoint(opts.URL, opts.AllowLoopback)
		if err != nil {
			return nil, nil, nil, err
		}
		token := ""
		if opts.UpstreamTokenEnv != "" {
			if IsDangerousEnvName(opts.UpstreamTokenEnv) {
				return nil, nil, nil, fmt.Errorf("refusing dangerous or Action Firewall env var %q", opts.UpstreamTokenEnv)
			}
			token = strings.TrimSpace(os.Getenv(opts.UpstreamTokenEnv))
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: -1}
		baseTr := &http.Transport{
			Proxy:               nil,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(dctx, host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("resolve %s: %w", host, err)
				}
				for _, ip := range ips {
					if err := mcpexec.CheckOutboundIP(ip.IP, expectLoopback); err != nil {
						return nil, err
					}
				}
				var lastErr error
				for _, ip := range ips {
					conn, err := dialer.DialContext(dctx, network, net.JoinHostPort(ip.IP.String(), port))
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				return nil, lastErr
			},
		}
		httpClient := &http.Client{
			Transport: &bearerRoundTripper{base: baseTr, token: token, toolCapture: capture},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		transport := &mcp.StreamableClientTransport{
			Endpoint:             opts.URL,
			HTTPClient:           httpClient,
			MaxRetries:           -1,
			DisableStandaloneSSE: true,
		}
		session, err := client.Connect(handshakeCtx, transport, nil)
		if err != nil {
			baseTr.CloseIdleConnections()
			return nil, nil, nil, fmt.Errorf("connect HTTP MCP server %s: %w", opts.URL, err)
		}
		return session, capture, func() {
			_ = session.Close()
			baseTr.CloseIdleConnections()
		}, nil

	default:
		return nil, nil, nil, fmt.Errorf("unsupported upstream transport %q", opts.Transport)
	}
}

func truncatePreview(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
