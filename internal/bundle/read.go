package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
	"go.yaml.in/yaml/v3"
)

const (
	maxFileBytes = policy.MaxPolicyBytes

	// The only variable of the gateway itself whose value may go to an endpoint.
	gatewayPrefix    = "ACTION_FIREWALL_"
	gatewayFactToken = gatewayPrefix + "FACT_TOKEN"
)

var (
	variableName  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	channelID     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`) // as in package notify
	mcpToolID     = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	sha256HexExpr = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// reader checks one bundle and goes on after a mistake.
type reader struct {
	opts Options
	dir  string
	root *os.Root
	names
	errs []error
}

func (r *reader) path(file string) string { return filepath.Join(r.dir, file) }

// fail notes a mistake. The key is empty if err names it or if it is the whole file.
func (r *reader) fail(file, key string, err error) {
	if key != "" {
		err = fmt.Errorf("%s: %w", key, err)
	}
	r.errs = append(r.errs, fmt.Errorf("%s: %w", r.path(file), err))
}

func (r *reader) failf(key, format string, args ...any) {
	r.fail(File, key, fmt.Errorf(format, args...))
}

func (r *reader) bundle() *Bundle {
	data, ok := r.read("", File)
	if !ok {
		return nil
	}
	var doc document
	readable := r.document(File, data, strict(data, &doc))
	if reflect.ValueOf(doc).IsZero() {
		return nil // everything else would only follow from this
	}
	if doc.APIVersion != APIVersion {
		r.failf("apiVersion", "must be %s, not %q", APIVersion, doc.APIVersion)
	}
	if doc.Kind != Kind {
		r.failf("kind", "must be %s, not %q", Kind, doc.Kind)
	}
	if err := checkList(doc.Access.Tenants); err != nil {
		r.fail(File, "access.tenants", err)
	}
	if err := checkList(doc.Access.Callers); err != nil {
		r.fail(File, "access.callers", err)
	}
	def, defined := r.definition(doc.Definition)
	b := &Bundle{Path: r.path(File), PolicyPath: r.path(doc.Policy), Access: doc.Access, Approval: doc.Approval.Approval}
	b.Facts = r.facts(doc, def, defined)
	b.Executor = r.executor(doc)
	r.approvalTTL(doc.Approval.TTL, doc.Definition, &def, defined)
	b.Escalation = r.escalation(doc, def.ApprovalTTL)
	// What rules can read has to be right before a policy can be compiled.
	compilable := readable && defined
	options := policy.Options{Limits: doc.Limits}
	if defined {
		limited := r.limits(doc.Limits, def)
		var inspected bool
		options.Inspector, inspected = r.inspector(doc.Inspect, def)
		compilable = compilable && limited && inspected
	}
	b.PolicyYAML, b.Engine = r.policy(doc.Policy, def, options, compilable)
	if b.Engine != nil && b.Engine.HasMemberSteps() && !b.Access.SingleTenant() {
		r.failf("access.tenants", "member approvals require one explicit tenant")
	}
	b.WatchesPath, b.WatchesYAML, b.Watches = r.watches(def, options, compilable)
	return b
}

// ---------------------------------------------------------------------------
// Files

// read returns the content of a file of the bundle, whose name was given by key.
func (r *reader) read(key, name string) ([]byte, bool) {
	if name == "" {
		r.failf(key, "is required")
		return nil, false
	}
	data, err := readFile(r.root, name)
	if err != nil {
		r.fail(File, key, err)
		return nil, false
	}
	return data, true
}

func readFile(root *os.Root, name string) ([]byte, error) {
	// Before it is opened, because that waits if it is a pipe.
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxFileBytes)
	}
	return data, nil
}

func strict(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// document notes the error of decoding a file and what decoding does not notice.
func (r *reader) document(file string, data []byte, err error) (ok bool) {
	before := len(r.errs)
	var wrong *yaml.TypeError
	switch {
	case errors.As(err, &wrong):
		for _, text := range wrong.Errors {
			text, _, _ = strings.Cut(text, " in type ") // the name of a Go type
			r.fail(file, "", errors.New(text))
		}
	case errors.Is(err, io.EOF):
		r.fail(file, "", errors.New("is empty"))
	case err != nil:
		r.fail(file, "", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if dec.Decode(&root) == nil {
		if dec.Decode(new(yaml.Node)) != io.EOF {
			r.fail(file, "", errors.New("must be a single YAML document"))
		}
		r.values(file, "", &root)
	}
	return len(r.errs) == before
}

// values refuses keys without a value. They look like a setting and would count as
// none: an allow_tables whose entries are all commented out would allow every table.
func (r *reader) values(file, key string, n *yaml.Node) {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, child := range n.Content {
			r.values(file, key, child)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			name := n.Content[i].Value
			if key != "" {
				name = key + "." + name
			}
			r.values(file, name, n.Content[i+1])
		}
	case yaml.SequenceNode:
		for i, child := range n.Content {
			r.values(file, fmt.Sprintf("%s[%d]", key, i), child)
		}
	case yaml.ScalarNode:
		if n.ShortTag() == "!!null" {
			r.fail(file, key, fmt.Errorf("line %d: has no value", n.Line))
		}
	}
}

// ---------------------------------------------------------------------------
// Sections

func (r *reader) definition(name string) (def envelope.ActionDefinition, ok bool) {
	data, ok := r.read("definition", name)
	if !ok {
		return def, false
	}
	def, err := envelope.LoadActionDefinition(data, staging.IsKnownCounter)
	if !r.document(name, data, err) {
		return def, false
	}
	if other, taken := r.tools[def.Tool.Name]; taken {
		r.fail(name, "tool.name", fmt.Errorf("%s is already defined by %s", def.Tool.Name, other))
	} else {
		r.tools[def.Tool.Name] = r.path(name)
	}
	return def, true
}

func (r *reader) facts(doc document, def envelope.ActionDefinition, defined bool) *Facts {
	d := doc.Facts
	if defined && (d == nil) != (len(def.Facts.Requested) == 0) {
		if d == nil {
			r.failf("facts", "is required, because %s requests facts", doc.Definition)
		} else {
			r.failf("facts", "is never used, because %s requests no facts", doc.Definition)
		}
	}
	if d == nil {
		return nil
	}
	out := d.Facts
	if out.Protocol != facts.ProtocolV1 && out.Protocol != facts.ProtocolV2 {
		r.failf("facts.protocol", "must be %s or %s, not %q", facts.ProtocolV1, facts.ProtocolV2, out.Protocol)
	}
	r.endpoint("facts.endpoint", out.Endpoint)
	switch name := out.TokenEnv; {
	case !variableName.MatchString(name):
		// It is not repeated, because it may be the token itself.
		r.failf("facts.token_env", "must be the name of an environment variable in capital letters")
	case strings.HasPrefix(name, gatewayPrefix) && name != gatewayFactToken:
		r.failf("facts.token_env", "%s belongs to the gateway and must not be sent to an endpoint", name)
	case r.secrets[name] != "":
		r.failf("facts.token_env", "%s is the secret of %s and must not be sent to an endpoint", name, r.secrets[name])
	default:
		r.tokens[name] = r.path(File) + ": facts.token_env"
		if r.opts.CheckToken == nil {
			break
		}
		if err := r.opts.CheckToken(name); err != nil {
			r.failf("facts.token_env", "%s: %w", name, err)
		}
	}
	out.MaxAge = r.duration("facts.max_age", d.MaxAge, DefaultFactMaxAge, time.Second, 10*time.Minute)
	if out.Protocol == facts.ProtocolV1 && len(out.SendArguments) > 0 {
		r.failf("facts.send_arguments", "needs %s", facts.ProtocolV2)
	}
	for i, name := range out.SendArguments {
		if _, declared := def.Arguments.Properties[name]; defined && !declared {
			r.failf("facts.send_arguments", "%q is not an argument in %s", name, doc.Definition)
		}
		if slices.Contains(out.SendArguments[:i], name) {
			r.failf("facts.send_arguments", "%q is named twice", name)
		}
	}
	return &out
}

func (r *reader) executor(doc document) Executor {
	d := doc.Executor
	if d == nil {
		r.failf("executor", "is required")
		return Executor{}
	}
	out := d.Executor
	r.endpoint("executor.endpoint", out.Endpoint)
	switch out.Protocol {
	case executor.ProtocolV2:
		r.endpoint("executor.query_endpoint", out.QueryEndpoint)
		r.forbidMCPExecutorFields(out)
	case ExecutorV1:
		if out.QueryEndpoint != "" {
			r.failf("executor.query_endpoint", "needs %s", executor.ProtocolV2)
		}
		if out.VerifiesCredential {
			r.failf("executor.verifies_credential", "needs %s", executor.ProtocolV2)
		}
		r.forbidMCPExecutorFields(out)
	case ExecutorMCP:
		if out.QueryEndpoint != "" {
			r.failf("executor.query_endpoint", "cannot be used with %s; use executor.mcp_query_tool", ExecutorMCP)
		}
		r.mcpEndpoint("executor.endpoint", out.Endpoint, out.MCPAllowLoopback)
		if !mcpToolID.MatchString(out.MCPTool) {
			r.failf("executor.mcp_tool", "is required and must be a valid MCP tool name")
		}
		if out.MCPQueryTool != "" {
			if !mcpToolID.MatchString(out.MCPQueryTool) {
				r.failf("executor.mcp_query_tool", "must be a valid MCP tool name")
			} else if out.MCPQueryTool == out.MCPTool {
				r.failf("executor.mcp_query_tool", "must be a read-only tool distinct from executor.mcp_tool")
			}
			if !sha256HexExpr.MatchString(out.MCPQueryToolContractSHA256) {
				r.failf("executor.mcp_query_tool_contract_sha256", "pin the read-only query tool with a 64-character lowercase hex SHA-256 digest, or remove mcp_query_tool for manual reconciliation")
			}
		} else if out.MCPQueryToolContractSHA256 != "" {
			r.failf("executor.mcp_query_tool_contract_sha256", "needs executor.mcp_query_tool")
		}
		if !sha256HexExpr.MatchString(out.MCPToolContractSHA256) {
			r.failf("executor.mcp_tool_contract_sha256", "is required for %s and must be a 64-character lowercase hex SHA-256 digest", ExecutorMCP)
		}
		if out.MCPTokenEnv != "" {
			r.mcpTokenEnv("executor.mcp_token_env", out.MCPTokenEnv)
		}
	default:
		r.failf("executor.protocol", "must be %s, %s, or %s, not %q", ExecutorV1, executor.ProtocolV2, ExecutorMCP, out.Protocol)
	}
	if d.SecretEnv != nil {
		out.SecretEnv = *d.SecretEnv
		r.secretEnv("executor.secret_env", out.SecretEnv)
	}
	before := len(r.errs)
	out.Timeout = r.duration("executor.timeout", d.Timeout, 0, time.Second, 10*time.Minute)
	if len(r.errs) == before && d.Timeout != nil && r.opts.CheckTimeout != nil {
		if err := r.opts.CheckTimeout(out.Timeout); err != nil {
			r.fail(File, "executor.timeout", err)
		}
	}
	return out
}

func (r *reader) forbidMCPExecutorFields(out Executor) {
	if out.MCPTool != "" {
		r.failf("executor.mcp_tool", "needs %s", ExecutorMCP)
	}
	if out.MCPQueryTool != "" {
		r.failf("executor.mcp_query_tool", "needs %s", ExecutorMCP)
	}
	if out.MCPTokenEnv != "" {
		r.failf("executor.mcp_token_env", "needs %s", ExecutorMCP)
	}
	if out.MCPToolContractSHA256 != "" {
		r.failf("executor.mcp_tool_contract_sha256", "needs %s", ExecutorMCP)
	}
	if out.MCPQueryToolContractSHA256 != "" {
		r.failf("executor.mcp_query_tool_contract_sha256", "needs %s", ExecutorMCP)
	}
	if out.MCPAllowLoopback {
		r.failf("executor.mcp_allow_loopback", "needs %s", ExecutorMCP)
	}
}

func (r *reader) mcpEndpoint(key, value string, allowLoopback bool) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return // already reported by r.endpoint
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(value, "?#") {
		r.failf(key, "must not include query string or fragment for %s", ExecutorMCP)
		return
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if isLoopback {
		if !allowLoopback {
			r.failf(key, "loopback MCP endpoints require explicit executor.mcp_allow_loopback: true")
		}
		return
	}
	if u.Scheme != "https" {
		r.failf(key, "non-loopback MCP endpoints require https")
	}
}

func (r *reader) mcpTokenEnv(key, name string) {
	switch {
	case !variableName.MatchString(name):
		r.failf(key, "must be the name of an environment variable in capital letters")
	case strings.HasPrefix(name, gatewayPrefix) || strings.HasPrefix(name, "AF_CALLER_") || strings.HasPrefix(name, "AF_LOCAL_"):
		r.failf(key, "%s belongs to Action Firewall and must not be forwarded to a downstream MCP server", name)
	case r.secrets[name] != "":
		r.failf(key, "%s is the secret of %s and must not be sent to an endpoint", name, r.secrets[name])
	default:
		r.tokens[name] = r.path(File) + ": " + key
		if r.opts.CheckToken != nil {
			if err := r.opts.CheckToken(name); err != nil {
				r.failf(key, "%s: %w", name, err)
			}
		}
	}
}

func (r *reader) secretEnv(key, name string) {
	previous := name + PreviousSuffix
	switch {
	case !variableName.MatchString(name):
		// It is not repeated, because it may be the secret itself.
		r.failf(key, "must be the name of an environment variable in capital letters")
		return
	case strings.HasPrefix(name, gatewayPrefix):
		r.failf(key, "%s belongs to the gateway, whose credential secret signs if this key is left out", name)
		return
	case strings.HasSuffix(name, PreviousSuffix):
		r.failf(key, "must name the current secret; the previous one is found by the ending %s", PreviousSuffix)
		return
	}
	for _, variable := range []string{name, previous} {
		if token := r.tokens[variable]; token != "" {
			r.failf(key, "%s is the token of %s and is sent to its endpoint", variable, token)
			return
		}
		r.secrets[variable] = r.path(File) + ": " + key
	}
	if r.opts.CheckSecret == nil {
		r.failf(key, "is not supported by this program")
	} else if err := r.opts.CheckSecret(name); err != nil {
		r.fail(File, key, err)
	}
}

// approvalTTL puts the TTL of the bundle into the definition. There it is part of the
// policy version, as if it had been written there.
func (r *reader) approvalTTL(given *time.Duration, file string, def *envelope.ActionDefinition, defined bool) {
	const least, most = time.Second, 7 * 24 * time.Hour
	ttl := r.duration("approval.ttl", given, def.ApprovalTTL, least, most)
	if given == nil && ttl != 0 && (ttl < least || ttl > most) {
		r.failf("approval.ttl", "must be from %s to %s, not %s, which %s says as approval_ttl", least, most, ttl, file)
	}
	if defined && def.ApprovalTTL != 0 && ttl != def.ApprovalTTL {
		r.failf("approval.ttl", "is %s, but approval_ttl in %s is %s", ttl, file, def.ApprovalTTL)
	}
	def.ApprovalTTL = ttl
}

// escalation is not part of the policy version: it changes nothing that anybody approves.
func (r *reader) escalation(doc document, ttl time.Duration) Escalation {
	const least, most = time.Second, 7 * 24 * time.Hour
	given, notify := doc.Approval.After, doc.Approval.Notify
	if given == nil && notify == nil {
		return Escalation{}
	}
	if given == nil {
		r.failf("approval.escalate_after", "is required with escalate_notify")
	}
	if len(notify) == 0 {
		r.failf("approval.escalate_notify", "must name a channel, or nobody is told")
	}
	for i, channel := range notify {
		if !channelID.MatchString(channel) {
			r.failf("approval.escalate_notify", "%q is not the id of a channel", channel)
		}
		if slices.Contains(notify[:i], channel) {
			r.failf("approval.escalate_notify", "%q is named twice", channel)
		}
	}
	out := Escalation{After: r.duration("approval.escalate_after", given, 0, least, most), Notify: notify}
	if ttl != 0 && out.After >= ttl { // without a TTL here, firewall.RegisterBundle compares with that of the process
		r.failf("approval.escalate_after", "must be shorter than the approval TTL of %s, or it never happens", ttl)
	}
	return out
}

func (r *reader) limits(limits []staging.Limit, def envelope.ActionDefinition) (ok bool) {
	before := len(r.errs)
	for i, l := range limits {
		if err := l.Check(def); err != nil {
			r.fail(File, fmt.Sprintf("limits[%d]", i), err)
		}
	}
	if len(r.errs) == before { // their number and names
		if err := staging.CheckLimits(limits, def); err != nil {
			r.fail(File, "limits", err)
		}
	}
	return len(r.errs) == before
}

func (r *reader) inspector(cfg *inspect.Config, def envelope.ActionDefinition) (inspect.Inspector, bool) {
	if cfg == nil {
		return nil, true
	}
	if err := cfg.Check(def); err != nil {
		r.fail(File, "", err) // names the key
		return nil, false
	}
	// Without an inspector the engine would inspect nothing.
	if build := r.opts.Inspectors[cfg.Kind]; build != nil {
		if inspector := build(*cfg); inspector != nil {
			return inspector, true
		}
	}
	r.failf("inspect.kind", "%s is not available in this program", cfg.Kind)
	return nil, false
}

func (r *reader) policy(name string, def envelope.ActionDefinition, options policy.Options, compilable bool) ([]byte, *policy.Engine) {
	data, ok := r.read("policy", name)
	if !ok {
		return nil, nil
	}
	readable := r.document(name, data, strict(data, new(policy.Document)))
	if !compilable {
		r.fail(name, "", errors.New("the rules were not checked because of the other errors"))
	}
	if !compilable || !readable {
		return nil, nil
	}
	engine, err := policy.CompileWith(data, def, options)
	if err != nil {
		r.fail(name, "", err)
	}
	return data, engine
}

func (r *reader) watches(def envelope.ActionDefinition, options policy.Options, compilable bool) (string, []byte, *watch.Engine) {
	info, err := r.root.Lstat(WatchesFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, nil
	}
	if err != nil {
		r.fail(WatchesFile, "", err)
		return r.path(WatchesFile), nil, nil
	}
	if !info.Mode().IsRegular() {
		r.fail(WatchesFile, "", fmt.Errorf("%s is not a regular file", WatchesFile))
		return r.path(WatchesFile), nil, nil
	}
	data, err := readFile(r.root, WatchesFile)
	if err != nil {
		r.fail(WatchesFile, "", err)
		return r.path(WatchesFile), nil, nil
	}
	readable := r.document(WatchesFile, data, strict(data, new(watch.Document)))
	if !compilable {
		r.fail(WatchesFile, "", errors.New("the watch rules were not checked because of the other errors"))
	}
	if !compilable || !readable {
		return r.path(WatchesFile), nil, nil
	}
	engine, err := watch.CompileWith(data, def, watch.Options{
		Limits:         options.Limits,
		Inspector:      options.Inspector,
		AllowMandatory: true,
	})
	if err != nil {
		r.fail(WatchesFile, "", err)
		return r.path(WatchesFile), nil, nil
	}
	return r.path(WatchesFile), data, engine
}

func (r *reader) endpoint(key, value string) {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		// It is not repeated, because it may contain a password.
		r.failf(key, "must be an absolute http(s) URL without credentials")
	}
}

func (r *reader) duration(key string, given *time.Duration, fallback, least, most time.Duration) time.Duration {
	if given == nil {
		return fallback
	}
	if *given < least || *given > most {
		r.failf(key, "must be from %s to %s, not %s", least, most, *given)
	}
	return *given
}
