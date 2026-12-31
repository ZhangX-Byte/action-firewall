package bundle_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
)

func writeBundleFiles(t *testing.T, dir, bundleYAML string) string {
	t.Helper()
	bdir := filepath.Join(dir, "mcp_tool")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	defYAML := `tool:
  name: write_ledger
  version: "1"
target_type: ledger
description: Test MCP controlled write
arguments:
  required: [entry_id, amount]
  properties:
    entry_id: {type: string}
    amount: {type: integer}
idempotency:
  key_arguments: [entry_id]
`
	polYAML := `tool:
  name: write_ledger
  version: "1"
policies:
  - id: approve-large
    condition: 'action.arguments["amount"] >= 100'
    decision: approve
    reason_code: LARGE_WRITE
    approval_route: finance
  - id: allow-small
    condition: 'action.arguments["amount"] < 100'
    decision: allow
    reason_code: SMALL_WRITE
`
	if err := os.WriteFile(filepath.Join(bdir, "definition.yaml"), []byte(defYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bdir, "policy.yaml"), []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bdir, "bundle.yaml"), []byte(bundleYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadMCPBundleValidation(t *testing.T) {
	validYAML := `apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access:
  tenants: [acme]
  callers: ["*"]
executor:
  protocol: mcp/v1
  endpoint: http://127.0.0.1:18999/mcp
  mcp_tool: write_entry
  mcp_query_tool: query_entry
  mcp_query_tool_contract_sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  mcp_token_env: DOWNSTREAM_MCP_TOKEN
  mcp_tool_contract_sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  mcp_allow_loopback: true
  verifies_credential: true
`
	dir := writeBundleFiles(t, t.TempDir(), validYAML)
	bundles, err := bundle.Load(dir, bundle.Options{})
	if err != nil {
		t.Fatalf("expected valid mcp/v1 bundle to load, got %v", err)
	}
	if len(bundles) != 1 || bundles[0].Executor.Protocol != bundle.ExecutorMCP || bundles[0].Executor.MCPTool != "write_entry" {
		t.Fatalf("unexpected loaded bundle: %+v", bundles)
	}
	queryPin := "  mcp_query_tool_contract_sha256: " + strings.Repeat("a", 64) + "\n"
	noQuery := strings.Replace(validYAML, "  mcp_query_tool: query_entry\n", "", 1)
	for _, bad := range []string{strings.Replace(validYAML, queryPin, "", 1), strings.Replace(validYAML, queryPin, "  mcp_query_tool_contract_sha256: invalid\n", 1), noQuery} {
		if _, err := bundle.Load(writeBundleFiles(t, t.TempDir(), bad), bundle.Options{}); err == nil || !strings.Contains(err.Error(), "mcp_query_tool_contract_sha256") {
			t.Fatalf("missing or invalid query pin accepted: %v", err)
		}
	}
	if _, err := bundle.Load(writeBundleFiles(t, t.TempDir(), strings.Replace(noQuery, queryPin, "", 1)), bundle.Options{}); err != nil {
		t.Fatalf("manual reconciliation should not require a query pin: %v", err)
	}

	// P1-1: Refuse missing mcp_tool_contract_sha256 on mcp/v1.
	noDigest := strings.Replace(validYAML, "  mcp_tool_contract_sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n", "", 1)
	if _, err := bundle.Load(writeBundleFiles(t, t.TempDir(), noDigest), bundle.Options{}); err == nil || !strings.Contains(err.Error(), "mcp_tool_contract_sha256") {
		t.Fatalf("expected missing mcp_tool_contract_sha256 error, got %v", err)
	}

	// Refuse loopback without explicit mcp_allow_loopback: true.
	noLoopback := strings.Replace(validYAML, "  mcp_allow_loopback: true\n", "", 1)
	if _, err := bundle.Load(writeBundleFiles(t, t.TempDir(), noLoopback), bundle.Options{}); err == nil || !strings.Contains(err.Error(), "mcp_allow_loopback") {
		t.Fatalf("expected loopback error, got %v", err)
	}

	// Refuse AF_CALLER_TOKEN / ACTION_FIREWALL_* forwarding as downstream MCP token.
	badToken := strings.Replace(validYAML, "DOWNSTREAM_MCP_TOKEN", "AF_CALLER_TOKEN", 1)
	if _, err := bundle.Load(writeBundleFiles(t, t.TempDir(), badToken), bundle.Options{}); err == nil || !strings.Contains(err.Error(), "Action Firewall") {
		t.Fatalf("expected AF_CALLER_TOKEN rejection, got %v", err)
	}

	// Refuse plain HTTP on non-loopback endpoint.
	plainHTTP := strings.Replace(validYAML, "http://127.0.0.1:18999/mcp", "http://mcp.example.com/mcp", 1)
	if _, err := bundle.Load(writeBundleFiles(t, t.TempDir(), plainHTTP), bundle.Options{}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https requirement error, got %v", err)
	}

	// Refuse query_tool == mcp_tool.
	sameTool := strings.Replace(validYAML, "query_entry", "write_entry", 1)
	if _, err := bundle.Load(writeBundleFiles(t, t.TempDir(), sameTool), bundle.Options{}); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("expected distinct query tool error, got %v", err)
	}
}
