package bundle_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
)

func TestAutoDiscoverWatchesWithoutChangingBundleYAML(t *testing.T) {
	tmp := t.TempDir()
	bDir := filepath.Join(tmp, "refund_order")
	if err := os.MkdirAll(bDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join("..", "..", "examples", "actions", "refund_order")
	for _, name := range []string{"bundle.yaml", "definition.yaml", "policy.yaml"} {
		raw, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(bDir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	bBefore, err := bundle.LoadDir(bDir, bundle.Options{CheckSecret: func(string) error { return nil }})
	if err != nil {
		t.Fatalf("load without watches.yaml: %v", err)
	}
	if bBefore.Watches != nil {
		t.Fatal("expected nil Watches when watches.yaml is absent")
	}

	// Add watches.yaml without touching bundle.yaml — policy_version must remain identical!
	watchesYAML := []byte(`
apiVersion: actionfirewall/v1
kind: WatchSet
tool:
  name: refund_order
  version: "1"
watches:
  - id: complaint-watch
    name: Complaint or regulator mention
    severity: warning
    fields: [action.intent_summary]
    keywords: [投诉, 监管, complaint]
`)
	if err := os.WriteFile(filepath.Join(bDir, "watches.yaml"), watchesYAML, 0o644); err != nil {
		t.Fatal(err)
	}
	bAfter, err := bundle.LoadDir(bDir, bundle.Options{CheckSecret: func(string) error { return nil }})
	if err != nil {
		t.Fatalf("load with watches.yaml: %v", err)
	}
	if bAfter.Watches == nil || bAfter.Watches.Count() != 1 {
		t.Fatalf("expected 1 auto-discovered watch rule, got %+v", bAfter.Watches)
	}
	if bAfter.Engine.Version() != bBefore.Engine.Version() {
		t.Fatalf("policy_version changed when watches.yaml was added: before=%s after=%s",
			bBefore.Engine.Version(), bAfter.Engine.Version())
	}

	// Symlinked watches.yaml must be refused!
	_ = os.Remove(filepath.Join(bDir, "watches.yaml"))
	outside := filepath.Join(tmp, "outside.yaml")
	_ = os.WriteFile(outside, watchesYAML, 0o644)
	if err := os.Symlink(outside, filepath.Join(bDir, "watches.yaml")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := bundle.LoadDir(bDir, bundle.Options{CheckSecret: func(string) error { return nil }}); err == nil || !strings.Contains(err.Error(), "watches.yaml") {
		t.Fatalf("expected symlinked watches.yaml to be refused, got %v", err)
	}
}
