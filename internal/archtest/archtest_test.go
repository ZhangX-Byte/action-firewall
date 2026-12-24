// Package archtest keeps the package boundaries of ADR 0001 section 2: core
// packages must not depend on storage, transports, demo code or commands.
package archtest

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	module = "github.com/ZhangX-Byte/action-firewall"
	root   = "../.."
)

var core = []string{"staging", "envelope", "policy", "redact", "audit", "facts", "executor", "inspect", "ports", "firewall", "worker", "bundle", "release", "keys", "anchor", "oidc", "metrics"}

// forbidden import paths, each with everything below it.
var forbidden = []string{
	module + "/internal/storage",
	module + "/internal/api",
	module + "/internal/mcp",
	module + "/internal/webui",
	module + "/internal/demobackend",
	module + "/internal/inspect/mysqlsql",
	"github.com/pingcap",
	module + "/cmd",
}

func TestCoreDoesNotImportAdapters(t *testing.T) {
	trackSources(t)
	for _, platform := range [][]string{nil, {"GOOS=js", "GOARCH=wasm"}} {
		graph := importGraph(t, platform, "./internal/...")
		for _, name := range core {
			pkg := module + "/internal/" + name
			if _, ok := graph[pkg]; !ok {
				t.Errorf("%v: core package %s does not exist", platform, pkg)
				continue
			}
			if chain := findViolation(graph, pkg); chain != nil {
				t.Errorf("%v: core package reaches a forbidden one: %s", platform, strings.Join(chain, " -> "))
			}
		}
	}
}

// The SQL parser would add 21 MB to the browser demo.
func TestTheBrowserDemoHasNoParser(t *testing.T) {
	trackSources(t)
	graph := importGraph(t, []string{"GOOS=js", "GOARCH=wasm"}, "./cmd/action-firewall")
	if graph[module+"/internal/policy"] == nil {
		t.Fatal("the graph is incomplete")
	}
	for pkg := range graph {
		if strings.HasPrefix(pkg, "github.com/pingcap") || pkg == module+"/internal/inspect/mysqlsql" {
			t.Errorf("the js/wasm build contains %s", pkg)
		}
	}
}

func TestFindViolation(t *testing.T) {
	const a, b = module + "/internal/firewall", module + "/internal/notify"
	for _, tc := range []struct {
		name  string
		graph map[string][]string
		want  []string
	}{
		{"direct", map[string][]string{a: {"context", module + "/internal/storage/mysql"}}, []string{a, module + "/internal/storage/mysql"}},
		{"through a helper", map[string][]string{a: {b}, b: {module + "/cmd/action-firewall"}}, []string{a, b, module + "/cmd/action-firewall"}},
		{"exact package", map[string][]string{a: {module + "/internal/api"}}, []string{a, module + "/internal/api"}},
		{"similar name", map[string][]string{a: {module + "/internal/apiclient", b}, b: {"net/http"}}, nil},
		{"cycle", map[string][]string{a: {b}, b: {a}}, nil},
	} {
		if got := findViolation(tc.graph, a); !slices.Equal(got, tc.want) {
			t.Errorf("%s: findViolation = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// findViolation returns the shortest import chain from pkg to a forbidden
// package, or nil.
func findViolation(graph map[string][]string, pkg string) []string {
	seen := map[string]bool{pkg: true}
	for queue := [][]string{{pkg}}; len(queue) > 0; queue = queue[1:] {
		chain := queue[0]
		for _, imp := range graph[chain[len(chain)-1]] {
			if seen[imp] {
				continue
			}
			seen[imp] = true
			next := append(slices.Clone(chain), imp)
			if slices.ContainsFunc(forbidden, func(f string) bool { return imp == f || strings.HasPrefix(imp, f+"/") }) {
				return next
			}
			queue = append(queue, next)
		}
	}
	return nil
}

func importGraph(t *testing.T, env []string, pattern string) map[string][]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", `{{.ImportPath}}{{range .Imports}} {{.}}{{end}}`, pattern)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v\n%s", env, err, stderr.String())
	}
	graph := map[string][]string{}
	for line := range strings.Lines(string(out)) {
		if fields := strings.Fields(line); len(fields) > 0 {
			graph[fields[0]] = fields[1:]
		}
	}
	return graph
}

// trackSources opens every source file. The test cache only knows files that
// the test process itself has opened, not those read by go list, and would
// otherwise repeat an old "ok" after an import was added.
func trackSources(t *testing.T) {
	t.Helper()
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".go" {
				return err
			}
			_, err = os.ReadFile(path)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
