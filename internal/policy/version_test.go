package policy

import (
	"context"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// The versions of v0.4 and v0.5 for the same files. Both are stored with actions
// and grants, so they must never change.
const (
	goldenV1     = "f1d1a5f41dd476923829d2082405945d646c427a77723bc8f05354986f11c09b"
	goldenV2     = "v2-0cdc87015f488daca1e259ddd2d1ba6a280b55e8d8f24d5b0fc32cc24bbf6c60"
	goldenV2Full = "v2-4759ae0055b73b87773ceab8e663b2b6c05c12430396c3fb267dab211ccb4ef6"
)

const versionPolicy = `tool:
  name: adjust_budget
  version: "1"
disallow_self_approval: true
policies:
  - id: active-required
    require:
      - account_active
    decision: deny
    reason_code: ACCOUNT_INACTIVE
  - id: large
    condition: |
      action.arguments["delta"] > 500 &&
      context.actor.id != "<root>"
    decision: approve
    reason_code: APPROVAL_REQUIRED
    approval_route: finance
    disallow_self_approval: false
  - id: small
    condition: action.arguments["delta"] <= 500
    decision: allow
    reason_code: SELF_SERVICE
`

// The same policy, written by somebody else.
const versionPolicyReformatted = `# Budget rules
policies:
  - {decision: deny, reason_code: ACCOUNT_INACTIVE, id: active-required, require: [account_active], notify: []}   # facts first
  - reason_code: 'APPROVAL_REQUIRED'

    approval_route: "finance"
    disallow_self_approval: false
    decision: approve
    id: large
    condition: "action.arguments[\"delta\"] > 500 &&\ncontext.actor.id != \"<root>\"\n"
  - id: small
    decision: allow
    reason_code: SELF_SERVICE
    condition: >-
      action.arguments["delta"]
      <= 500
disallow_self_approval: true
tool: {version: '1', name: adjust_budget}
`

func versionOf(t *testing.T, data string, def envelope.ActionDefinition, opts Options) *Engine {
	t.Helper()
	engine, err := CompileWith([]byte(data), def, opts)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestVersionGolden(t *testing.T) {
	plain, err := Compile([]byte(versionPolicy), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	if plain.Version() != goldenV2 {
		t.Errorf("Version = %s", plain.Version())
	}
	for version, want := range map[string]bool{goldenV2: true, goldenV1: true, "": false, goldenV1[:len(goldenV1)-1]: false, strings.TrimPrefix(goldenV2, "v2-"): false} {
		if plain.Accepts(version) != want {
			t.Errorf("Accepts(%q) = %v", version, !want)
		}
	}
	full := versionOf(t, fullPolicy, sqlDef(), fullOptions())
	if full.Version() != goldenV2Full {
		t.Errorf("with limits and inspect: Version = %s", full.Version())
	}
}

func TestVersionIgnoresTheForm(t *testing.T) {
	for name, data := range map[string]string{
		"LF":          versionPolicy,
		"CRLF":        strings.ReplaceAll(versionPolicy, "\n", "\r\n"),
		"comment":     "# a comment\n" + strings.Replace(versionPolicy, "decision: deny", "decision: deny # why", 1),
		"reformatted": versionPolicyReformatted,
	} {
		if got := versionOf(t, data, genericDef(), Options{}).Version(); got != goldenV2 {
			t.Errorf("%s: %s, want %s", name, got, goldenV2)
		}
	}
}

const fullPolicy = `tool: { name: adjust_budget, version: "1" }
policies:
  - id: over
    condition: usage["day"] + usage["hour"] > 10
    decision: deny
    reason_code: OVER
  - id: read
    condition: inspect.statement == "SELECT"
    decision: allow
    reason_code: READ
`

func fullOptions() Options {
	hour := staging.Limit{Name: "hour", Dimension: staging.DimensionTenant, Window: staging.WindowHour}
	inspector := newInspector(nil)
	inspector.config.AllowTables = []string{"orders", "items"}
	return Options{Limits: []staging.Limit{dayLimit("day"), hour}, Inspector: inspector}
}

func TestVersionCoversEveryInput(t *testing.T) {
	seen := map[string]string{goldenV2: "the plain engine"}
	add := func(name, data string, def envelope.ActionDefinition, opts Options) {
		t.Helper()
		version := versionOf(t, data, def, opts).Version()
		if !strings.HasPrefix(version, "v2-") || len(version) != 67 {
			t.Errorf("%s: malformed version %q", name, version)
		}
		if other, taken := seen[version]; taken {
			t.Errorf("%s has the version of %s", name, other)
		}
		seen[version] = name
	}
	change := func(old, new string) string {
		out := strings.Replace(versionPolicy, old, new, 1)
		if out == versionPolicy {
			t.Fatalf("%q is not in the policy", old)
		}
		return out
	}
	add("a changed condition", change("<= 500", "<= 501"), genericDef(), Options{})
	add("a changed reason", change("SELF_SERVICE", "FINE"), genericDef(), Options{})
	add("a changed route", change("route: finance", "route: ops"), genericDef(), Options{})
	add("an inherited restriction", change("    disallow_self_approval: false\n", ""), genericDef(), Options{})
	add("a new channel", change("decision: deny", "decision: deny\n    notify: [ops]"), genericDef(), Options{})
	first, second := strings.Index(versionPolicy, "  - id: large"), strings.Index(versionPolicy, "  - id: small")
	add("another order of rules", versionPolicy[:first]+versionPolicy[second:]+versionPolicy[first:second], genericDef(), Options{})
	def := genericDef()
	limit := 900.0
	def.Arguments.Properties["delta"] = envelope.ArgumentField{Type: "integer", Maximum: &limit}
	add("another definition", versionPolicy, def, Options{})

	add("limits and inspect", fullPolicy, sqlDef(), fullOptions())
	for name, edit := range map[string]func(*Options, *inspect.Config){
		"a changed window":    func(o *Options, _ *inspect.Config) { o.Limits[0].Window = staging.WindowHour },
		"a changed zone":      func(o *Options, _ *inspect.Config) { o.Limits[0].Timezone = "UTC" },
		"a changed sum":       func(o *Options, _ *inspect.Config) { o.Limits[0].Sum = "" },
		"a changed dimension": func(o *Options, _ *inspect.Config) { o.Limits[1].Dimension = staging.DimensionActor },
		"another statement":   func(_ *Options, c *inspect.Config) { c.AllowStatements = []string{"SELECT"} },
		"another table":       func(_ *Options, c *inspect.Config) { c.AllowTables = append(c.AllowTables, "users") },
		"every table":         func(_ *Options, c *inspect.Config) { c.AllowTables = nil },
		"a function":          func(_ *Options, c *inspect.Config) { c.AllowFunctions = []string{"uuid"} },
	} {
		opts := fullOptions()
		edit(&opts, &opts.Inspector.(*fakeInspector).config)
		add(name, fullPolicy, sqlDef(), opts)
	}

	// The order of limits and of the lists of inspect means nothing, nor does a
	// default that is spelled out.
	opts := fullOptions()
	opts.Limits[0], opts.Limits[1] = opts.Limits[1], opts.Limits[0]
	opts.Limits[0].Timezone = "UTC"
	config := &opts.Inspector.(*fakeInspector).config
	config.AllowTables, config.AllowStatements = []string{"items", "orders"}, []string{"UPDATE", "SELECT", "SELECT"}
	if got := versionOf(t, fullPolicy, sqlDef(), opts).Version(); got != goldenV2Full {
		t.Errorf("another order of limits and lists: %s, want %s", got, goldenV2Full)
	}
}

// What an engine with limits or an inspection enforces was never enforced under a
// v1 version.
func TestV1IsAcceptedOnlyWithoutLimitsAndInspect(t *testing.T) {
	v1, err := versionV1([]byte(fullPolicy), sqlDef())
	if err != nil {
		t.Fatal(err)
	}
	if engine := versionOf(t, fullPolicy, sqlDef(), fullOptions()); engine.Accepts(v1) || !engine.Accepts(engine.Version()) {
		t.Error("an engine with limits accepts a v1 version")
	}
}

func TestRechecksAcceptTheV1Version(t *testing.T) {
	engine, err := Compile([]byte(genericPolicy), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	v1, err := versionV1([]byte(genericPolicy), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	in := sampleInput("alice", "alice", true, 800, 6, false)
	hash, err := in.Envelope.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	grants := func(version string) []ApprovalGrant {
		return []ApprovalGrant{{RouteID: "finance", ActionHash: hash, PolicyVersion: version}}
	}
	waived := []string{"frequency-guard"}
	calm := sampleInput("alice", "alice", true, 800, 0, false)
	for version, want := range map[string]Decision{v1: Allow, engine.Version(): Allow, strings.Repeat("0", 64): Deny} {
		if res := engine.Recheck(context.Background(), calm, grants(version)); res.Decision != want || res.PolicyVersion != engine.Version() {
			t.Errorf("Recheck with a grant for %s = %+v", version, res)
		}
		if res := engine.RecheckAfterQuarantineRelease(context.Background(), in, hash, version, grants(version), waived); res.Decision != want {
			t.Errorf("RecheckAfterQuarantineRelease for %s = %+v", version, res)
		}
	}
	if res := engine.RecheckAfterQuarantineRelease(context.Background(), in, hash, v1, grants("other"), waived); res.Decision != Deny {
		t.Errorf("a release with a grant for another version = %+v", res)
	}
}
