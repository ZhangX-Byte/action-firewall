package bundle

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	bundleYAML = `apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access: { tenants: [tenant_commerce], callers: [support-agent, user_1] }
facts:
  protocol: facts/v2
  endpoint: "https://orders.internal/facts?region=eu"
  token_env: ORDERS_FACT_TOKEN
  max_age: 30s
  send_arguments: [amount, sql]
executor:
  protocol: exec/v2
  endpoint: "https://orders.internal/execute"
  query_endpoint: "http://10.0.0.7:8080/query"
  timeout: 10s
  verifies_credential: true
inspect:
  kind: sql/mysql
  argument: sql
  allow_statements: [UPDATE]
  allow_tables: [orders]
limits:
  - { name: day_amount, dimension: actor, window: day, sum: arguments.amount, timezone: Asia/Shanghai }
  - { name: per_hour, dimension: tenant, window: hour }
approval: { ttl: 20m, distinct_approvers: true }
`
	definitionYAML = `tool: { name: change_order, version: "3" }
target_type: order
arguments:
  required: [amount, sql]
  properties:
    amount: { type: integer, minimum: 0, maximum: 1000000 }
    sql: { type: string }
    note: { type: string }
idempotency: { key_arguments: [amount] }
facts: { requested: [owner_id] }
`
	policyYAML = `tool: { name: change_order, version: "3" }
policies:
  - { id: day, condition: 'usage["day_amount"] + action.arguments["amount"] > 1000', decision: deny, reason_code: DAY }
  - { id: hour, condition: 'usage["per_hour"] > 5', decision: approve, reason_code: HOUR, approval_route: finance }
  - { id: ok, condition: 'inspect.has_where', decision: allow, reason_code: OK }
`
	// The smallest bundle: everything that may be left out is.
	smallBundle = `apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access: { tenants: ["*"], callers: ["*"] }
executor: { protocol: exec/v1, endpoint: "http://localhost/execute" }
`
	smallDefinition = `tool: { name: ping, version: "1" }
target_type: host
arguments: { required: [n], properties: { n: { type: integer } } }
idempotency: { key_arguments: [n] }
approval_ttl: 5m
`
	smallPolicy = `tool: { name: ping, version: "1" }
policies: [{ id: ok, condition: 'true', decision: allow, reason_code: OK }]
`
)

type files map[string]string

func full() files {
	return files{"orders/bundle.yaml": bundleYAML, "orders/definition.yaml": definitionYAML, "orders/policy.yaml": policyYAML}
}

func small(dir string) files {
	return files{dir + "/bundle.yaml": smallBundle, dir + "/definition.yaml": smallDefinition, dir + "/policy.yaml": smallPolicy}
}

func (f files) write(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range f {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(content), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type fakeInspector struct{ cfg inspect.Config }

func (f fakeInspector) Config() inspect.Config                 { return f.cfg }
func (f fakeInspector) Inspect(string) (inspect.Report, error) { return inspect.Report{}, nil }

func options() Options {
	return Options{
		Inspectors: map[string]func(inspect.Config) inspect.Inspector{
			inspect.KindMySQL: func(cfg inspect.Config) inspect.Inspector { return fakeInspector{cfg} },
		},
		Reserved: []string{"get_action_status"},
		CheckToken: func(name string) error {
			if name != "ORDERS_FACT_TOKEN" && name != "ACTION_FIREWALL_FACT_TOKEN" {
				return errors.New("is not set")
			}
			return nil
		},
		CheckTimeout: func(d time.Duration) error {
			if d > 50*time.Second {
				return errors.New("the credential would expire first")
			}
			return nil
		},
	}
}

func TestLoad(t *testing.T) {
	f := full()
	maps.Copy(f, small("a small one"))
	f["README.md"], f["notes/README.md"], f["..2026_12_22/orders/bundle.yaml"] = "no bundle", "neither", "a mounted ConfigMap has such directories"
	root := f.write(t)
	opts, warnings := options(), []string{}
	opts.Warn = func(text string) { warnings = append(warnings, filepath.ToSlash(strings.ReplaceAll(text, root, ""))) }
	bundles, err := Load(root, opts)
	if err != nil || len(bundles) != 2 {
		t.Fatalf("%d bundles, %v", len(bundles), err)
	}
	if !slices.Equal(warnings, []string{"/notes has no bundle.yaml and is ignored"}) {
		t.Errorf("warnings = %q", warnings)
	}
	b := bundles[1]
	want := Bundle{
		Path: filepath.Join(root, "orders", "bundle.yaml"), PolicyPath: filepath.Join(root, "orders", "policy.yaml"), PolicyYAML: []byte(policyYAML), Engine: b.Engine,
		Access: Access{Tenants: []string{"tenant_commerce"}, Callers: []string{"support-agent", "user_1"}},
		Facts: &Facts{Protocol: "facts/v2", Endpoint: "https://orders.internal/facts?region=eu", TokenEnv: "ORDERS_FACT_TOKEN", MaxAge: 30 * time.Second,
			SendArguments: []string{"amount", "sql"}},
		Executor: Executor{Protocol: "exec/v2", Endpoint: "https://orders.internal/execute", QueryEndpoint: "http://10.0.0.7:8080/query", Timeout: 10 * time.Second,
			VerifiesCredential: true},
		Approval: Approval{DistinctApprovers: true},
	}
	if !reflect.DeepEqual(b, want) {
		t.Errorf("bundle =\n%+v, want\n%+v", b, want)
	}
	limits := []staging.Limit{
		{Name: "day_amount", Dimension: "actor", Window: "day", Sum: "arguments.amount", Timezone: "Asia/Shanghai"},
		{Name: "per_hour", Dimension: "tenant", Window: "hour"},
	}
	if b.Engine.Definition().Tool.Name != "change_order" || b.Engine.Definition().ApprovalTTL != 20*time.Minute || !reflect.DeepEqual(b.Engine.Limits(), limits) {
		t.Errorf("definition %+v, limits %+v", b.Engine.Definition(), b.Engine.Limits())
	}
	if b.Engine.Inspector() == nil || !slices.Equal(b.Engine.Inspector().Config().AllowTables, []string{"orders"}) {
		t.Error("the engine has no inspector")
	}

	b = bundles[0]
	if b.Facts != nil || b.Executor != (Executor{Protocol: "exec/v1", Endpoint: "http://localhost/execute"}) || b.Approval != (Approval{}) ||
		b.Engine.Definition().ApprovalTTL != 5*time.Minute || len(b.Engine.Limits()) != 0 || b.Engine.Inspector() != nil {
		t.Errorf("small bundle = %+v", b)
	}
}

func TestDefaults(t *testing.T) {
	f := full()
	f["orders/bundle.yaml"] = strings.NewReplacer("  max_age: 30s\n", "", "  timeout: 10s\n", "", "ttl: 20m, ", "allow_self_approval: true, ",
		"ORDERS_FACT_TOKEN", "ACTION_FIREWALL_FACT_TOKEN").Replace(bundleYAML)
	bundles, err := Load(f.write(t), options())
	if err != nil {
		t.Fatal(err)
	}
	b := bundles[0]
	if b.Facts.MaxAge != 2*time.Minute || b.Executor.Timeout != 0 || b.Engine.Definition().ApprovalTTL != 0 ||
		b.Approval != (Approval{DistinctApprovers: true, AllowSelfApproval: true}) {
		t.Errorf("%+v %+v %+v", b.Facts, b.Executor, b.Approval)
	}
	// Without the checks of a process, the files alone are checked.
	f["orders/bundle.yaml"] = strings.NewReplacer("ORDERS_FACT_TOKEN", "UNSET", "timeout: 10s", "timeout: 10m").Replace(bundleYAML)
	if _, err := Load(f.write(t), Options{Inspectors: options().Inspectors}); err != nil {
		t.Error(err)
	}
}

// edit replaces text in one file of a full bundle.
func edit(file string, oldnew ...string) func(*testing.T, files) {
	return func(t *testing.T, f files) {
		name := "orders/" + file
		for i := 0; i < len(oldnew); i += 2 {
			if strings.Count(f[name], oldnew[i]) != 1 {
				t.Fatalf("%q is not in %s once", oldnew[i], name)
			}
			f[name] = strings.Replace(f[name], oldnew[i], oldnew[i+1], 1)
		}
	}
}

func set(file, content string) func(*testing.T, files) {
	return func(_ *testing.T, f files) { f["orders/"+file] = content }
}

const (
	inBundle     = "orders/bundle.yaml: "
	inDefinition = "orders/definition.yaml: "
	inPolicy     = "orders/policy.yaml: "
	notChecked   = inPolicy + "the rules were not checked"
)

func TestBrokenBundles(t *testing.T) {
	manyLimits := ""
	for i := range 17 {
		manyLimits += fmt.Sprintf("  - { name: l%d, dimension: actor, window: day }\n", i)
	}
	const url = "must be an absolute http(s) URL without credentials"
	for name, tc := range map[string]struct {
		change func(*testing.T, files)
		want   []string // one part of each error, no more and no fewer errors
	}{
		// bundle.yaml as a file
		"unknown key":             {edit(File, "access:", "colour: red\naccess:"), []string{inBundle + "line 5: field colour not found", notChecked}},
		"unknown key in access":   {edit(File, "callers: [", "agents: [a], callers: ["), []string{inBundle + "line 5: field agents not found", notChecked}},
		"unknown key in facts":    {edit(File, "  max_age: 30s", "  maxAge: 30s"), []string{inBundle + "line 10: field maxAge not found", notChecked}},
		"unknown key in executor": {edit(File, "  timeout: 10s", "  retries: 3"), []string{inBundle + "line 16: field retries not found", notChecked}},
		"unknown key in inspect":  {edit(File, "  allow_tables:", "  deny_tables:"), []string{inBundle + "line 22: field deny_tables not found", notChecked}},
		"unknown key in limits":   {edit(File, "timezone:", "zone:"), []string{inBundle + "line 24: field zone not found", notChecked}},
		"unknown key in approval": {edit(File, "distinct_approvers", "distinct"), []string{inBundle + "line 26: field distinct not found", notChecked}},
		"key given twice":         {edit(File, "policy: policy.yaml", "policy: policy.yaml\npolicy: other.yaml"), []string{inBundle + `line 5: mapping key "policy" already defined`}},
		"second document":         {edit(File, "approval:", "---\napproval:"), []string{inBundle + "must be a single YAML document", notChecked}},
		"empty second document":   {set(File, bundleYAML+"---\n"), []string{inBundle + "must be a single YAML document", notChecked}},
		"not YAML":                {edit(File, "access: {", "access: ["), []string{inBundle + "yaml: line "}},
		"too large":               {set(File, bundleYAML+strings.Repeat("#", 64<<10)), []string{inBundle + "bundle.yaml is larger than 65536 bytes"}},
		"wrong version":           {edit(File, "actionfirewall/v1", "actionfirewall/v2"), []string{inBundle + `apiVersion: must be actionfirewall/v1, not "actionfirewall/v2"`}},
		"no version":              {edit(File, "apiVersion: actionfirewall/v1\n", ""), []string{inBundle + `apiVersion: must be`}},
		"wrong kind":              {edit(File, "ActionBundle", "Bundle"), []string{inBundle + `kind: must be ActionBundle, not "Bundle"`}},
		"key without a value":     {edit(File, "approval: { ttl: 20m, distinct_approvers: true }", "approval:"), []string{inBundle + "approval: line 26: has no value", notChecked}},
		"list without a value":    {edit(File, "  allow_tables: [orders]", "  allow_tables:\n  #  - orders"), []string{inBundle + "inspect.allow_tables: line 22: has no value", notChecked}},
		"entry without a value":   {edit(File, "[support-agent, user_1]", "[support-agent, ~]"), []string{inBundle + "access.callers[1]: line 5: has no value", notChecked}},
		"nested key has no value": {edit(File, "timezone: Asia/Shanghai", "timezone: "), []string{inBundle + "limits[0].timezone: line 24: has no value", notChecked}},

		// Files that it names
		"no definition":             {edit(File, "definition: definition.yaml\n", ""), []string{inBundle + "definition: is required", notChecked}},
		"definition does not exist": {edit(File, "definition: definition.yaml", "definition: def.yaml"), []string{inBundle + "definition: ", notChecked}},
		"definition is a directory": {edit(File, "definition: definition.yaml", "definition: ."), []string{inBundle + "definition: . is not a file", notChecked}},
		"no policy":                 {edit(File, "policy: policy.yaml\n", ""), []string{inBundle + "policy: is required"}},
		"policy does not exist":     {edit(File, "policy: policy.yaml", "policy: rules.yaml"), []string{inBundle + "policy: "}},
		"policy too large":          {set("policy.yaml", policyYAML+strings.Repeat("#", 64<<10)), []string{inBundle + "policy: policy.yaml is larger"}},
		"path to another bundle": {func(t *testing.T, f files) {
			maps.Copy(f, small("other"))
			edit(File, "policy: policy.yaml", "policy: ../other/policy.yaml")(t, f)
		}, []string{inBundle + "policy: ", "escapes"}},
		"absolute path": {edit(File, "definition: definition.yaml", "definition: /etc/passwd"), []string{inBundle + "definition: ", notChecked}},

		// Access
		"no access":         {edit(File, "access: { tenants: [tenant_commerce], callers: [support-agent, user_1] }\n", ""), []string{inBundle + `access.tenants: must name somebody, or "*"`, inBundle + "access.callers: must name"}},
		"no tenants":        {edit(File, "tenants: [tenant_commerce]", "tenants: []"), []string{inBundle + "access.tenants: must name somebody"}},
		"no callers":        {edit(File, ", callers: [support-agent, user_1]", ""), []string{inBundle + "access.callers: must name somebody"}},
		"everyone and one":  {edit(File, "[tenant_commerce]", `[tenant_commerce, "*"]`), []string{inBundle + `access.tenants: "*" has to stand alone`}},
		"pattern":           {edit(File, "[tenant_commerce]", `["tenant_*"]`), []string{inBundle + `access.tenants: "tenant_*" is not an identifier`}},
		"empty name":        {edit(File, "user_1", `""`), []string{inBundle + `access.callers: "" is not an identifier`}},
		"name with a space": {edit(File, "user_1", `"user_1 "`), []string{inBundle + `access.callers: "user_1 " is not`}},

		// Facts
		"facts are missing":   {edit(File, bundleYAML[strings.Index(bundleYAML, "facts:"):strings.Index(bundleYAML, "executor:")], ""), []string{inBundle + "facts: is required, because definition.yaml requests facts"}},
		"facts without use":   {edit("definition.yaml", "facts: { requested: [owner_id] }\n", ""), []string{inBundle + "facts: is never used"}},
		"no fact protocol":    {edit(File, "  protocol: facts/v2\n", ""), []string{inBundle + "facts.protocol: must be facts/v1 or facts/v2"}},
		"facts/v3":            {edit(File, "facts/v2", "facts/v3"), []string{inBundle + `facts.protocol: must be facts/v1 or facts/v2, not "facts/v3"`}},
		"relative URL":        {edit(File, "https://orders.internal/facts?region=eu", "/facts"), []string{inBundle + "facts.endpoint: " + url}},
		"URL without host":    {edit(File, "https://orders.internal/facts?region=eu", "https:///facts"), []string{inBundle + "facts.endpoint: " + url}},
		"host without name":   {edit(File, "https://orders.internal/facts?region=eu", "http://:80/facts"), []string{inBundle + "facts.endpoint: " + url}},
		"other scheme":        {edit(File, "https://orders.internal/facts?region=eu", "ftp://orders.internal/facts"), []string{inBundle + "facts.endpoint: " + url}},
		"no scheme":           {edit(File, "https://orders.internal/facts?region=eu", "orders.internal:80/facts"), []string{inBundle + "facts.endpoint: " + url}},
		"URL with user":       {edit(File, "https://orders.internal/facts?region=eu", "https://u:hunter2@orders.internal/facts"), []string{inBundle + "facts.endpoint: " + url}},
		"broken URL":          {edit(File, "https://orders.internal/facts?region=eu", "https://u:hunter2@orders internal/%zz"), []string{inBundle + "facts.endpoint: " + url}},
		"no URL":              {edit(File, `  endpoint: "https://orders.internal/facts?region=eu"`+"\n", ""), []string{inBundle + "facts.endpoint: " + url}},
		"token not set":       {edit(File, "ORDERS_FACT_TOKEN", "ORDER_FACT_TOKEN"), []string{inBundle + "facts.token_env: ORDER_FACT_TOKEN: is not set"}},
		"no token variable":   {edit(File, "  token_env: ORDERS_FACT_TOKEN\n", ""), []string{inBundle + "facts.token_env: must be the name"}},
		"token itself":        {edit(File, "ORDERS_FACT_TOKEN", "hunter2-0123456789"), []string{inBundle + "facts.token_env: must be the name of an environment variable in capital letters"}},
		"gateway secret":      {edit(File, "ORDERS_FACT_TOKEN", "ACTION_FIREWALL_CREDENTIAL_SECRET"), []string{inBundle + "facts.token_env: ACTION_FIREWALL_CREDENTIAL_SECRET belongs to the gateway"}},
		"max_age of zero":     {edit(File, "max_age: 30s", "max_age: 0s"), []string{inBundle + "facts.max_age: must be from 1s to 10m0s, not 0s"}},
		"max_age too long":    {edit(File, "max_age: 30s", "max_age: 601s"), []string{inBundle + "facts.max_age: must be from 1s to 10m0s, not 10m1s"}},
		"max_age no unit":     {edit(File, "max_age: 30s", "max_age: 30"), []string{inBundle + "line 10: cannot unmarshal", inBundle + "facts.max_age: must be from 1s", notChecked}},
		"undeclared argument": {edit(File, "send_arguments: [amount, sql]", "send_arguments: [amount, card]"), []string{inBundle + `facts.send_arguments: "card" is not an argument in definition.yaml`}},
		"argument twice":      {edit(File, "send_arguments: [amount, sql]", "send_arguments: [amount, amount]"), []string{inBundle + `facts.send_arguments: "amount" is named twice`}},
		"arguments with v1":   {edit(File, "facts/v2", "facts/v1"), []string{inBundle + "facts.send_arguments: needs facts/v2"}},

		// Executor
		"no executor":          {edit(File, bundleYAML[strings.Index(bundleYAML, "executor:"):strings.Index(bundleYAML, "inspect:")], ""), []string{inBundle + "executor: is required"}},
		"no executor protocol": {edit(File, "  protocol: exec/v2\n", ""), []string{inBundle + "executor.protocol: must be exec/v1, exec/v2, or mcp/v1"}},
		"exec/v3":              {edit(File, "exec/v2", "exec/v3"), []string{inBundle + `executor.protocol: must be exec/v1, exec/v2, or mcp/v1, not "exec/v3"`}},
		"executor URL":         {edit(File, "https://orders.internal/execute", "https://token@orders.internal/execute"), []string{inBundle + "executor.endpoint: " + url}},
		"query URL":            {edit(File, "http://10.0.0.7:8080/query", "10.0.0.7:8080/query"), []string{inBundle + "executor.query_endpoint: " + url}},
		"v2 without a query":   {edit(File, `  query_endpoint: "http://10.0.0.7:8080/query"`+"\n", ""), []string{inBundle + "executor.query_endpoint: " + url}},
		"v1 with a query":      {edit(File, "exec/v2", "exec/v1"), []string{inBundle + "executor.query_endpoint: needs exec/v2", inBundle + "executor.verifies_credential: needs exec/v2"}},
		"timeout of zero":      {edit(File, "timeout: 10s", "timeout: 0s"), []string{inBundle + "executor.timeout: must be from 1s to 10m0s, not 0s"}},
		"timeout too long":     {edit(File, "timeout: 10s", "timeout: 11m"), []string{inBundle + "executor.timeout: must be from 1s to 10m0s, not 11m0s"}},
		"timeout and lifetime": {edit(File, "timeout: 10s", "timeout: 51s"), []string{inBundle + "executor.timeout: the credential would expire first"}},

		// Inspection
		"unknown kind":        {edit(File, "sql/mysql", "sql/postgres"), []string{inBundle + `inspect.kind must be sql/mysql, not "sql/postgres"`, notChecked}},
		"argument is missing": {edit(File, "argument: sql", "argument: query"), []string{inBundle + "inspect.argument must name a required string argument", notChecked}},
		"statement":           {edit(File, "[UPDATE]", "[UPDATE, GRANT]"), []string{inBundle + `inspect.allow_statements: "GRANT" cannot be allowed`, notChecked}},
		"no table":            {edit(File, "allow_tables: [orders]", "allow_tables: []"), []string{inBundle + "inspect.allow_tables must name a table", notChecked}},

		// Limits
		"unknown zone":        {edit(File, "Asia/Shanghai", "Asia/Shangai"), []string{inBundle + `limits[0]: limit day_amount: unknown timezone "Asia/Shangai"`, notChecked}},
		"two wrong limits":    {edit(File, "Asia/Shanghai", "Local", "window: hour", "window: week"), []string{inBundle + "limits[0]: limit day_amount: timezone", inBundle + "limits[1]: limit per_hour: window", notChecked}},
		"sum of a text":       {edit(File, "sum: arguments.amount", "sum: arguments.sql"), []string{inBundle + "limits[0]: limit day_amount: argument", notChecked}},
		"sum without an end":  {edit("definition.yaml", ", maximum: 1000000", ""), []string{inBundle + `limits[0]: limit day_amount: argument "amount" needs a maximum of at most 1000000000000`, notChecked}},
		"limit twice":         {edit(File, "name: per_hour", "name: day_amount"), []string{inBundle + "limits: limit day_amount is defined twice", notChecked}},
		"too many limits":     {func(t *testing.T, f files) { edit(File, "limits:\n", "limits:\n"+manyLimits)(t, f) }, []string{inBundle + "limits: at most 16 limits", notChecked}},
		"limit without a use": {edit("policy.yaml", `usage["per_hour"] > 5`, "false"), []string{inPolicy + `limit "per_hour" is not used by any rule`}},
		"unknown limit":       {edit("policy.yaml", `usage["per_hour"] > 5`, `usage["per_hour"] + usage["hour"] > 5`), []string{inPolicy + `rule hour: usage of the unknown limit "hour"`}},

		// Approval
		"ttl of zero":  {edit(File, "ttl: 20m", "ttl: 0s"), []string{inBundle + "approval.ttl: must be from 1s to 168h0m0s, not 0s"}},
		"ttl too long": {edit(File, "ttl: 20m", "ttl: 169h"), []string{inBundle + "approval.ttl: must be from 1s to 168h0m0s"}},
		"ttl of the definition too short": {func(t *testing.T, f files) {
			edit(File, "ttl: 20m, ", "")(t, f)
			set("definition.yaml", definitionYAML+"approval_ttl: 100ms\n")(t, f)
		}, []string{inBundle + "approval.ttl: must be from 1s to 168h0m0s, not 100ms, which definition.yaml says as approval_ttl"}},
		"escalation without a channel": {edit(File, "ttl: 20m", "ttl: 20m, escalate_after: 5m"), []string{inBundle + "approval"}},
		"escalation without a time":    {edit(File, "ttl: 20m", "ttl: 20m, escalate_notify: [ops]"), []string{inBundle + "approval"}},
		"escalation after the end":     {edit(File, "ttl: 20m", "ttl: 20m, escalate_after: 20m, escalate_notify: [ops]"), []string{inBundle + "approval.escalate_after"}},
		"escalation to one twice":      {edit(File, "ttl: 20m", "ttl: 20m, escalate_after: 5m, escalate_notify: [ops, ops]"), []string{inBundle + "approval.escalate_notify"}},
		"escalation to no channel id":  {edit(File, "ttl: 20m", "ttl: 20m, escalate_after: 5m, escalate_notify: ['https://x']"), []string{inBundle + "approval.escalate_notify"}},
		"two different ttls":           {set("definition.yaml", definitionYAML+"approval_ttl: 30m\n"), []string{inBundle + "approval.ttl: is 20m0s, but approval_ttl in definition.yaml is 30m0s"}},

		// definition.yaml and policy.yaml
		"definition: unknown key":     {set("definition.yaml", definitionYAML+"owner: me\n"), []string{inDefinition + "line 11: field owner not found", notChecked}},
		"definition: second document": {set("definition.yaml", definitionYAML+"---\nowner: me\n"), []string{inDefinition + "must be a single YAML document", notChecked}},
		"definition: no value":        {set("definition.yaml", definitionYAML+"counters:\n"), []string{inDefinition + "counters: line 11: has no value", notChecked}},
		"definition: unknown counter": {set("definition.yaml", definitionYAML+"counters: [moon_phase]\n"), []string{inDefinition + `counter "moon_phase"`, notChecked}},
		"definition: only a comment":  {set("definition.yaml", "# later\n"), []string{inDefinition + "is empty", notChecked}},
		"policy: unknown key":         {edit("policy.yaml", "policies:", "default: allow\npolicies:"), []string{inPolicy + "line 2: field default not found"}},
		"policy: second document":     {set("policy.yaml", policyYAML+"---\n{}\n"), []string{inPolicy + "must be a single YAML document"}},
		"policy: no value":            {edit("policy.yaml", "decision: allow", "decision: allow, notify: "), []string{inPolicy + "policies[2].notify: line 5: has no value"}},
		"policy: another tool":        {edit("policy.yaml", "change_order", "change_orders"), []string{inPolicy + "policy tool change_orders@3 does not match"}},
		"policy: unknown name":        {edit("policy.yaml", "inspect.has_where", "inspect.has_were"), []string{inPolicy + "rule ok: "}},
		"policy: not YAML":            {set("policy.yaml", "policies: ["), []string{inPolicy + "yaml: line 1"}},
		"policy: unknown key while other files are wrong": {func(t *testing.T, f files) {
			edit("policy.yaml", "policies:", "default: allow\npolicies:")(t, f)
			edit(File, "Asia/Shanghai", "Nowhere")(t, f)
		}, []string{inPolicy + "line 2: field default not found", inBundle + "limits[0]", notChecked}},

		// Several bundles
		"tool of the gateway": {func(t *testing.T, f files) {
			edit("definition.yaml", "change_order", "get_action_status")(t, f)
			edit("policy.yaml", "change_order", "get_action_status")(t, f)
		}, []string{inDefinition + "tool.name: get_action_status is already defined by the gateway itself"}},
		"same tool twice": {func(t *testing.T, f files) {
			maps.Copy(f, small("other"))
			maps.Copy(f, small("another"))
			f["other/definition.yaml"] = strings.Replace(smallDefinition, `"1"`, `"2"`, 1)
			f["other/policy.yaml"] = strings.Replace(smallPolicy, `"1"`, `"2"`, 1)
		}, []string{"other/definition.yaml: tool.name: ping is already defined by "}},
		"another name of the file": {func(_ *testing.T, f files) { f["refund/bundle.yml"] = smallBundle },
			[]string{"refund: has YAML files but no bundle.yaml"}},
		"one level too deep": {func(_ *testing.T, f files) { maps.Copy(f, small("team/refund")) }, []string{"team: has YAML files but no bundle.yaml"}},
		"one level too high": {func(_ *testing.T, f files) { f["bundle.yaml"] = smallBundle }, []string{"bundle.yaml: has to be in a directory of its own"}},
		"mistakes everywhere": {func(t *testing.T, f files) {
			maps.Copy(f, small("other"))
			f["other/bundle.yaml"] = strings.Replace(smallBundle, "http://localhost", "localhost", 1)
			f["other/policy.yaml"] = strings.Replace(smallPolicy, "'true'", "'1'", 1)
			edit(File, "ORDERS_FACT_TOKEN", "NONE", "[tenant_commerce]", "[]", "timeout: 10s", "timeout: 1h")(t, f)
			edit("policy.yaml", "inspect.has_where", "nothing")(t, f)
		}, []string{"other/bundle.yaml: executor.endpoint", "other/policy.yaml: rule ok must return bool",
			inBundle + "facts.token_env", inBundle + "access.tenants", inBundle + "executor.timeout", inPolicy + "rule ok: "}},
	} {
		t.Run(name, func(t *testing.T) {
			f := full()
			tc.change(t, f)
			root := f.write(t)
			bundles, err := Load(root, options())
			if err == nil || bundles != nil {
				t.Fatalf("%d bundles, %v", len(bundles), err)
			}
			text := filepath.ToSlash(strings.ReplaceAll(err.Error(), root+string(filepath.Separator), ""))
			if strings.Contains(text, "hunter2") || strings.Contains(text, " in type ") {
				t.Errorf("a secret or a Go type is named: %s", text)
			}
			got := err.(interface{ Unwrap() []error }).Unwrap()
			if name == "path to another bundle" { // both parts are of one error
				got = append(got, nil)
			}
			if tc.want != nil && len(got) != len(tc.want) {
				t.Errorf("%d errors, want %d:\n%s", len(got), len(tc.want), text)
			}
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Errorf("no %q in\n%s", want, text)
				}
			}
		})
	}
}

func TestInspectorOfTheProgram(t *testing.T) {
	root := full().write(t)
	for name, build := range map[string]func(inspect.Config) inspect.Inspector{
		"none in this build": nil,
		"gives nothing":      func(inspect.Config) inspect.Inspector { return nil },
	} {
		opts := options()
		opts.Inspectors[inspect.KindMySQL] = build
		if _, err := Load(root, opts); err == nil || !strings.Contains(filepath.ToSlash(err.Error()), inBundle+"inspect.kind: sql/mysql is not available in this program") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDirectoriesWithoutBundles(t *testing.T) {
	for name, f := range map[string]files{
		"empty":            {},
		"a file":           {"README.md": "no bundle"},
		"another name":     {"orders/bundle.yml": bundleYAML},
		"one level deeper": {"team/orders/bundle.yaml": bundleYAML},
	} {
		if _, err := Load(f.write(t), options()); err == nil || !strings.Contains(err.Error(), "no bundle") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none"), options()); err == nil {
		t.Error("a directory that does not exist is accepted")
	}
}

// link makes a symbolic link. Where only administrators of Windows may do that, a
// junction has to do; it exists for directories only.
func link(t *testing.T, target, path string) {
	t.Helper()
	err := os.Symlink(target, path)
	if err == nil {
		return
	}
	if info, statErr := os.Stat(target); runtime.GOOS == "windows" && statErr == nil && info.IsDir() {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", path, target).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	t.Skipf("no symbolic links here: %v", err)
}

func TestLinksOutOfABundle(t *testing.T) {
	refused := func(t *testing.T, f files, target, path, want string) {
		t.Helper()
		root := f.write(t)
		target = filepath.FromSlash(target)
		if target != "none.yaml" { // which has to be relative, or the link leaves the bundle
			target = filepath.Join(root, target)
		}
		link(t, target, filepath.Join(root, filepath.FromSlash(path)))
		if _, err := Load(root, options()); err == nil || !strings.Contains(filepath.ToSlash(err.Error()), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
	for _, name := range []string{"definition", "policy"} {
		t.Run(name+" behind a directory", func(t *testing.T) {
			f := full()
			f["shared/"+name+".yaml"] = f["orders/"+name+".yaml"]
			f["orders/bundle.yaml"] = strings.Replace(bundleYAML, name+": ", name+": linked/", 1)
			refused(t, f, "shared", "orders/linked", inBundle+name+": ")
		})
		t.Run(name, func(t *testing.T) {
			f := full()
			f["shared/"+name+".yaml"] = f["orders/"+name+".yaml"]
			delete(f, "orders/"+name+".yaml")
			refused(t, f, "shared/"+name+".yaml", "orders/"+name+".yaml", inBundle+name+": ")
		})
	}
	t.Run("bundle.yaml", func(t *testing.T) {
		f := full()
		f["shared/other.yaml"] = bundleYAML
		delete(f, "orders/bundle.yaml")
		refused(t, f, "shared/other.yaml", "orders/bundle.yaml", inBundle)
	})
	t.Run("nowhere", func(t *testing.T) {
		f := full()
		delete(f, "orders/bundle.yaml")
		refused(t, f, "none.yaml", "orders/bundle.yaml", inBundle)
	})
}

// Kubernetes mounts a ConfigMap like this.
func TestLinksInsideABundle(t *testing.T) {
	root := files{"orders/..2026/bundle.yaml": bundleYAML, "orders/..2026/definition.yaml": definitionYAML, "orders/..2026/policy.yaml": policyYAML}.write(t)
	dir := filepath.Join(root, "orders")
	t.Chdir(dir) // relative targets, which os.Root demands
	link(t, "..2026", "..data")
	for _, name := range []string{"bundle.yaml", "definition.yaml", "policy.yaml"} {
		link(t, filepath.Join("..data", name), name)
	}
	if bundles, err := Load(root, options()); err != nil || len(bundles) != 1 {
		t.Errorf("%d bundles, %v", len(bundles), err)
	}
}

func TestLinkedBundleDirectory(t *testing.T) {
	f := full()
	f["store/README"] = "not a bundle"
	root := f.write(t)
	other := small("ping").write(t)
	link(t, filepath.Join(other, "ping"), filepath.Join(root, "ping"))
	if bundles, err := Load(root, options()); err != nil || len(bundles) != 2 {
		t.Errorf("%d bundles, %v", len(bundles), err)
	}
	if err := os.RemoveAll(filepath.Join(other, "ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, options()); err == nil || !strings.Contains(err.Error(), "ping") {
		t.Errorf("a link that leads nowhere: %v", err)
	}
}

func TestPolicyVersion(t *testing.T) {
	version := func(f files) string {
		t.Helper()
		bundles, err := Load(f.write(t), options())
		if err != nil {
			t.Fatal(err)
		}
		return bundles[0].Engine.Version()
	}
	want := version(full())
	for name, change := range map[string]func(*testing.T, files){
		"access":             edit(File, "tenant_commerce", "tenant_other"),
		"fact endpoint":      edit(File, "https://orders.internal/facts?region=eu", "https://other.internal/facts"),
		"arguments sent":     edit(File, "send_arguments: [amount, sql]", "send_arguments: []"),
		"executor":           edit(File, "timeout: 10s", "timeout: 20s", "https://orders.internal/execute", "https://other.internal/execute"),
		"distinct approvers": edit(File, ", distinct_approvers: true", ""),
		"place of the ttl": func(t *testing.T, f files) {
			edit(File, "ttl: 20m, ", "")(t, f)
			f["orders/definition.yaml"] += "approval_ttl: 20m\n"
		},
	} {
		f := full()
		change(t, f)
		if got := version(f); got != want {
			t.Errorf("%s changes the version", name)
		}
	}
	for name, change := range map[string]func(*testing.T, files){
		"ttl":        edit(File, "ttl: 20m", "ttl: 21m"),
		"limit":      edit(File, "Asia/Shanghai", "Asia/Tokyo"),
		"inspection": edit(File, "allow_tables: [orders]", "allow_tables: [orders, items]"),
	} {
		f := full()
		change(t, f)
		if got := version(f); got == want {
			t.Errorf("%s does not change the version", name)
		}
	}
}

func TestAccess(t *testing.T) {
	some := Access{Tenants: []string{"tenant_a", "tenant_b"}, Callers: []string{"agent_1"}}
	all := Access{Tenants: []string{Everyone}, Callers: []string{Everyone}}
	for _, tc := range []struct {
		access         Access
		tenant, caller string
		want           bool
	}{
		{Access{}, "tenant_a", "agent_1", false},
		{Access{}, "", "", false},
		{Access{Tenants: []string{Everyone}}, "tenant_a", "agent_1", false},
		{Access{Callers: []string{Everyone}}, "tenant_a", "agent_1", false},
		{some, "tenant_a", "agent_1", true},
		{some, "tenant_b", "agent_1", true},
		{some, "tenant_c", "agent_1", false},
		{some, "tenant_a", "agent_2", false},
		{some, "tenant_a", "AGENT_1", false},
		{some, "tenant_a", Everyone, false},
		{some, "agent_1", "tenant_a", false},
		{Access{Tenants: []string{Everyone}, Callers: []string{"agent_1"}}, "tenant_c", "agent_1", true},
		{Access{Tenants: []string{Everyone}, Callers: []string{"agent_1"}}, "tenant_c", "agent_2", false},
		{all, "tenant_a", "agent_1", true},
		{all, "", "agent_1", false},
		{all, "tenant_a", "", false},
	} {
		if got := tc.access.Permits(tc.tenant, tc.caller); got != tc.want {
			t.Errorf("%+v permits %q of %q: %t", tc.access, tc.caller, tc.tenant, got)
		}
	}
}

func TestEscalation(t *testing.T) {
	f := full()
	f["orders/bundle.yaml"] = strings.Replace(f["orders/bundle.yaml"], "ttl: 20m", "ttl: 20m, escalate_after: 15m, escalate_notify: [ops-room, managers]", 1)
	bundles, err := Load(f.write(t), options())
	if err != nil {
		t.Fatal(err)
	}
	if e := bundles[0].Escalation; e.After != 15*time.Minute || !slices.Equal(e.Notify, []string{"ops-room", "managers"}) {
		t.Errorf("escalation = %+v", e)
	}
	// Reminders decide nothing: neither waiting actions nor releases become outdated by them.
	plain, err := Load(full().write(t), options())
	if err != nil {
		t.Fatal(err)
	}
	with, without := bundles[0].Engine, plain[0].Engine
	base, err := with.Base()
	if other, otherErr := without.Base(); with.Version() != without.Version() || base != other || err != nil || otherErr != nil {
		t.Errorf("version %s and base %s, without reminders %s and %s, %v, %v", with.Version(), base, without.Version(), other, err, otherErr)
	}
}
