package faulttest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	definitionFile = root + "/examples/refund-demo/action-definition.yaml"
	policyFile     = "testdata/policy.yaml"

	actorLimit, tenantLimit = "actor_day_amount", "tenant_day_actions"
)

// rules are what differs between the bundles of the tests. Zero values never refuse
// anything.
type rules struct {
	perActor    int64    // the most that one actor may refund in a day
	perTenant   int64    // the most refunds in a day
	free        int64    // what an actor may refund in a day without an approval
	above       int      // a single amount above it needs an approval; default 500
	zone        string   // of the day; default UTC
	callers     []string // default all
	approvalTTL time.Duration
	escalate    time.Duration // reminds the channel ops-room; default never
	missing     bool          // there is no such tool, only another one
}

// deploy makes the bundle that the processes started from now on use.
func (in *install) deploy(r rules) {
	in.t.Helper()
	if r.perActor == 0 {
		r.perActor = 1_000_000_000
	}
	if r.perTenant == 0 {
		r.perTenant = 1_000_000_000
	}
	if r.free == 0 {
		r.free = 1_000_000_000
	}
	if r.above == 0 {
		r.above = 500
	}
	if r.zone == "" {
		r.zone = "UTC"
	}
	if r.approvalTTL == 0 {
		r.approvalTTL = 30 * time.Minute
	}
	approval := "ttl: " + r.approvalTTL.String()
	if r.escalate > 0 {
		approval += ", escalate_after: " + r.escalate.String() + ", escalate_notify: [ops-room]"
	}
	callers, err := json.Marshal(r.callers)
	if err != nil {
		in.t.Fatal(err)
	}
	if r.callers == nil {
		callers = []byte(`["*"]`)
	}
	files := map[string]string{
		"definition.yaml": strings.Replace(in.read(definitionFile), "approval_ttl: 30m", "", 1),
		"policy.yaml": strings.Replace(in.read(policyFile), `"] > 500`, fmt.Sprintf(`"] > %d`, r.above), 1) + fmt.Sprintf(`
  - {id: daily-amount, condition: 'usage["%s"] + action.arguments["amount"] > %d', decision: deny, reason_code: DAILY_AMOUNT_EXCEEDED}
  - {id: daily-actions, condition: 'usage["%s"] + 1 > %d', decision: deny, reason_code: DAILY_ACTIONS_EXCEEDED}
  - {id: daily-free, condition: 'usage["%[1]s"] + action.arguments["amount"] > %[5]d', decision: approve, reason_code: LARGE_DAILY_AMOUNT, approval_route: finance}
`, actorLimit, r.perActor, tenantLimit, r.perTenant, r.free),
		"bundle.yaml": fmt.Sprintf(`
apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access: {tenants: [%s], callers: %s}
facts: {protocol: facts/v2, endpoint: "%[3]s/facts", token_env: ACTION_FIREWALL_FACT_TOKEN, send_arguments: [amount, currency]}
executor: {protocol: exec/v2, endpoint: "%[3]s/execute", query_endpoint: "%[3]s/query", verifies_credential: true}
limits:
  - {name: %[4]s, dimension: actor, window: day, sum: arguments.amount, timezone: %[6]s}
  - {name: %[5]s, dimension: tenant, window: day, timezone: %[6]s}
approval: {%[7]s}
`, tenant, callers, in.url, actorLimit, tenantLimit, r.zone, approval),
	}
	dir := in.t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "refund"), 0o700); err != nil {
		in.t.Fatal(err)
	}
	for name, content := range files {
		if r.missing {
			content = strings.ReplaceAll(content, "refund_order", "another_tool")
		}
		if err := os.WriteFile(filepath.Join(dir, "refund", name), []byte(content), 0o600); err != nil {
			in.t.Fatal(err)
		}
	}
	in.config = []string{"-actions-dir", dir}
	in.files = append(in.files, in.version())
	in.most[actorLimit], in.most[tenantLimit] = max(in.most[actorLimit], r.perActor), max(in.most[tenantLimit], r.perTenant)
}

// version is the policy version of the present files, whether a process has it or not.
func (in *install) version() string {
	in.t.Helper()
	b, err := bundle.LoadDir(filepath.Join(in.config[1], "refund"), bundle.Options{})
	if err != nil {
		in.t.Fatal(err)
	}
	return b.Engine.Version()
}

// useFiles is an installation as before v0.5: one definition, one policy, no limits.
func (in *install) useFiles() {
	in.config, in.most = []string{"-definition", definitionFile, "-policy", policyFile}, nil
	in.env = append(in.env, "ACTION_FIREWALL_FACT_ENDPOINT="+in.url+"/facts", "ACTION_FIREWALL_EXEC_ENDPOINT="+in.url+"/execute",
		"ACTION_FIREWALL_QUERY_ENDPOINT="+in.url+"/query", "ACTION_FIREWALL_VERIFIES_CREDENTIAL=true")
}

func (in *install) read(file string) string {
	in.t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		in.t.Fatal(err)
	}
	return string(raw)
}

// ---------------------------------------------------------------------------
// The ledger

type usageKey struct{ limit, spec, principal, window string }

type usageSums struct{ reserved, settled int64 }

type reserved struct {
	Name, Spec, Principal string
	WindowStart           time.Time `json:"window_start"`
	Amount, Before        int64
}

// reservations is what the row of an action says about sums, read without the types of
// the program.
func (in *install) reservations(it staging.Intent) (counters map[string]int64, limits map[string]reserved) {
	in.t.Helper()
	var stored struct {
		Counters map[string]int64
		Limits   []reserved
	}
	if len(it.Reservations) > 0 {
		if err := json.Unmarshal(it.Reservations, &stored); err != nil {
			in.t.Errorf("reservations of %s: %v", it.ActionID, err)
		}
	}
	limits = map[string]reserved{}
	for _, r := range stored.Limits {
		limits[r.Name] = r
	}
	if len(limits) != len(stored.Limits) {
		in.t.Errorf("%s has reserved twice from one limit: %s", it.ActionID, it.Reservations)
	}
	return stored.Counters, limits
}

func (in *install) amount(it staging.Intent) int64 {
	in.t.Helper()
	var payload struct {
		Action struct {
			Arguments struct{ Amount int64 }
		} `json:"untrusted_action"`
	}
	if err := json.Unmarshal(it.ActionPayload, &payload); err != nil {
		in.t.Errorf("payload of %s: %v", it.ActionID, err)
	}
	return payload.Action.Arguments.Amount
}

func (in *install) ledger() map[usageKey]usageSums {
	in.t.Helper()
	rows, err := in.db.Query(`SELECT limit_name, spec, principal, window_start, reserved, settled FROM usage_ledger WHERE tenant_id = ? AND tool_name = 'refund_order'`, tenant)
	if err != nil {
		in.t.Fatal(err)
	}
	defer rows.Close()
	out := map[usageKey]usageSums{}
	for rows.Next() {
		var k usageKey
		var window time.Time
		var u usageSums
		if err := rows.Scan(&k.limit, &k.spec, &k.principal, &window, &u.reserved, &u.settled); err != nil {
			in.t.Fatal(err)
		}
		k.window = window.UTC().Format(time.RFC3339)
		out[k] = u
	}
	if err := rows.Err(); err != nil {
		in.t.Fatal(err)
	}
	return out
}

// sums adds up what a caller has in the ledger under one limit, over all windows and
// definitions.
func (in *install) sums(limit string, by int) (all usageSums) {
	in.t.Helper()
	for k, u := range in.ledger() {
		if k.limit == limit && (limit != actorLimit || k.principal == "user/"+caller(by)) {
			all.reserved += u.reserved
			all.settled += u.settled
		}
	}
	return all
}

// verifyLedger: the sums are those of the actions, whatever became of them, and what
// was permitted keeps to the rules. verifyEffects has checked that the states are true.
func (in *install) verifyLedger(intents []staging.Intent) {
	in.t.Helper()
	want := map[usageKey]usageSums{}
	counted := map[string][]int64{} // by actor
	for _, it := range intents {
		counters, limits := in.reservations(it)
		counted[it.ActorID] = append(counted[it.ActorID], counters["actor_tool_10m"])
		if in.most == nil || it.State == staging.Rejected && it.Version == 0 { // refused at once
			if len(limits) > 0 {
				in.t.Errorf("%s is %s, but has reserved %v", it.ActionID, it.State, limits)
			}
			continue
		}
		actor, whole := limits[actorLimit], limits[tenantLimit]
		if len(limits) != 2 || actor.Amount != in.amount(it) || actor.Principal != "user/"+it.ActorID || whole.Amount != 1 || whole.Principal != "tenant/"+tenant {
			in.t.Errorf("%s of %s about %d has reserved %v", it.ActionID, it.ActorID, in.amount(it), limits)
		}
		for name, r := range limits {
			if r.Before < 0 || r.Before+r.Amount > in.most[name] {
				in.t.Errorf("%s was permitted although %s allows %d: %+v", it.ActionID, name, in.most[name], r)
			}
			key := usageKey{name, r.Spec, r.Principal, r.WindowStart.UTC().Format(time.RFC3339)}
			u := want[key]
			switch {
			case it.State == staging.Succeeded:
				u.settled += r.Amount
			case it.State == staging.Expired, it.State == staging.Rejected, it.State == staging.Failed && slices.Contains([]string{
				staging.FailurePreExecution, staging.FailureDownstreamRejected, staging.FailureNotApplied}, it.FailureClass):
			default:
				u.reserved += r.Amount
			}
			want[key] = u
		}
	}
	for key, got := range in.ledger() {
		if got != want[key] {
			in.t.Errorf("the ledger has %+v for %+v, the actions say %+v", got, key, want[key])
		}
		if key.limit != "#submissions" && got.reserved+got.settled > in.most[key.limit] {
			in.t.Errorf("%+v has %+v, but the rule allows %d", key, got, in.most[key.limit])
		}
		delete(want, key)
	}
	for key, u := range want {
		in.t.Errorf("no ledger row for %+v, the actions say %+v", key, u)
	}

	// Each submission of an actor sees all those before it, also refused ones.
	if n := len(intents); n == 0 || intents[n-1].CreatedAt.Sub(intents[0].CreatedAt) > 9*time.Minute {
		return // the first ones do not count any more
	}
	for actor, seen := range counted {
		slices.Sort(seen)
		for i, n := range seen {
			if n != int64(i) {
				in.t.Errorf("the submissions of %s have counted %v", actor, seen)
				break
			}
		}
	}
}
