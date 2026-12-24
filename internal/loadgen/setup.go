// Package loadgen drives a running gateway from the outside: with many clients at once,
// and through a backup, a loss and a restore. It plays the downstream itself, with
// internal/demobackend, so it can tell what was really sent and applied. It is used by
// scripts/loadtest and scripts/rehearse-restore and is not part of the gateway.
package loadgen

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
)

const (
	tenant   = demobackend.WorkspaceCommerce
	approver = "load_approver"
	// limitName is the limit of the bundle that Write makes, per actor and UTC day.
	limitName = "actor_day_amount"
	// approveAbove is the largest amount that needs no approval.
	approveAbove = 500
)

// Setup is what the gateway and the generator have to agree on.
type Setup struct {
	BackendURL string            `json:"backend_url"` // as the gateway reaches it
	Callers    int               `json:"callers"`
	ActorLimit int64             `json:"actor_limit"`
	Secret     string            `json:"secret"` // the tokens and secrets below derive from it
	Settings   map[string]string `json:"settings,omitempty"`
}

// NewSetup makes secrets for one use.
func NewSetup(backendURL string, callers int, actorLimit int64) (Setup, error) {
	if callers < 1 || callers > 1000 || actorLimit < 1 {
		return Setup{}, fmt.Errorf("1 to 1000 callers and a positive limit are needed, got %d and %d", callers, actorLimit)
	}
	return Setup{BackendURL: strings.TrimRight(backendURL, "/"), Callers: callers, ActorLimit: actorLimit, Secret: rand.Text() + rand.Text()}, nil
}

func (s Setup) secret(use string) string { return use + "-" + s.Secret }
func (s Setup) callerToken(i int) string { return fmt.Sprintf("caller-%d-%s", i, s.Secret) }
func (s Setup) approverToken() string    { return s.secret("approver") }
func callerID(i int) string              { return fmt.Sprintf("load_user_%d", i) }

// Env returns the settings of the gateway as NAME=value, without the DSN.
func (s Setup) Env(actionsDir string) []string {
	callers := map[string]any{}
	for i := range s.Callers {
		callers[s.callerToken(i)] = map[string]any{"tenant_id": tenant, "actor": map[string]string{"type": "user", "id": callerID(i)}}
	}
	approvers := map[string]any{s.approverToken(): map[string]any{
		"approver_id": approver, "tenant_id": tenant, "allowed_routes": []string{"finance"}, "can_manage": true}}
	env := map[string]string{
		"ACTION_FIREWALL_DEMO_MODE":          "false",
		"ACTION_FIREWALL_ACTIONS_DIR":        actionsDir,
		"ACTION_FIREWALL_AUDIT_PATH":         "off",
		"ACTION_FIREWALL_SYNC_WAIT":          "0s", // a latency is that of the commit
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET": s.secret("idempotency"),
		"ACTION_FIREWALL_APPROVAL_SECRET":    s.secret("approval"),
		"ACTION_FIREWALL_CREDENTIAL_SECRET":  s.secret("credential"),
		"ACTION_FIREWALL_FACT_TOKEN":         s.secret("facts"),
		"ACTION_FIREWALL_CALLER_TOKENS":      mustJSON(callers),
		"ACTION_FIREWALL_APPROVER_TOKENS":    mustJSON(approvers),
	}
	for name, value := range s.Settings {
		env[name] = value
	}
	var out []string
	for name, value := range env {
		out = append(out, name+"="+value)
	}
	slices.Sort(out)
	return out
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

const definitionYAML = `tool: {name: refund_order, version: "1"}
description: Refund an order. Only for load tests and rehearsals.
target_type: order
arguments:
  required: [amount, currency]
  properties:
    amount: {type: integer, minimum: 1, maximum: 1000000}
    currency: {type: string, max_length: 8}
idempotency: {key_arguments: [amount, currency], scope: target}
facts:
  requested: [owner_id, currency, paid_amount]
`

// The policy does not look at what was refunded before. So nothing but the gateway
// itself keeps an action from being sent twice.
const policyYAML = `tool: {name: refund_order, version: "1"}
policies:
  - {id: owner, condition: 'context.actor.id != facts["owner_id"]', decision: deny, reason_code: OWNER_MISMATCH}
  - {id: currency, condition: 'action.arguments["currency"] != facts["currency"]', decision: deny, reason_code: CURRENCY_MISMATCH}
  - {id: paid, condition: 'action.arguments["amount"] > facts["paid_amount"]', decision: deny, reason_code: EXCEEDS_PAID_AMOUNT}
  - {id: daily, condition: 'usage["` + limitName + `"] + action.arguments["amount"] > %d', decision: deny, reason_code: DAILY_AMOUNT_EXCEEDED}
  - {id: large, condition: 'action.arguments["amount"] > %d', decision: approve, reason_code: LARGE, approval_route: finance}
  - {id: small, condition: 'action.arguments["amount"] <= %[2]d', decision: allow, reason_code: SMALL}
`

const bundleYAML = `apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access: {tenants: [%s], callers: ["*"]}
facts: {protocol: facts/v2, endpoint: "%[2]s/facts", token_env: ACTION_FIREWALL_FACT_TOKEN, send_arguments: [amount, currency]}
executor: {protocol: exec/v2, endpoint: "%[2]s/execute", query_endpoint: "%[2]s/query", verifies_credential: true}
limits:
  - {name: %[3]s, dimension: actor, window: day, sum: arguments.amount, timezone: UTC}
approval: {ttl: 30m}
`

// Write puts everything that a gateway needs into dir: the bundle, gateway.env in the
// format of docker run --env-file, and setup.json for the generator. The secrets in it are
// worth nothing outside of this setup, but nobody else can read the files.
func (s Setup) Write(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	bundle := filepath.Join(dir, "actions", "refund_order")
	if err := os.MkdirAll(bundle, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	for path, content := range map[string]string{
		filepath.Join(bundle, "definition.yaml"): definitionYAML,
		filepath.Join(bundle, "policy.yaml"):     fmt.Sprintf(policyYAML, s.ActorLimit, approveAbove),
		filepath.Join(bundle, "bundle.yaml"):     fmt.Sprintf(bundleYAML, tenant, s.BackendURL, limitName),
		filepath.Join(dir, "gateway.env"):        strings.Join(s.Env(filepath.Join(dir, "actions")), "\n") + "\n",
		filepath.Join(dir, "setup.json"):         string(raw) + "\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// ReadSetup reads what Write has written.
func ReadSetup(dir string) (s Setup, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, "setup.json"))
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("setup.json: %w", err)
	}
	if len(s.Secret) < 32 || s.Callers < 1 || s.ActorLimit < 1 {
		return s, fmt.Errorf("setup.json in %s is incomplete", dir)
	}
	return s, nil
}

// CheckLoopback refuses the address of another machine. A name is not resolved, except
// for localhost.
func CheckLoopback(address string) error {
	host := address
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%q is not on this machine", host)
}
