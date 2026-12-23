// Package envelope defines the protocol-neutral, business-agnostic action
// contract. Trusted fields are injected by the transport layer; everything in
// UntrustedAction comes from the model or end user and is validated against a
// registered ActionDefinition before it reaches policy evaluation.
package envelope

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	ContractVersion  = "0.1"
	MaxArgumentBytes = 32 << 10
	MaxEvidenceRefs  = 16
	MaxSummaryBytes  = 512
)

// Principal identifies an actor, a business subject, or an agent.
type Principal struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	AuthRef string `json:"auth_ref,omitempty"`
}

// TrustedContext is populated exclusively by the transport authentication
// layer and the firewall itself. It must never be decoded from model input.
type TrustedContext struct {
	TenantID       string     `json:"tenant_id"`
	Actor          Principal  `json:"actor"`
	Subject        *Principal `json:"subject,omitempty"`
	Agent          *Principal `json:"agent,omitempty"`
	Nonce          string     `json:"nonce"`
	ExpiresAt      time.Time  `json:"expires_at"`
	IdempotencyKey string     `json:"idempotency_key,omitempty"`
	TraceID        string     `json:"trace_id,omitempty"`
}

type ToolRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type TargetRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// UntrustedAction is the model-supplied part of the request.
type UntrustedAction struct {
	Tool          ToolRef         `json:"tool"`
	Target        TargetRef       `json:"target"`
	Arguments     json.RawMessage `json:"arguments"`
	EvidenceRefs  []string        `json:"evidence_refs,omitempty"`
	IntentSummary string          `json:"intent_summary,omitempty"`
}

type ActionEnvelope struct {
	ContractVersion string          `json:"contract_version"`
	RequestID       string          `json:"request_id"`
	ActionID        string          `json:"action_id"`
	TrustedContext  TrustedContext  `json:"trusted_context"`
	Action          UntrustedAction `json:"untrusted_action"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)

// ValidIdentifier reports whether value is a bounded, printable identifier.
func ValidIdentifier(value string) bool { return identifier.MatchString(value) }

// ValidateStructure checks identities, the tool binding and the argument
// schema. It does not check request freshness so that a staged envelope can be
// re-validated during the post-approval recheck.
func (e ActionEnvelope) ValidateStructure(def ActionDefinition) error {
	tc := e.TrustedContext
	if e.ContractVersion != ContractVersion {
		return errors.New("unsupported contract version")
	}
	if !identifier.MatchString(tc.TenantID) || !identifier.MatchString(tc.Actor.ID) || tc.Actor.Type == "" ||
		!identifier.MatchString(e.ActionID) || !identifier.MatchString(e.RequestID) || !identifier.MatchString(tc.Nonce) {
		return errors.New("invalid trusted context")
	}
	if tc.Subject != nil && !identifier.MatchString(tc.Subject.ID) {
		return errors.New("invalid subject")
	}
	if tc.Agent != nil && !identifier.MatchString(tc.Agent.ID) {
		return errors.New("invalid agent")
	}
	if def.Tool.Name == "" || e.Action.Tool != def.Tool {
		return errors.New("action tool does not match the registered definition")
	}
	if e.Action.Target.Type != def.TargetType || !identifier.MatchString(e.Action.Target.ID) {
		return errors.New("invalid action target")
	}
	if len(e.Action.IntentSummary) > MaxSummaryBytes || len(e.Action.EvidenceRefs) > MaxEvidenceRefs {
		return errors.New("excessive action metadata")
	}
	for _, ref := range e.Action.EvidenceRefs {
		if !identifier.MatchString(ref) {
			return errors.New("invalid evidence reference")
		}
	}
	_, err := def.Arguments.Normalize(e.Action.Arguments)
	return err
}

// Validate performs ValidateStructure plus the request TTL check.
func (e ActionEnvelope) Validate(def ActionDefinition, now time.Time) error {
	if err := e.ValidateStructure(def); err != nil {
		return err
	}
	if e.TrustedContext.ExpiresAt.IsZero() || !now.Before(e.TrustedContext.ExpiresAt) {
		return errors.New("request has expired")
	}
	return nil
}

// ActionHash binds identities, tool, target and normalized arguments. Audit
// metadata (intent summary, evidence references, nonce, request id) is
// excluded so that re-validation of the same business action is stable.
func (e ActionEnvelope) ActionHash() (string, error) {
	args, err := NormalizeJSON(e.Action.Arguments)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(struct {
		ContractVersion string     `json:"contract_version"`
		TenantID        string     `json:"tenant_id"`
		Actor           Principal  `json:"actor"`
		Subject         *Principal `json:"subject,omitempty"`
		Agent           *Principal `json:"agent,omitempty"`
		Tool            ToolRef    `json:"tool"`
		Target          TargetRef  `json:"target"`
		Arguments       any        `json:"arguments"`
	}{e.ContractVersion, e.TrustedContext.TenantID, e.TrustedContext.Actor, e.TrustedContext.Subject,
		e.TrustedContext.Agent, e.Action.Tool, e.Action.Target, args})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// IdempotencyKey derives the deterministic business fingerprint:
// HMAC(tenant_id, tool, target, normalized_key_arguments, scope). Request ids,
// nonces and session values are deliberately excluded so that retries collide.
func (e ActionEnvelope) IdempotencyKey(secret []byte, def ActionDefinition) (string, error) {
	if len(secret) < 32 {
		return "", errors.New("idempotency HMAC key must have at least 32 bytes")
	}
	args, err := def.Arguments.Normalize(e.Action.Arguments)
	if err != nil {
		return "", err
	}
	keyArgs := make(map[string]any, len(def.Idempotency.KeyArguments))
	for _, name := range def.Idempotency.KeyArguments {
		if value, ok := args[name]; ok {
			keyArgs[name] = value
		}
	}
	scope := def.Idempotency.Scope
	if scope == "" {
		scope = ScopeTarget
	}
	scopeValue := scope
	switch scope {
	case ScopeTarget:
	case ScopeActor:
		scopeValue += ":" + e.TrustedContext.Actor.ID
	case ScopeSubject:
		if e.TrustedContext.Subject == nil {
			return "", errors.New("subject scope requires a trusted subject")
		}
		scopeValue += ":" + e.TrustedContext.Subject.ID
	default:
		return "", fmt.Errorf("unsupported idempotency scope %q", scope)
	}
	b, err := json.Marshal(struct {
		TenantID  string         `json:"tenant_id"`
		Tool      string         `json:"tool"`
		Target    TargetRef      `json:"target"`
		Arguments map[string]any `json:"normalized_key_arguments"`
		Scope     string         `json:"scope"`
	}{e.TrustedContext.TenantID, e.Action.Tool.Name, e.Action.Target, keyArgs, scopeValue})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// NonceHash is stored instead of the raw nonce.
func (e ActionEnvelope) NonceHash() string {
	sum := sha256.Sum256([]byte(e.TrustedContext.TenantID + "\x00" + e.TrustedContext.Nonce))
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Action definitions

const (
	ScopeTarget  = "target"
	ScopeActor   = "actor"
	ScopeSubject = "subject"
)

// ActionDefinition registers one business action with the firewall. It is
// loaded from configuration; the kernel never hard-codes a business tool.
type ActionDefinition struct {
	Tool        ToolRef        `yaml:"tool" json:"tool"`
	Description string         `yaml:"description" json:"description,omitempty"`
	TargetType  string         `yaml:"target_type" json:"target_type"`
	Arguments   ArgumentSchema `yaml:"arguments" json:"arguments"`
	Idempotency struct {
		KeyArguments []string `yaml:"key_arguments" json:"key_arguments"`
		Scope        string   `yaml:"scope" json:"scope,omitempty"`
	} `yaml:"idempotency" json:"idempotency"`
	Facts struct {
		Requested []string `yaml:"requested" json:"requested"`
	} `yaml:"facts" json:"facts"`
	Counters    []string      `yaml:"counters" json:"counters,omitempty"`
	ApprovalTTL time.Duration `yaml:"approval_ttl" json:"approval_ttl,omitempty"`
}

type ArgumentSchema struct {
	Required   []string                 `yaml:"required" json:"required,omitempty"`
	Properties map[string]ArgumentField `yaml:"properties" json:"properties"`
}

type ArgumentField struct {
	Type      string   `yaml:"type" json:"type"` // string | integer | number | boolean
	MaxLength int      `yaml:"max_length" json:"max_length,omitempty"`
	Enum      []string `yaml:"enum" json:"enum,omitempty"`
	Minimum   *float64 `yaml:"minimum" json:"minimum,omitempty"`
	Maximum   *float64 `yaml:"maximum" json:"maximum,omitempty"`
}

// LoadActionDefinition strictly decodes and validates a YAML definition.
func LoadActionDefinition(data []byte, allowedCounters func(string) bool) (ActionDefinition, error) {
	var def ActionDefinition
	if len(data) == 0 || len(data) > 64<<10 {
		return def, errors.New("action definition size must be between 1 byte and 64 KiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&def); err != nil {
		return def, fmt.Errorf("action definition YAML: %w", err)
	}
	return def, def.Check(allowedCounters)
}

var toolName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var factName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Check validates the definition itself.
func (d ActionDefinition) Check(allowedCounters func(string) bool) error {
	if !toolName.MatchString(d.Tool.Name) || !identifier.MatchString(d.Tool.Version) || !identifier.MatchString(d.TargetType) {
		return errors.New("action definition requires tool.name, tool.version and target_type")
	}
	if len(d.Arguments.Properties) == 0 || len(d.Arguments.Properties) > 32 {
		return errors.New("action definition requires 1 to 32 argument properties")
	}
	for name, field := range d.Arguments.Properties {
		if !factName.MatchString(name) {
			return fmt.Errorf("invalid argument name %q", name)
		}
		switch field.Type {
		case "string", "integer", "number", "boolean":
		default:
			return fmt.Errorf("argument %q has unsupported type %q", name, field.Type)
		}
	}
	for _, name := range d.Arguments.Required {
		if _, ok := d.Arguments.Properties[name]; !ok {
			return fmt.Errorf("required argument %q is not declared", name)
		}
	}
	if len(d.Idempotency.KeyArguments) == 0 {
		return errors.New("idempotency.key_arguments must not be empty")
	}
	for _, name := range d.Idempotency.KeyArguments {
		if !slices.Contains(d.Arguments.Required, name) {
			return fmt.Errorf("idempotency key argument %q must be a required argument", name)
		}
	}
	switch d.Idempotency.Scope {
	case "", ScopeTarget, ScopeActor, ScopeSubject:
	default:
		return fmt.Errorf("unsupported idempotency scope %q", d.Idempotency.Scope)
	}
	if len(d.Facts.Requested) > 32 {
		return errors.New("at most 32 requested facts")
	}
	for _, name := range d.Facts.Requested {
		if !factName.MatchString(name) {
			return fmt.Errorf("invalid fact name %q", name)
		}
	}
	for _, name := range d.Counters {
		if allowedCounters == nil || !allowedCounters(name) {
			return fmt.Errorf("counter %q is not in the predefined whitelist", name)
		}
	}
	if d.ApprovalTTL < 0 || d.ApprovalTTL > 7*24*time.Hour {
		return errors.New("approval_ttl must be between 0 and 7 days")
	}
	return nil
}

// Normalize validates raw arguments against the schema and returns a
// normalized object (integers as int64, other numbers as float64).
func (s ArgumentSchema) Normalize(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > MaxArgumentBytes {
		return nil, errors.New("invalid action arguments size")
	}
	value, err := NormalizeJSON(raw)
	if err != nil {
		return nil, errors.New("invalid action arguments")
	}
	args, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("arguments must be an object")
	}
	for name, v := range args {
		field, ok := s.Properties[name]
		if !ok {
			return nil, fmt.Errorf("argument %q is not allowed", name)
		}
		if err := field.check(name, v); err != nil {
			return nil, err
		}
	}
	for _, name := range s.Required {
		if _, ok := args[name]; !ok {
			return nil, fmt.Errorf("argument %q is required", name)
		}
	}
	return args, nil
}

func (f ArgumentField) check(name string, v any) error {
	switch f.Type {
	case "string":
		s, ok := v.(string)
		if !ok || (f.MaxLength > 0 && len(s) > f.MaxLength) || (len(f.Enum) > 0 && !slices.Contains(f.Enum, s)) {
			return fmt.Errorf("argument %q is not a permitted string", name)
		}
		return nil
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("argument %q must be boolean", name)
		}
		return nil
	case "integer":
		if _, ok := v.(int64); !ok {
			return fmt.Errorf("argument %q must be an integer", name)
		}
	case "number":
		switch v.(type) {
		case int64, float64:
		default:
			return fmt.Errorf("argument %q must be a number", name)
		}
	}
	n := toFloat(v)
	if (f.Minimum != nil && n < *f.Minimum) || (f.Maximum != nil && n > *f.Maximum) {
		return fmt.Errorf("argument %q is out of range", name)
	}
	return nil
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case int64:
		return float64(n)
	case float64:
		return n
	}
	return math.NaN()
}

// NormalizeJSON decodes a single JSON value with numbers normalized to int64
// when integral (including values such as 499.0) and float64 otherwise.
func NormalizeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing JSON data")
	}
	return normalizeValue(value), nil
}

// CanonicalJSON writes a value for hashing: sorted keys, no spaces, the escapes of
// encoding/json, and numbers exactly as they are. The order of Go fields is free.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var fields any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

func normalizeValue(value any) any {
	switch current := value.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(current.String(), 10, 64); err == nil {
			return i
		}
		f, err := current.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return current.String()
		}
		if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
			return int64(f)
		}
		return f
	case map[string]any:
		out := make(map[string]any, len(current))
		for k, v := range current {
			out[k] = normalizeValue(v)
		}
		return out
	case []any:
		out := make([]any, len(current))
		for i, v := range current {
			out[i] = normalizeValue(v)
		}
		return out
	default:
		return value
	}
}
