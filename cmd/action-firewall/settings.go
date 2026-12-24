package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

// processRole says which part of the gateway a process runs. All processes of an
// installation need the same settings and secrets: one signs what another checks.
type processRole string

const (
	roleAll    processRole = "all"
	roleAPI    processRole = "api"
	roleWorker processRole = "worker"
)

func parseRole(value string) (processRole, error) {
	switch role := processRole(strings.TrimSpace(value)); role {
	case "":
		return roleAll, nil
	case roleAll, roleAPI, roleWorker:
		return role, nil
	}
	return "", fmt.Errorf("role must be api, worker or all, got %q", value)
}

// timing holds the settings that have to fit together (ADR 0001 section 3).
type timing struct {
	ExecutionTimeout time.Duration
	ExecutionWindow  time.Duration
	CredentialTTL    time.Duration
	SyncWait         time.Duration // 0 means not at all
	Poll, Sweep      time.Duration
	Concurrency      int
}

const (
	defaultSweepInterval = 15 * time.Second
	defaultConcurrency   = 8
	// maxConcurrency also bounds the database connections of a process.
	maxConcurrency = 100
)

func loadTiming() (timing, error) {
	var t timing
	var errs [6]error
	t.ExecutionTimeout, errs[0] = durationSetting("ACTION_FIREWALL_EXECUTION_TIMEOUT", 30*time.Second, time.Second, 10*time.Minute)
	t.ExecutionWindow, errs[1] = durationSetting("ACTION_FIREWALL_EXECUTION_WINDOW", ports.DefaultExecutionWindow, time.Second, 24*time.Hour)
	// The upper limit leaves the reconciler time to learn that nothing was applied.
	t.CredentialTTL, errs[2] = durationSetting("ACTION_FIREWALL_CREDENTIAL_TTL", time.Minute, time.Second, 30*time.Minute)
	t.SyncWait, errs[3] = durationSetting("ACTION_FIREWALL_SYNC_WAIT", 30*time.Second, 0, 5*time.Minute)
	t.Poll, errs[4] = durationSetting("ACTION_FIREWALL_WORKER_POLL", time.Second, 100*time.Millisecond, time.Minute)
	t.Sweep, errs[5] = sweepInterval()
	if err := errors.Join(errs[:]...); err != nil {
		return timing{}, err
	}
	t.Concurrency = defaultConcurrency
	if raw := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_WORKER_CONCURRENCY")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxConcurrency {
			return timing{}, fmt.Errorf("ACTION_FIREWALL_WORKER_CONCURRENCY must be a number from 1 to %d, got %q", maxConcurrency, raw)
		}
		t.Concurrency = n
	}
	if err := firewall.CheckTiming(t.ExecutionTimeout, t.CredentialTTL, t.ExecutionWindow, t.Poll+t.Sweep); err != nil {
		return timing{}, fmt.Errorf("ACTION_FIREWALL_EXECUTION_TIMEOUT, ACTION_FIREWALL_CREDENTIAL_TTL, ACTION_FIREWALL_EXECUTION_WINDOW, "+
			"ACTION_FIREWALL_WORKER_POLL and ACTION_FIREWALL_SWEEP_INTERVAL contradict each other: %w", err)
	}
	return t, nil
}

func sweepInterval() (time.Duration, error) {
	return durationSetting("ACTION_FIREWALL_SWEEP_INTERVAL", defaultSweepInterval, 100*time.Millisecond, 10*time.Minute)
}

func durationSetting(name string, fallback, least, most time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < least || d > most {
		return 0, fmt.Errorf("%s must be a duration from %s to %s such as %s, got %q", name, least, most, fallback, raw)
	}
	return d, nil
}

func boolSetting(name string) (bool, error) {
	switch raw := strings.ToLower(strings.TrimSpace(os.Getenv(name))); raw {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be true or false, got %q", name, raw)
	}
}

// gatewaySecrets are required by serve. The webhook secret is optional.
var gatewaySecrets = []string{"ACTION_FIREWALL_IDEMPOTENCY_SECRET", "ACTION_FIREWALL_APPROVAL_SECRET", "ACTION_FIREWALL_CREDENTIAL_SECRET"}

// secret is an HMAC secret and, during a rotation, the one before it (ADR 0001 section
// 11).
type secret struct{ Current, Previous []byte }

func loadSecret(name, auditPath string, demoMode bool) (s secret, err error) {
	if s.Current, err = loadRequiredSecret(name, auditPath, demoMode); err != nil {
		return secret{}, err
	}
	s.Previous, err = previousSecret(name, demoMode)
	return s, err
}

// previousSecret returns nothing outside of a rotation.
func previousSecret(name string, demoMode bool) ([]byte, error) {
	name += bundle.PreviousSuffix
	v := os.Getenv(name)
	switch {
	case v == "":
		return nil, nil
	case len(v) < keys.MinSecretBytes:
		return nil, fmt.Errorf("%s must be at least %d bytes (got %d)", name, keys.MinSecretBytes, len(v))
	case refusePlaceholder(demoMode)(v) != nil:
		return nil, fmt.Errorf("%s %w", name, refusePlaceholder(demoMode)(v))
	}
	return []byte(v), nil
}

func refusePlaceholder(demoMode bool) func(string) error {
	return func(v string) error {
		if !demoMode && isPublicOrPlaceholder(v) {
			return errors.New("must not use a public demo or placeholder value when ACTION_FIREWALL_DEMO_MODE is false")
		}
		return nil
	}
}

// loadWebhooks configures the receivers of ADR 0001 section 8. Errors do not
// repeat the address, which is often a secret.
//
// signing are the secrets that sign them, nil without a receiver.
func loadWebhooks(demoMode bool) (approval, result firewall.Sender, signing *keys.Ring, err error) {
	for name, sender := range map[string]*firewall.Sender{
		"ACTION_FIREWALL_APPROVAL_WEBHOOK_URL": &approval,
		"ACTION_FIREWALL_RESULT_WEBHOOK_URL":   &result,
	} {
		hook, ring, err := loadWebhook(name, demoMode)
		if err != nil {
			return nil, nil, nil, err
		}
		if hook != nil {
			*sender, signing = hook, ring
		}
	}
	return approval, result, signing, nil
}

// loadWebhook returns nil if the variable is not set.
func loadWebhook(name string, demoMode bool) (*webhook.Sender, *keys.Ring, error) {
	url, current := strings.TrimSpace(os.Getenv(name)), os.Getenv("ACTION_FIREWALL_WEBHOOK_SECRET")
	if url == "" {
		return nil, nil, nil
	}
	if len(current) < webhook.MinSecretBytes {
		return nil, nil, fmt.Errorf("%s needs ACTION_FIREWALL_WEBHOOK_SECRET with at least %d bytes", name, webhook.MinSecretBytes)
	}
	if err := refusePlaceholder(demoMode)(current); err != nil {
		return nil, nil, fmt.Errorf("ACTION_FIREWALL_WEBHOOK_SECRET %w", err)
	}
	previous, err := previousSecret("ACTION_FIREWALL_WEBHOOK_SECRET", demoMode)
	if err != nil {
		return nil, nil, err
	}
	ring, err := keys.NewRing([]byte(current), previous)
	if err != nil {
		return nil, nil, fmt.Errorf("ACTION_FIREWALL_WEBHOOK_SECRET: %w", err)
	}
	hook, err := webhook.New(webhook.Config{URL: url, Keys: ring})
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return hook, ring, nil
}

// loadDownstream returns nil if there is nothing to execute actions with. Only an
// executor with a query endpoint can say what became of an UNKNOWN action.
func loadDownstream(demoMode bool, demoBackend string) (executor.Executor, error) {
	execute := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_EXEC_ENDPOINT"))
	query := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_QUERY_ENDPOINT"))
	verifies, err := boolSetting("ACTION_FIREWALL_VERIFIES_CREDENTIAL")
	if err != nil {
		return nil, err
	}
	if demoMode && execute == "" && query == "" {
		execute, query, verifies = demoBackend+"/execute", demoBackend+"/query", true
	}
	switch {
	case query != "" && execute == "":
		return nil, errors.New("ACTION_FIREWALL_QUERY_ENDPOINT needs ACTION_FIREWALL_EXEC_ENDPOINT")
	case verifies && query == "":
		return nil, errors.New("ACTION_FIREWALL_VERIFIES_CREDENTIAL needs ACTION_FIREWALL_QUERY_ENDPOINT")
	case execute == "":
		return nil, nil
	}
	send := executor.HTTPExecutor{Endpoint: execute}
	if query == "" {
		return send, nil
	}
	return executor.HTTPQueryExecutor{HTTPExecutor: send, QueryEndpoint: query, VerifiesCredential: verifies}, nil
}
