package main

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"go.yaml.in/yaml/v3"
)

// settingNames are the settings since v0.4 and those that every process has to share.
var settingNames = []string{
	"ACTION_FIREWALL_EXECUTION_TIMEOUT", "ACTION_FIREWALL_EXECUTION_WINDOW", "ACTION_FIREWALL_CREDENTIAL_TTL", "ACTION_FIREWALL_SYNC_WAIT",
	"ACTION_FIREWALL_WORKER_CONCURRENCY", "ACTION_FIREWALL_WORKER_POLL", "ACTION_FIREWALL_SWEEP_INTERVAL",
	"ACTION_FIREWALL_QUERY_ENDPOINT", "ACTION_FIREWALL_VERIFIES_CREDENTIAL",
	"ACTION_FIREWALL_APPROVAL_WEBHOOK_URL", "ACTION_FIREWALL_RESULT_WEBHOOK_URL", "ACTION_FIREWALL_WEBHOOK_SECRET",
	"ACTION_FIREWALL_IDEMPOTENCY_SECRET", "ACTION_FIREWALL_APPROVAL_SECRET", "ACTION_FIREWALL_CREDENTIAL_SECRET",
	"ACTION_FIREWALL_EXEC_ENDPOINT", "ACTION_FIREWALL_FACT_ENDPOINT", "ACTION_FIREWALL_FACT_TOKEN",
	"ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS", "ACTION_FIREWALL_APPROVAL_SECRET_PREVIOUS", "ACTION_FIREWALL_CREDENTIAL_SECRET_PREVIOUS",
	"ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS", "ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS",
	"ACTION_FIREWALL_ANCHOR_DIR", "ACTION_FIREWALL_ANCHOR_WEBHOOK_URL", "ACTION_FIREWALL_OUTBOX_RETENTION",
	"ACTION_FIREWALL_METRICS_ADDR", "ACTION_FIREWALL_OIDC_CONFIG", "ACTION_FIREWALL_ASK_FIRST",
}

const testWebhookSecret = "5f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f"

func setenv(t *testing.T, env map[string]string) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func TestTimingDefaults(t *testing.T) {
	got, err := loadTiming()
	want := timing{ExecutionTimeout: 30 * time.Second, ExecutionWindow: 5 * time.Minute, CredentialTTL: time.Minute,
		SyncWait: 30 * time.Second, Poll: time.Second, Sweep: 15 * time.Second, Concurrency: 8}
	if err != nil || got != want {
		t.Fatalf("loadTiming() = %+v, %v", got, err)
	}
}

func TestTimingSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		env map[string]string
		bad string // in the error; empty if accepted
	}{
		"slow downstream": {env: map[string]string{"ACTION_FIREWALL_EXECUTION_TIMEOUT": "2m", "ACTION_FIREWALL_CREDENTIAL_TTL": "3m"}},
		"no waiting":      {env: map[string]string{"ACTION_FIREWALL_SYNC_WAIT": "0"}},
		"credential ends during the call": {env: map[string]string{"ACTION_FIREWALL_EXECUTION_TIMEOUT": "2m"},
			bad: "ACTION_FIREWALL_CREDENTIAL_TTL"},
		"nobody can claim again": {env: map[string]string{"ACTION_FIREWALL_EXECUTION_WINDOW": "50s", "ACTION_FIREWALL_SWEEP_INTERVAL": "30s"},
			bad: "ACTION_FIREWALL_EXECUTION_WINDOW"},
		"no unit":             {env: map[string]string{"ACTION_FIREWALL_EXECUTION_TIMEOUT": "30"}, bad: "ACTION_FIREWALL_EXECUTION_TIMEOUT"},
		"no timeout":          {env: map[string]string{"ACTION_FIREWALL_EXECUTION_TIMEOUT": "0s"}, bad: "ACTION_FIREWALL_EXECUTION_TIMEOUT"},
		"endless wait":        {env: map[string]string{"ACTION_FIREWALL_SYNC_WAIT": "1h"}, bad: "ACTION_FIREWALL_SYNC_WAIT"},
		"negative wait":       {env: map[string]string{"ACTION_FIREWALL_SYNC_WAIT": "-1s"}, bad: "ACTION_FIREWALL_SYNC_WAIT"},
		"busy polling":        {env: map[string]string{"ACTION_FIREWALL_WORKER_POLL": "1ms"}, bad: "ACTION_FIREWALL_WORKER_POLL"},
		"no workers":          {env: map[string]string{"ACTION_FIREWALL_WORKER_CONCURRENCY": "0"}, bad: "ACTION_FIREWALL_WORKER_CONCURRENCY"},
		"too many workers":    {env: map[string]string{"ACTION_FIREWALL_WORKER_CONCURRENCY": "5000"}, bad: "ACTION_FIREWALL_WORKER_CONCURRENCY"},
		"workers in words":    {env: map[string]string{"ACTION_FIREWALL_WORKER_CONCURRENCY": "many"}, bad: "ACTION_FIREWALL_WORKER_CONCURRENCY"},
		"credential for ever": {env: map[string]string{"ACTION_FIREWALL_CREDENTIAL_TTL": "48h"}, bad: "ACTION_FIREWALL_CREDENTIAL_TTL"},
	} {
		t.Run(name, func(t *testing.T) {
			setenv(t, tc.env)
			got, err := loadTiming()
			if tc.bad == "" && err != nil || tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad)) {
				t.Fatalf("loadTiming() = %+v, %v", got, err)
			}
		})
	}
}

func TestRoles(t *testing.T) {
	for value, want := range map[string]processRole{"": roleAll, "all": roleAll, "api": roleAPI, " worker ": roleWorker} {
		if got, err := parseRole(value); err != nil || got != want {
			t.Errorf("%q: %q, %v", value, got, err)
		}
	}
	if _, err := parseRole("wroker"); err == nil {
		t.Error("a misspelled role was accepted")
	}
}

func TestWebhookSettings(t *testing.T) {
	const url = "https://hooks.internal/approvals"
	for name, tc := range map[string]struct {
		env             map[string]string
		demo            bool
		approval, final bool
		ok              bool
	}{
		"none":          {ok: true},
		"approvals":     {env: map[string]string{"ACTION_FIREWALL_APPROVAL_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": testWebhookSecret}, approval: true, ok: true},
		"results":       {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": testWebhookSecret}, final: true, ok: true},
		"no secret":     {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url}},
		"short secret":  {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": "short"}},
		"no url":        {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": "hooks.internal", "ACTION_FIREWALL_WEBHOOK_SECRET": testWebhookSecret}},
		"public secret": {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": "replace-with-at-least-32-random-bytes"}},
		"a rotation": {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": testWebhookSecret,
			"ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS": "6f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f"}, final: true, ok: true},
		"short previous secret": {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": testWebhookSecret,
			"ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS": "short"}},
		"the same twice": {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": testWebhookSecret,
			"ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS": testWebhookSecret}},
		"public in demos": {env: map[string]string{"ACTION_FIREWALL_RESULT_WEBHOOK_URL": url, "ACTION_FIREWALL_WEBHOOK_SECRET": "demo-webhook-secret-0123456789abcdef"}, demo: true, final: true, ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			setenv(t, map[string]string{"ACTION_FIREWALL_APPROVAL_WEBHOOK_URL": "", "ACTION_FIREWALL_RESULT_WEBHOOK_URL": "", "ACTION_FIREWALL_WEBHOOK_SECRET": "",
				"ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS": ""})
			setenv(t, tc.env)
			approval, result, signing, err := loadWebhooks(tc.demo)
			if (err == nil) != tc.ok || (approval != nil) != tc.approval || (result != nil) != tc.final {
				t.Fatalf("loadWebhooks() = %v, %v, %v", approval, result, err)
			}
			if want := keys.ID([]byte(os.Getenv("ACTION_FIREWALL_WEBHOOK_SECRET"))); (signing != nil) != (tc.approval || tc.final) || signing != nil && signing.Current().ID() != want {
				t.Errorf("signing keys = %v", signing)
			}
			if err != nil && strings.Contains(err.Error(), "hooks.internal") {
				t.Errorf("the address may be a secret: %v", err)
			}
		})
	}
}

func TestDownstreamSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		exec, query, verifies string
		want                  executor.Executor
		ok                    bool
	}{
		"nothing to execute": {ok: true},
		"nobody to ask":      {exec: "http://x/execute", want: executor.HTTPExecutor{Endpoint: "http://x/execute"}, ok: true},
		"asks": {exec: "http://x/execute", query: "http://x/query", ok: true,
			want: executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: "http://x/execute"}, QueryEndpoint: "http://x/query"}},
		"asks and verifies": {exec: "http://x/execute", query: "http://x/query", verifies: "true", ok: true,
			want: executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: "http://x/execute"}, QueryEndpoint: "http://x/query", VerifiesCredential: true}},
		"query without execution": {query: "http://x/query"},
		"verifies without query":  {exec: "http://x/execute", verifies: "true"},
		"unclear":                 {exec: "http://x/execute", query: "http://x/query", verifies: "maybe"},
	} {
		t.Run(name, func(t *testing.T) {
			setenv(t, map[string]string{"ACTION_FIREWALL_EXEC_ENDPOINT": tc.exec, "ACTION_FIREWALL_QUERY_ENDPOINT": tc.query, "ACTION_FIREWALL_VERIFIES_CREDENTIAL": tc.verifies})
			got, err := loadDownstream(false, "http://demo")
			if (err == nil) != tc.ok || tc.ok && got != tc.want {
				t.Fatalf("loadDownstream() = %+v, %v", got, err)
			}
		})
	}
	setenv(t, map[string]string{"ACTION_FIREWALL_EXEC_ENDPOINT": "", "ACTION_FIREWALL_QUERY_ENDPOINT": "", "ACTION_FIREWALL_VERIFIES_CREDENTIAL": ""})
	if got, err := loadDownstream(true, "http://demo"); err != nil || got != (executor.HTTPQueryExecutor{
		HTTPExecutor: executor.HTTPExecutor{Endpoint: "http://demo/execute"}, QueryEndpoint: "http://demo/query", VerifiesCredential: true}) {
		t.Fatalf("demo backend = %+v, %v", got, err)
	}
}

type composeFile struct {
	Services map[string]struct {
		Command     []string
		Environment map[string]string
		StopGrace   string `yaml:"stop_grace_period"`
		Restart     string
		DependsOn   map[string]struct{ Condition string } `yaml:"depends_on"`
		Healthcheck struct{ Test []string }
		Ports       []string
	}
}

// Docker is not needed to notice that the services have drifted apart.
func TestComposeFile(t *testing.T) {
	raw, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var file composeFile
	if err := yaml.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	gateway, worker, migrate := file.Services["action-firewall"], file.Services["worker"], file.Services["migrate"]
	if !slices.Equal(gateway.Command, []string{"serve", "--role=api"}) || !slices.Equal(worker.Command, []string{"serve", "--role=worker"}) || !slices.Equal(migrate.Command, []string{"migrate"}) {
		t.Fatalf("commands: %v %v %v", gateway.Command, worker.Command, migrate.Command)
	}
	if len(worker.Ports) != 0 || len(gateway.Ports) != 1 {
		t.Error("only the API is reachable from outside")
	}

	// Different settings would mean different idempotency keys, lost messages or
	// permits that the other side does not accept.
	own := func(env map[string]string) map[string]string {
		env = maps.Clone(env)
		delete(env, "ACTION_FIREWALL_AUDIT_PATH") // each process writes its own copy
		return env
	}
	if !maps.Equal(own(gateway.Environment), own(worker.Environment)) {
		t.Error("the API and the worker have different settings")
	}
	if gateway.Environment["ACTION_FIREWALL_AUDIT_PATH"] == worker.Environment["ACTION_FIREWALL_AUDIT_PATH"] {
		t.Error("two processes write to one audit file")
	}
	if migrate.Environment["ACTION_FIREWALL_MYSQL_DSN"] != gateway.Environment["ACTION_FIREWALL_MYSQL_DSN"] || gateway.Environment["ACTION_FIREWALL_MYSQL_DSN"] == "" {
		t.Error("the migration works on another database")
	}

	// Every setting that the program reads can be set.
	for _, name := range settingNames {
		if _, ok := gateway.Environment[name]; !ok {
			t.Errorf("docker-compose.yml does not pass %s on", name)
		}
	}
	if migrate.Restart != "no" || migrate.DependsOn["mysql"].Condition != "service_healthy" {
		t.Errorf("migrate: %+v", migrate)
	}

	svc, err := firewall.New(firewall.Config{Store: memory.New(), IdempotencySecret: []byte(testWebhookSecret), Queued: true})
	if err != nil {
		t.Fatal(err)
	}
	times, err := loadTiming()
	if err != nil {
		t.Fatal(err)
	}
	for name, service := range map[string]string{"action-firewall": gateway.StopGrace, "worker": worker.StopGrace} {
		if file.Services[name].DependsOn["migrate"].Condition != "service_completed_successfully" {
			t.Errorf("%s starts before the migration is done", name)
		}
		if !strings.Contains(strings.Join(file.Services[name].Healthcheck.Test, " "), "/readyz") {
			t.Errorf("%s has no readiness check", name)
		}
		grace, err := time.ParseDuration(service)
		if needed := stopGrace(svc, times); err != nil || grace < needed || grace > 2*needed {
			t.Errorf("%s: stop_grace_period %q does not fit a shutdown of up to %s", name, service, needed)
		}
	}
}

// The example file must name every setting too.
func TestEnvExampleIsComplete(t *testing.T) {
	raw, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range settingNames {
		if !strings.Contains(string(raw), name+"=") {
			t.Errorf(".env.example does not mention %s", name)
		}
	}
}
