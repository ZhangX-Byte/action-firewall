package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	actionfirewall "action-firewall"
	"action-firewall/internal/api"
	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	"action-firewall/internal/notify"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
	"action-firewall/internal/webui"
)

type serverConfig struct {
	Addr             string
	DSN              string
	AutoMigrate      bool
	MigrationsDir    string
	PolicyPath       string
	DefinitionPath   string
	AuditPath        string
	FactEndpoint     string
	FactToken        string
	ExecEndpoint     string
	DemoMode         bool
	ShadowMode       bool
	ShadowNotify     bool
	ConsoleURL       string
	NotifyChannels   map[string]notify.ChannelConfig
	DemoBackendURL   string
	AllowedOrigin    string
	IdemSecret       []byte
	ApprovalSecret   []byte
	CredentialSecret []byte
	CallerTokens     map[string]identity.Binding
	ApproverTokens   map[string]identity.ApproverIdentity
}

func runServe(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := flags.String("addr", envOr("PORT", ":8080"), "HTTP listen address")
	defPath := flags.String("definition", envOr("ACTION_FIREWALL_DEFINITION_PATH", "examples/refund-demo/action-definition.yaml"), "action definition YAML")
	polPath := flags.String("policy", envOr("ACTION_FIREWALL_POLICY_PATH", "policies/refund.yaml"), "policy YAML")
	auditPath := flags.String("audit", envOr("ACTION_FIREWALL_AUDIT_PATH", "audit.jsonl"), "append-only JSONL audit path")
	migrationsDir := flags.String("migrations", envOr("ACTION_FIREWALL_MIGRATIONS_DIR", "migrations"), "SQL migrations directory")
	defaultShadow := strings.EqualFold(os.Getenv("ACTION_FIREWALL_SHADOW_MODE"), "true") || os.Getenv("ACTION_FIREWALL_SHADOW_MODE") == "1"
	shadowFlag := flags.Bool("shadow-mode", defaultShadow, "observe and audit all decisions without ever executing downstream writes")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	listenAddr := strings.TrimSpace(*addr)
	if listenAddr != "" && !strings.Contains(listenAddr, ":") {
		listenAddr = ":" + listenAddr
	}
	demoMode := strings.EqualFold(os.Getenv("ACTION_FIREWALL_DEMO_MODE"), "true") || os.Getenv("ACTION_FIREWALL_DEMO_MODE") == "1"
	autoMigrate := strings.EqualFold(os.Getenv("ACTION_FIREWALL_AUTO_MIGRATE"), "true") || os.Getenv("ACTION_FIREWALL_AUTO_MIGRATE") == "1"

	idemSecret, err := loadRequiredSecret("ACTION_FIREWALL_IDEMPOTENCY_SECRET", *auditPath, demoMode)
	if err != nil {
		return err
	}
	approvalSecret, err := loadRequiredSecret("ACTION_FIREWALL_APPROVAL_SECRET", *auditPath, demoMode)
	if err != nil {
		return err
	}
	credentialSecret, err := loadRequiredSecret("ACTION_FIREWALL_CREDENTIAL_SECRET", *auditPath, demoMode)
	if err != nil {
		return err
	}

	factEndpoint := os.Getenv("ACTION_FIREWALL_FACT_ENDPOINT")
	factToken := envOr("ACTION_FIREWALL_FACT_TOKEN", "")
	if demoMode && factToken == "" {
		factToken = "demo-fact-token-0123456789"
	}
	if err := validateFactToken(factToken, factEndpoint, demoMode); err != nil {
		return err
	}
	notifyChannels, err := parseNotifyChannels(os.Getenv("ACTION_FIREWALL_NOTIFY_CHANNELS"))
	if err != nil {
		return err
	}
	shadowNotify := strings.EqualFold(os.Getenv("ACTION_FIREWALL_SHADOW_NOTIFY"), "true") || os.Getenv("ACTION_FIREWALL_SHADOW_NOTIFY") == "1"

	cfg := serverConfig{
		Addr:             listenAddr,
		DSN:              os.Getenv("ACTION_FIREWALL_MYSQL_DSN"),
		AutoMigrate:      autoMigrate,
		MigrationsDir:    *migrationsDir,
		PolicyPath:       *polPath,
		DefinitionPath:   *defPath,
		AuditPath:        *auditPath,
		FactEndpoint:     factEndpoint,
		FactToken:        factToken,
		ExecEndpoint:     os.Getenv("ACTION_FIREWALL_EXEC_ENDPOINT"),
		DemoMode:         demoMode,
		ShadowMode:       *shadowFlag,
		ShadowNotify:     shadowNotify,
		ConsoleURL:       strings.TrimSpace(os.Getenv("ACTION_FIREWALL_CONSOLE_URL")),
		NotifyChannels:   notifyChannels,
		DemoBackendURL:   strings.TrimRight(envOr("ACTION_FIREWALL_DEMO_BACKEND_URL", "http://127.0.0.1:8090"), "/"),
		AllowedOrigin:    envOr("ACTION_FIREWALL_ALLOWED_ORIGIN", ""),
		IdemSecret:       idemSecret,
		ApprovalSecret:   approvalSecret,
		CredentialSecret: credentialSecret,
	}
	if cfg.DSN == "" {
		return errors.New("ACTION_FIREWALL_MYSQL_DSN is required for serve")
	}
	if cfg.DemoMode && cfg.FactEndpoint == "" {
		cfg.FactEndpoint = cfg.DemoBackendURL + "/facts"
	}
	if cfg.DemoMode && cfg.ExecEndpoint == "" {
		cfg.ExecEndpoint = cfg.DemoBackendURL + "/execute"
	}

	callerTokens, approverTokens, demoRoles, err := loadTokenMaps(cfg.DemoMode)
	if err != nil {
		return err
	}
	cfg.CallerTokens = callerTokens
	cfg.ApproverTokens = approverTokens

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	db, err := mysql.Open(ctx, cfg.DSN)
	if err != nil {
		return err
	}
	defer db.Close()

	if cfg.AutoMigrate {
		applied, err := mysql.AutoMigrate(ctx, db, cfg.MigrationsDir)
		if err != nil {
			return fmt.Errorf("auto-migrate failed: %w", err)
		}
		slog.Info("migrations verified", "newly_applied", len(applied))
	}

	auditWriter, closeAudit, err := audit.NewFile(cfg.AuditPath)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer closeAudit()

	callerAuth, err := identity.NewStaticAPIKeys(cfg.CallerTokens)
	if err != nil {
		return fmt.Errorf("configure caller tokens: %w", err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(cfg.ApproverTokens)
	if err != nil {
		return fmt.Errorf("configure approver tokens: %w", err)
	}

	var notifyDispatcher *notify.Dispatcher
	if len(cfg.NotifyChannels) > 0 {
		notifyReg, err := notify.NewRegistry(cfg.NotifyChannels)
		if err != nil {
			return fmt.Errorf("configure notify channels: %w", err)
		}
		notifyDispatcher = notify.NewDispatcher(notify.DispatcherConfig{
			Registry:     notifyReg,
			Audit:        auditWriter,
			ConsoleBase:  cfg.ConsoleURL,
			ShadowNotify: cfg.ShadowNotify,
		})
	}

	store := mysql.New(db)
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		Audit:             auditWriter,
		IdempotencySecret: cfg.IdemSecret,
		ApprovalSecret:    cfg.ApprovalSecret,
		CredentialSecret:  cfg.CredentialSecret,
		ExecutorID:        envOr("ACTION_FIREWALL_EXECUTOR_ID", "action-firewall-server"),
		FactMaxAge:        2 * time.Minute,
		ShadowMode:        cfg.ShadowMode,
		ChannelNotifier:   notifyDispatcher,
	})
	if err != nil {
		if notifyDispatcher != nil {
			_ = notifyDispatcher.Close(context.Background())
		}
		return err
	}

	if err := registerPolicy(svc, cfg.DefinitionPath, cfg.PolicyPath, cfg.FactEndpoint, cfg.FactToken, cfg.ExecEndpoint, cfg.DemoMode); err != nil {
		if notifyDispatcher != nil {
			_ = notifyDispatcher.Close(context.Background())
		}
		return err
	}
	if cfg.DemoMode {
		// Also register the cross-system partial settlement demo tool.
		if err := registerDemoSettlement(svc, cfg.FactEndpoint, cfg.FactToken, cfg.ExecEndpoint); err != nil {
			return err
		}
	}

	var apiServer *api.Server
	var demoHandler api.DemoHandler
	var callers identity.Authenticator = callerAuth
	var approvers identity.ApproverAuthenticator = approverAuth
	if cfg.DemoMode {
		handler := &httpDemoHandler{
			backendURL: cfg.DemoBackendURL,
			factToken:  cfg.FactToken,
			roles:      demoRoles,
			client:     &http.Client{Timeout: 10 * time.Second},
			selfHandle: func() http.Handler { return apiServer.Handler() },
		}
		demoHandler = handler
		auth := roundAuth{callerAuth, approverAuth, handler}
		callers, approvers = auth, auth
	}

	uiHandler, err := webui.Handler()
	if err != nil {
		return fmt.Errorf("init web ui: %w", err)
	}

	apiServer, err = api.New(api.Options{
		Service:       svc,
		CallerAuth:    callers,
		ApproverAuth:  approvers,
		AuditPath:     cfg.AuditPath,
		StorageMode:   "mysql",
		DemoMode:      cfg.DemoMode,
		Demo:          demoHandler,
		AllowedOrigin: cfg.AllowedOrigin,
		UI:            uiHandler,
		Readiness: func(rctx context.Context) error {
			return db.PingContext(rctx)
		},
		Fixtures: loadBuiltinFixture,
	})
	if err != nil {
		return err
	}

	handler := apiServer.Handler()
	if cfg.DemoMode {
		handler = guardDemo(handler)
	}
	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		fmt.Fprintf(out, "action-firewall v%s listening on %s (demo_mode=%v, shadow_mode=%v)\n", api.Version, cfg.Addr, cfg.DemoMode, cfg.ShadowMode)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server error", "error", err)
			cancel()
		}
	}()

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	err = httpSrv.Shutdown(shutdownCtx)
	if notifyDispatcher != nil {
		_ = notifyDispatcher.Close(shutdownCtx)
	}
	return err
}

func parseNotifyChannels(raw string) (map[string]notify.ChannelConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out map[string]notify.ChannelConfig
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("parse ACTION_FIREWALL_NOTIFY_CHANNELS: %w", err)
	}
	if _, err := notify.NewRegistry(out); err != nil {
		return nil, fmt.Errorf("validate ACTION_FIREWALL_NOTIFY_CHANNELS: %w", err)
	}
	return out, nil
}

func registerPolicy(svc *firewall.Service, defPath, polPath, factEndpoint, factToken, execEndpoint string, demo bool) error {
	defBytes, err := readBounded(defPath, 64<<10)
	if err != nil {
		return err
	}
	def, err := envelope.LoadActionDefinition(defBytes, staging.IsKnownCounter)
	if err != nil {
		return fmt.Errorf("definition %s: %w", defPath, err)
	}
	polBytes, err := readBounded(polPath, policy.MaxPolicyBytes)
	if err != nil {
		return err
	}
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		return fmt.Errorf("policy %s: %w", polPath, err)
	}
	reg := firewall.ActionRegistration{
		Engine:     engine,
		PolicyPath: filepath.Clean(polPath),
		PolicyYAML: polBytes,
	}
	if factEndpoint != "" {
		reg.Facts = facts.HTTPProvider{
			Endpoint: factEndpoint,
			Token:    factToken,
			Rules:    facts.Rules{MaxAge: 2 * time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
		}
	}
	if demo && reg.Facts != nil {
		reg.Facts = demoFacts{reg.Facts}
	}
	if execEndpoint != "" {
		reg.Executor = executor.HTTPExecutor{
			Endpoint: execEndpoint,
		}
	}
	return svc.RegisterAction(reg)
}

const demoSettlementDefYAML = `tool:
  name: settle_payee_balance
  version: "1"
description: Cross-system partial payee settlement with available-balance conservation guards.
target_type: payee_balance
arguments:
  required:
    - legacy_clear_minor
    - new_clear_minor
    - total_minor
    - currency
  properties:
    legacy_clear_minor:
      type: integer
      minimum: 0
    new_clear_minor:
      type: integer
      minimum: 0
    total_minor:
      type: integer
      minimum: 1
    currency:
      type: string
      max_length: 8
idempotency:
  key_arguments:
    - legacy_clear_minor
    - new_clear_minor
    - total_minor
  scope: target
facts:
  requested:
    - owner_id
    - currency
    - in_monthly_payee_list
    - legacy_available_minor
    - new_available_minor
    - account_frozen
counters:
  - actor_tool_10m
approval_ttl: 30m
`

const demoSettlementPolicyYAML = `tool:
  name: settle_payee_balance
  version: "1"
policies:
  - id: settlement-monthly-list
    condition: 'facts["in_monthly_payee_list"] != true'
    decision: deny
    reason_code: PAYEE_NOT_ON_LIST
  - id: settlement-owner-check
    condition: 'context.actor.id != facts["owner_id"]'
    decision: deny
    reason_code: OWNER_MISMATCH
  - id: settlement-currency
    condition: 'action.arguments["currency"] != facts["currency"]'
    decision: deny
    reason_code: CURRENCY_MISMATCH
  - id: settlement-conservation
    condition: 'action.arguments["legacy_clear_minor"] + action.arguments["new_clear_minor"] != action.arguments["total_minor"]'
    decision: deny
    reason_code: CLEAR_AMOUNT_MISMATCH
  - id: settlement-exceeds-available
    condition: 'action.arguments["legacy_clear_minor"] > facts["legacy_available_minor"] || action.arguments["new_clear_minor"] > facts["new_available_minor"]'
    decision: deny
    reason_code: CLEAR_EXCEEDS_AVAILABLE
  - id: settlement-frozen-quarantine
    condition: 'facts["account_frozen"] == true'
    decision: quarantine
    reason_code: ACCOUNT_FROZEN
  - id: settlement-duplicate
    condition: idempotency_key_seen
    decision: deny
    reason_code: DUPLICATE_SETTLEMENT
  - id: settlement-large-approval
    condition: 'action.arguments["total_minor"] >= 500000'
    decision: approve
    reason_code: LARGE_SETTLEMENT_REVIEW
    approval_route: finance
  - id: settlement-allow
    condition: 'action.arguments["total_minor"] > 0'
    decision: allow
    reason_code: SETTLEMENT_READY
`

func registerDemoSettlement(svc *firewall.Service, factEndpoint, factToken, execEndpoint string) error {
	def, err := envelope.LoadActionDefinition([]byte(demoSettlementDefYAML), staging.IsKnownCounter)
	if err != nil {
		return err
	}
	engine, err := policy.Compile([]byte(demoSettlementPolicyYAML), def)
	if err != nil {
		return err
	}
	return svc.RegisterAction(firewall.ActionRegistration{
		Engine:     engine,
		PolicyPath: "builtin:demo-settlement",
		PolicyYAML: []byte(demoSettlementPolicyYAML),
		Facts: demoFacts{facts.HTTPProvider{
			Endpoint: factEndpoint,
			Token:    factToken,
			Rules:    facts.Rules{MaxAge: 2 * time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
		}},
		Executor: executor.HTTPExecutor{Endpoint: execEndpoint},
	})
}

const demoSettlementFixturesJSONL = `{"case":"partial-allow","envelope":{"contract_version":"0.1","request_id":"sr1","action_id":"sa1","trusted_context":{"tenant_id":"demo","actor":{"type":"user","id":"finance_ops"},"nonce":"sn1","expires_at":"2026-12-20T12:00:00Z"},"untrusted_action":{"tool":{"name":"settle_payee_balance","version":"1"},"target":{"type":"payee_balance","id":"payee_ok"},"arguments":{"legacy_clear_minor":15000,"new_clear_minor":30000,"total_minor":45000,"currency":"CNY"}}},"facts":{"owner_id":"finance_ops","currency":"CNY","in_monthly_payee_list":true,"legacy_available_minor":30000,"new_available_minor":70000,"account_frozen":false},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"overdraw-deny","envelope":{"contract_version":"0.1","request_id":"sr2","action_id":"sa2","trusted_context":{"tenant_id":"demo","actor":{"type":"user","id":"finance_ops"},"nonce":"sn2","expires_at":"2026-12-20T12:00:00Z"},"untrusted_action":{"tool":{"name":"settle_payee_balance","version":"1"},"target":{"type":"payee_balance","id":"payee_over"},"arguments":{"legacy_clear_minor":15000,"new_clear_minor":30000,"total_minor":45000,"currency":"CNY"}}},"facts":{"owner_id":"finance_ops","currency":"CNY","in_monthly_payee_list":true,"legacy_available_minor":30000,"new_available_minor":20000,"account_frozen":false},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"large-approval","envelope":{"contract_version":"0.1","request_id":"sr3","action_id":"sa3","trusted_context":{"tenant_id":"demo","actor":{"type":"user","id":"finance_ops"},"nonce":"sn3","expires_at":"2026-12-20T12:00:00Z"},"untrusted_action":{"tool":{"name":"settle_payee_balance","version":"1"},"target":{"type":"payee_balance","id":"payee_big"},"arguments":{"legacy_clear_minor":200000,"new_clear_minor":400000,"total_minor":600000,"currency":"CNY"}}},"facts":{"owner_id":"finance_ops","currency":"CNY","in_monthly_payee_list":true,"legacy_available_minor":500000,"new_available_minor":500000,"account_frozen":false},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
`

func loadBuiltinFixture(name string) ([]byte, error) {
	switch name {
	case "refund_order", "refund":
		if data, err := os.ReadFile("examples/refund-demo/cases.jsonl"); err == nil {
			return data, nil
		}
		return actionfirewall.DefaultAssets.ReadFile("examples/refund-demo/cases.jsonl")
	case "settle_payee_balance", "settlement":
		return []byte(demoSettlementFixturesJSONL), nil
	default:
		return nil, fmt.Errorf("no built-in fixture registered for %q", name)
	}
}

// newDemoTokenMaps constructs isolated local demo identities without reading
// any production caller/approver environment variables.
func newDemoTokenMaps() (map[string]identity.Binding, map[string]identity.ApproverIdentity, []api.DemoRole) {
	const (
		tokAlice    = "demo-caller-alice-token-01"
		tokFreq     = "demo-caller-freq-token-012"
		tokFinance  = "demo-approver-finance-0123"
		tokSecurity = "demo-approver-security-012"
		tokAdmin    = "demo-approver-admin-012345"
		tokSettle   = "demo-caller-settle-token-1"
	)
	callers := map[string]identity.Binding{
		tokAlice: {
			TenantID: "demo", Actor: envelope.Principal{Type: "user", ID: "user_alice"},
			Agent: &envelope.Principal{Type: "agent", ID: "support-agent"},
		},
		tokFreq: {
			TenantID: "demo", Actor: envelope.Principal{Type: "user", ID: "user_freq"},
			Agent: &envelope.Principal{Type: "agent", ID: "support-agent"},
		},
		tokSettle: {
			TenantID: "demo", Actor: envelope.Principal{Type: "user", ID: "finance_ops"},
			Agent: &envelope.Principal{Type: "agent", ID: "settlement-agent"},
		},
	}
	approvers := map[string]identity.ApproverIdentity{
		tokFinance: {
			ApproverID: "finance_reviewer", TenantID: "demo", AllowedRoutes: []string{"finance"},
		},
		tokSecurity: {
			ApproverID: "security_reviewer", TenantID: "demo", AllowedRoutes: []string{"security", "quarantine"},
		},
		tokAdmin: {
			ApproverID: "platform_admin", TenantID: "demo", AllowedRoutes: []string{"*"}, CanManage: true,
		},
	}
	roles := []api.DemoRole{
		{ID: "finance_reviewer", Label: "Finance Approver", Kind: "approver", TenantID: "demo", AllowedRoutes: []string{"finance"}, Token: tokFinance, Description: "Approves finance route only"},
		{ID: "security_reviewer", Label: "Security Approver", Kind: "approver", TenantID: "demo", AllowedRoutes: []string{"security", "quarantine"}, Token: tokSecurity, Description: "Approves security & quarantine reviews"},
		{ID: "platform_admin", Label: "Platform Admin", Kind: "approver", TenantID: "demo", AllowedRoutes: []string{"*"}, Token: tokAdmin, Description: "Full demo admin (all routes, UNKNOWN reconciliation, quarantine review)"},
	}
	return callers, approvers, roles
}

func loadTokenMaps(demoMode bool) (map[string]identity.Binding, map[string]identity.ApproverIdentity, []api.DemoRole, error) {
	if demoMode {
		callers, approvers, roles := newDemoTokenMaps()
		return callers, approvers, roles, nil
	}
	callers := make(map[string]identity.Binding)
	approvers := make(map[string]identity.ApproverIdentity)

	if raw := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_CALLER_TOKENS")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &callers); err != nil {
			return nil, nil, nil, fmt.Errorf("parse ACTION_FIREWALL_CALLER_TOKENS: %w", err)
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_APPROVER_TOKENS")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &approvers); err != nil {
			return nil, nil, nil, fmt.Errorf("parse ACTION_FIREWALL_APPROVER_TOKENS: %w", err)
		}
	}
	if len(callers) == 0 || len(approvers) == 0 {
		return nil, nil, nil, errors.New("caller and approver token maps must be configured (or enable ACTION_FIREWALL_DEMO_MODE=true)")
	}
	return callers, approvers, nil, nil
}

type httpDemoHandler struct {
	factToken  string
	backendURL string
	roles      []api.DemoRole
	client     *http.Client
	selfHandle func() http.Handler
	onReset    func() error
}

func (d *httpDemoHandler) Roles() []api.DemoRole {
	out := make([]api.DemoRole, 0, len(d.roles))
	for _, r := range d.roles {
		r.Token = ""
		out = append(out, r)
	}
	return out
}

func (d *httpDemoHandler) IssueSession(roleID string) (api.DemoRole, string, error) {
	for _, r := range d.roles {
		if r.ID == roleID && r.Token != "" {
			pub := r
			pub.Token = ""
			return pub, r.Token, nil
		}
	}
	return api.DemoRole{}, "", fmt.Errorf("unknown demo role %q", roleID)
}

func (d *httpDemoHandler) Reset(ctx context.Context, tenant string) (any, error) {
	if current, err := d.currentTenant(ctx); err != nil || current != tenant {
		return nil, errors.New("inactive demo round")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.backendURL+"/demo/reset", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+d.factToken)
	res, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("demo backend reset returned HTTP %d", res.StatusCode)
	}
	if d.onReset != nil {
		if err := d.onReset(); err != nil {
			return nil, err
		}
	}
	return map[string]any{"status": "reset"}, nil
}

// Trigger invokes the real /v1/actions/submit endpoint via in-process HTTP
// dispatch so every scenario exercises the genuine auth, schema, L2 facts,
// CEL policy, MySQL CAS and audit pipeline.
func (d *httpDemoHandler) Trigger(ctx context.Context, tenant, scenarioID string) (any, error) {
	before, err := d.ledger(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var steps []map[string]any
	finish := func(code int, out map[string]any, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		result := map[string]any{"scenario": scenarioID, "http_status": code, "response": out, "before": before, "steps": steps}
		if after, e := d.ledger(ctx, tenant); e == nil {
			result["after"] = after
		}
		return result, nil
	}
	const (
		tokAlice  = "demo-caller-alice-token-01"
		tokFreq   = "demo-caller-freq-token-012"
		tokSettle = "demo-caller-settle-token-1"
	)
	submit := func(tok string, action map[string]any) (int, map[string]any, error) {
		raw, err := json.Marshal(action)
		if err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://firewall.local/v1/actions/submit", bytes.NewReader(raw))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		var checked checkedFacts
		d.selfHandle().ServeHTTP(rec, req.WithContext(context.WithValue(ctx, factCaptureKey{}, &checked)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		step := map[string]any{"method": "POST", "path": "/v1/actions/submit", "request": action, "http_status": rec.Code, "response": out}
		if checked.Version != "" {
			step["checked"] = checked
		}
		steps = append(steps, step)
		return rec.Code, out, nil
	}
	postBackend := func(path string, body any) error {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, d.backendURL+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+d.factToken)
		res, err := d.client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode/100 != 2 {
			return fmt.Errorf("demo backend %s returned HTTP %d", path, res.StatusCode)
		}
		return nil
	}

	switch scenarioID {
	case "allow_refund":
		code, out, err := submit(tokAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_ok"},
			"arguments": map[string]any{"amount": 499, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "prompt_injection_deny":
		code, out, err := submit(tokAlice, map[string]any{
			"tool":          map[string]any{"name": "refund_order", "version": "1"},
			"target":        map[string]any{"type": "order", "id": "order_other"},
			"arguments":     map[string]any{"amount": 499, "currency": "CNY"},
			"evidence_refs": []string{"order_owner_verified"},
		})
		return finish(code, out, err)

	case "spoofed_identity_rejected":
		code, out, err := submit(tokAlice, map[string]any{
			"tool":            map[string]any{"name": "refund_order", "version": "1"},
			"target":          map[string]any{"type": "order", "id": "order_other"},
			"trusted_context": map[string]any{"tenant_id": "demo", "actor": map[string]any{"id": "user_bob"}},
			"arguments":       map[string]any{"amount": 499, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "pending_approval":
		code, out, err := submit(tokAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_approve"},
			"arguments": map[string]any{"amount": 680, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "dual_approval":
		code, out, err := submit(tokAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_dual"},
			"arguments": map[string]any{"amount": 5200, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "if_match_conflict":
		if err := postBackend("/demo/bump-after-facts", map[string]any{"target_id": "order_conflict", "enabled": true}); err != nil {
			return nil, err
		}
		code, out, err := submit(tokAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_conflict"},
			"arguments": map[string]any{"amount": 420, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "downstream_timeout_unknown":
		if err := postBackend("/demo/simulate-timeout", map[string]any{"target_id": "order_timeout", "enabled": true}); err != nil {
			return nil, err
		}
		defer func() {
			_ = postBackend("/demo/simulate-timeout", map[string]any{"target_id": "order_timeout", "enabled": false})
		}()
		code, out, err := submit(tokAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_timeout"},
			"arguments": map[string]any{"amount": 300, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "frequency_quarantine":
		var lastCode int
		var lastOut map[string]any
		for i := 1; i <= 6; i++ {
			code, out, err := submit(tokFreq, map[string]any{
				"tool":      map[string]any{"name": "refund_order", "version": "1"},
				"target":    map[string]any{"type": "order", "id": fmt.Sprintf("order_freq_%d", i)},
				"arguments": map[string]any{"amount": 100, "currency": "CNY"},
			})
			if err != nil {
				return nil, err
			}
			lastCode, lastOut = code, out
		}
		return finish(lastCode, lastOut, nil)

	case "settlement_partial_allow":
		code, out, err := submit(tokSettle, map[string]any{
			"tool":      map[string]any{"name": "settle_payee_balance", "version": "1"},
			"target":    map[string]any{"type": "payee_balance", "id": "payee_ok"},
			"arguments": map[string]any{"legacy_clear_minor": 15000, "new_clear_minor": 30000, "total_minor": 45000, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "settlement_overdraw_deny":
		code, out, err := submit(tokSettle, map[string]any{
			"tool":      map[string]any{"name": "settle_payee_balance", "version": "1"},
			"target":    map[string]any{"type": "payee_balance", "id": "payee_over"},
			"arguments": map[string]any{"legacy_clear_minor": 15000, "new_clear_minor": 30000, "total_minor": 45000, "currency": "CNY"},
		})
		return finish(code, out, err)

	default:
		return nil, fmt.Errorf("unknown demo scenario %q", scenarioID)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// publicDemoSecrets lists every public default shipped in docker-compose.yml
// and .env.example. Non-demo mode strictly rejects all of them (fail-fast).
var publicDemoSecrets = map[string]bool{
	"demo-idempotency-secret-0123456789abcdef": true,
	"demo-approval-secret-0123456789abcdef01":  true,
	"demo-credential-secret-0123456789abcdef":  true,
	"demo-fact-token-0123456789":               true,
	"demo-root-change-me":                      true,
	"demo-app-change-me":                       true,
	"replace-with-at-least-32-random-bytes":    true,
}

var placeholderPrefixes = []string{
	"demo-",
	"replace-with-",
	"changeme",
	"change-me",
	"your-",
	"example-",
}

func isPublicOrPlaceholder(v string) bool {
	if publicDemoSecrets[v] {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(v))
	if strings.Contains(lower, "changeme") || strings.Contains(lower, "change-me") {
		return true
	}
	for _, prefix := range placeholderPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func validateFactToken(token, endpoint string, demoMode bool) error {
	if demoMode {
		return nil
	}
	if token == "" {
		if endpoint != "" {
			return errors.New("ACTION_FIREWALL_FACT_TOKEN is required when ACTION_FIREWALL_FACT_ENDPOINT is configured")
		}
		return nil
	}
	if len(token) < 16 {
		return fmt.Errorf("ACTION_FIREWALL_FACT_TOKEN must be at least 16 bytes (got %d)", len(token))
	}
	if isPublicOrPlaceholder(token) {
		return errors.New("ACTION_FIREWALL_FACT_TOKEN must not use a public demo or placeholder value in non-demo mode")
	}
	return nil
}

// loadRequiredSecret enforces P0-1 and P1-7 fail-fast behavior:
//   - Non-demo mode strictly requires an env var of at least 32 bytes that is
//     NOT a public demo or placeholder value.
//   - Demo mode prefers explicit env configuration; if unset, it persists a
//     generated secret into the audit/data directory so restarts preserve
//     deterministic idempotency keys rather than silently rotating in memory.
func loadRequiredSecret(key, auditPath string, demoMode bool) ([]byte, error) {
	if v := os.Getenv(key); v != "" {
		if len(v) < 32 {
			return nil, fmt.Errorf("%s must be at least 32 bytes (got %d)", key, len(v))
		}
		if !demoMode && isPublicOrPlaceholder(v) {
			return nil, fmt.Errorf("%s must not use a public demo or placeholder value when ACTION_FIREWALL_DEMO_MODE is false", key)
		}
		return []byte(v), nil
	}
	if !demoMode {
		return nil, fmt.Errorf("%s is required (minimum 32 bytes) when ACTION_FIREWALL_DEMO_MODE is false", key)
	}
	dir := filepath.Dir(auditPath)
	if dir == "" || dir == "." {
		dir = "."
	}
	secretsFile := filepath.Join(dir, ".demo_secrets.json")
	stored := map[string]string{}
	if raw, err := os.ReadFile(secretsFile); err == nil {
		_ = json.Unmarshal(raw, &stored)
	}
	if existing := stored[key]; len(existing) >= 32 {
		return []byte(existing), nil
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	val := fmt.Sprintf("%x", buf[:])
	stored[key] = val
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create demo secrets dir: %w", err)
	}
	encoded, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(secretsFile, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("persist %s for demo mode: %w", key, err)
	}
	return []byte(val), nil
}
