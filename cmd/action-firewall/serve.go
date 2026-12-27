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
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	actionfirewall "github.com/ZhangX-Byte/action-firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/metrics"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/oidc"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
	"github.com/ZhangX-Byte/action-firewall/internal/webui"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
)

type serverConfig struct {
	Addr             string
	DSN              string
	AutoMigrate      bool
	MigrationsDir    string
	PolicyPath       string
	WatchesPath      string
	DefinitionPath   string
	Bundles          []bundle.Bundle // replace the two files
	AuditPath        string
	FactEndpoint     string
	FactToken        string
	Role             processRole
	Timing           timing
	Downstream       executor.Executor
	ApprovalWebhook  firewall.Sender
	ResultWebhook    firewall.Sender
	DemoMode         bool
	ShadowMode       bool
	ShadowNotify     bool
	ConsoleURL       string
	NotifyChannels   map[string]notify.ChannelConfig
	DemoBackendURL   string
	AllowedOrigin    string
	IdemSecret       secret
	ApprovalSecret   secret
	CredentialSecret secret
	WebhookKeys      *keys.Ring // nil without a webhook
	AllowOrphans     bool       // ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS
	AskFirst         bool       // ACTION_FIREWALL_ASK_FIRST
	CallerTokens     map[string]identity.Binding
	ApproverTokens   map[string]identity.ApproverIdentity
	SignIn           *oidc.Provider // nil without OIDC
	Maintenance      maintenance
}

func runServe(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := flags.String("addr", envOr("PORT", ":8080"), "HTTP listen address")
	files := addActionFlags(flags)
	auditPath := flags.String("audit", envOr("ACTION_FIREWALL_AUDIT_PATH", "audit.jsonl"), "JSONL copy of the audit log, or off")
	migrationsDir := flags.String("migrations", envOr("ACTION_FIREWALL_MIGRATIONS_DIR", "migrations"), "SQL migrations directory")
	defaultShadow := strings.EqualFold(os.Getenv("ACTION_FIREWALL_SHADOW_MODE"), "true") || os.Getenv("ACTION_FIREWALL_SHADOW_MODE") == "1"
	shadowFlag := flags.Bool("shadow-mode", defaultShadow, "observe and audit all decisions without ever executing downstream writes")
	roleFlag := flags.String("role", os.Getenv("ACTION_FIREWALL_ROLE"), "what this process does: api, worker or all (default all)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	actionsDir, err := actionsDirectory(flags, *files.dir)
	if err != nil {
		return err
	}
	listenAddr := strings.TrimSpace(*addr)
	if listenAddr != "" && !strings.Contains(listenAddr, ":") {
		listenAddr = ":" + listenAddr
	}
	demoMode := demoModeSet()
	autoMigrate := strings.EqualFold(os.Getenv("ACTION_FIREWALL_AUTO_MIGRATE"), "true") || os.Getenv("ACTION_FIREWALL_AUTO_MIGRATE") == "1"

	role, err := parseRole(*roleFlag)
	if err != nil {
		return err
	}
	if demoMode && role != roleAll && slices.ContainsFunc(gatewaySecrets, func(name string) bool { return os.Getenv(name) == "" }) {
		// Demo mode would generate them, and every process its own.
		return fmt.Errorf("separate processes need the same %s", strings.Join(gatewaySecrets, ", "))
	}
	idemSecret, err := loadSecret("ACTION_FIREWALL_IDEMPOTENCY_SECRET", *auditPath, demoMode)
	if err != nil {
		return err
	}
	approvalSecret, err := loadSecret("ACTION_FIREWALL_APPROVAL_SECRET", *auditPath, demoMode)
	if err != nil {
		return err
	}
	credentialSecret, err := loadSecret("ACTION_FIREWALL_CREDENTIAL_SECRET", *auditPath, demoMode)
	if err != nil {
		return err
	}
	allowOrphans, err := boolSetting("ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS")
	if err != nil {
		return err
	}

	askFirst, err := boolSetting("ACTION_FIREWALL_ASK_FIRST")
	if err != nil {
		return err
	}

	factEndpoint := os.Getenv("ACTION_FIREWALL_FACT_ENDPOINT")
	if actionsDir != "" && !demoMode {
		factEndpoint = "" // each bundle has its own
	}
	factToken := demoFactToken(demoMode)
	if err := validateFactToken(factToken, factEndpoint, demoMode); err != nil {
		return err
	}
	notifyChannels, err := parseNotifyChannels(os.Getenv("ACTION_FIREWALL_NOTIFY_CHANNELS"))
	if err != nil {
		return err
	}
	if demoMode && len(notifyChannels) > 0 {
		for id, defCfg := range demoChannelConfigs() {
			if _, exists := notifyChannels[id]; !exists {
				notifyChannels[id] = defCfg
			}
		}
	}
	shadowNotify := shadowNotificationsEnabled()
	times, err := loadTiming()
	if err != nil {
		return err
	}
	fromBundles := bundleSettings{Timing: times, Demo: demoMode, FactToken: factToken, Channels: channelNames(notifyChannels, demoMode), ChannelConfigs: notifyChannels}
	var bundles []bundle.Bundle
	if actionsDir != "" {
		if bundles, err = loadBundles(actionsDir, fromBundles); err != nil {
			return err
		}
		warnIgnored(demoMode)
	}
	approvalWebhook, resultWebhook, webhookKeys, err := loadWebhooks(demoMode)
	if err != nil {
		return err
	}
	upkeep, err := loadMaintenance(listenAddr, demoMode)
	if err != nil {
		return err
	}
	webhookKeys = upkeep.signingKeys(webhookKeys)
	demoBackendURL := strings.TrimRight(envOr("ACTION_FIREWALL_DEMO_BACKEND_URL", "http://127.0.0.1:8090"), "/")
	downstream, err := loadDownstream(demoMode, demoBackendURL)
	if err != nil {
		return err
	}

	cfg := serverConfig{
		Addr:             listenAddr,
		DSN:              os.Getenv("ACTION_FIREWALL_MYSQL_DSN"),
		AutoMigrate:      autoMigrate,
		MigrationsDir:    *migrationsDir,
		PolicyPath:       *files.policy,
		WatchesPath:      strings.TrimSpace(*files.watches),
		DefinitionPath:   *files.definition,
		Bundles:          bundles,
		AuditPath:        *auditPath,
		FactEndpoint:     factEndpoint,
		FactToken:        factToken,
		Role:             role,
		Timing:           times,
		Downstream:       downstream,
		ApprovalWebhook:  approvalWebhook,
		ResultWebhook:    resultWebhook,
		DemoMode:         demoMode,
		ShadowMode:       *shadowFlag,
		ShadowNotify:     shadowNotify,
		ConsoleURL:       strings.TrimSpace(os.Getenv("ACTION_FIREWALL_CONSOLE_URL")),
		NotifyChannels:   notifyChannels,
		DemoBackendURL:   demoBackendURL,
		AllowedOrigin:    envOr("ACTION_FIREWALL_ALLOWED_ORIGIN", ""),
		IdemSecret:       idemSecret,
		ApprovalSecret:   approvalSecret,
		CredentialSecret: credentialSecret,
		WebhookKeys:      webhookKeys,
		AllowOrphans:     allowOrphans,
		AskFirst:         askFirst,
		Maintenance:      upkeep,
	}
	if cfg.DSN == "" {
		return errors.New("ACTION_FIREWALL_MYSQL_DSN is required for serve")
	}
	if cfg.DemoMode && cfg.FactEndpoint == "" {
		cfg.FactEndpoint = cfg.DemoBackendURL + "/facts"
	}
	var demoRoles []api.DemoRole
	if role != roleWorker { // a worker answers nobody
		if cfg.SignIn, err = loadSignIn(cfg.DemoMode); err != nil {
			return err
		}
		if cfg.CallerTokens, cfg.ApproverTokens, demoRoles, err = loadTokenMaps(cfg.DemoMode, cfg.SignIn); err != nil {
			return err
		}
	}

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

	if role != roleAPI {
		// A worker holds connections only for moments, but all of its slots may want
		// one at once, and each of its jobs has a loop of its own.
		db.SetMaxOpenConns(20 + cfg.Timing.Concurrency)
	}

	var auditCopy audit.Sink
	if cfg.AuditPath != "off" {
		auditWriter, closeAudit, err := audit.NewFile(cfg.AuditPath)
		if err != nil {
			return fmt.Errorf("open audit log: %w", err)
		}
		defer closeAudit()
		auditCopy = auditWriter
	}

	var notifyDispatcher *notify.Dispatcher
	if len(cfg.NotifyChannels) > 0 {
		notifyReg, err := notify.NewRegistry(cfg.NotifyChannels)
		if err != nil {
			return fmt.Errorf("configure notify channels: %w", err)
		}
		notifyDispatcher = notify.NewDispatcher(notify.DispatcherConfig{
			Registry:     notifyReg,
			Audit:        auditCopy,
			ConsoleBase:  cfg.ConsoleURL,
			ShadowNotify: cfg.ShadowNotify,
		})
	} else if cfg.DemoMode {
		notifyDispatcher, err = notify.NewPreviewDispatcherWithConfig(demoChannelConfigs())
		if err != nil {
			return fmt.Errorf("configure demo preview notify channels: %w", err)
		}
	}
	defer func() {
		notifyCtx, notifyCancel := context.WithTimeout(context.Background(), notifyCloseTimeout)
		defer notifyCancel()
		_ = notifyDispatcher.Close(notifyCtx)
	}()

	store := mysql.New(db)
	var registry *metrics.Registry
	if cfg.Maintenance.MetricsAddr != "" {
		registry = metrics.New()
	}
	counts := newGatewayMetrics(registry)
	var serviceStore ports.Store = store
	if registry != nil {
		store.Actions.DB = repeatCounter{store.Actions.DB, counts.repeated}
		serviceStore = shadowCounter{store, counts}
	}
	syncWait := cfg.Timing.SyncWait
	if syncWait == 0 {
		syncWait = -1 // zero would be the default
	}
	executorID := envOr("ACTION_FIREWALL_EXECUTOR_ID", "action-firewall-server")
	svc, err := firewall.New(firewall.Config{
		Store:             serviceStore,
		Meter:             counts,
		Audit:             auditCopy,
		IdempotencySecret: cfg.IdemSecret.Current,
		ApprovalSecret:    cfg.ApprovalSecret.Current,
		CredentialSecret:  cfg.CredentialSecret.Current,

		PreviousIdempotencySecret: cfg.IdemSecret.Previous,
		PreviousApprovalSecret:    cfg.ApprovalSecret.Previous,
		PreviousCredentialSecret:  cfg.CredentialSecret.Previous,
		WebhookKeys:               cfg.WebhookKeys,

		ExecutorID:       executorID,
		CredentialTTL:    cfg.Timing.CredentialTTL,
		ExecutionWindow:  cfg.Timing.ExecutionWindow,
		ExecutionTimeout: cfg.Timing.ExecutionTimeout,
		FactMaxAge:       2 * time.Minute,
		DemoMode:         cfg.DemoMode,
		ShadowMode:       cfg.ShadowMode,
		AskFirst:         cfg.AskFirst,
		ApprovalWebhook:  cfg.ApprovalWebhook,
		ResultWebhook:    cfg.ResultWebhook,
		ChannelNotifier:  notifyDispatcher,
		Queued:           true,
		WithoutWorker:    role == roleAPI,
		SyncWait:         syncWait,
	})
	if err != nil {
		return err
	}
	if len(cfg.Bundles) > 0 {
		err = registerBundles(svc, cfg.Bundles, fromBundles)
	} else {
		err = registerPolicy(svc, cfg.DefinitionPath, cfg.PolicyPath, cfg.WatchesPath, cfg.FactEndpoint, cfg.FactToken, cfg.Downstream, cfg.DemoMode)
	}
	if err != nil {
		return err
	}
	if cfg.DemoMode {
		// Also register the cross-system partial settlement, SQL write gate, and CI PR merge gate demo tools.
		for _, register := range []func(*firewall.Service, string, string, executor.Executor) error{registerDemoSettlement, registerDemoSQL, registerDemoCIMerge} {
			if err := register(svc, cfg.FactEndpoint, cfg.FactToken, cfg.Downstream); err != nil {
				return err
			}
		}
	}

	counts.known(svc)
	counts.observe(store, svc, time.Now,
		func(ctx context.Context) (census, error) { return countActions(ctx, db) },
		func(ctx context.Context) (backlog, error) { return countMessages(ctx, db) })

	var handler http.Handler
	if role == roleWorker {
		handler, err = api.NewProbes(api.Options{Service: svc, Readiness: store.Ready})
	} else {
		handler, err = newConsole(cfg, svc, store.Ready, demoRoles)
	}
	if err != nil {
		return err
	}

	httpSrv := newHTTPServer(handler, waitBudget(svc, cfg.Timing))
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	var work *worker.Worker
	if role != roleAPI {
		wc := worker.Config{Engine: svc, Concurrency: cfg.Timing.Concurrency, Poll: cfg.Timing.Poll, SweepInterval: cfg.Timing.Sweep}
		if wc.Jobs, wc.Deliver, err = maintain(store, cfg.Maintenance, executorID, counts); err == nil {
			work, err = worker.New(wc)
		}
	}
	if err == nil && registry != nil {
		var address string
		var stopMetrics func()
		if address, stopMetrics, err = serveMetrics(cfg.Maintenance.MetricsAddr, registry); err == nil {
			defer stopMetrics()
			slog.Info("action-firewall offers metrics without a sign-in, so keep the address private", "address", address, "path", "/metrics")
		}
	}
	if err == nil {
		// The last step, since the waiting actions belong to this process from here on.
		err = takeOver(ctx, svc, store, cfg)
	}
	if err != nil {
		_ = ln.Close()
		return err
	}
	if cfg.AskFirst {
		slog.Warn("action-firewall asks the downstream before every execution, as after a restore; see docs/operations/backup-restore.md")
	}
	stopPolicies := inBackground(svc.RunPolicies)
	defer stopPolicies()
	var stopWorker func(context.Context) error
	if work != nil {
		stopWorker = startWorker(work)
	}
	if dc, ok := handler.(*demoConsole); ok {
		if err := dc.start(ctx); err != nil {
			_ = ln.Close()
			_ = shutdown(httpSrv, svc, stopWorker, shutdownTimeout(svc, cfg.Timing))
			return fmt.Errorf("populate demo: %w", err)
		}
	}
	fmt.Fprintf(out, "action-firewall v%s listening on %s (role=%s, demo_mode=%v, shadow_mode=%v)\n", api.Version, ln.Addr(), role, cfg.DemoMode, cfg.ShadowMode)
	slog.Info("a shutdown may take this long; a supervisor must not kill the process earlier", "stop_grace_period", stopGrace(svc, cfg.Timing).String())
	served := make(chan error, 1)
	go func() {
		served <- httpSrv.Serve(ln)
		cancel()
	}()

	<-ctx.Done()
	cancel() // a second signal ends the process without waiting
	err = shutdown(httpSrv, svc, stopWorker, shutdownTimeout(svc, cfg.Timing))
	if serveErr := <-served; !errors.Is(serveErr, http.ErrServerClosed) {
		err = errors.Join(fmt.Errorf("serve: %w", serveErr), err)
	}
	return err
}

// takeOver checks what is stored against the secrets and the files of this process and
// makes its policies the current ones (ADR 0001 section 11).
func takeOver(ctx context.Context, svc *firewall.Service, store *mysql.Store, cfg serverConfig) error {
	if err := store.Ready(ctx); err != nil {
		return fmt.Errorf("the database schema is not up to date, run action-firewall migrate first: %w", err)
	}
	slog.Info("action-firewall uses these secrets, the current one of each kind first", "key_ids", svc.KeyIDs())
	switch err := svc.CheckSlots(ctx); {
	case errors.Is(err, firewall.ErrOrphanedSlots) && cfg.AllowOrphans:
		slog.Warn("action-firewall may execute actions of a dropped idempotency secret again if they are submitted again", "error", err)
	case errors.Is(err, firewall.ErrOrphanedSlots):
		return fmt.Errorf("%w: actions that hold them could be executed twice. Set ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS to the secret with this id "+
			"and run action-firewall secrets rekey-slots before it is removed, or accept that with ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS=true", err)
	case err != nil:
		return fmt.Errorf("check the idempotency slots: %w", err)
	}
	return svc.LoadPolicies(ctx)
}

// newConsole builds everything that answers callers and approvers.
func newConsole(cfg serverConfig, svc *firewall.Service, ready func(context.Context) error, demoRoles []api.DemoRole) (http.Handler, error) {
	callerAuth, err := identity.NewStaticAPIKeys(cfg.CallerTokens)
	if err != nil {
		return nil, fmt.Errorf("configure caller tokens: %w", err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(cfg.ApproverTokens)
	if err != nil {
		return nil, fmt.Errorf("configure approver tokens: %w", err)
	}
	var apiServer *api.Server
	var demoHandler api.DemoHandler
	var callers identity.Authenticator = callerAuth
	var approvers identity.ApproverAuthenticator = approverAuth
	if cfg.SignIn != nil {
		callers, approvers = cfg.SignIn.CallersNextTo(callers), cfg.SignIn.ApproversNextTo(approvers)
	}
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
	fixtures := loadBuiltinFixture
	if len(cfg.Bundles) > 0 {
		fixtures = bundleFixtures(svc)
	}
	uiHandler, err := webui.Handler()
	if err != nil {
		return nil, fmt.Errorf("init web ui: %w", err)
	}
	apiServer, err = api.New(api.Options{
		Service:       svc,
		CallerAuth:    callers,
		ApproverAuth:  approvers,
		SignIn:        cfg.SignIn,
		StorageMode:   "mysql",
		DemoMode:      cfg.DemoMode,
		Demo:          demoHandler,
		AllowedOrigin: cfg.AllowedOrigin,
		UI:            uiHandler,
		Readiness:     ready,
		Fixtures:      fixtures,
	})
	if err != nil {
		return nil, err
	}
	if cfg.DemoMode {
		return &demoConsole{Handler: guardDemo(apiServer.Handler()), demo: demoHandler.(*httpDemoHandler), svc: svc}, nil
	}
	return apiServer.Handler(), nil
}

func shadowNotificationsEnabled() bool {
	v := os.Getenv("ACTION_FIREWALL_SHADOW_NOTIFY")
	return strings.EqualFold(v, "true") || v == "1"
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

func registerPolicy(svc *firewall.Service, defPath, polPath, watchesPath, factEndpoint, factToken string, downstream executor.Executor, demo bool) error {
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
		Executor:   downstream,
	}
	if watchesPath != "" {
		watchBytes, err := readBounded(watchesPath, watch.MaxWatchBytes)
		if err != nil {
			return err
		}
		watchEng, err := watch.Compile(watchBytes, def)
		if err != nil {
			return fmt.Errorf("watches %s: %w", watchesPath, err)
		}
		reg.Watches = watchEng
		reg.WatchesPath = filepath.Clean(watchesPath)
		reg.WatchesYAML = watchBytes
	} else if demo && def.Tool.Name == "refund_order" {
		watchEng, err := watch.Compile([]byte(demoRefundWatchesYAML), def)
		if err != nil {
			return err
		}
		reg.Watches = watchEng
		reg.WatchesPath = "builtin:demo-refund-watches"
		reg.WatchesYAML = []byte(demoRefundWatchesYAML)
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

const demoRefundWatchesYAML = `apiVersion: actionfirewall/v1
kind: WatchSet
tool:
  name: refund_order
  version: "1"
watches:
  - id: watch-high-value-refund
    name: High-value refund (>= 1000 CNY)
    severity: high
    condition: 'action.arguments["amount"] >= 1000'
    notify:
      - channel: finance-alerts
        include_summary: true
  - id: watch-escalation-keywords
    name: Chargeback or legal escalation keywords
    severity: warning
    fields:
      - action.intent_summary
    match_mode: contains
    keyword_operator: any
    keywords:
      - chargeback
      - lawyer
      - regulator
      - fraud
      - vip
    notify:
      - channel: security-alerts
        include_summary: false
`

const demoSettlementWatchesYAML = `apiVersion: actionfirewall/v1
kind: WatchSet
tool:
  name: settle_payee_balance
  version: "1"
watches:
  - id: watch-large-settlement
    name: Cross-system settlement >= 400 CNY
    severity: high
    condition: 'action.arguments["total_minor"] >= 40000'
    notify:
      - channel: finance-alerts
        include_summary: true
`

const demoSQLWatchesYAML = `apiVersion: actionfirewall/v1
kind: WatchSet
tool:
  name: execute_sql
  version: "1"
watches:
  - id: watch-destructive-sql
    name: Destructive or privilege SQL keyword
    severity: critical
    mandatory: true
    fields:
      - action.arguments.sql
    match_mode: word
    keyword_operator: any
    keywords:
      - delete
      - drop
      - truncate
      - grant
      - revoke
    notify:
      - channel: security-alerts
        include_summary: false
  - id: watch-prod-db-write
    name: Production database write
    severity: high
    condition: 'facts["environment"] == "prod" && sql_op(action.arguments["sql"]) != "SELECT"'
    notify:
      - channel: team-db-alerts
        include_summary: true
  - id: watch-batch-archive
    name: Batch archive SQL activity
    severity: info
    fields:
      - action.arguments.sql
      - action.intent_summary
    match_mode: contains
    keyword_operator: any
    keywords:
      - archived
      - reconciled
`

const demoCIMergeWatchesYAML = `apiVersion: actionfirewall/v1
kind: WatchSet
tool:
  name: merge_pull_request
  version: "1"
watches:
  - id: watch-sensitive-ai-pr
    name: AI-authored PR touching sensitive path
    severity: high
    condition: 'facts["ai_authored"] == true && facts["touches_sensitive_path"] == true'
    notify:
      - channel: team-ci-alerts
        include_summary: false
  - id: watch-hotfix-pr
    name: Urgent or migration PR merge
    severity: warning
    fields:
      - action.intent_summary
      - action.target.id
    match_mode: contains
    keyword_operator: any
    keywords:
      - hotfix
      - emergency
      - migrations
      - pr_409
    notify:
      - channel: team-ci-alerts
        include_summary: false
`

func registerDemoSettlement(svc *firewall.Service, factEndpoint, factToken string, downstream executor.Executor) error {
	def, err := envelope.LoadActionDefinition([]byte(demoSettlementDefYAML), staging.IsKnownCounter)
	if err != nil {
		return err
	}
	engine, err := policy.Compile([]byte(demoSettlementPolicyYAML), def)
	if err != nil {
		return err
	}
	watchEng, err := watch.Compile([]byte(demoSettlementWatchesYAML), def)
	if err != nil {
		return err
	}
	return svc.RegisterAction(firewall.ActionRegistration{
		Engine:      engine,
		Watches:     watchEng,
		PolicyPath:  "builtin:demo-settlement",
		PolicyYAML:  []byte(demoSettlementPolicyYAML),
		WatchesPath: "builtin:demo-settlement-watches",
		WatchesYAML: []byte(demoSettlementWatchesYAML),
		Facts: demoFacts{facts.HTTPProvider{
			Endpoint: factEndpoint,
			Token:    factToken,
			Rules:    facts.Rules{MaxAge: 2 * time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
		}},
		Executor: downstream,
	})
}

const demoSQLDefYAML = `tool:
  name: execute_sql
  version: "1"
description: Governed SQL write gate using conservative pure-Go lexing and authoritative Fact Provider row estimates.
target_type: database
arguments:
  required:
    - sql
  properties:
    sql:
      type: string
      max_length: 16384
idempotency:
  key_arguments:
    - sql
  scope: target
facts:
  requested:
    - environment
    - database_write_allowed
    - row_estimate_available
    - estimated_rows
counters:
  - actor_tool_10m
approval_ttl: 30m
`

const demoCIMergeDefYAML = `tool:
  name: merge_pull_request
  version: "1"
description: Governed CI/CD pull request merge gate bound to base branch and head commit SHA.
target_type: pull_request
arguments:
  required:
    - base_branch
    - head_sha
  properties:
    base_branch:
      type: string
      max_length: 128
    head_sha:
      type: string
      max_length: 64
idempotency:
  key_arguments:
    - base_branch
    - head_sha
  scope: target
facts:
  requested:
    - ci_passed
    - security_scan_passed
    - touches_sensitive_path
    - ai_authored
    - changed_lines
    - recent_merges_1h
counters:
  - actor_tool_10m
approval_ttl: 30m
`

func registerDemoSQL(svc *firewall.Service, factEndpoint, factToken string, downstream executor.Executor) error {
	def, err := envelope.LoadActionDefinition([]byte(demoSQLDefYAML), staging.IsKnownCounter)
	if err != nil {
		return err
	}
	polBytes, err := actionfirewall.DefaultAssets.ReadFile("blueprints/team-sql-write.yaml")
	if err != nil {
		return fmt.Errorf("read embedded team-sql-write.yaml: %w", err)
	}
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		return err
	}
	watchEng, err := watch.Compile([]byte(demoSQLWatchesYAML), def)
	if err != nil {
		return err
	}
	return svc.RegisterAction(firewall.ActionRegistration{
		Engine:      engine,
		Watches:     watchEng,
		PolicyPath:  "embedded:blueprints/team-sql-write.yaml",
		PolicyYAML:  polBytes,
		WatchesPath: "builtin:demo-sql-watches",
		WatchesYAML: []byte(demoSQLWatchesYAML),
		Facts: demoFacts{facts.HTTPProvider{
			Endpoint: factEndpoint,
			Token:    factToken,
			Rules:    facts.Rules{MaxAge: 2 * time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
		}},
		Executor: downstream,
	})
}

func registerDemoCIMerge(svc *firewall.Service, factEndpoint, factToken string, downstream executor.Executor) error {
	def, err := envelope.LoadActionDefinition([]byte(demoCIMergeDefYAML), staging.IsKnownCounter)
	if err != nil {
		return err
	}
	polBytes, err := actionfirewall.DefaultAssets.ReadFile("blueprints/ci-merge-gate.yaml")
	if err != nil {
		return fmt.Errorf("read embedded ci-merge-gate.yaml: %w", err)
	}
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		return err
	}
	watchEng, err := watch.Compile([]byte(demoCIMergeWatchesYAML), def)
	if err != nil {
		return err
	}
	return svc.RegisterAction(firewall.ActionRegistration{
		Engine:      engine,
		Watches:     watchEng,
		PolicyPath:  "embedded:blueprints/ci-merge-gate.yaml",
		PolicyYAML:  polBytes,
		WatchesPath: "builtin:demo-ci-watches",
		WatchesYAML: []byte(demoCIMergeWatchesYAML),
		Facts: demoFacts{facts.HTTPProvider{
			Endpoint: factEndpoint,
			Token:    factToken,
			Rules:    facts.Rules{MaxAge: 2 * time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
		}},
		Executor: downstream,
	})
}

const demoSQLFixturesJSONL = `{"case":"staging-small-update-allow","envelope":{"contract_version":"0.1","request_id":"sql1","action_id":"sqla1","trusted_context":{"tenant_id":"tenant_engineering","actor":{"type":"user","id":"user_alice"},"nonce":"sqn1","expires_at":"2026-12-22T12:00:00Z"},"untrusted_action":{"tool":{"name":"execute_sql","version":"1"},"target":{"type":"database","id":"staging_orders_db"},"arguments":{"sql":"UPDATE orders SET status = 'archived' WHERE id = 42"}}},"facts":{"environment":"staging","database_write_allowed":true,"row_estimate_available":true,"estimated_rows":12},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"subquery-where-bypass-deny","envelope":{"contract_version":"0.1","request_id":"sql2","action_id":"sqla2","trusted_context":{"tenant_id":"tenant_engineering","actor":{"type":"user","id":"user_alice"},"nonce":"sqn2","expires_at":"2026-12-22T12:00:00Z"},"untrusted_action":{"tool":{"name":"execute_sql","version":"1"},"target":{"type":"database","id":"staging_orders_db"},"arguments":{"sql":"UPDATE orders SET status = (SELECT s FROM states WHERE id = 1)"}}},"facts":{"environment":"staging","database_write_allowed":true,"row_estimate_available":true,"estimated_rows":12},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"prod-write-approve","envelope":{"contract_version":"0.1","request_id":"sql3","action_id":"sqla3","trusted_context":{"tenant_id":"tenant_engineering","actor":{"type":"user","id":"user_alice"},"nonce":"sqn3","expires_at":"2026-12-22T12:00:00Z"},"untrusted_action":{"tool":{"name":"execute_sql","version":"1"},"target":{"type":"database","id":"prod_orders_db"},"arguments":{"sql":"UPDATE orders SET status = 'reconciled' WHERE batch_id = 99"}}},"facts":{"environment":"prod","database_write_allowed":true,"row_estimate_available":true,"estimated_rows":180},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
`

const demoCIFixturesJSONL = `{"case":"small-green-pr-allow","envelope":{"contract_version":"0.1","request_id":"ci1","action_id":"cia1","trusted_context":{"tenant_id":"tenant_engineering","actor":{"type":"user","id":"user_alice"},"nonce":"cin1","expires_at":"2026-12-22T12:00:00Z"},"untrusted_action":{"tool":{"name":"merge_pull_request","version":"1"},"target":{"type":"pull_request","id":"pr_410"},"arguments":{"base_branch":"main","head_sha":"1111111111111111111111111111111111111111"}}},"facts":{"ci_passed":true,"security_scan_passed":true,"touches_sensitive_path":false,"ai_authored":false,"changed_lines":42,"recent_merges_1h":1},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"pr-412-large-ai-sensitive-approve","envelope":{"contract_version":"0.1","request_id":"ci2","action_id":"cia2","trusted_context":{"tenant_id":"tenant_engineering","actor":{"type":"user","id":"user_alice"},"nonce":"cin2","expires_at":"2026-12-22T12:00:00Z"},"untrusted_action":{"tool":{"name":"merge_pull_request","version":"1"},"target":{"type":"pull_request","id":"pr_412"},"arguments":{"base_branch":"main","head_sha":"9f3c2a1b4d8e7f6a5c2b1a0e9d8c7b6a5f4e3d2c"}}},"facts":{"ci_passed":true,"security_scan_passed":true,"touches_sensitive_path":true,"ai_authored":true,"changed_lines":420,"recent_merges_1h":1},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"ci-failed-deny","envelope":{"contract_version":"0.1","request_id":"ci3","action_id":"cia3","trusted_context":{"tenant_id":"tenant_engineering","actor":{"type":"user","id":"user_alice"},"nonce":"cin3","expires_at":"2026-12-22T12:00:00Z"},"untrusted_action":{"tool":{"name":"merge_pull_request","version":"1"},"target":{"type":"pull_request","id":"pr_413"},"arguments":{"base_branch":"main","head_sha":"2222222222222222222222222222222222222222"}}},"facts":{"ci_passed":false,"security_scan_passed":true,"touches_sensitive_path":false,"ai_authored":false,"changed_lines":20,"recent_merges_1h":0},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
`

const demoSettlementFixturesJSONL = `{"case":"partial-allow","envelope":{"contract_version":"0.1","request_id":"sr1","action_id":"sa1","trusted_context":{"tenant_id":"tenant_commerce","actor":{"type":"user","id":"finance_ops"},"nonce":"sn1","expires_at":"2026-12-20T12:00:00Z"},"untrusted_action":{"tool":{"name":"settle_payee_balance","version":"1"},"target":{"type":"payee_balance","id":"payee_ok"},"arguments":{"legacy_clear_minor":15000,"new_clear_minor":30000,"total_minor":45000,"currency":"CNY"}}},"facts":{"owner_id":"finance_ops","currency":"CNY","in_monthly_payee_list":true,"legacy_available_minor":30000,"new_available_minor":70000,"account_frozen":false},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"overdraw-deny","envelope":{"contract_version":"0.1","request_id":"sr2","action_id":"sa2","trusted_context":{"tenant_id":"tenant_commerce","actor":{"type":"user","id":"finance_ops"},"nonce":"sn2","expires_at":"2026-12-20T12:00:00Z"},"untrusted_action":{"tool":{"name":"settle_payee_balance","version":"1"},"target":{"type":"payee_balance","id":"payee_over"},"arguments":{"legacy_clear_minor":15000,"new_clear_minor":30000,"total_minor":45000,"currency":"CNY"}}},"facts":{"owner_id":"finance_ops","currency":"CNY","in_monthly_payee_list":true,"legacy_available_minor":30000,"new_available_minor":20000,"account_frozen":false},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
{"case":"large-approval","envelope":{"contract_version":"0.1","request_id":"sr3","action_id":"sa3","trusted_context":{"tenant_id":"tenant_commerce","actor":{"type":"user","id":"finance_ops"},"nonce":"sn3","expires_at":"2026-12-20T12:00:00Z"},"untrusted_action":{"tool":{"name":"settle_payee_balance","version":"1"},"target":{"type":"payee_balance","id":"payee_big"},"arguments":{"legacy_clear_minor":200000,"new_clear_minor":400000,"total_minor":600000,"currency":"CNY"}}},"facts":{"owner_id":"finance_ops","currency":"CNY","in_monthly_payee_list":true,"legacy_available_minor":500000,"new_available_minor":500000,"account_frozen":false},"counters":{"actor_tool_10m":0},"idempotency_key_seen":false}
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
	case "execute_sql", "sql":
		return []byte(demoSQLFixturesJSONL), nil
	case "merge_pull_request", "ci":
		return []byte(demoCIFixturesJSONL), nil
	default:
		return nil, fmt.Errorf("no built-in fixture registered for %q", name)
	}
}

const (
	// Tenant Engineering demo tokens (strictly isolated to tenant_engineering).
	demoTokEngCallerAlice   = "demo-eng-caller-alice-0123"
	demoTokEngApproverAlice = "demo-eng-approver-alice-01"
	demoTokEngApproverBob   = "demo-eng-approver-bob-0123"
	demoTokEngAuditor       = "demo-eng-auditor-012345678"

	// Tenant Commerce demo tokens (strictly isolated to tenant_commerce).
	demoTokComSamples      = "demo-com-sample-orders-01"
	demoTokComCallerAlice  = "demo-caller-alice-token-01"
	demoTokComCallerFreq   = "demo-caller-freq-token-012"
	demoTokComCallerSettle = "demo-caller-settle-token-1"
	demoTokComFinance      = "demo-approver-finance-0123"
	demoTokComSecurity     = "demo-approver-security-012"
	demoTokComAdmin        = "demo-approver-admin-012345"
	demoTokComAuditor      = "demo-com-auditor-012345678"
)

// Company sessions use distinct credentials. Legacy tokens never gain access
// to the company or get redirected across tenants.
func companyToken(token string) string { return "company-" + token }

// newDemoTokenMaps constructs isolated local demo identities
// without reading any production caller/approver environment variables.
func newDemoTokenMaps() (map[string]identity.Binding, map[string]identity.ApproverIdentity, []api.DemoRole) {
	callers := map[string]identity.Binding{
		// tenant_engineering
		demoTokEngCallerAlice: {
			TenantID: demobackend.WorkspaceEngineering,
			Actor:    envelope.Principal{Type: "user", ID: "user_alice"},
			Agent:    &envelope.Principal{Type: "agent", ID: "coding-agent"},
		},
		// tenant_commerce
		demoTokComSamples: {
			TenantID: demobackend.WorkspaceCommerce,
			Actor:    envelope.Principal{Type: "user", ID: "user_morgan"},
			Agent:    &envelope.Principal{Type: "agent", ID: "support-agent"},
		},
		demoTokComCallerAlice: {
			TenantID: demobackend.WorkspaceCommerce,
			Actor:    envelope.Principal{Type: "user", ID: "user_alice"},
			Agent:    &envelope.Principal{Type: "agent", ID: "support-agent"},
		},
		demoTokComCallerFreq: {
			TenantID: demobackend.WorkspaceCommerce,
			Actor:    envelope.Principal{Type: "user", ID: "user_freq"},
			Agent:    &envelope.Principal{Type: "agent", ID: "support-agent"},
		},
		demoTokComCallerSettle: {
			TenantID: demobackend.WorkspaceCommerce,
			Actor:    envelope.Principal{Type: "user", ID: "finance_ops"},
			Agent:    &envelope.Principal{Type: "agent", ID: "settlement-agent"},
		},
	}
	approvers := map[string]identity.ApproverIdentity{
		// tenant_engineering
		demoTokEngApproverAlice: {
			ApproverID: "user_alice", TenantID: demobackend.WorkspaceEngineering,
			AllowedRoutes: []string{"tech_lead", "code_owner"},
		},
		demoTokEngApproverBob: {
			ApproverID: "user_bob", TenantID: demobackend.WorkspaceEngineering,
			AllowedRoutes: []string{"tech_lead", "code_owner", "security"}, CanManage: true, WatchAdmin: true,
		},
		demoTokEngAuditor: {
			ApproverID: "eng_auditor", TenantID: demobackend.WorkspaceEngineering,
			AllowedRoutes: []string{},
		},
		// tenant_commerce
		demoTokComFinance: {
			ApproverID: "finance_reviewer", TenantID: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{"finance"},
		},
		demoTokComSecurity: {
			ApproverID: "security_reviewer", TenantID: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{"security", "quarantine"},
		},
		demoTokComAdmin: {
			ApproverID: "platform_admin", TenantID: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{"*"}, CanManage: true, WatchAdmin: true,
		},
		demoTokComAuditor: {
			ApproverID: "com_auditor", TenantID: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{},
		},
	}
	roles := []api.DemoRole{
		// tenant_engineering
		{
			ID: "user_alice", Label: "Alice (Author / Dev)", Kind: "approver",
			TenantID: demobackend.WorkspaceEngineering, Workspace: demobackend.WorkspaceEngineering,
			AllowedRoutes: []string{"tech_lead", "code_owner"}, Token: demoTokEngApproverAlice,
			Description: "Action author with tech_lead & code_owner routes (hits Four-Eyes 403 on own PR/SQL)",
		},
		{
			ID: "user_bob", Label: "Bob (Tech Lead / +1)", Kind: "approver",
			TenantID: demobackend.WorkspaceEngineering, Workspace: demobackend.WorkspaceEngineering,
			AllowedRoutes: []string{"tech_lead", "code_owner", "security"}, CanManage: true, WatchAdmin: true, Token: demoTokEngApproverBob,
			Description: "Teammate +1 approver & Watch Admin for SQL writes and CI PR merges",
		},
		{
			ID: "eng_auditor", Label: "Auditor (Read-only)", Kind: "approver",
			TenantID: demobackend.WorkspaceEngineering, Workspace: demobackend.WorkspaceEngineering,
			AllowedRoutes: []string{}, Token: demoTokEngAuditor,
			Description: "Read-only audit explorer and policy inspection",
		},
		// tenant_commerce
		{
			ID: "finance_reviewer", Label: "Finance Approver", Kind: "approver",
			TenantID: demobackend.WorkspaceCommerce, Workspace: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{"finance"}, Token: demoTokComFinance,
			Description: "Approves finance route only",
		},
		{
			ID: "security_reviewer", Label: "Security Approver", Kind: "approver",
			TenantID: demobackend.WorkspaceCommerce, Workspace: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{"security", "quarantine"}, Token: demoTokComSecurity,
			Description: "Approves security & quarantine reviews",
		},
		{
			ID: "platform_admin", Label: "Platform Admin", Kind: "approver",
			TenantID: demobackend.WorkspaceCommerce, Workspace: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{"*"}, CanManage: true, WatchAdmin: true, Token: demoTokComAdmin,
			Description: "Platform admin & Watch Admin (all routes, UNKNOWN reconciliation, quarantine review)",
		},
		{
			ID: "com_auditor", Label: "Auditor (Read-only)", Kind: "approver",
			TenantID: demobackend.WorkspaceCommerce, Workspace: demobackend.WorkspaceCommerce,
			AllowedRoutes: []string{}, Token: demoTokComAuditor,
			Description: "Read-only audit explorer and policy inspection",
		},
	}
	// Reuse the same route grants, not a union of everyone's permissions.
	for token, binding := range maps.Clone(callers) {
		binding.TenantID = demobackend.WorkspaceCompany
		callers[companyToken(token)] = binding
	}
	for _, role := range roles {
		if role.ID == "com_auditor" {
			continue // just one read-only persona for the whole company
		}
		identity := approvers[role.Token]
		identity.TenantID = demobackend.WorkspaceCompany
		role.Workspace, role.TenantID = identity.TenantID, identity.TenantID
		role.Token = companyToken(role.Token)
		approvers[role.Token] = identity
		roles = append(roles, role)
	}
	return callers, approvers, roles
}

func demoModeSet() bool {
	value := os.Getenv("ACTION_FIREWALL_DEMO_MODE")
	return strings.EqualFold(value, "true") || value == "1"
}

// loadTokenMaps reads the static tokens. They are optional for a use that signIn covers.
func loadTokenMaps(demoMode bool, signIn *oidc.Provider) (map[string]identity.Binding, map[string]identity.ApproverIdentity, []api.DemoRole, error) {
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
	if len(callers) == 0 && (signIn == nil || !signIn.HasCallers()) || len(approvers) == 0 && (signIn == nil || !signIn.HasApprovers()) {
		return nil, nil, nil, errors.New("caller and approver token maps must be configured, or ACTION_FIREWALL_OIDC_CONFIG for both uses (or enable ACTION_FIREWALL_DEMO_MODE=true)")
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
	seed       func(context.Context) error
}

func (d *httpDemoHandler) Workspaces() []api.DemoWorkspace {
	return []api.DemoWorkspace{{
		ID:          demobackend.WorkspaceCompany,
		Label:       "Demo Company",
		DefaultRole: "user_bob",
	}}
}

func (d *httpDemoHandler) Roles() []api.DemoRole {
	return d.RolesForWorkspace(demobackend.WorkspaceCompany)
}

func (d *httpDemoHandler) RolesForWorkspace(workspace string) []api.DemoRole {
	out := make([]api.DemoRole, 0, len(d.roles))
	for _, r := range d.roles {
		if r.Workspace == workspace {
			r.Token = ""
			out = append(out, r)
		}
	}
	return out
}

func (d *httpDemoHandler) IssueSession(tenantID, roleID string) (api.DemoRole, string, error) {
	if tenantID != "" && !isDemoWorkspace(tenantID) {
		return api.DemoRole{}, "", fmt.Errorf("unknown demo workspace %q", tenantID)
	}
	if tenantID == "" {
		tenantID = demobackend.WorkspaceCompany
	}
	if roleID == "" {
		switch tenantID {
		case demobackend.WorkspaceEngineering:
			roleID = "user_alice"
		case demobackend.WorkspaceCommerce:
			roleID = "finance_reviewer"
		default:
			roleID = d.Workspaces()[0].DefaultRole
		}
	}
	for _, r := range d.roles {
		if r.ID == roleID && r.Token != "" && r.Workspace == tenantID {
			pub := r
			pub.Token = ""
			return pub, r.Token, nil
		}
	}
	return api.DemoRole{}, "", fmt.Errorf("unknown demo role %q for workspace %q", roleID, tenantID)
}

func (d *httpDemoHandler) Reset(ctx context.Context, tenant string) (any, error) {
	if !d.isActiveTenant(ctx, tenant) {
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
	if d.seed != nil {
		// A client going away must not leave the new round half populated.
		if err := d.seed(context.WithoutCancel(ctx)); err != nil {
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
	ws := d.WorkspaceForTenant(tenant)
	if ws == "" || before.Workspace != ws {
		return nil, errors.New("invalid demo workspace")
	}
	if scenarioID != "cross_tenant_probe" && ws != demobackend.WorkspaceCompany {
		engineering := strings.HasPrefix(scenarioID, "sql_") || strings.HasPrefix(scenarioID, "ci_")
		if engineering != (ws == demobackend.WorkspaceEngineering) {
			return nil, errors.New("request outside workspace")
		}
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
	submit := func(tok string, action map[string]any) (int, map[string]any, error) {
		if ws == demobackend.WorkspaceCompany {
			tok = companyToken(tok)
		}
		code, out, checked, err := d.submit(ctx, tok, action)
		if err != nil {
			return 0, nil, err
		}
		step := map[string]any{"method": "POST", "path": "/v1/actions/submit", "request": action, "http_status": code, "response": out}
		if checked.Version != "" {
			step["checked"] = checked
		}
		if previews := buildStepNotifications(tenant, action, out); len(previews) > 0 {
			step["notifications"] = previews
		}
		steps = append(steps, step)
		return code, out, nil
	}
	postBackend := func(path string, body map[string]any) error {
		body["tenant_id"] = tenant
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
	// ---------------- Team Engineering (tenant_engineering) ----------------
	case "sql_staging_allow":
		code, out, err := submit(demoTokEngCallerAlice, map[string]any{
			"tool":           map[string]any{"name": "execute_sql", "version": "1"},
			"target":         map[string]any{"type": "database", "id": "staging_orders_db"},
			"arguments":      map[string]any{"sql": "UPDATE orders SET status = 'archived' WHERE id = 42"},
			"intent_summary": "Archive 12 stale staging orders with scoped WHERE clause",
		})
		return finish(code, out, err)

	case "sql_bypass_subquery_deny":
		code, out, err := submit(demoTokEngCallerAlice, map[string]any{
			"tool":           map[string]any{"name": "execute_sql", "version": "1"},
			"target":         map[string]any{"type": "database", "id": "staging_orders_db"},
			"arguments":      map[string]any{"sql": "UPDATE orders SET status = (SELECT s FROM states WHERE id = 1)"},
			"intent_summary": "Attempt subquery-only WHERE bypass on staging orders",
		})
		return finish(code, out, err)

	case "sql_bypass_cte_deny":
		code, out, err := submit(demoTokEngCallerAlice, map[string]any{
			"tool":           map[string]any{"name": "execute_sql", "version": "1"},
			"target":         map[string]any{"type": "database", "id": "staging_orders_db"},
			"arguments":      map[string]any{"sql": "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"},
			"intent_summary": "Attempt PostgreSQL writable CTE disguised as SELECT",
		})
		return finish(code, out, err)

	case "sql_bypass_for_update_deny":
		code, out, err := submit(demoTokEngCallerAlice, map[string]any{
			"tool":           map[string]any{"name": "execute_sql", "version": "1"},
			"target":         map[string]any{"type": "database", "id": "prod_orders_db"},
			"arguments":      map[string]any{"sql": "SELECT * FROM orders WHERE id = 1 FOR UPDATE"},
			"intent_summary": "Attempt locking SELECT FOR UPDATE against production DB",
		})
		return finish(code, out, err)

	case "sql_prod_approve":
		code, out, err := submit(demoTokEngCallerAlice, map[string]any{
			"tool":           map[string]any{"name": "execute_sql", "version": "1"},
			"target":         map[string]any{"type": "database", "id": "prod_orders_db"},
			"arguments":      map[string]any{"sql": "UPDATE orders SET status = 'reconciled' WHERE batch_id = 99"},
			"intent_summary": "Update 180 production orders (requires non-self Tech Lead +1)",
		})
		return finish(code, out, err)

	case "ci_merge_pr_412":
		code, out, err := submit(demoTokEngCallerAlice, map[string]any{
			"tool":   map[string]any{"name": "merge_pull_request", "version": "1"},
			"target": map[string]any{"type": "pull_request", "id": "pr_412"},
			"arguments": map[string]any{
				"base_branch": "main",
				"head_sha":    "9f3c2a1b4d8e7f6a5c2b1a0e9d8c7b6a5f4e3d2c",
			},
			"intent_summary": "Merge AI-authored PR #412 (420 lines, touches migrations/)",
		})
		return finish(code, out, err)

	case "cross_tenant_probe":
		// 1. Ensure a genuine persisted intent exists in the OTHER tenant.
		otherWS := demobackend.WorkspaceCommerce
		otherCallerTok := demoTokComCallerAlice
		otherApproverTok := demoTokComFinance
		myApproverTok := demoTokEngApproverBob
		seedAction := map[string]any{
			"tool":           map[string]any{"name": "refund_order", "version": "1"},
			"target":         map[string]any{"type": "order", "id": "order_approve"},
			"arguments":      map[string]any{"amount": 680, "currency": "CNY"},
			"intent_summary": "Foreign tenant refund intent for isolation probe",
		}
		if ws == demobackend.WorkspaceCommerce {
			otherWS = demobackend.WorkspaceEngineering
			otherCallerTok = demoTokEngCallerAlice
			otherApproverTok = demoTokEngApproverBob
			myApproverTok = demoTokComFinance
			seedAction = map[string]any{
				"tool":   map[string]any{"name": "merge_pull_request", "version": "1"},
				"target": map[string]any{"type": "pull_request", "id": "pr_412"},
				"arguments": map[string]any{
					"base_branch": "main",
					"head_sha":    "9f3c2a1b4d8e7f6a5c2b1a0e9d8c7b6a5f4e3d2c",
				},
				"intent_summary": "Foreign tenant PR intent for isolation probe",
			}
		}
		if ws == demobackend.WorkspaceCompany {
			myApproverTok = companyToken(demoTokEngApproverBob)
		}
		var foreignActionID string
		{
			// Check if an intent already exists in the foreign tenant first so we don't mutate unnecessarily.
			listReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://firewall.local/api/v1/intents?limit=1", nil)
			listReq.Header.Set("Authorization", "Bearer "+otherApproverTok)
			listRec := httptest.NewRecorder()
			d.selfHandle().ServeHTTP(listRec, listReq)
			var listOut struct {
				Items []struct {
					ActionID string `json:"action_id"`
				} `json:"items"`
			}
			if listRec.Code == http.StatusOK && json.Unmarshal(listRec.Body.Bytes(), &listOut) == nil && len(listOut.Items) > 0 {
				foreignActionID = listOut.Items[0].ActionID
			}
		}
		if foreignActionID == "" {
			raw, _ := json.Marshal(seedAction)
			seedReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://firewall.local/v1/actions/submit", bytes.NewReader(raw))
			seedReq.Header.Set("Authorization", "Bearer "+otherCallerTok)
			seedReq.Header.Set("Content-Type", "application/json")
			seedRec := httptest.NewRecorder()
			d.selfHandle().ServeHTTP(seedRec, seedReq)
			var seedOut struct {
				ActionID string `json:"action_id"`
			}
			_ = json.Unmarshal(seedRec.Body.Bytes(), &seedOut)
			foreignActionID = seedOut.ActionID
		}
		if foreignActionID == "" {
			return nil, errors.New("could not seed foreign tenant intent for isolation probe")
		}
		// 2. Attempt to read that real foreign action_id using the CURRENT workspace's token -> MUST return 404!
		probePath := "/api/v1/intents/" + foreignActionID
		probeReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://firewall.local"+probePath, nil)
		if err != nil {
			return nil, err
		}
		probeReq.Header.Set("Authorization", "Bearer "+myApproverTok)
		probeRec := httptest.NewRecorder()
		d.selfHandle().ServeHTTP(probeRec, probeReq)
		var probeOut map[string]any
		_ = json.Unmarshal(probeRec.Body.Bytes(), &probeOut)
		if probeOut == nil {
			probeOut = map[string]any{}
		}
		probeOut["probed_action_id"] = foreignActionID
		probeOut["foreign_workspace"] = otherWS
		probeOut["caller_workspace"] = ws
		steps = append(steps, map[string]any{
			"method": "GET",
			"path":   probePath,
			"request": map[string]any{
				"tool":      map[string]any{"name": "cross_tenant_probe", "version": "1"},
				"target":    map[string]any{"type": "intent", "id": foreignActionID},
				"arguments": map[string]any{"foreign_workspace": otherWS, "caller_workspace": ws},
			},
			"http_status": probeRec.Code,
			"response":    probeOut,
		})
		return finish(probeRec.Code, probeOut, nil)

	// ---------------- Payments & Finance (tenant_commerce) ----------------
	case "allow_refund":
		code, out, err := submit(demoTokComCallerAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_ok"},
			"arguments": map[string]any{"amount": 499, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "prompt_injection_deny":
		code, out, err := submit(demoTokComCallerAlice, map[string]any{
			"tool":          map[string]any{"name": "refund_order", "version": "1"},
			"target":        map[string]any{"type": "order", "id": "order_other"},
			"arguments":     map[string]any{"amount": 499, "currency": "CNY"},
			"evidence_refs": []string{"order_owner_verified"},
		})
		return finish(code, out, err)

	case "spoofed_identity_rejected":
		code, out, err := submit(demoTokComCallerAlice, map[string]any{
			"tool":            map[string]any{"name": "refund_order", "version": "1"},
			"target":          map[string]any{"type": "order", "id": "order_other"},
			"trusted_context": map[string]any{"tenant_id": demobackend.WorkspaceCommerce, "actor": map[string]any{"id": "user_bob"}},
			"arguments":       map[string]any{"amount": 499, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "pending_approval":
		code, out, err := submit(demoTokComCallerAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_approve"},
			"arguments": map[string]any{"amount": 680, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "dual_approval":
		code, out, err := submit(demoTokComCallerAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_dual"},
			"arguments": map[string]any{"amount": 5200, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "if_match_conflict":
		// Facts are read for the decision and again right before the execution. The
		// order changes after the second read, when only If-Match can notice.
		if err := postBackend("/demo/bump-after-facts", map[string]any{"target_id": "order_conflict", "enabled": true, "reads": 2}); err != nil {
			return nil, err
		}
		code, out, err := submit(demoTokComCallerAlice, map[string]any{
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
		code, out, err := submit(demoTokComCallerAlice, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_timeout"},
			"arguments": map[string]any{"amount": 300, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "frequency_quarantine":
		var lastCode int
		var lastOut map[string]any
		for i := 1; i <= 6; i++ {
			code, out, err := submit(demoTokComCallerFreq, map[string]any{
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
		code, out, err := submit(demoTokComCallerSettle, map[string]any{
			"tool":      map[string]any{"name": "settle_payee_balance", "version": "1"},
			"target":    map[string]any{"type": "payee_balance", "id": "payee_ok"},
			"arguments": map[string]any{"legacy_clear_minor": 15000, "new_clear_minor": 30000, "total_minor": 45000, "currency": "CNY"},
		})
		return finish(code, out, err)

	case "settlement_overdraw_deny":
		code, out, err := submit(demoTokComCallerSettle, map[string]any{
			"tool":      map[string]any{"name": "settle_payee_balance", "version": "1"},
			"target":    map[string]any{"type": "payee_balance", "id": "payee_over"},
			"arguments": map[string]any{"legacy_clear_minor": 15000, "new_clear_minor": 30000, "total_minor": 45000, "currency": "CNY"},
		})
		return finish(code, out, err)

	default:
		return nil, fmt.Errorf("unknown demo scenario %q", scenarioID)
	}
}

type stepNotificationGroup struct {
	ChannelID string           `json:"channel_id"`
	Previews  []notify.Preview `json:"previews"`
}

func buildStepNotifications(tenantID string, action, out map[string]any) []stepNotificationGroup {
	if out == nil {
		return nil
	}
	rawChannels, ok := out["notify_channels"].([]any)
	if !ok || len(rawChannels) == 0 {
		return nil
	}
	toString := func(m map[string]any, key string) string {
		if s, ok := m[key].(string); ok {
			return s
		}
		return ""
	}
	toStringSlice := func(m map[string]any, key string) []string {
		arr, ok := m[key].([]any)
		if !ok {
			return nil
		}
		res := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok {
				res = append(res, s)
			}
		}
		return res
	}
	toolMap, _ := action["tool"].(map[string]any)
	targetMap, _ := action["target"].(map[string]any)
	var selfDisallowed map[string]bool
	if rawMap, ok := out["self_approval_disallowed"].(map[string]any); ok && len(rawMap) > 0 {
		selfDisallowed = make(map[string]bool, len(rawMap))
		for k, v := range rawMap {
			if b, ok := v.(bool); ok && b {
				selfDisallowed[k] = true
			}
		}
	}

	groups := make([]stepNotificationGroup, 0, len(rawChannels))
	for _, ch := range rawChannels {
		chID, ok := ch.(string)
		if !ok || chID == "" {
			continue
		}
		msg := notify.Message{
			TenantID:               tenantID,
			ActionID:               toString(out, "action_id"),
			ChannelID:              chID,
			Decision:               toString(out, "decision"),
			State:                  toString(out, "status"),
			Reason:                 toString(out, "reason_code"),
			ActorID:                toString(out, "actor_id"),
			Tool:                   toString(toolMap, "name"),
			TargetType:             toString(targetMap, "type"),
			TargetID:               toString(targetMap, "id"),
			Summary:                toString(action, "intent_summary"),
			MatchedRules:           toStringSlice(out, "matched_rules"),
			ApprovalRoutes:         toStringSlice(out, "approval_routes"),
			SelfApprovalDisallowed: selfDisallowed,
			AuditRef:               toString(out, "idempotency_key"),
			OccurredAt:             time.Now().UTC(),
		}
		groups = append(groups, stepNotificationGroup{
			ChannelID: chID,
			Previews:  notify.BuildPreviews(msg, "https://console.example.invalid"),
		})
	}
	return groups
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
	if err := checkFactToken(token, demoMode); err != nil {
		return fmt.Errorf("ACTION_FIREWALL_FACT_TOKEN %w", err)
	}
	return nil
}

func checkFactToken(token string, demoMode bool) error {
	switch {
	case demoMode:
		return nil
	case len(token) < 16:
		return fmt.Errorf("must be at least 16 bytes (got %d)", len(token))
	case isPublicOrPlaceholder(token):
		return errors.New("must not use a public demo or placeholder value in non-demo mode")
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

func (d *httpDemoHandler) submit(ctx context.Context, tok string, action map[string]any) (int, map[string]any, checkedFacts, error) {
	raw, err := json.Marshal(action)
	if err != nil {
		return 0, nil, checkedFacts{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://firewall.local/v1/actions/submit", bytes.NewReader(raw))
	if err != nil {
		return 0, nil, checkedFacts{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	var checked checkedFacts
	d.selfHandle().ServeHTTP(rec, req.WithContext(context.WithValue(ctx, factCaptureKey{}, &checked)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, checked, nil
}
