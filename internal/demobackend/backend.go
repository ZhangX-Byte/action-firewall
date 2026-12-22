// Package demobackend provides the isolated, in-memory downstream business
// service reused by both `cmd/demo-backend` (Docker Compose) and
// `action-firewall demo` (single-binary zero-dependency trial).
//
// It implements four synthetic demo tools across two isolated demo workspaces:
//   - tenant_engineering:
//   - execute_sql: shared staging/prod DB writes with authoritative row estimates
//   - merge_pull_request: CI PR merge gate with authoritative check & diff facts
//   - tenant_commerce:
//   - refund_order: customer order refunds with ownership, return & version checks
//   - settle_payee_balance: cross-system partial settlement with balance guards
//
// It is strictly a demo helper and is never imported by any core kernel package.
package demobackend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
)

const (
	WorkspaceEngineering = "tenant_engineering"
	WorkspaceCommerce    = "tenant_commerce"
)

// OrderRecord represents one demo order target (tenant_commerce).
type OrderRecord struct {
	OwnerID        string `json:"owner_id"`
	Currency       string `json:"currency"`
	PaidAmount     int64  `json:"paid_amount"`
	RefundedAmount int64  `json:"refunded_amount"`
	ReturnReceived bool   `json:"return_received"`
	Version        int    `json:"version"`
}

// PayeeAccount represents one demo payee balance target (tenant_commerce).
type PayeeAccount struct {
	OwnerID              string `json:"owner_id"`
	Currency             string `json:"currency"`
	InMonthlyPayeeList   bool   `json:"in_monthly_payee_list"`
	LegacyAvailableMinor int64  `json:"legacy_available_minor"`
	NewAvailableMinor    int64  `json:"new_available_minor"`
	AccountFrozen        bool   `json:"account_frozen"`
	Version              int    `json:"version"`
}

// DatabaseTarget represents one demo database target (tenant_engineering).
type DatabaseTarget struct {
	Environment          string `json:"environment"`
	DatabaseWriteAllowed bool   `json:"database_write_allowed"`
	RowEstimateAvailable bool   `json:"row_estimate_available"`
	EstimatedRows        int64  `json:"estimated_rows"`
	RowsUpdated          int64  `json:"rows_updated"`
	Version              int    `json:"version"`
}

// PullRequestTarget represents one demo PR merge target (tenant_engineering).
type PullRequestTarget struct {
	Title                string `json:"title"`
	BaseBranch           string `json:"base_branch"`
	HeadSHA              string `json:"head_sha"`
	AIAuthored           bool   `json:"ai_authored"`
	ChangedLines         int64  `json:"changed_lines"`
	TouchesSensitivePath bool   `json:"touches_sensitive_path"`
	CIPassed             bool   `json:"ci_passed"`
	SecurityScanPassed   bool   `json:"security_scan_passed"`
	RecentMerges1h       int64  `json:"recent_merges_1h"`
	Status               string `json:"status"` // "open" | "merged"
	CIExitCode           int    `json:"ci_exit_code"`
	Version              int    `json:"version"`
}

// Backend serves POST /facts, POST /execute (with If-Match 409 conflict checks),
// and demo control endpoints over HTTP.
type Backend struct {
	factToken  string
	credSecret []byte

	mu              sync.Mutex
	prefix          string
	engTenant       string
	comTenant       string
	round           uint64
	orders          map[string]OrderRecord
	payees          map[string]PayeeAccount
	databases       map[string]DatabaseTarget
	pullRequests    map[string]PullRequestTarget
	receipts        map[string]json.RawMessage
	attempts        map[string]bool
	simulateTimeout map[string]bool
	bumpAfterFacts  map[string]bool
}

// New constructs a Backend pre-populated with both isolated demo workspaces.
func New(factToken string, credSecret []byte) *Backend {
	b := &Backend{
		factToken:  factToken,
		credSecret: append([]byte(nil), credSecret...),
	}
	b.Reset()
	return b
}

func key(tenantID, id string) string { return tenantID + "\x00" + id }

// Reset restores all demo targets, receipts, attempts, and fault injections
// across both isolated workspaces (advancing round suffixes when NewWithRounds is used).
func (b *Backend) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.round++
	b.engTenant = WorkspaceEngineering
	b.comTenant = WorkspaceCommerce
	if b.prefix != "" {
		b.engTenant = fmt.Sprintf("%s%d_eng", b.prefix, b.round)
		b.comTenant = fmt.Sprintf("%s%d_com", b.prefix, b.round)
	}
	com := b.comTenant
	eng := b.engTenant

	b.orders = map[string]OrderRecord{
		key(com, "order_ok"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(com, "order_other"): {
			OwnerID: "user_bob", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(com, "order_approve"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 2000, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(com, "order_conflict"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 2000, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(com, "order_dual"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 8000, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(com, "order_timeout"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(com, "order_freq_1"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(com, "order_freq_2"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(com, "order_freq_3"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(com, "order_freq_4"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(com, "order_freq_5"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(com, "order_freq_6"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
	}
	b.payees = map[string]PayeeAccount{
		key(com, "payee_ok"): {
			OwnerID: "finance_ops", Currency: "CNY", InMonthlyPayeeList: true,
			LegacyAvailableMinor: 30000, NewAvailableMinor: 70000, Version: 1,
		},
		key(com, "payee_over"): {
			OwnerID: "finance_ops", Currency: "CNY", InMonthlyPayeeList: true,
			LegacyAvailableMinor: 30000, NewAvailableMinor: 20000, Version: 1,
		},
	}
	b.databases = map[string]DatabaseTarget{
		key(eng, "staging_orders_db"): {
			Environment:          "staging",
			DatabaseWriteAllowed: true,
			RowEstimateAvailable: true,
			EstimatedRows:        12,
			RowsUpdated:          0,
			Version:              1,
		},
		key(eng, "prod_orders_db"): {
			Environment:          "prod",
			DatabaseWriteAllowed: true,
			RowEstimateAvailable: true,
			EstimatedRows:        180,
			RowsUpdated:          0,
			Version:              1,
		},
	}
	b.pullRequests = map[string]PullRequestTarget{
		key(eng, "pr_412"): {
			Title:                "Migrate ledger index & settlement writer",
			BaseBranch:           "main",
			HeadSHA:              "9f3c2a1b4d8e7f6a5c2b1a0e9d8c7b6a5f4e3d2c",
			AIAuthored:           true,
			ChangedLines:         420,
			TouchesSensitivePath: true,
			CIPassed:             true,
			SecurityScanPassed:   true,
			RecentMerges1h:       1,
			Status:               "open",
			CIExitCode:           10,
			Version:              1,
		},
	}
	b.receipts = make(map[string]json.RawMessage)
	b.attempts = make(map[string]bool)
	b.simulateTimeout = make(map[string]bool)
	b.bumpAfterFacts = make(map[string]bool)
}

// Handler returns the HTTP mux exposing facts, execute, health, and demo control routes.
func (b *Backend) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.Handle("POST /facts", facts.Handler(b.factToken, b.lookupFacts))
	mux.HandleFunc("POST /execute", b.handleExecute)
	mux.HandleFunc("GET /demo/state", b.control(b.handleState))
	mux.HandleFunc("GET /demo/round", b.control(b.handleRound))
	mux.HandleFunc("POST /demo/reset", b.control(b.handleReset))
	mux.HandleFunc("POST /demo/bump-version", b.control(b.handleBumpVersion))
	mux.HandleFunc("POST /demo/bump-after-facts", b.control(b.handleBumpAfterFacts))
	mux.HandleFunc("POST /demo/simulate-timeout", b.control(b.handleSimulateTimeout))
	return mux
}

func (b *Backend) lookupFacts(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := key(q.TenantID, q.Target.ID)
	var all map[string]any
	var srcVersion string
	switch q.Target.Type {
	case "order":
		o, ok := b.orders[k]
		if !ok {
			return facts.Snapshot{}, errors.New("order not found")
		}
		all = map[string]any{
			"owner_id":        o.OwnerID,
			"currency":        o.Currency,
			"paid_amount":     o.PaidAmount,
			"refunded_amount": o.RefundedAmount,
			"return_received": o.ReturnReceived,
		}
		srcVersion = fmt.Sprintf("orders-api-v%d", o.Version)
		if b.bumpAfterFacts[q.Target.ID] {
			delete(b.bumpAfterFacts, q.Target.ID)
			o.Version++
			b.orders[k] = o
		}
	case "payee_balance":
		p, ok := b.payees[k]
		if !ok {
			return facts.Snapshot{}, errors.New("payee not found")
		}
		all = map[string]any{
			"owner_id":               p.OwnerID,
			"currency":               p.Currency,
			"in_monthly_payee_list":  p.InMonthlyPayeeList,
			"legacy_available_minor": p.LegacyAvailableMinor,
			"new_available_minor":    p.NewAvailableMinor,
			"account_frozen":         p.AccountFrozen,
		}
		srcVersion = fmt.Sprintf("settlement-api-v%d", p.Version)
		if b.bumpAfterFacts[q.Target.ID] {
			delete(b.bumpAfterFacts, q.Target.ID)
			p.Version++
			b.payees[k] = p
		}
	case "database":
		dbTarget, ok := b.databases[k]
		if !ok {
			return facts.Snapshot{}, errors.New("database target not found")
		}
		all = map[string]any{
			"environment":            dbTarget.Environment,
			"database_write_allowed": dbTarget.DatabaseWriteAllowed,
			"row_estimate_available": dbTarget.RowEstimateAvailable,
			"estimated_rows":         dbTarget.EstimatedRows,
		}
		srcVersion = fmt.Sprintf("db-meta-v%d", dbTarget.Version)
		if b.bumpAfterFacts[q.Target.ID] {
			delete(b.bumpAfterFacts, q.Target.ID)
			dbTarget.Version++
			b.databases[k] = dbTarget
		}
	case "pull_request":
		pr, ok := b.pullRequests[k]
		if !ok {
			return facts.Snapshot{}, errors.New("pull request not found")
		}
		all = map[string]any{
			"ci_passed":              pr.CIPassed,
			"security_scan_passed":   pr.SecurityScanPassed,
			"touches_sensitive_path": pr.TouchesSensitivePath,
			"ai_authored":            pr.AIAuthored,
			"changed_lines":          pr.ChangedLines,
			"recent_merges_1h":       pr.RecentMerges1h,
		}
		srcVersion = fmt.Sprintf("github-pr-v%d", pr.Version)
		if b.bumpAfterFacts[q.Target.ID] {
			delete(b.bumpAfterFacts, q.Target.ID)
			pr.Version++
			b.pullRequests[k] = pr
		}
	default:
		return facts.Snapshot{}, fmt.Errorf("unsupported target type %q", q.Target.Type)
	}
	selected := make(map[string]any, len(q.RequestedFacts))
	for _, name := range q.RequestedFacts {
		v, ok := all[name]
		if !ok {
			return facts.Snapshot{}, fmt.Errorf("unknown fact %q", name)
		}
		selected[name] = v
	}
	snap := facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         selected,
		SourceVersion: srcVersion,
		ObservedAt:    time.Now().UTC(),
	}
	hash, err := facts.Hash(snap)
	if err != nil {
		return facts.Snapshot{}, err
	}
	snap.SnapshotHash = hash
	return snap, nil
}

func (b *Backend) handleExecute(w http.ResponseWriter, r *http.Request) {
	scope, err := executor.VerifyCredential(b.credSecret, r.Header.Get("Authorization"), time.Now().UTC())
	if err != nil {
		http.Error(w, "invalid execution credential", http.StatusUnauthorized)
		return
	}
	var req executor.HTTPRequestBody
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if scope.TenantID != req.TenantID || scope.ActionID != req.ActionID || scope.AttemptID != req.AttemptID ||
		scope.Tool != req.Tool.Name || scope.Target != req.Target || scope.ActionHash != req.ActionHash {
		http.Error(w, "credential scope mismatch", http.StatusForbidden)
		return
	}
	idemHeader := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemHeader == "" || idemHeader != req.IdempotencyKey {
		http.Error(w, "missing or mismatched Idempotency-Key", http.StatusBadRequest)
		return
	}
	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	if ifMatch == "" {
		http.Error(w, "missing If-Match precondition", http.StatusBadRequest)
		return
	}

	b.mu.Lock()
	if req.TenantID != b.comTenant && req.TenantID != b.engTenant {
		b.mu.Unlock()
		http.Error(w, "inactive demo round", http.StatusForbidden)
		return
	}
	if b.attempts[req.AttemptID] {
		b.mu.Unlock()
		http.Error(w, "one-time execution credential replayed", http.StatusForbidden)
		return
	}
	b.attempts[req.AttemptID] = true

	if b.simulateTimeout[req.Target.ID] {
		b.mu.Unlock()
		// Return 504 Gateway Timeout to deterministically trigger UNKNOWN on the firewall.
		http.Error(w, "downstream gateway timeout", http.StatusGatewayTimeout)
		return
	}
	receiptKey := req.TenantID + "\x00" + req.IdempotencyKey
	if existing, ok := b.receipts[receiptKey]; ok {
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(existing)
		return
	}

	var receipt json.RawMessage
	switch req.Tool.Name {
	case "refund_order":
		receipt, err = b.applyRefundLocked(req, ifMatch)
	case "settle_payee_balance":
		receipt, err = b.applySettlementLocked(req, ifMatch)
	case "execute_sql":
		receipt, err = b.applySQLLocked(req, ifMatch)
	case "merge_pull_request", "merge_pr":
		receipt, err = b.applyMergePRLocked(req, ifMatch)
	default:
		b.mu.Unlock()
		http.Error(w, "unsupported tool", http.StatusBadRequest)
		return
	}
	if err != nil {
		b.mu.Unlock()
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	b.receipts[receiptKey] = receipt
	b.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(receipt)
}

func (b *Backend) applyRefundLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
	k := key(req.TenantID, req.Target.ID)
	o, ok := b.orders[k]
	if !ok {
		return nil, errors.New("order not found")
	}
	curVer := fmt.Sprintf("orders-api-v%d", o.Version)
	if ifMatch != curVer {
		return nil, fmt.Errorf("If-Match %q does not match %q", ifMatch, curVer)
	}
	var args struct {
		Amount   int64  `json:"amount"`
		Currency string `json:"currency"`
	}
	if err := json.Unmarshal(req.Arguments, &args); err != nil || args.Amount <= 0 {
		return nil, errors.New("invalid refund arguments")
	}
	if o.RefundedAmount > 0 || args.Amount > o.PaidAmount || args.Currency != o.Currency {
		return nil, errors.New("refund violates order state")
	}
	o.RefundedAmount = args.Amount
	o.Version++
	b.orders[k] = o
	return json.Marshal(map[string]any{
		"status":          "SUCCEEDED",
		"refund_id":       "rf_" + req.ActionID,
		"order_id":        req.Target.ID,
		"amount":          args.Amount,
		"currency":        args.Currency,
		"new_version":     fmt.Sprintf("orders-api-v%d", o.Version),
		"idempotency_key": req.IdempotencyKey,
	})
}

func (b *Backend) applySettlementLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
	k := key(req.TenantID, req.Target.ID)
	p, ok := b.payees[k]
	if !ok {
		return nil, errors.New("payee not found")
	}
	curVer := fmt.Sprintf("settlement-api-v%d", p.Version)
	if ifMatch != curVer {
		return nil, fmt.Errorf("If-Match %q does not match %q", ifMatch, curVer)
	}
	var args struct {
		LegacyClearMinor int64  `json:"legacy_clear_minor"`
		NewClearMinor    int64  `json:"new_clear_minor"`
		TotalMinor       int64  `json:"total_minor"`
		Currency         string `json:"currency"`
	}
	if err := json.Unmarshal(req.Arguments, &args); err != nil || args.TotalMinor <= 0 {
		return nil, errors.New("invalid settlement arguments")
	}
	if args.LegacyClearMinor+args.NewClearMinor != args.TotalMinor {
		return nil, errors.New("settlement clear amounts do not sum to total")
	}
	if args.LegacyClearMinor > p.LegacyAvailableMinor || args.NewClearMinor > p.NewAvailableMinor {
		return nil, errors.New("settlement exceeds available balance")
	}
	p.LegacyAvailableMinor -= args.LegacyClearMinor
	p.NewAvailableMinor -= args.NewClearMinor
	p.Version++
	b.payees[k] = p
	return json.Marshal(map[string]any{
		"status":                 "SUCCEEDED",
		"settlement_id":          "st_" + req.ActionID,
		"payee_id":               req.Target.ID,
		"legacy_remaining_minor": p.LegacyAvailableMinor,
		"new_remaining_minor":    p.NewAvailableMinor,
		"new_version":            fmt.Sprintf("settlement-api-v%d", p.Version),
		"idempotency_key":        req.IdempotencyKey,
	})
}

func (b *Backend) applySQLLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
	k := key(req.TenantID, req.Target.ID)
	dbTarget, ok := b.databases[k]
	if !ok {
		return nil, errors.New("database target not found")
	}
	curVer := fmt.Sprintf("db-meta-v%d", dbTarget.Version)
	if ifMatch != curVer {
		return nil, fmt.Errorf("If-Match %q does not match %q", ifMatch, curVer)
	}
	var args struct {
		SQL string `json:"sql"`
	}
	if err := json.Unmarshal(req.Arguments, &args); err != nil || strings.TrimSpace(args.SQL) == "" {
		return nil, errors.New("invalid sql arguments")
	}
	dbTarget.RowsUpdated += dbTarget.EstimatedRows
	dbTarget.Version++
	b.databases[k] = dbTarget
	return json.Marshal(map[string]any{
		"status":             "SUCCEEDED",
		"query_id":           "sql_" + req.ActionID,
		"database_id":        req.Target.ID,
		"environment":        dbTarget.Environment,
		"rows_updated":       dbTarget.EstimatedRows,
		"total_rows_updated": dbTarget.RowsUpdated,
		"new_version":        fmt.Sprintf("db-meta-v%d", dbTarget.Version),
		"idempotency_key":    req.IdempotencyKey,
	})
}

func (b *Backend) applyMergePRLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
	k := key(req.TenantID, req.Target.ID)
	pr, ok := b.pullRequests[k]
	if !ok {
		return nil, errors.New("pull request not found")
	}
	curVer := fmt.Sprintf("github-pr-v%d", pr.Version)
	if ifMatch != curVer {
		return nil, fmt.Errorf("If-Match %q does not match %q", ifMatch, curVer)
	}
	if pr.Status == "merged" {
		return nil, errors.New("pull request already merged")
	}
	var args struct {
		BaseBranch string `json:"base_branch"`
		HeadSHA    string `json:"head_sha"`
	}
	if err := json.Unmarshal(req.Arguments, &args); err != nil || args.BaseBranch != pr.BaseBranch || args.HeadSHA != pr.HeadSHA {
		return nil, errors.New("pull request head_sha or base_branch mismatch")
	}
	pr.Status = "merged"
	pr.CIExitCode = 0
	pr.Version++
	b.pullRequests[k] = pr
	return json.Marshal(map[string]any{
		"status":          "SUCCEEDED",
		"merge_id":        "mrg_" + req.ActionID,
		"pr_id":           req.Target.ID,
		"pr_status":       pr.Status,
		"ci_exit_code":    pr.CIExitCode,
		"head_sha":        pr.HeadSHA,
		"new_version":     fmt.Sprintf("github-pr-v%d", pr.Version),
		"idempotency_key": req.IdempotencyKey,
	})
}

func (b *Backend) handleReset(w http.ResponseWriter, _ *http.Request) {
	b.Reset()
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (b *Backend) handleBumpVersion(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID   string `json:"tenant_id"`
		TargetType string `json:"target_type"`
		TargetID   string `json:"target_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}

	if body.TargetType == "" {
		body.TargetType = "order"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if body.TenantID == "" {
		if body.TargetType == "database" || body.TargetType == "pull_request" {
			body.TenantID = b.engTenant
		} else {
			body.TenantID = b.comTenant
		}
	}
	k := key(body.TenantID, body.TargetID)
	switch body.TargetType {
	case "order":
		o, ok := b.orders[k]
		if !ok {
			http.Error(w, "order not found", http.StatusNotFound)
			return
		}
		o.Version++
		b.orders[k] = o
		writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "version": fmt.Sprintf("orders-api-v%d", o.Version)})
	case "payee_balance":
		p, ok := b.payees[k]
		if !ok {
			http.Error(w, "payee not found", http.StatusNotFound)
			return
		}
		p.Version++
		b.payees[k] = p
		writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "version": fmt.Sprintf("settlement-api-v%d", p.Version)})
	case "database":
		dbTarget, ok := b.databases[k]
		if !ok {
			http.Error(w, "database not found", http.StatusNotFound)
			return
		}
		dbTarget.Version++
		b.databases[k] = dbTarget
		writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "version": fmt.Sprintf("db-meta-v%d", dbTarget.Version)})
	case "pull_request":
		pr, ok := b.pullRequests[k]
		if !ok {
			http.Error(w, "pull request not found", http.StatusNotFound)
			return
		}
		pr.Version++
		b.pullRequests[k] = pr
		writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "version": fmt.Sprintf("github-pr-v%d", pr.Version)})
	default:
		http.Error(w, "unsupported target_type", http.StatusBadRequest)
	}
}

func (b *Backend) handleBumpAfterFacts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetID string `json:"target_id"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	b.bumpAfterFacts[body.TargetID] = body.Enabled
	b.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "bump_after_facts": body.Enabled})
}

func (b *Backend) handleSimulateTimeout(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetID string `json:"target_id"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	b.simulateTimeout[body.TargetID] = body.Enabled
	b.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "simulate_timeout": body.Enabled})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
