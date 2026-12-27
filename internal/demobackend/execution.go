package demobackend

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

// receipt is the lasting proof of an effect. There is one per idempotency key.
type receipt struct {
	actionHash string
	body       json.RawMessage
}

// attempt is what became of one execution request, for the query endpoint.
type attempt struct {
	idempotencyKey, actionHash string
	result                     executor.QueryStatus
	detail                     json.RawMessage
}

// Execution is one entry of the journal.
type Execution struct {
	TenantID       string `json:"tenant_id"`
	ActionID       string `json:"action_id"`
	AttemptID      string `json:"attempt_id"`
	IdempotencyKey string `json:"idempotency_key"`
	Tool           string `json:"tool"`
	TargetID       string `json:"target_id"`
}

// Journal lists, in order, the authorized execution requests that arrived and
// those that had an effect. Tests count them.
type Journal struct {
	Received []Execution `json:"received"`
	Applied  []Execution `json:"applied"`
}

// Fault makes the executions of one target go wrong. The steps happen in the
// order of the fields.
type Fault struct {
	// Pending acknowledges the request immediately without a final receipt.
	// Further queries continue to report IN_PROGRESS.
	Pending bool
	// Hold and Delay keep a received request waiting. Until it goes on, a query
	// answers IN_PROGRESS. A client that gives up does not stop it, so a test has
	// to close Hold before it stops the server.
	Hold  <-chan struct{}
	Delay time.Duration
	// DropRequest cuts the connection and forgets the request; nothing is applied.
	DropRequest bool
	// DropResponse applies the action and then cuts the connection.
	DropResponse bool
}

func (f Fault) wait() {
	if f.Hold != nil {
		<-f.Hold
	}
	time.Sleep(f.Delay)
}

// SetFault replaces the fault of a target. The zero Fault and Reset remove it.
// Requests that already arrived keep the one they met.
func (b *Backend) SetFault(targetID string, f Fault) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.faults[targetID] = f
}

// SetClock replaces the clock that credentials and facts are judged by.
func (b *Backend) SetClock(now func() time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.now = now
}

// SetCredentialKeys replaces the secrets that credentials are checked with. During a
// rotation the ring has both, before the gateway signs with the new one.
func (b *Backend) SetCredentialKeys(ring *keys.Ring) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.credentials = ring
}

func (b *Backend) credentialKeys() *keys.Ring {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.credentials
}

func (b *Backend) time() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now().UTC()
}

// Journal returns a copy of the journal since the last reset.
func (b *Backend) Journal() Journal {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Journal{Received: slices.Clone(b.journal.Received), Applied: slices.Clone(b.journal.Applied)}
}

func (b *Backend) handleExecute(w http.ResponseWriter, r *http.Request) {
	scope, err := executor.VerifyCredentialWith(b.credentialKeys(), r.Header, b.time())
	if err != nil {
		http.Error(w, "invalid execution credential", http.StatusUnauthorized)
		return
	}
	var req executor.HTTPRequestBody
	if err := decodeStrict(r, &req); err != nil {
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

	attemptKey := key(req.TenantID, req.AttemptID)
	entry := Execution{TenantID: req.TenantID, ActionID: req.ActionID, AttemptID: req.AttemptID,
		IdempotencyKey: req.IdempotencyKey, Tool: req.Tool.Name, TargetID: req.Target.ID}
	b.mu.Lock()
	if req.TenantID != b.comTenant && req.TenantID != b.engTenant && req.TenantID != b.companyTenant {
		b.mu.Unlock()
		http.Error(w, "inactive demo round", http.StatusForbidden)
		return
	}
	b.journal.Received = append(b.journal.Received, entry)
	seen, repeated := b.attempts[attemptKey]
	if repeated && seen.result != executor.QueryApplied {
		b.mu.Unlock()
		if seen.result == executor.QueryInProgress {
			writeJSON(w, http.StatusAccepted, map[string]any{"status": "PROCESSING"})
			return
		}
		http.Error(w, "one-time execution credential replayed", http.StatusForbidden)
		return
	}
	round, fault, timeout := b.round, b.faults[req.Target.ID], b.simulateTimeout[key(req.TenantID, req.Target.ID)] || b.simulateTimeout[req.Target.ID]
	settle := func(result executor.QueryStatus, detail json.RawMessage) {
		b.attempts[attemptKey] = attempt{idempotencyKey: req.IdempotencyKey, actionHash: req.ActionHash, result: result, detail: detail}
	}
	if !repeated {
		settle(executor.QueryInProgress, nil)
		if fault.Pending {
			b.mu.Unlock()
			writeJSON(w, http.StatusAccepted, map[string]any{"status": "PROCESSING"})
			return
		}
	}
	b.mu.Unlock()
	fault.wait()

	b.mu.Lock()
	if b.round != round {
		b.mu.Unlock()
		http.Error(w, "inactive demo round", http.StatusForbidden)
		return
	}
	if fault.DropRequest {
		if !repeated {
			delete(b.attempts, attemptKey)
		}
		b.mu.Unlock()
		panic(http.ErrAbortHandler)
	}
	if timeout {
		settle(executor.QueryNotApplied, nil)
		b.mu.Unlock()
		// Return 504 Gateway Timeout to deterministically trigger UNKNOWN on the firewall.
		http.Error(w, "downstream gateway timeout", http.StatusGatewayTimeout)
		return
	}
	status, body := b.applyLocked(req, ifMatch, scope.ExpiresAt, entry)
	switch {
	case status == http.StatusOK:
		settle(executor.QueryApplied, body)
	case !repeated:
		settle(executor.QueryRejected, nil)
	}
	b.mu.Unlock()
	if fault.DropResponse {
		panic(http.ErrAbortHandler)
	}
	if status != http.StatusOK {
		http.Error(w, string(body), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// applyLocked has the effect at most once per idempotency key. The body is the
// receipt or the text of an error.
func (b *Backend) applyLocked(req executor.HTTPRequestBody, ifMatch string, expiresAt time.Time, entry Execution) (int, []byte) {
	receiptKey := key(req.TenantID, req.IdempotencyKey)
	if existing, ok := b.receipts[receiptKey]; ok {
		if existing.actionHash != req.ActionHash {
			return http.StatusConflict, []byte("Idempotency-Key was used for another action")
		}
		return http.StatusOK, existing.body
	}
	// Checked again because the request may have waited. A credential that expired
	// must never have an effect, or NOT_APPLIED could turn out wrong later.
	if !b.now().Before(expiresAt) {
		return http.StatusUnauthorized, []byte("execution credential expired")
	}
	var body json.RawMessage
	var err error
	switch req.Tool.Name {
	case "refund_order":
		body, err = b.applyRefundLocked(req, ifMatch)
	case "settle_payee_balance":
		body, err = b.applySettlementLocked(req, ifMatch)
	case "execute_sql", "run_sql":
		body, err = b.applySQLLocked(req, ifMatch)
	case "merge_pull_request", "merge_pr":
		body, err = b.applyMergePRLocked(req, ifMatch)
	default:
		return http.StatusBadRequest, []byte("unsupported tool")
	}
	if err != nil {
		return http.StatusConflict, []byte(err.Error())
	}
	b.receipts[receiptKey] = receipt{actionHash: req.ActionHash, body: body}
	b.journal.Applied = append(b.journal.Applied, entry)
	return http.StatusOK, body
}

// handleQuery implements the read-only query of exec/v2.
func (b *Backend) handleQuery(w http.ResponseWriter, r *http.Request) {
	scope, err := executor.VerifyQueryCredentialWith(b.credentialKeys(), r.Header, b.time())
	if err != nil {
		http.Error(w, "invalid query credential", http.StatusUnauthorized)
		return
	}
	var req executor.HTTPQueryBody
	if err := decodeStrict(r, &req); err != nil || req.Protocol != executor.ProtocolV2 || req.IdempotencyKey == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if scope.TenantID != req.TenantID || scope.ActionID != req.ActionID || scope.AttemptID != req.AttemptID || scope.ActionHash != req.ActionHash {
		http.Error(w, "credential scope mismatch", http.StatusForbidden)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if req.TenantID != b.comTenant && req.TenantID != b.engTenant && req.TenantID != b.companyTenant {
		http.Error(w, "inactive demo round", http.StatusForbidden)
		return
	}
	answer := executor.HTTPQueryAnswer{Protocol: executor.ProtocolV2, IdempotencyKey: req.IdempotencyKey, Result: executor.QueryNotApplied}
	at, seen := b.attempts[key(req.TenantID, req.AttemptID)]
	_, applied := b.receipts[key(req.TenantID, req.IdempotencyKey)]
	switch {
	case seen && at.idempotencyKey == req.IdempotencyKey && at.actionHash == req.ActionHash:
		answer.Result, answer.Detail = at.result, at.detail
	case seen, applied: // another request, or an effect of another attempt
		answer.Result = executor.QueryIndeterminate
	}
	writeJSON(w, http.StatusOK, answer)
}

func (b *Backend) handleJournal(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, b.Journal())
}

func (b *Backend) handleFault(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetID     string `json:"target_id"`
		DelayMS      int    `json:"delay_ms"`
		DropRequest  bool   `json:"drop_request"`
		DropResponse bool   `json:"drop_response"`
	}
	if err := decodeStrict(r, &body); err != nil || body.TargetID == "" || body.DelayMS < 0 || body.DelayMS > 60_000 {
		http.Error(w, "target_id and a delay_ms of at most 60000 are required", http.StatusBadRequest)
		return
	}
	b.SetFault(body.TargetID, Fault{Delay: time.Duration(body.DelayMS) * time.Millisecond, DropRequest: body.DropRequest, DropResponse: body.DropResponse})
	writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID})
}

func decodeStrict(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
