package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

type demoConsole struct {
	http.Handler
	demo      *httpDemoHandler
	svc       *firewall.Service
	tempAudit *resettableAuditFile
}

// Start once, before serving users and after starting the MySQL worker.
// Reset calls the same routine under the exclusive demo guard.
func (c *demoConsole) start(ctx context.Context) error {
	c.demo.seed = func(ctx context.Context) error {
		if c.tempAudit != nil {
			return c.tempAudit.writeSamples(func() error { return c.populate(ctx) })
		}
		return c.populate(ctx)
	}
	return c.demo.seed(ctx)
}

func (c *demoConsole) populate(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	d := c.demo
	req, err := http.NewRequestWithContext(ctx, "POST", d.backendURL+"/demo/samples", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.factToken)
	res, err := d.client.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		return fmt.Errorf("prepare sample targets: HTTP %d", res.StatusCode)
	}
	sql := func(q string) map[string]any { return map[string]any{"sql": q} }
	pr := map[string]any{"base_branch": "main", "head_sha": "9f3c2a1b4d8e7f6a5c2b1a0e9d8c7b6a5f4e3d2c"}
	refund := func(amount int) map[string]any { return map[string]any{"amount": amount, "currency": "CNY"} }
	type sample struct {
		tool, kind, id string
		args           map[string]any
	}
	type batch struct {
		caller string
		items  []sample
	}
	batches := []batch{
		{companyToken(demoTokEngCallerAlice), []sample{
			{"execute_sql", "database", "staging_ledger", sql("UPDATE orders SET status = 'archived' WHERE batch_id = 17")},
			{"execute_sql", "database", "staging_ledger", sql("DELETE FROM orders")},
			{"merge_pull_request", "pull_request", "pr_406", pr},
			{"execute_sql", "database", "production_ledger", sql("UPDATE orders SET status = 'reconciled' WHERE batch_id = 24")},
			{"merge_pull_request", "pull_request", "pr_409", pr},
		}},
		{companyToken(demoTokComSamples), []sample{
			{"refund_order", "order", "order_8431", refund(249)},
			{"refund_order", "order", "order_8440", refund(340)},
			{"refund_order", "order", "order_8452", refund(380)},
			{"refund_order", "order", "order_8457", refund(5200)},
			{"refund_order", "order", "order_8461", refund(680)},
		}},
	}
	tenant, err := d.resolveTenant(ctx, demobackend.WorkspaceCompany)
	if err != nil {
		return err
	}
	if err := api.SeedDemoScenarios(ctx, c.svc, tenant); err != nil {
		return fmt.Errorf("prepare demo scenarios: %w", err)
	}
	existing := map[string]bool{}
	if d.onReset == nil {
		for offset := 0; ; offset += 200 {
			items, total, err := c.svc.Store().ListIntents(ctx, ports.ListIntentsFilter{TenantID: tenant, Limit: 200, Offset: offset})
			if err != nil {
				return err
			}
			for _, it := range items {
				var e envelope.ActionEnvelope
				if json.Unmarshal(it.ActionPayload, &e) == nil {
					var args struct {
						SQL string `json:"sql"`
					}
					_ = json.Unmarshal(e.Action.Arguments, &args)
					existing[e.Action.Target.ID+"|"+args.SQL] = true
				}
			}
			if int64(offset+len(items)) >= total || len(items) == 0 {
				break
			}
		}
	}
	populate := func(batch batch) error {
		var sends sync.WaitGroup
		failures := make([]error, len(batch.items))
		for index, sample := range batch.items {
			// A retained Compose round may have been interrupted during startup.
			// The two SQL requests share a database but have different statements.
			statement, _ := sample.args["sql"].(string)
			if existing[sample.id+"|"+statement] {
				continue
			}
			sends.Go(func() {
				code, out, _, err := d.submit(ctx, batch.caller, map[string]any{"tool": map[string]string{"name": sample.tool, "version": "1"}, "target": map[string]string{"type": sample.kind, "id": sample.id}, "arguments": sample.args})
				if err != nil {
					failures[index] = err
					return
				}
				if code/100 != 2 || out["audit_error"] != nil && out["audit_error"] != "" || out["action_id"] == nil || out["action_id"] == "" {
					failures[index] = fmt.Errorf("sample %s: HTTP %d", sample.id, code)
				}
			})
		}
		sends.Wait()
		return errors.Join(failures...)
	}
	var wg sync.WaitGroup
	errs := make([]error, len(batches))
	for i, b := range batches {
		wg.Go(func() { errs[i] = populate(b) })
	}
	wg.Wait()
	return errors.Join(errs...)
}
