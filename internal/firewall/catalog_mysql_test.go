package firewall_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

func TestMySQLWatchMatchesAfterSubmission(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	db, err := mysql.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	testLaterMatches(t, mysql.New(db))
}
func TestMySQLGateDiscoveryAndReviewedActivation(t *testing.T) {
	ctx := t.Context()
	dsn := mysqltest.Database(t, "../../migrations")
	db, err := mysql.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := mysql.New(db)
	start := func() *firewall.Service {
		s, err := firewall.New(firewall.Config{Store: store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"), ApprovalSecret: []byte("abcdef0123456789abcdef0123456789"), CredentialSecret: []byte("fedcba9876543210fedcba9876543210")})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.LoadPolicies(ctx); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := start()
	tenant := "engineering"
	creator := firewall.PolicyAdmin{TenantID: tenant, ID: "author"}
	gate := firewall.Gate{Name: "Build check", Key: "deploy", Target: "build", Fields: []firewall.GateField{{Name: "build_id", Type: "integer", Key: true, Required: true}}}
	tool, err := s.CreateGate(ctx, tenant, creator.ID, gate)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.CreateGate(ctx, "other", "other_admin", gate)
	if err != nil || tool == second {
		t.Fatalf("tenant boundary %s %s %v", tool, second, err)
	}
	entry := ports.CatalogEntry{Tenant: tenant, ID: "sc_build", Kind: "scenario", Revision: 1, Payload: fmt.Sprintf(`{"name":"Build","tools":[%q]}`, tool)}
	if err := s.SaveCatalogEntry(ctx, entry, creator.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCatalogEntry(ctx, entry, creator.ID); err == nil {
		t.Fatal("accepted duplicate scenario")
	}
	s = start()
	action := func(id int) firewall.Submission {
		b := identity.Binding{TenantID: tenant, Actor: envelope.Principal{Type: "user", ID: "alice"}}
		defs := s.DefinitionsFor(b)
		if len(defs) != 1 || defs[0].Tool.Name != tool {
			t.Fatal(defs)
		}
		sub, err := s.Submit(ctx, firewall.SubmitRequest{Binding: b, Action: envelope.UntrustedAction{Tool: defs[0].Tool, Target: envelope.TargetRef{Type: "build", ID: "b"}, Arguments: json.RawMessage(fmt.Sprintf(`{"build_id":%d}`, id))}})
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	if got := action(1); got.Intent.State != staging.Rejected {
		t.Fatalf("unconfigured gate granted access: %s", got.Intent.State)
	}
	raw := fmt.Sprintf(`tool: {name: %s, version: "1"}
policies:
  - {id: positive, condition: 'action.arguments["build_id"] > 0', decision: allow, reason_code: OK}
`, tool)
	rel, err := s.CreateRelease(ctx, tool, raw, creator)
	if err != nil {
		t.Fatal(err)
	}
	if _, total, err := store.ListReleases(ctx, ports.ReleaseFilter{TenantID: "other"}); err != nil || total != 0 {
		t.Fatalf("other tenant: %d %v", total, err)
	}
	step := firewall.ReleaseStep{Tool: tool, ReleaseID: rel.ID, Revision: rel.Revision, By: creator}
	rel, err = s.ValidateRelease(ctx, step)
	if err != nil {
		t.Fatal(err)
	}
	step.Revision = rel.Revision
	step.Acknowledged = rel.ReportHash
	step.Reason = "Verified local receipt only"
	if _, err := s.ApproveRelease(ctx, step); err == nil {
		t.Fatal("approved own release")
	}
	step.By.ID = "reviewer"
	if _, err := s.ApproveRelease(ctx, step); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateRelease(ctx, firewall.Activation{Tool: tool, ReleaseID: rel.ID, By: step.By}); err != nil {
		t.Fatal(err)
	}
	s = start()
	got := action(2)
	if got.Intent.State != staging.Succeeded || !strings.Contains(string(got.ExecutionResult), `"external_write":false`) {
		t.Fatalf("gate %s %s", got.Intent.State, got.ExecutionResult)
	}
}
