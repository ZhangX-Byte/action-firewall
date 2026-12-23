package mysql_test

import (
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/storetest"
)

func TestStoreContract(t *testing.T) { storetest.Run(t, openContract) }

func TestGovernanceContract(t *testing.T) { storetest.RunGovernance(t, openContract) }

func openContract(t *testing.T) storetest.Harness {
	db := mysql.NewMigratedDB(t)
	s := mysql.New(db)
	s.Actions.DB = storetest.LockOrder(t, s.Actions.DB)
	change := func(t *testing.T, query string, args ...any) {
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	return storetest.Harness{Store: s,
		DropUsage: func(t *testing.T) { change(t, "DELETE FROM usage_ledger") },
		DropIntent: func(t *testing.T, it staging.Intent) {
			change(t, "DELETE FROM action_intents WHERE tenant_id = ? AND action_id = ?", it.TenantID, it.ActionID)
		},
		PutV03: func(t *testing.T, it staging.Intent, holdsSlot bool) { mysql.PutV03(t, db, it, holdsSlot) }}
}
