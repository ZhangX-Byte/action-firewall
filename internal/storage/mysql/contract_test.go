package mysql_test

import (
	"testing"

	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
	"action-firewall/internal/storage/storetest"
)

func TestStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		db := mysql.NewMigratedDB(t)
		s := mysql.New(db)
		s.Actions.DB = storetest.LockOrder(t, s.Actions.DB)
		return storetest.Harness{Store: s, DropUsage: func(t *testing.T) {
			if _, err := db.Exec("DELETE FROM usage_ledger"); err != nil {
				t.Fatal(err)
			}
		}, PutV03: func(t *testing.T, it staging.Intent, holdsSlot bool) { mysql.PutV03(t, db, it, holdsSlot) }}
	})
}
