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
		return storetest.Harness{Store: mysql.New(db), PutV03: func(t *testing.T, it staging.Intent, holdsSlot bool) { mysql.PutV03(t, db, it, holdsSlot) }}
	})
}
