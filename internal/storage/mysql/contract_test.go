package mysql_test

import (
	"testing"

	"action-firewall/internal/storage/mysql"
	"action-firewall/internal/storage/storetest"
)

func TestStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Store { return mysql.New(mysql.NewMigratedDB(t)) })
}
