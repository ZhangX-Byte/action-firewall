package memory

import (
	"testing"

	"action-firewall/internal/storage/storetest"
)

func TestStoreContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) storetest.Store { return New() })
}
