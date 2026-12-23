package main

import (
	"context"
	"fmt"
	"sync"

	"github.com/ZhangX-Byte/action-firewall/sdk"
)

// memoryStore is for trying the service and for tests.
type memoryStore struct {
	*sdk.MemoryLedger
	mu   sync.Mutex
	sent int
}

func newMemoryStore() *memoryStore { return &memoryStore{MemoryLedger: sdk.NewMemoryLedger()} }

func (s *memoryStore) customer(_ context.Context, _, id string) (customer, error) {
	c, ok := map[string]customer{
		"cust_1": {version: "1", active: true, problems: []string{"late_delivery"}},
		"cust_2": {version: "1", active: true, problems: []string{"damaged", "late_delivery"}},
		"cust_3": {version: "4", active: false},
	}[id]
	if !ok {
		return customer{}, sdk.ErrNotFound
	}
	return c, nil
}

func (s *memoryStore) send(context.Context, sdk.Execution, int, string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent++
	return map[string]any{"voucher": fmt.Sprintf("V-%d", s.sent)}, nil
}
