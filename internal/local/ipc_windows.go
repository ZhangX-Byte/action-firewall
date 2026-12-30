//go:build windows

package local

import (
	"context"
	"os"
)

// On Windows, hook ingest writes atomically into the private 0700 spool directory,
// and `action-firewall local` continuously drains it under LockFileEx.
func (s *Store) StartIngestIPC() (func(context.Context) error, error) {
	return func(context.Context) error { return nil }, nil
}

func hasLiveIngestIPC(string) bool {
	return false
}

func SendToIngestIPC(string, ActivityEvent) error {
	return os.ErrNotExist
}
