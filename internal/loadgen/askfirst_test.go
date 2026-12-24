package loadgen

import "testing"

// The procedure of docs/operations/backup-restore.md with ACTION_FIREWALL_ASK_FIRST.
func TestNothingIsSentAgainAfterARestore(t *testing.T) {
	if err := rehearse(t, false); err != nil {
		t.Fatal(err)
	}
}
