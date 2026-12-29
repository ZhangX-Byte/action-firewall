//go:build !js

package local

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func snapshotDirHashes(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return out
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	checkErr(t, err)
	return out
}

// Round 4 P2-1: Health sidecar batch-ID guard prevents journal replay after
// after_spool_ack from subtracting or discarding subsequent error batches.
func TestRound4HealthBatchIDRecoveryAndDoubleReplay(t *testing.T) {
	t.Run("new_batch_after_ack_preserved_across_double_recovery", func(t *testing.T) {
		s, _ := setupInd(t)
		checkErr(t, RecordSpoolDrop(s.Dir(), "parse_error", "first synthetic error"))
		stop := errors.New("simulated interruption")
		s.testFaultHook = func(stage string) error {
			if stage == "after_spool_ack" {
				return stop
			}
			return nil
		}
		if _, err := s.DrainSpool(); !errors.Is(err, stop) {
			t.Fatalf("expected after_spool_ack fault, got %v", err)
		}
		checkErr(t, RecordSpoolDrop(s.Dir(), "parse_error", "second synthetic error"))

		// First recovery + drain.
		reopened, err := Open(s.Dir())
		checkErr(t, err)
		snap, err := reopened.Status()
		checkErr(t, err)
		if snap.IngestStats.DroppedCount != 2 || snap.IngestStats.ErrorCount != 2 || snap.IngestStats.ByReason["parse_error"] != 2 {
			t.Fatalf("expected 2/2/2 after recovery, got %+v", snap.IngestStats)
		}

		// Second open + status remains idempotent at 2/2/2.
		reopened2, err := Open(s.Dir())
		checkErr(t, err)
		snap2, err := reopened2.Status()
		checkErr(t, err)
		if snap2.IngestStats.DroppedCount != 2 || snap2.IngestStats.ErrorCount != 2 || snap2.IngestStats.ByReason["parse_error"] != 2 {
			t.Fatalf("second recovery mutated health counters: %+v", snap2.IngestStats)
		}
	})

	t.Run("concurrent_same_batch_remainder_not_double_subtracted", func(t *testing.T) {
		s, _ := setupInd(t)
		checkErr(t, RecordSpoolDrop(s.Dir(), "parse_error", "first"))
		// Peek batch 1, then simulate concurrent drop 2 into the same batch BEFORE ack.
		var ph pendingHealth
		checkErr(t, s.withLock(func() error {
			ph = s.peekHealthLocked()
			return nil
		}))
		checkErr(t, RecordSpoolDrop(s.Dir(), "parse_error", "second"))
		// First ack subtracts batch 1 (1) leaving remainder (1) with a fresh BatchID.
		s.ackHealthLocked(ph)
		// Replaying old ack MUST be a no-op and preserve the remainder (1)!
		s.ackHealthLocked(ph)

		var rem pendingHealth
		checkErr(t, s.withLock(func() error {
			rem = s.peekHealthLocked()
			return nil
		}))
		if !rem.present || rem.data.DroppedCount != 1 || rem.data.ErrorCount != 1 || rem.data.ByReason["parse_error"] != 1 {
			t.Fatalf("replayed ack subtracted concurrent remainder: %+v", rem)
		}
	})
}

// Round 4 P2-2: Normal PreToolUse -> PostToolUse merge increments received_count
// to 2 while interrupted-save recovery still avoids double counting.
func TestRound4NormalPrePostReceivedCount(t *testing.T) {
	s, e := setupInd(t)
	_, err := s.CreateRule(ReminderRule{Name: "watch", Enabled: true, PathPattern: e.RelativePath})
	checkErr(t, err)

	pre := e
	pre.Phase = "pre"
	pre.Outcome = "started"
	_, err = s.Ingest(pre)
	checkErr(t, err)
	_, err = s.Ingest(e)
	checkErr(t, err)

	page, err := s.ListEvents(EventFilter{})
	checkErr(t, err)
	snap, err := s.Status()
	checkErr(t, err)
	if page.Total != 1 || page.Items[0].Outcome != "reported_ok" || page.Items[0].ReceivedCount != 2 || snap.IngestStats.ClientEvents[e.Source].Count != 2 {
		t.Fatalf("expected merged row received_count=2 client_count=2, got row=%+v stats=%+v", page.Items, snap.IngestStats)
	}
	if snap.AlertCount != 1 {
		t.Fatalf("expected 1 alert on post completion, got %d", snap.AlertCount)
	}

	// Duplicate replay increments received_count to 3 without duplicating alert.
	_, err = s.Ingest(e)
	checkErr(t, err)
	page2, err := s.ListEvents(EventFilter{})
	checkErr(t, err)
	snap2, err := s.Status()
	checkErr(t, err)
	if page2.Items[0].ReceivedCount != 3 || snap2.AlertCount != 1 {
		t.Fatalf("expected duplicate received_count=3 alerts=1, got rc=%d alerts=%d", page2.Items[0].ReceivedCount, snap2.AlertCount)
	}
}

// Round 4 P2-3: Alerts always carry verification_status="unverified" (both new
// and legacy state.json alerts without the field).
func TestRound4AlertVerificationStatusAndLegacyBackfill(t *testing.T) {
	s, e := setupInd(t)
	_, err := s.CreateRule(ReminderRule{Name: "watch", Enabled: true, PathPattern: e.RelativePath})
	checkErr(t, err)
	_, err = s.Ingest(e)
	checkErr(t, err)

	alerts, err := s.ListAlerts(false, "", 10, 0)
	checkErr(t, err)
	if alerts.Total != 1 || alerts.Items[0].EvidenceTier != EvidenceClient || alerts.Items[0].VerificationStatus != VerifyUnverified {
		t.Fatalf("expected client_reported + unverified on alert, got %+v", alerts.Items)
	}

	// Strip verification_status from state.json to simulate pre-Round-4 alert data.
	statePath := filepath.Join(s.Dir(), stateFileName)
	raw, err := os.ReadFile(statePath)
	checkErr(t, err)
	var env stateEnvelope
	checkErr(t, json.Unmarshal(raw, &env))
	var doc map[string]any
	checkErr(t, json.Unmarshal(env.Payload, &doc))
	alList := doc["alerts"].([]any)
	delete(alList[0].(map[string]any), "verification_status")
	newPayload, err := json.Marshal(doc)
	checkErr(t, err)
	checkErr(t, writeLegacyEnvelope(statePath, stateEnvelope{SchemaVersion: SchemaVersion}, newPayload))

	reopened, err := Open(s.Dir())
	checkErr(t, err)
	alerts2, err := reopened.ListAlerts(false, "", 10, 0)
	checkErr(t, err)
	if alerts2.Total != 1 || alerts2.Items[0].VerificationStatus != VerifyUnverified {
		t.Fatalf("legacy alert missing backfilled verification_status: %+v", alerts2.Items)
	}
}

// Round 4 P1-3: ReadStateReadOnly never creates files, never drains spool,
// never alters notifications/alerts, and fails loudly on pending commit.wal or corruption.
func TestRound4ReadStateReadOnlyInvariants(t *testing.T) {
	// 1. Non-existent directory: zero files created.
	absentDir := filepath.Join(t.TempDir(), "never-created")
	snap, err := ReadStateReadOnly(absentDir)
	checkErr(t, err)
	if snap.Exists {
		t.Fatal("expected Exists=false for absent dir")
	}
	if _, statErr := os.Stat(absentDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ReadStateReadOnly created absent directory: %v", statErr)
	}

	// 2. Populated store with pending spool + active rule: byte-for-byte unchanged.
	s, e := setupInd(t)
	_, err = s.CreateRule(ReminderRule{Name: "watch", Enabled: true, PathPattern: e.RelativePath})
	checkErr(t, err)
	checkErr(t, EnqueueSpool(s.Dir(), e))
	before := snapshotDirHashes(t, s.Dir())

	roSnap, err := ReadStateReadOnly(s.Dir())
	checkErr(t, err)
	if !roSnap.Exists || roSnap.SpoolPending != 1 {
		t.Fatalf("expected Exists=true SpoolPending=1, got %+v", roSnap)
	}
	after := snapshotDirHashes(t, s.Dir())
	if len(before) != len(after) {
		t.Fatalf("ReadStateReadOnly changed file set: before=%v after=%v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("ReadStateReadOnly modified %s", k)
		}
	}

	// 3. Uncommitted commit.wal -> ErrPendingTransaction and disk untouched.
	s.testFaultHook = func(stage string) error {
		if stage == "after_wal" {
			return errors.New("stop after wal")
		}
		return nil
	}
	if _, err := s.DrainSpool(); err == nil {
		t.Fatal("expected after_wal fault")
	}
	walBefore := snapshotDirHashes(t, s.Dir())
	if _, err := ReadStateReadOnly(s.Dir()); !errors.Is(err, ErrPendingTransaction) {
		t.Fatalf("expected ErrPendingTransaction when commit.wal present, got %v", err)
	}
	walAfter := snapshotDirHashes(t, s.Dir())
	for k, v := range walBefore {
		if walAfter[k] != v {
			t.Fatalf("ReadStateReadOnly modified %s while commit.wal pending", k)
		}
	}

	// Normal Open recovers cleanly once.
	s.testFaultHook = nil
	reopened, err := Open(s.Dir())
	checkErr(t, err)
	st, err := reopened.Status()
	checkErr(t, err)
	if st.EventCount != 1 || st.AlertCount != 1 || st.SpoolPending != 0 {
		t.Fatalf("expected clean recovery 1/1/0, got %+v", st)
	}

	// 4. Corrupted state.json -> CorruptedError and file untouched.
	badDir := filepath.Join(t.TempDir(), "corrupt")
	checkErr(t, os.MkdirAll(badDir, 0o700))
	badBytes := []byte("corrupted-state-fixture")
	checkErr(t, os.WriteFile(filepath.Join(badDir, stateFileName), badBytes, 0o600))
	var ce *CorruptedError
	if _, err := ReadStateReadOnly(badDir); !errors.As(err, &ce) {
		t.Fatalf("expected CorruptedError, got %v", err)
	}
	gotBad, _ := os.ReadFile(filepath.Join(badDir, stateFileName))
	if string(gotBad) != string(badBytes) {
		t.Fatal("corrupted state.json was modified")
	}
}
