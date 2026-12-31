//go:build !js

package local

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type committedEventMark struct {
	Outcome      string    `json:"outcome"`
	RelativePath string    `json:"relative_path,omitempty"`
	PathsCount   int       `json:"paths_count,omitempty"`
	CommittedAt  time.Time `json:"committed_at"`
}

type persistedState struct {
	Settings                Settings                      `json:"settings"`
	AuthVersion             uint64                        `json:"auth_version,omitempty"`
	LastHookTxID            string                        `json:"last_hook_tx_id,omitempty"`
	ProjectRevokeVersion    map[string]uint64             `json:"project_revoke_version,omitempty"`
	Projects                []Project                     `json:"projects"`
	InstalledHooks          []ManagedHookBinding          `json:"installed_hooks,omitempty"`
	MCPBindings             []MCPBinding                  `json:"mcp_bindings,omitempty"`
	Rules                   []ReminderRule                `json:"rules"`
	Alerts                  []LocalAlert                  `json:"alerts"`
	Stats                   IngestStats                   `json:"ingest_stats"`
	Tombstones              map[string]time.Time          `json:"tombstones,omitempty"`
	CommittedEvents         map[string]committedEventMark `json:"committed_events"`
	legacyStateWithoutMarks bool                          `json:"-"`
}

type stateEnvelope struct {
	SchemaVersion int             `json:"schema_version"`
	SHA256        string          `json:"sha256"`
	Payload       json.RawMessage `json:"payload"`
}

type commitWALEnvelope struct {
	SchemaVersion int             `json:"schema_version"`
	SHA256        string          `json:"sha256"`
	Payload       json.RawMessage `json:"payload"`
}

type commitWALRecord struct {
	TxID          string          `json:"tx_id"`
	HookTxID      string          `json:"hook_tx_id,omitempty"`
	HookProjectID string          `json:"hook_project_id,omitempty"`
	WriteEvents   bool            `json:"write_events"`
	WriteState    bool            `json:"write_state"`
	Events        []ActivityEvent `json:"events,omitempty"`
	State         persistedState  `json:"state"`
	SpoolNames    []string        `json:"spool_names,omitempty"`
	HealthAckRaw  []byte          `json:"health_ack_raw,omitempty"`
	HealthAck     *IngestHealth   `json:"health_ack,omitempty"`
}

type eventLine struct {
	SHA256 string        `json:"sha256"`
	Event  ActivityEvent `json:"event"`
}

// Store manages the private persistent state, event log, atomic commit journal,
// and bounded offline spool.
type Store struct {
	dir           string
	mu            sync.Mutex
	notifier      DesktopNotifier
	now           func() time.Time
	testFaultHook func(stage string) error // nil in production; used by crash-recovery tests
}

// Open validates and prepares the private data directory without modifying
// any existing corrupted files. If a hook-owned commit.wal is pending alongside
// hook-tx.wal, Open returns ErrPendingTransaction so localhooks.RecoverPending
// verifies the client config file before any authorization is committed.
func Open(dir string) (*Store, error) {
	return openStore(dir, "")
}

// OpenForHookRecovery opens the store while permitting replay of commit.wal
// owned by allowedHookTxID (after localhooks.RecoverPending has verified the
// client config file on disk).
func OpenForHookRecovery(dir, allowedHookTxID string) (*Store, error) {
	return openStore(dir, allowedHookTxID)
}

func openStore(dir, allowedHookTxID string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return nil, err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := SafeDir(abs); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		// On Windows chmod permissions are simplified; ignore non-fatal errors only if directory exists.
		if _, statErr := os.Stat(abs); statErr != nil {
			return nil, err
		}
	}
	spoolDir := filepath.Join(abs, spoolDirName)
	if err := SafeDir(spoolDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:      abs,
		notifier: defaultDesktopNotifier{},
		now:      func() time.Time { return time.Now().UTC() },
	}
	// Recover any interrupted commit journal and verify integrity on open;
	// never overwrite corrupted data. Also clean up stale orphaned temp files
	// and reconcile scope.json strictly from state.json.
	if err := s.withLock(func() error {
		s.cleanupStaleTempsLocked()
		if err := s.recoverCommitWALLocked(allowedHookTxID); err != nil {
			return err
		}
		st, err := s.loadStateRawLocked()
		if err != nil {
			return err
		}
		if _, err := s.loadEventsLocked(); err != nil {
			return err
		}
		return s.reconcileScopeWithStateLocked(st)
	}); err != nil {
		return nil, err
	}
	return s, nil
}

// DiscardHookCommitWAL removes an uncommitted commit.wal ONLY if it belongs to
// hookTxID (used by localhooks.RecoverPending when the client config file was
// modified or never written before a crash, ensuring aborted authorization is
// never replayed). Unrelated commit.wal records (e.g. events) are preserved.
func DiscardHookCommitWAL(dir, hookTxID string) error {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(hookTxID) == "" {
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := SafeDir(abs); err != nil {
		return err
	}
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	lockPath := filepath.Join(abs, lockFileName)
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular lock file at %s", lockPath)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockFile(f); err != nil {
		return fmt.Errorf("acquire local store lock: %w", err)
	}
	defer func() { _ = unlockFile(f) }()

	walPath := filepath.Join(abs, commitWALFileName)
	info, err := os.Lstat(walPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return &CorruptedError{File: walPath, Reason: "commit journal is not a regular file"}
	}
	raw, err := os.ReadFile(walPath)
	if err != nil {
		return err
	}
	rec, err := parseCommitWALEnvelope(walPath, raw)
	if err != nil {
		return err
	}
	if rec.HookTxID == hookTxID {
		if err := os.Remove(walPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if d, err := os.Open(abs); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

func (s *Store) cleanupStaleTempsLocked() {
	cutoff := s.now().Add(-5 * time.Minute)
	for _, dir := range []string{s.dir, s.SpoolDir()} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".af-tmp-") {
				continue
			}
			if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && fi.ModTime().Before(cutoff) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}

func (s *Store) Dir() string        { return s.dir }
func (s *Store) SocketPath() string { return filepath.Join(s.dir, socketFileName) }
func (s *Store) SpoolDir() string   { return filepath.Join(s.dir, spoolDirName) }
func (s *Store) ScopePath() string  { return filepath.Join(s.dir, scopeFileName) }

func (s *Store) SetNotifier(n DesktopNotifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n == nil {
		s.notifier = defaultDesktopNotifier{}
		return
	}
	s.notifier = n
}

func (s *Store) withLock(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lockPath := filepath.Join(s.dir, lockFileName)
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular lock file at %s", lockPath)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockFile(f); err != nil {
		return fmt.Errorf("acquire local store lock: %w", err)
	}
	defer func() { _ = unlockFile(f) }()
	return fn()
}

func emptyState() persistedState {
	return persistedState{
		Settings:             DefaultSettings(),
		ProjectRevokeVersion: map[string]uint64{},
		Projects:             []Project{},
		InstalledHooks:       []ManagedHookBinding{},
		MCPBindings:          []MCPBinding{},
		Rules:                []ReminderRule{},
		Alerts:               []LocalAlert{},
		Stats: IngestStats{
			ByReason:       map[string]int64{},
			ClientEvents:   map[string]ClientEventStat{},
			ProjectClients: map[string]ClientEventStat{},
		},
		Tombstones:      map[string]time.Time{},
		CommittedEvents: map[string]committedEventMark{},
	}
}

// ReadOnlySnapshot provides a verified, strictly read-only view of state.json
// without creating directories, acquiring write locks, recovering commit.wal,
// draining spool/, mutating statistics, or sending notifications.
type ReadOnlySnapshot struct {
	Exists               bool
	DataDir              string
	AuthVersion          uint64
	LastHookTxID         string
	ProjectRevokeVersion map[string]uint64
	Settings             Settings
	Projects             []Project
	InstalledHooks       []ManagedHookBinding
	MCPBindings          []MCPBinding
	IngestStats          IngestStats
	SpoolPending         int
}

// ReadStateReadOnly inspects a local data directory strictly read-only.
// It coordinates via shared read locks (never creating files or directories)
// so live in-flight commits finish cleanly while abandoned crash journals
// reliably return ErrPendingTransaction.
func ReadStateReadOnly(dir string) (ReadOnlySnapshot, error) {
	return readStateSnapshot(dir, true, true, true)
}

// ReadStateUnderHookLock inspects state.json strictly read-only when the caller
// ALREADY holds hook.lock (acquiring only store.lock LOCK_SH so it never
// deadlocks against the caller's own hook.lock LOCK_EX).
func ReadStateUnderHookLock(dir string) (ReadOnlySnapshot, error) {
	return readStateSnapshot(dir, true, false, true)
}

// ReadStateForRecovery reads state.json without failing on pending WAL files.
// Caller MUST hold hook.lock (used by localhooks.RecoverPending to inspect
// AuthVersion/LastHookTxID/ProjectRevokeVersion before replaying hook-tx.wal).
func ReadStateForRecovery(dir string) (ReadOnlySnapshot, error) {
	return readStateSnapshot(dir, false, false, true)
}

func readStateSnapshot(dir string, checkWALs bool, lockHook bool, lockStore bool) (ReadOnlySnapshot, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return ReadOnlySnapshot{}, err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ReadOnlySnapshot{}, err
	}
	if err := SafeDir(abs); err != nil {
		return ReadOnlySnapshot{}, err
	}
	snap := ReadOnlySnapshot{
		DataDir:              abs,
		Settings:             DefaultSettings(),
		ProjectRevokeVersion: map[string]uint64{},
		Projects:             []Project{},
		InstalledHooks:       []ManagedHookBinding{},
		MCPBindings:          []MCPBinding{},
		IngestStats: IngestStats{
			ByReason:       map[string]int64{},
			ClientEvents:   map[string]ClientEventStat{},
			ProjectClients: map[string]ClientEventStat{},
		},
	}
	dirInfo, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) {
		return snap, nil
	}
	if err != nil {
		return ReadOnlySnapshot{}, err
	}
	if !dirInfo.IsDir() {
		return ReadOnlySnapshot{}, fmt.Errorf("refusing non-directory local data path %s", abs)
	}

	if lockHook && lockStore {
		release, lockErr := acquireReadLocks(abs, DefaultReadLockTimeout)
		if lockErr != nil {
			return ReadOnlySnapshot{}, lockErr
		}
		defer release()
	} else if lockStore {
		release, lockErr := acquireStoreReadLockOnly(abs, DefaultReadLockTimeout)
		if lockErr != nil {
			return ReadOnlySnapshot{}, lockErr
		}
		defer release()
	}

	if checkWALs {
		// While holding shared read locks, any commit.wal or hook-tx.wal still
		// present on disk is an abandoned uncommitted transaction journal.
		walPath := filepath.Join(abs, commitWALFileName)
		if walInfo, walErr := os.Lstat(walPath); walErr == nil {
			if !walInfo.Mode().IsRegular() {
				return ReadOnlySnapshot{}, &CorruptedError{File: walPath, Reason: "commit journal is not a regular file"}
			}
			rawWAL, rErr := os.ReadFile(walPath)
			if rErr != nil {
				return ReadOnlySnapshot{}, rErr
			}
			if _, parseErr := parseCommitWALEnvelope(walPath, rawWAL); parseErr != nil {
				return ReadOnlySnapshot{}, parseErr
			}
			return ReadOnlySnapshot{}, ErrPendingTransaction
		} else if !errors.Is(walErr, os.ErrNotExist) {
			return ReadOnlySnapshot{}, walErr
		}
		hookWALPath := filepath.Join(abs, HookTxWALFileName)
		if hwInfo, hwErr := os.Lstat(hookWALPath); hwErr == nil {
			if !hwInfo.Mode().IsRegular() {
				return ReadOnlySnapshot{}, &CorruptedError{File: hookWALPath, Reason: "hook journal is not a regular file"}
			}
			return ReadOnlySnapshot{}, ErrPendingTransaction
		} else if !errors.Is(hwErr, os.ErrNotExist) {
			return ReadOnlySnapshot{}, hwErr
		}
	}

	st, existed, err := parseStateFileReadOnly(filepath.Join(abs, stateFileName))
	if err != nil {
		return ReadOnlySnapshot{}, err
	}
	snap.Exists = existed
	snap.AuthVersion = st.AuthVersion
	snap.LastHookTxID = st.LastHookTxID
	for k, v := range st.ProjectRevokeVersion {
		snap.ProjectRevokeVersion[k] = v
	}
	snap.Settings = st.Settings
	snap.Projects = slices.Clone(st.Projects)
	snap.InstalledHooks = slices.Clone(st.InstalledHooks)
	snap.MCPBindings = cloneMCPBindings(st.MCPBindings)
	snap.IngestStats = st.Stats
	if entries, err := os.ReadDir(filepath.Join(abs, spoolDirName)); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				snap.SpoolPending++
			}
		}
	}
	return snap, nil
}

func parseStateFileReadOnly(path string) (persistedState, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return emptyState(), false, nil
	}
	if err != nil {
		return persistedState{}, false, err
	}
	if !info.Mode().IsRegular() {
		return persistedState{}, false, &CorruptedError{File: path, Reason: "not a regular file"}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return persistedState{}, false, err
	}
	var env stateEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return persistedState{}, false, &CorruptedError{File: path, Reason: "invalid JSON envelope"}
	}
	if env.SchemaVersion != SchemaVersion || len(env.Payload) == 0 || env.SHA256 == "" {
		return persistedState{}, false, &CorruptedError{File: path, Reason: "missing schema version or checksum"}
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		return persistedState{}, false, &CorruptedError{File: path, Reason: "invalid payload JSON"}
	}
	sum := sha256.Sum256(compact.Bytes())
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return persistedState{}, false, &CorruptedError{File: path, Reason: "checksum mismatch"}
	}
	var st persistedState
	if err := json.Unmarshal(env.Payload, &st); err != nil {
		return persistedState{}, false, &CorruptedError{File: path, Reason: "invalid state payload"}
	}
	normalizeLoadedState(&st)
	return st, true, nil
}

func normalizeLoadedState(st *persistedState) {
	if st.Settings.RetentionDays < MinRetentionDays || st.Settings.RetentionDays > MaxRetentionDays {
		st.Settings.RetentionDays = DefaultRetention
	}
	if st.Settings.MaxBytes < MinMaxBytes || st.Settings.MaxBytes > MaxMaxBytes {
		st.Settings.MaxBytes = DefaultMaxBytes
	}
	if st.Stats.ByReason == nil {
		st.Stats.ByReason = map[string]int64{}
	}
	if st.Stats.ClientEvents == nil {
		st.Stats.ClientEvents = map[string]ClientEventStat{}
	}
	if st.Stats.ProjectClients == nil {
		st.Stats.ProjectClients = map[string]ClientEventStat{}
	}
	if st.Tombstones == nil {
		st.Tombstones = map[string]time.Time{}
	}
	if st.ProjectRevokeVersion == nil {
		st.ProjectRevokeVersion = map[string]uint64{}
	}
	if st.Projects == nil {
		st.Projects = []Project{}
	}
	if st.InstalledHooks == nil {
		st.InstalledHooks = []ManagedHookBinding{}
	}
	if st.MCPBindings == nil {
		st.MCPBindings = []MCPBinding{}
	}
	for i := range st.Projects {
		if st.Projects[i].Clients == nil {
			st.Projects[i].Clients = map[string]string{}
		}
		if st.Projects[i].ClientScopes == nil {
			st.Projects[i].ClientScopes = map[string]ClientScope{}
			// Backfill legacy records that only had Clients map.
			for cl, cfg := range st.Projects[i].Clients {
				st.Projects[i].ClientScopes[cl] = ClientScope{
					ConfigPath: cfg,
					Categories: []string{"file", "terminal", "mcp"},
				}
			}
		}
		// Mirror any pre-Round-4 ClientScope.ManagedHooks into InstalledHooks in memory
		// so ownership records survive upgrades seamlessly.
		for cl, sc := range st.Projects[i].ClientScopes {
			if len(sc.ManagedHooks) == 0 || strings.TrimSpace(sc.ConfigPath) == "" {
				continue
			}
			canonCfg, err := CanonicalFilePath(sc.ConfigPath)
			if err != nil {
				canonCfg = sc.ConfigPath
			}
			upsertInstalledHookBinding(&st.InstalledHooks, ManagedHookBinding{
				ProjectID:   st.Projects[i].ID,
				ProjectPath: st.Projects[i].CanonicalPath,
				Client:      cl,
				ConfigPath:  canonCfg,
				Hooks:       slices.Clone(sc.ManagedHooks),
				UpdatedAt:   st.Projects[i].UpdatedAt,
			}, false)
		}
	}
	if st.Rules == nil {
		st.Rules = []ReminderRule{}
	}
	if st.Alerts == nil {
		st.Alerts = []LocalAlert{}
	}
	// Backfill evidence & verification metadata for pre-Round-4 alerts.
	for i := range st.Alerts {
		if st.Alerts[i].EvidenceTier == "" {
			st.Alerts[i].EvidenceTier = EvidenceClient
		}
		if st.Alerts[i].VerificationStatus == "" {
			st.Alerts[i].VerificationStatus = VerifyUnverified
		}
	}
}

func upsertInstalledHookBinding(list *[]ManagedHookBinding, b ManagedHookBinding, overwrite bool) {
	for i := range *list {
		cur := (*list)[i]
		sameProj := cur.ProjectID == b.ProjectID || (cur.ProjectPath != "" && b.ProjectPath != "" && SamePath(cur.ProjectPath, b.ProjectPath))
		if sameProj && cur.Client == b.Client && SamePath(cur.ConfigPath, b.ConfigPath) {
			if overwrite {
				(*list)[i] = b
			}
			return
		}
	}
	*list = append(*list, b)
}

func removeInstalledHookBinding(list *[]ManagedHookBinding, projectID, projectPath, client, configPath string) {
	kept := make([]ManagedHookBinding, 0, len(*list))
	for _, cur := range *list {
		sameProj := cur.ProjectID == projectID || (cur.ProjectPath != "" && projectPath != "" && SamePath(cur.ProjectPath, projectPath))
		sameClient := cur.Client == client
		sameCfg := configPath == "" || SamePath(cur.ConfigPath, configPath)
		if sameProj && sameClient && sameCfg {
			continue
		}
		kept = append(kept, cur)
	}
	*list = kept
}

func (s *Store) hasPendingHookJournalLocked() bool {
	if _, err := os.Lstat(filepath.Join(s.dir, HookTxWALFileName)); err == nil {
		return true
	}
	return false
}

func (s *Store) loadStateRawLocked() (persistedState, error) {
	st, existed, err := parseStateFileReadOnly(filepath.Join(s.dir, stateFileName))
	if err != nil {
		return persistedState{}, err
	}
	if !existed {
		return st, nil
	}
	if st.CommittedEvents == nil {
		// Pre-Round-3 state.json without committed_events field: hydrate marks from
		// existing events.jsonl immediately so pre-existing historical events never
		// re-trigger newly added rules (even if CreateRule runs before DrainSpool).
		st.CommittedEvents = map[string]committedEventMark{}
		st.legacyStateWithoutMarks = true
		if legacyEvents, evErr := s.loadEventsLocked(); evErr == nil {
			s.hydrateLegacyCommitMarks(&st, legacyEvents)
		}
	}
	return st, nil
}

func (s *Store) loadStateLocked() (persistedState, error) {
	if err := s.recoverCommitWALLocked(""); err != nil {
		return persistedState{}, err
	}
	return s.loadStateRawLocked()
}

func (s *Store) saveStateLocked(st persistedState) error {
	payload, err := json.Marshal(st)
	if err != nil {
		return err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, payload); err != nil {
		return err
	}
	sum := sha256.Sum256(compact.Bytes())
	env := stateEnvelope{
		SchemaVersion: SchemaVersion,
		SHA256:        hex.EncodeToString(sum[:]),
		Payload:       payload,
	}
	stateData, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	stateData = append(stateData, '\n')

	scopeData, err := encodeScopeProjection(st)
	if err != nil {
		return err
	}

	statePath := filepath.Join(s.dir, stateFileName)
	scopePath := filepath.Join(s.dir, scopeFileName)

	// Pre-flight check BOTH target paths before modifying either file.
	for _, target := range []string{statePath, scopePath} {
		if info, statErr := os.Lstat(target); statErr == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file at %s", target)
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
	}

	// Capture existing scope.json so we can restore it if the state.json rename fails.
	var prevScopeBytes []byte
	prevScopeExisted := false
	if raw, rErr := os.ReadFile(scopePath); rErr == nil {
		prevScopeBytes = raw
		prevScopeExisted = true
	} else if !errors.Is(rErr, os.ErrNotExist) {
		return rErr
	}

	// Stage and fsync BOTH temporary files before renaming either target.
	tmpScope, err := stageTempFile(s.dir, scopeData)
	if err != nil {
		return err
	}
	scopeRenamed := false
	defer func() {
		if !scopeRenamed {
			_ = os.Remove(tmpScope)
		}
	}()

	tmpState, err := stageTempFile(s.dir, stateData)
	if err != nil {
		return err
	}
	stateRenamed := false
	defer func() {
		if !stateRenamed {
			_ = os.Remove(tmpState)
		}
	}()

	if s.testFaultHook != nil {
		if err := s.testFaultHook("before_scope_rename"); err != nil {
			return fmt.Errorf("%w: %w", errStateSaveRolledBack, err)
		}
	}
	// Rename scope.json FIRST so any scope write/rename failure leaves state.json untouched.
	if err := os.Rename(tmpScope, scopePath); err != nil {
		return fmt.Errorf("%w: %w", errStateSaveRolledBack, err)
	}
	scopeRenamed = true

	if s.testFaultHook != nil {
		if err := s.testFaultHook("before_state_rename"); err != nil {
			restoreScopeBestEffort(scopePath, prevScopeBytes, prevScopeExisted)
			return fmt.Errorf("%w: %w", errStateSaveRolledBack, err)
		}
	}
	if err := os.Rename(tmpState, statePath); err != nil {
		restoreScopeBestEffort(scopePath, prevScopeBytes, prevScopeExisted)
		return fmt.Errorf("%w: %w", errStateSaveRolledBack, err)
	}
	stateRenamed = true

	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func stageTempFile(dir string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, ".af-tmp-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	ok = true
	return tmpName, nil
}

func restoreScopeBestEffort(scopePath string, prevBytes []byte, existed bool) {
	if !existed {
		_ = os.Remove(scopePath)
		return
	}
	_ = writeAtomicFile(scopePath, prevBytes)
}

func encodeScopeProjection(st persistedState) ([]byte, error) {
	proj := ScopeProjection{
		SchemaVersion: SchemaVersion,
		Paused:        st.Settings.Paused,
		Projects:      make([]ScopeProject, 0, len(st.Projects)),
	}
	for _, p := range st.Projects {
		if len(p.ClientScopes) == 0 {
			continue
		}
		clients := make(map[string]ClientScope, len(p.ClientScopes))
		for k, v := range p.ClientScopes {
			// All managed events for a project/client use the same command.
			// Never project the command itself or hash an observed shell command to disk.
			var installed string
			if len(v.ManagedHooks) != 0 {
				installed = v.ManagedHooks[0].CommandSHA256
			}
			clients[k] = ClientScope{
				ConfigPath:          v.ConfigPath,
				Categories:          slices.Clone(v.Categories),
				MCPTools:            slices.Clone(v.MCPTools),
				IngestCommandSHA256: installed,
			}
		}
		proj.Projects = append(proj.Projects, ScopeProject{
			ID:            p.ID,
			Name:          p.Name,
			CanonicalPath: p.CanonicalPath,
			Paused:        p.Paused,
			Clients:       clients,
		})
	}
	data, err := json.MarshalIndent(proj, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func (s *Store) loadEventsLocked() ([]ActivityEvent, error) {
	path := filepath.Join(s.dir, eventsFileName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return []ActivityEvent{}, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &CorruptedError{File: path, Reason: "not a regular file"}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var events []ActivityEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64<<10), 2<<20)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var el eventLine
		if err := json.Unmarshal(line, &el); err != nil {
			return nil, &CorruptedError{File: path, Reason: fmt.Sprintf("invalid JSON on line %d", lineNum)}
		}
		evBytes, err := json.Marshal(el.Event)
		if err != nil {
			return nil, &CorruptedError{File: path, Reason: fmt.Sprintf("unencodable event on line %d", lineNum)}
		}
		sum := sha256.Sum256(evBytes)
		if el.SHA256 == "" || hex.EncodeToString(sum[:]) != el.SHA256 {
			return nil, &CorruptedError{File: path, Reason: fmt.Sprintf("checksum mismatch on line %d", lineNum)}
		}
		events = append(events, el.Event)
	}
	if err := scanner.Err(); err != nil {
		return nil, &CorruptedError{File: path, Reason: err.Error()}
	}
	return events, nil
}

func encodeEventLine(ev ActivityEvent) ([]byte, error) {
	evBytes, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(evBytes)
	line, err := json.Marshal(eventLine{
		SHA256: hex.EncodeToString(sum[:]),
		Event:  ev,
	})
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

func (s *Store) hydrateLegacyCommitMarks(st *persistedState, events []ActivityEvent) {
	if !st.legacyStateWithoutMarks {
		return
	}
	for _, ev := range events {
		if _, ok := st.CommittedEvents[ev.DedupKey]; !ok {
			st.CommittedEvents[ev.DedupKey] = committedEventMark{
				Outcome:      ev.Outcome,
				RelativePath: ev.RelativePath,
				PathsCount:   len(ev.RelativePaths),
				CommittedAt:  ev.UpdatedAt,
			}
		}
	}
	st.legacyStateWithoutMarks = false
}

// reconcileScopeWithStateLocked ensures scope.json is always a strict,
// consistent projection of state.json after Open/recovery.
func (s *Store) reconcileScopeWithStateLocked(st persistedState) error {
	statePath := filepath.Join(s.dir, stateFileName)
	scopePath := filepath.Join(s.dir, scopeFileName)
	_, stateErr := os.Lstat(statePath)
	stateExists := stateErr == nil
	scopeInfo, scopeErr := os.Lstat(scopePath)
	if !stateExists {
		// Remove orphaned regular scope.json if state.json does not exist.
		if scopeErr == nil && scopeInfo.Mode().IsRegular() {
			_ = os.Remove(scopePath)
		}
		return nil
	}
	// If scope.json is a non-regular file (e.g. test fault fixture directory),
	// leave it untouched so subsequent writes fail loudly as expected.
	if scopeErr == nil && !scopeInfo.Mode().IsRegular() {
		return nil
	}
	wantScope, err := encodeScopeProjection(st)
	if err != nil {
		return err
	}
	if scopeErr == nil {
		if curScope, rErr := os.ReadFile(scopePath); rErr == nil && bytes.Equal(curScope, wantScope) {
			return nil
		}
	}
	return writeAtomicFile(scopePath, wantScope)
}

func (s *Store) commitTransactionLocked(st persistedState, events []ActivityEvent, writeEvents, writeState bool, spoolEntries []spoolEntry, ph pendingHealth) error {
	return s.commitTransactionWithHookLocked(st, events, writeEvents, writeState, spoolEntries, ph, "", "")
}

func (s *Store) commitTransactionWithHookLocked(st persistedState, events []ActivityEvent, writeEvents, writeState bool, spoolEntries []spoolEntry, ph pendingHealth, hookTxID, hookProjectID string) error {
	if !writeEvents && !writeState && len(spoolEntries) == 0 && !ph.present {
		return nil
	}
	if st.CommittedEvents == nil {
		st.CommittedEvents = map[string]committedEventMark{}
	}
	// Pre-flight target regular-file checks BEFORE writing commit.wal so invalid
	// targets (e.g. scope.json replaced by a directory) fail cleanly without
	// leaving an uncommitted journal on disk.
	if writeState {
		for _, target := range []string{filepath.Join(s.dir, stateFileName), filepath.Join(s.dir, scopeFileName)} {
			if info, statErr := os.Lstat(target); statErr == nil && !info.Mode().IsRegular() {
				return fmt.Errorf("refusing non-regular file at %s", target)
			} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				return statErr
			}
		}
	}

	rec := commitWALRecord{
		TxID:          randomID("tx"),
		HookTxID:      hookTxID,
		HookProjectID: hookProjectID,
		WriteEvents:   writeEvents,
		WriteState:    writeState,
		State:         st,
	}
	if writeEvents {
		rec.Events = events
	}
	if len(spoolEntries) > 0 {
		rec.SpoolNames = make([]string, 0, len(spoolEntries))
		for _, se := range spoolEntries {
			rec.SpoolNames = append(rec.SpoolNames, filepath.Base(se.path))
		}
	}
	if ph.present {
		rec.HealthAckRaw = slices.Clone(ph.raw)
		hCopy := ph.data
		rec.HealthAck = &hCopy
	}

	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, payload); err != nil {
		return err
	}
	sum := sha256.Sum256(compact.Bytes())
	env := commitWALEnvelope{
		SchemaVersion: SchemaVersion,
		SHA256:        hex.EncodeToString(sum[:]),
		Payload:       payload,
	}
	walBytes, err := json.Marshal(env)
	if err != nil {
		return err
	}
	walBytes = append(walBytes, '\n')
	walPath := filepath.Join(s.dir, commitWALFileName)
	if err := writeAtomicFile(walPath, walBytes); err != nil {
		return err
	}
	if s.testFaultHook != nil {
		if err := s.testFaultHook("after_wal"); err != nil {
			return err
		}
	}
	err = s.applyCommitWALLocked(rec)
	if err != nil && !writeEvents && len(spoolEntries) == 0 && !ph.present {
		// For pure state-only transactions, an in-process error from saveStateLocked
		// has already rolled back scope.json and left state.json untouched; remove
		// commit.wal so the store remains cleanly at its pre-operation state.
		// (A real process exit/SIGKILL skips this line, leaving commit.wal for recovery.)
		if errors.Is(err, errStateSaveRolledBack) {
			_ = os.Remove(walPath)
		}
	}
	return err
}

var errStateSaveRolledBack = errors.New("state save rolled back")

func (s *Store) applyCommitWALLocked(rec commitWALRecord) error {
	if rec.WriteEvents {
		if err := s.saveEventsLocked(rec.Events); err != nil {
			return err
		}
		if s.testFaultHook != nil {
			if err := s.testFaultHook("after_events"); err != nil {
				return err
			}
		}
	}
	if rec.WriteState {
		if err := s.saveStateLocked(rec.State); err != nil {
			return err
		}
		if s.testFaultHook != nil {
			if err := s.testFaultHook("after_state"); err != nil {
				return err
			}
		}
	}
	if len(rec.SpoolNames) > 0 {
		spoolDir := s.SpoolDir()
		for _, name := range rec.SpoolNames {
			if name == "" || strings.ContainsAny(name, `/\`) {
				continue
			}
			_ = os.Remove(filepath.Join(spoolDir, name))
		}
	}
	if rec.HealthAck != nil {
		s.ackHealthLocked(pendingHealth{
			present: true,
			raw:     rec.HealthAckRaw,
			data:    *rec.HealthAck,
		})
	}
	if s.testFaultHook != nil {
		if err := s.testFaultHook("after_spool_ack"); err != nil {
			return err
		}
	}
	walPath := filepath.Join(s.dir, commitWALFileName)
	if err := os.Remove(walPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func parseCommitWALEnvelope(walPath string, raw []byte) (commitWALRecord, error) {
	var env commitWALEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return commitWALRecord{}, &CorruptedError{File: walPath, Reason: "invalid commit journal JSON"}
	}
	if env.SchemaVersion != SchemaVersion || len(env.Payload) == 0 || env.SHA256 == "" {
		return commitWALRecord{}, &CorruptedError{File: walPath, Reason: "missing commit journal schema version or checksum"}
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		return commitWALRecord{}, &CorruptedError{File: walPath, Reason: "invalid commit journal payload"}
	}
	sum := sha256.Sum256(compact.Bytes())
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return commitWALRecord{}, &CorruptedError{File: walPath, Reason: "commit journal checksum mismatch"}
	}
	var rec commitWALRecord
	if err := json.Unmarshal(env.Payload, &rec); err != nil {
		return commitWALRecord{}, &CorruptedError{File: walPath, Reason: "invalid commit journal record"}
	}
	if rec.State.CommittedEvents == nil {
		rec.State.CommittedEvents = map[string]committedEventMark{}
	}
	return rec, nil
}

func (s *Store) recoverCommitWALLocked(allowedHookTxID string) error {
	walPath := filepath.Join(s.dir, commitWALFileName)
	info, err := os.Lstat(walPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return &CorruptedError{File: walPath, Reason: "commit journal is not a regular file"}
	}
	raw, err := os.ReadFile(walPath)
	if err != nil {
		return err
	}
	rec, err := parseCommitWALEnvelope(walPath, raw)
	if err != nil {
		return err
	}
	// Never replay a hook-owned commit.wal while hook-tx.wal is still present
	// unless localhooks.RecoverPending has verified the client config file and
	// explicitly authorized replay of this exact HookTxID.
	if rec.HookTxID != "" && rec.HookTxID != allowedHookTxID && s.hasPendingHookJournalLocked() {
		return ErrPendingTransaction
	}
	return s.applyCommitWALLocked(rec)
}

func (s *Store) loadStateForHookTxLocked(hookTxID string) (persistedState, error) {
	if err := s.recoverCommitWALLocked(hookTxID); err != nil {
		return persistedState{}, err
	}
	return s.loadStateRawLocked()
}

func (s *Store) ensureNoPendingHookJournalLocked() error {
	if s.hasPendingHookJournalLocked() {
		return ErrPendingTransaction
	}
	return nil
}

type hookTxWALPeekEnvelope struct {
	SchemaVersion int             `json:"schema_version"`
	SHA256        string          `json:"sha256"`
	Payload       json.RawMessage `json:"payload"`
}

type hookTxWALPeekMeta struct {
	TxID            string              `json:"tx_id"`
	Operation       string              `json:"operation"`
	Client          string              `json:"client"`
	ProjectID       string              `json:"project_id"`
	ProjectPath     string              `json:"project_path"`
	ConfigPath      string              `json:"config_path"`
	BindingPath     string              `json:"binding_path"`
	BaseAuthVersion uint64              `json:"base_auth_version"`
	ManagedRecords  []ManagedHookRecord `json:"managed_records,omitempty"`
	AfterSHA256     string              `json:"after_sha256,omitempty"`
}

func peekHookTxWALMeta(dir string) (*hookTxWALPeekMeta, bool, error) {
	walPath := filepath.Join(dir, HookTxWALFileName)
	info, err := os.Lstat(walPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, true, &CorruptedError{File: walPath, Reason: "hook journal is not a regular file"}
	}
	raw, err := os.ReadFile(walPath)
	if err != nil {
		return nil, true, err
	}
	var env hookTxWALPeekEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, true, &CorruptedError{File: walPath, Reason: "invalid hook journal JSON"}
	}
	if len(env.Payload) == 0 || env.SHA256 == "" {
		return nil, true, &CorruptedError{File: walPath, Reason: "incomplete hook journal envelope"}
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		return nil, true, &CorruptedError{File: walPath, Reason: "invalid hook journal payload"}
	}
	sum := sha256.Sum256(compact.Bytes())
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return nil, true, &CorruptedError{File: walPath, Reason: "hook journal checksum mismatch"}
	}
	var meta hookTxWALPeekMeta
	if err := json.Unmarshal(env.Payload, &meta); err != nil {
		return nil, true, &CorruptedError{File: walPath, Reason: "invalid hook journal record"}
	}
	return &meta, true, nil
}

func (s *Store) saveEventsLocked(events []ActivityEvent) error {
	var buf bytes.Buffer
	for _, ev := range events {
		line, err := encodeEventLine(ev)
		if err != nil {
			return err
		}
		buf.Write(line)
	}
	return writeAtomicFile(filepath.Join(s.dir, eventsFileName), buf.Bytes())
}

func writeAtomicFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file at %s", path)
	}
	tmp, err := os.CreateTemp(dir, ".af-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	// Best-effort parent directory sync on platforms that support it.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func randomID(prefix string) string {
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// NewTxID generates a cryptographically random transaction identifier.
func NewTxID(prefix string) string {
	return randomID(prefix)
}

// LoadScope reads the minimal read-only scope projection while coordinating
// via bounded shared read locks (hook.lock -> .lock, O_RDONLY, never creating
// files or directories). Normal in-flight commits finish cleanly within the
// wait budget; any commit.wal or hook-tx.wal still present while holding the
// shared read locks is an abandoned crash journal and conservatively returns
// Paused=true with ErrPendingTransaction.
func LoadScope(dir string) (ScopeProjection, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return ScopeProjection{}, err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ScopeProjection{}, err
	}
	if err := SafeDir(abs); err != nil {
		return ScopeProjection{}, err
	}
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		return ScopeProjection{SchemaVersion: SchemaVersion}, nil
	} else if err != nil {
		return ScopeProjection{}, err
	}

	release, err := acquireReadLocks(abs, DefaultReadLockTimeout)
	if err != nil {
		return ScopeProjection{SchemaVersion: SchemaVersion, Paused: true}, err
	}
	defer release()

	return readScopeWithWALCheckLocked(abs)
}

func readScopeWithWALCheckLocked(absDir string) (ScopeProjection, error) {
	for _, walName := range []string{commitWALFileName, HookTxWALFileName} {
		if _, err := os.Lstat(filepath.Join(absDir, walName)); err == nil {
			return ScopeProjection{SchemaVersion: SchemaVersion, Paused: true}, ErrPendingTransaction
		}
	}
	return readScopeSnapshotUnlocked(absDir)
}

// readScopeSnapshotUnlocked reads the atomically-replaced scope.json projection
// without acquiring store locks. Because saveStateLocked writes scope.json via
// writeAtomicFile (temp + fsync + rename), readers always observe a complete
// JSON document. Callers MUST ONLY use this snapshot for pre-filtering before
// authoritative re-verification (either inside `action-firewall local` under
// exclusive store.lock or on the locked spool fallback path).
func readScopeSnapshotUnlocked(absDir string) (ScopeProjection, error) {
	path := filepath.Join(absDir, scopeFileName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return ScopeProjection{SchemaVersion: SchemaVersion}, nil
	}
	if err != nil {
		return ScopeProjection{}, err
	}
	if !info.Mode().IsRegular() {
		return ScopeProjection{}, errors.New("refusing non-regular scope file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ScopeProjection{}, err
	}
	var sc ScopeProjection
	if err := json.Unmarshal(raw, &sc); err != nil {
		return ScopeProjection{}, err
	}
	return sc, nil
}

func checkEventAuthorizedByScope(sc ScopeProjection, ev ActivityEvent) string {
	if sc.Paused {
		return "paused"
	}
	var proj *ScopeProject
	for i := range sc.Projects {
		if sc.Projects[i].ID == ev.ProjectID {
			proj = &sc.Projects[i]
			break
		}
	}
	if proj == nil || proj.Paused {
		return "project_paused_or_removed"
	}
	cs, ok := proj.Clients[ev.Source]
	if !ok {
		return "client_unauthorized"
	}
	if !isActionAllowedByScope(cs, ev.ActionType, ev.ToolName, ev.MCPServer, ev.MCPTool) {
		return "outside_tool_scope"
	}
	return ""
}

// HookIngestOutcome describes the result of a single-pass hook ingestion.
type HookIngestOutcome struct {
	Mode        string        // "ipc" | "spool" | "suppressed" | ""
	Event       ActivityEvent // populated when Mode is "ipc" or "spool"
	Ignored     bool
	IgnoreCause string
}

// ProcessHookIngest executes the full short-lived hook ingest pipeline without
// redundant cross-process lock acquisitions:
//
//   - Live Unix IPC path (when ingest.sock is present):
//     1. Reads the atomically-replaced scope.json snapshot lock-free for fast
//     in-memory pre-filtering and sanitization (zero store-lock contention).
//     2. Delivers the sanitized event over the write-only Unix socket, where
//     `action-firewall local` authoritatively re-checks pending journals,
//     pause state, project/client/tool scope, tombstones, and retention
//     under exclusive store.lock in a group-commit batch.
//     3. If IPC fails (other than ErrPendingTransaction, which never falls
//     back), falls back to deliverToSpoolWithRecheck under a single shared
//     lock (.hook.lock -> .lock) that re-reads scope.json + WALs before
//     atomically enqueueing to spool.
//
//   - Offline spool path (when `action-firewall local` is stopped or on Windows):
//     1. Acquires shared read locks (.hook.lock -> .lock) ONCE.
//     2. Verifies no abandoned WAL journals exist, reads scope.json, and
//     sanitizes + checks authorization in memory.
//     3. While still holding the same shared read locks (blocking concurrent
//     exclusive pause/remove/scope-narrowing commits from interleaving
//     between check and enqueue), atomically enqueues into spool/.
func ProcessHookIngest(dir, source, fallbackProjectDir string, raw []byte, truncated bool, now time.Time) (HookIngestOutcome, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return HookIngestOutcome{}, err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return HookIngestOutcome{}, err
	}
	if err := SafeDir(abs); err != nil {
		return HookIngestOutcome{}, err
	}
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		res, sErr := SanitizeHookPayload(source, fallbackProjectDir, raw, truncated, ScopeProjection{SchemaVersion: SchemaVersion}, now)
		if sErr != nil {
			return HookIngestOutcome{}, fmt.Errorf("%w: %v", ErrInvalidInput, sErr)
		}
		return HookIngestOutcome{Ignored: res.Ignored, IgnoreCause: res.IgnoreCause}, nil
	} else if err != nil {
		return HookIngestOutcome{}, fmt.Errorf("%w: %v", ErrScopeRead, err)
	}

	// Fast path: live write-only Unix IPC endpoint present.
	if hasLiveIngestIPC(abs) {
		scope, err := readScopeSnapshotUnlocked(abs)
		if err != nil {
			return HookIngestOutcome{}, fmt.Errorf("%w: %v", ErrScopeRead, err)
		}
		res, err := SanitizeHookPayload(source, fallbackProjectDir, raw, truncated, scope, now)
		if err != nil {
			return HookIngestOutcome{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if res.Ignored {
			return HookIngestOutcome{Ignored: true, IgnoreCause: res.IgnoreCause}, nil
		}
		if err := SendToIngestIPC(abs, res.Event); err == nil {
			return HookIngestOutcome{Mode: "ipc", Event: res.Event}, nil
		} else if errors.Is(err, ErrPendingTransaction) {
			return HookIngestOutcome{}, ErrPendingTransaction
		}
		mode, err := deliverToSpoolWithRecheck(abs, res.Event, DefaultHookIngestReadLockTimeout)
		if err != nil {
			return HookIngestOutcome{}, err
		}
		return HookIngestOutcome{Mode: mode, Event: res.Event}, nil
	}

	// Offline spool path: single shared-lock acquisition across scope check + spool enqueue.
	release, err := acquireReadLocks(abs, DefaultHookIngestReadLockTimeout)
	if err != nil {
		return HookIngestOutcome{}, err
	}
	defer release()

	scope, err := readScopeWithWALCheckLocked(abs)
	if err != nil {
		if errors.Is(err, ErrPendingTransaction) {
			return HookIngestOutcome{}, ErrPendingTransaction
		}
		return HookIngestOutcome{}, fmt.Errorf("%w: %v", ErrScopeRead, err)
	}
	res, err := SanitizeHookPayload(source, fallbackProjectDir, raw, truncated, scope, now)
	if err != nil {
		return HookIngestOutcome{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if res.Ignored {
		return HookIngestOutcome{Ignored: true, IgnoreCause: res.IgnoreCause}, nil
	}
	if err := EnqueueSpool(abs, res.Event); err != nil {
		return HookIngestOutcome{}, err
	}
	return HookIngestOutcome{Mode: "spool", Event: res.Event}, nil
}

// DeliverEvent tries the write-only local IPC endpoint first (without holding
// any store lock during socket I/O) and falls back to the bounded offline
// spool directory only after re-verifying the latest effective pause state,
// project/client authorization, tool scope, and pending journals under a short
// bounded shared lock so the re-check and spool write cannot race with a
// concurrent permission tightening.
func DeliverEvent(dir string, ev ActivityEvent) (string, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := SafeDir(abs); err != nil {
		return "", err
	}
	if err := SendToIngestIPC(abs, ev); err == nil {
		return "ipc", nil
	} else if errors.Is(err, ErrPendingTransaction) {
		return "", ErrPendingTransaction
	}
	return deliverToSpoolWithRecheck(abs, ev, DefaultReadLockTimeout)
}

func deliverToSpoolWithRecheck(abs string, ev ActivityEvent, lockTimeout time.Duration) (string, error) {
	// Re-verify effective authorization under shared read locks (.hook.lock -> .lock)
	// and hold those shared locks across EnqueueSpool so no concurrent pause,
	// remove, or scope narrowing can complete between check and spool write.
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		return "suppressed", nil
	} else if err != nil {
		return "", err
	}
	release, err := acquireReadLocks(abs, lockTimeout)
	if err != nil {
		return "", err
	}
	defer release()

	sc, err := readScopeWithWALCheckLocked(abs)
	if err != nil {
		return "", err
	}
	if reason := checkEventAuthorizedByScope(sc, ev); reason != "" {
		return "suppressed", nil
	}
	if err := EnqueueSpool(abs, ev); err != nil {
		return "", err
	}
	return "spool", nil
}

// EnqueueSpool writes a sanitized event atomically into the bounded spool
// directory so hook invocations succeed even when `action-firewall local` is stopped.
//
// Performance & atomicity invariant:
//   - Marshal, temp-file creation (`.af-tmp-*`, invisible to quota scans and
//     DrainSpool), chmod 0600, write, and file fsync run IN PARALLEL outside
//     `.spool.lock`.
//   - Exclusive `.spool.lock` (strictly below `.hook.lock -> .lock` in the
//     global lock hierarchy) is held ONLY for the fast quota count check
//     (MaxSpoolFiles and MaxSpoolBytes) and the atomic `os.Rename` to `.json`.
//   - Best-effort parent directory sync runs after releasing `.spool.lock`.
//
// Callers (such as `hooks ingest`) own drop-counter recording for ErrSpoolFull
// so each rejection is counted once.
func EnqueueSpool(dir string, ev ActivityEvent) error {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := SafeDir(abs); err != nil {
		return err
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if int64(len(data)) > MaxSpoolBytes {
		return ErrSpoolFull
	}
	spoolDir := filepath.Join(abs, spoolDirName)
	if err := SafeDir(spoolDir); err != nil {
		return err
	}
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		return err
	}

	// Stage and fsync the payload into an invisible temp file OUTSIDE .spool.lock
	// so high-concurrency bursts do not serialize disk flushes under the lock.
	tmp, err := os.CreateTemp(spoolDir, ".af-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	spoolLockPath := filepath.Join(abs, spoolLockFileName)
	if info, statErr := os.Lstat(spoolLockPath); statErr == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular spool lock file at %s", spoolLockPath)
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	lf, err := os.OpenFile(spoolLockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := acquireFileLockBounded(lf, true, DefaultSpoolLockTimeout); err != nil {
		return fmt.Errorf("acquire local spool lock: %w", err)
	}
	locked := true
	unlockSpool := func() {
		if locked {
			_ = unlockFile(lf)
			locked = false
		}
	}
	defer unlockSpool()

	entries, err := os.ReadDir(spoolDir)
	if err != nil {
		return err
	}
	var count int
	var totalBytes int64
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		count++
		if fi, err := e.Info(); err == nil {
			totalBytes += fi.Size()
		}
	}
	if count >= MaxSpoolFiles || totalBytes+int64(len(data)) > MaxSpoolBytes {
		return ErrSpoolFull
	}
	name := fmt.Sprintf("%020d-%s.json", time.Now().UTC().UnixNano(), randomID("sp"))
	if err := os.Rename(tmpName, filepath.Join(spoolDir, name)); err != nil {
		return err
	}
	cleanup = false
	unlockSpool()

	// Best-effort directory sync runs outside .spool.lock so concurrent writers
	// never block on each other's metadata fsync.
	if d, err := os.Open(spoolDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// RecordSpoolDrop records drop/error visibility in a lightweight sidecar file
// under a dedicated file lock without requiring write access to state.json.
func RecordSpoolDrop(dir, reason, msg string) error {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return err
		}
	}
	if err := SafeDir(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(dir, ".health.lock")
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular health lock file at %s", lockPath)
	}
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		_ = lockFile(lf)
		defer func() {
			_ = unlockFile(lf)
			_ = lf.Close()
		}()
	}

	healthPath := filepath.Join(dir, healthFileName)
	var h IngestHealth
	if raw, err := os.ReadFile(healthPath); err == nil {
		_ = json.Unmarshal(raw, &h)
	}
	if h.BatchID == "" {
		h.BatchID = randomID("hb")
	}
	if h.ByReason == nil {
		h.ByReason = map[string]int64{}
	}
	now := time.Now().UTC()
	h.DroppedCount++
	if reason != "" {
		h.ByReason[reason]++
	}
	if msg != "" {
		h.ErrorCount++
		h.LastError = truncateString(msg, 240)
		h.LastErrorAt = &now
	}
	out, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return writeAtomicFile(healthPath, out)
}

type pendingHealth struct {
	present bool
	raw     []byte
	data    IngestHealth
}

func (s *Store) peekHealthLocked() pendingHealth {
	healthPath := filepath.Join(s.dir, healthFileName)
	raw, err := os.ReadFile(healthPath)
	if err != nil {
		return pendingHealth{}
	}
	var h IngestHealth
	if json.Unmarshal(raw, &h) != nil {
		return pendingHealth{present: true, raw: raw}
	}
	return pendingHealth{present: true, raw: raw, data: h}
}

func (s *Store) applyHealthLocked(st *persistedState, ph pendingHealth) bool {
	if !ph.present {
		return false
	}
	h := ph.data
	if h.DroppedCount == 0 && h.ErrorCount == 0 && h.LastError == "" && len(h.ByReason) == 0 {
		return false
	}
	st.Stats.DroppedCount += h.DroppedCount
	st.Stats.ErrorCount += h.ErrorCount
	if h.LastError != "" {
		st.Stats.LastError = h.LastError
		st.Stats.LastErrorAt = h.LastErrorAt
	}
	for k, v := range h.ByReason {
		st.Stats.ByReason[k] += v
	}
	return true
}

// ackHealthLocked removes ingest-health.json ONLY after state.json has been
// durably persisted, subtracting only the counters that were already committed
// if concurrent writers appended new drops in the meantime.
func (s *Store) ackHealthLocked(ph pendingHealth) {
	if !ph.present {
		return
	}
	lockPath := filepath.Join(s.dir, ".health.lock")
	if lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		_ = lockFile(lf)
		defer func() {
			_ = unlockFile(lf)
			_ = lf.Close()
		}()
	}
	healthPath := filepath.Join(s.dir, healthFileName)
	curRaw, err := os.ReadFile(healthPath)
	if err != nil {
		return
	}
	var cur IngestHealth
	if json.Unmarshal(curRaw, &cur) != nil {
		return
	}
	// Batch-ID guard: if ingest-health.json belongs to a newer batch created
	// AFTER this transaction's batch was already acknowledged, replaying the
	// old journal MUST be a no-op so new errors are never subtracted or lost.
	if ph.data.BatchID != "" && cur.BatchID != ph.data.BatchID {
		return
	}
	if bytes.Equal(curRaw, ph.raw) {
		_ = os.Remove(healthPath)
		return
	}
	cur.DroppedCount = max(0, cur.DroppedCount-ph.data.DroppedCount)
	cur.ErrorCount = max(0, cur.ErrorCount-ph.data.ErrorCount)
	for k, v := range ph.data.ByReason {
		if cur.ByReason != nil {
			rem := cur.ByReason[k] - v
			if rem <= 0 {
				delete(cur.ByReason, k)
			} else {
				cur.ByReason[k] = rem
			}
		}
	}
	if cur.DroppedCount == 0 && cur.ErrorCount == 0 && len(cur.ByReason) == 0 {
		_ = os.Remove(healthPath)
		return
	}
	// Assign a fresh BatchID to the surviving concurrent remainder so any
	// subsequent replay of the old journal is guaranteed to be a no-op.
	cur.BatchID = randomID("hb")
	if out, err := json.Marshal(cur); err == nil {
		_ = writeAtomicFile(healthPath, out)
	}
}

type spoolEntry struct {
	path      string
	event     ActivityEvent
	malformed bool
	reason    string
}

// readSpoolLocked reads pending spool entries WITHOUT removing any files.
func (s *Store) readSpoolLocked() []spoolEntry {
	entries, err := os.ReadDir(s.SpoolDir())
	if err != nil || len(entries) == 0 {
		return nil
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	var out []spoolEntry
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		full := filepath.Join(s.SpoolDir(), entry.Name())
		fi, err := os.Lstat(full)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 512<<10 {
			out = append(out, spoolEntry{path: full, malformed: true, reason: "invalid_spool_file"})
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var ev ActivityEvent
		if err := json.Unmarshal(raw, &ev); err != nil || ValidateEventInput(&ev) != nil {
			out = append(out, spoolEntry{path: full, malformed: true, reason: "malformed_spool"})
			continue
		}
		out = append(out, spoolEntry{path: full, event: ev})
	}
	return out
}

func ackSpoolFiles(entries []spoolEntry) {
	for _, e := range entries {
		_ = os.Remove(e.path)
	}
}

// commitPendingLocked durably commits any pending spool items, health stats,
// and retention/size pruning as a single recoverable WAL transaction. Spool
// files and ingest-health.json are ONLY removed AFTER both events.jsonl and
// state.json have been atomically saved.
func (s *Store) commitPendingLocked(st *persistedState, events *[]ActivityEvent) (int, error) {
	s.hydrateLegacyCommitMarks(st, *events)
	spoolEntries := s.readSpoolLocked()
	ph := s.peekHealthLocked()

	eventsDirty := false
	stateDirty := false
	processed := 0
	var pendingDesktop []pendingNotification

	for _, item := range spoolEntries {
		if item.malformed {
			st.Stats.DroppedCount++
			st.Stats.ByReason[item.reason]++
			if item.reason == "malformed_spool" {
				st.Stats.ErrorCount++
				now := s.now()
				st.Stats.LastError = "malformed spool entry discarded"
				st.Stats.LastErrorAt = &now
			}
			stateDirty = true
			continue
		}
		changed, notes := s.ingestOneLocked(st, events, item.event)
		if changed {
			eventsDirty = true
			stateDirty = true
		}
		pendingDesktop = append(pendingDesktop, notes...)
		processed++
	}

	if s.applyHealthLocked(st, ph) {
		stateDirty = true
	}

	evPruned, stPruned := s.applyRetentionLocked(st, events)
	if evPruned {
		eventsDirty = true
	}
	if stPruned {
		stateDirty = true
	}

	if eventsDirty || stateDirty || len(spoolEntries) > 0 || ph.present {
		if err := s.commitTransactionLocked(*st, *events, eventsDirty, stateDirty, spoolEntries, ph); err != nil {
			return 0, err
		}
	}

	// Dispatch opt-in desktop notifications ONLY after durable transaction commit succeeded.
	if len(pendingDesktop) > 0 {
		s.dispatchDesktopNotificationsLocked(st, pendingDesktop)
	}
	return processed, nil
}

// DrainSpool durably ingests all queued spool files, merges health counters,
// and enforces retention/size caps under the store lock.
func (s *Store) DrainSpool() (int, error) {
	var drained int
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		n, err := s.commitPendingLocked(&st, &events)
		if err != nil {
			return err
		}
		drained = n
		return nil
	})
	return drained, err
}

// RegisterProject authorizes or updates a project with default full tool categories.
func (s *Store) RegisterProject(projectPath, client, configPath string) (Project, error) {
	return s.RegisterProjectScope(projectPath, client, ClientScope{
		ConfigPath: configPath,
		Categories: []string{"file", "terminal", "mcp"},
	})
}

// RegisterProjectScope authorizes or updates a project and one client's exact
// agreed tool scope (categories, optional MCP tools, and managed hook fingerprints).
func (s *Store) RegisterProjectScope(projectPath, client string, scope ClientScope) (Project, error) {
	return s.RegisterProjectScopeWithTx(projectPath, client, scope, "")
}

// RegisterProjectScopeWithTx authorizes or updates a project/client scope while
// tagging commit.wal with hookTxID and enforcing single active config binding
// per (data-dir, project, client) under the store lock.
func (s *Store) RegisterProjectScopeWithTx(projectPath, client string, scope ClientScope, hookTxID string) (Project, error) {
	canonical, err := CanonicalProjectPath(projectPath)
	if err != nil {
		return Project{}, err
	}
	canonCfg := scope.ConfigPath
	if strings.TrimSpace(canonCfg) != "" {
		if c, err := CanonicalFilePath(canonCfg); err == nil {
			canonCfg = c
		}
	}
	scope.ConfigPath = canonCfg
	if len(scope.Categories) == 0 && len(scope.MCPTools) > 0 {
		scope.Categories = []string{"mcp"}
	} else if len(scope.Categories) == 0 {
		scope.Categories = []string{"file", "terminal"}
	}
	var out Project
	err = s.withLock(func() error {
		st, err := s.loadStateForHookTxLocked(hookTxID)
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if _, err := s.commitPendingLocked(&st, &events); err != nil {
			return err
		}
		now := s.now()
		id := ProjectIDForPath(canonical)

		// Enforce single active/registered config binding per (data-dir, project, client)
		// inside the store lock as defense-in-depth against concurrent installers.
		if client != "" && canonCfg != "" {
			for _, p := range st.Projects {
				if p.ID == id || SamePath(p.CanonicalPath, canonical) {
					if sc, ok := p.ClientScopes[client]; ok && strings.TrimSpace(sc.ConfigPath) != "" {
						existingCfg := sc.ConfigPath
						if c, cErr := CanonicalFilePath(existingCfg); cErr == nil {
							existingCfg = c
						}
						if !SamePath(existingCfg, canonCfg) {
							return fmt.Errorf("%w: %s for %s is already bound to %s", ErrConfigAlreadyBound, client, canonical, existingCfg)
						}
					}
					break
				}
			}
			for _, b := range st.InstalledHooks {
				sameProj := b.ProjectID == id || (b.ProjectPath != "" && SamePath(b.ProjectPath, canonical))
				if sameProj && b.Client == client && strings.TrimSpace(b.ConfigPath) != "" {
					existingCfg := b.ConfigPath
					if c, cErr := CanonicalFilePath(existingCfg); cErr == nil {
						existingCfg = c
					}
					if !SamePath(existingCfg, canonCfg) {
						return fmt.Errorf("%w: %s for %s is already registered at %s", ErrConfigAlreadyBound, client, canonical, existingCfg)
					}
				}
			}
		}

		if client != "" && canonCfg != "" && len(scope.ManagedHooks) > 0 {
			upsertInstalledHookBinding(&st.InstalledHooks, ManagedHookBinding{
				ProjectID:   id,
				ProjectPath: canonical,
				Client:      client,
				ConfigPath:  canonCfg,
				Hooks:       slices.Clone(scope.ManagedHooks),
				UpdatedAt:   now,
			}, true)
		}
		st.AuthVersion++
		st.LastHookTxID = hookTxID
		for i := range st.Projects {
			if st.Projects[i].ID == id || SamePath(st.Projects[i].CanonicalPath, canonical) {
				if st.Projects[i].Clients == nil {
					st.Projects[i].Clients = map[string]string{}
				}
				if st.Projects[i].ClientScopes == nil {
					st.Projects[i].ClientScopes = map[string]ClientScope{}
				}
				if client != "" {
					st.Projects[i].Clients[client] = scope.ConfigPath
					st.Projects[i].ClientScopes[client] = ClientScope{
						ConfigPath:   scope.ConfigPath,
						Categories:   slices.Clone(scope.Categories),
						MCPTools:     slices.Clone(scope.MCPTools),
						ManagedHooks: slices.Clone(scope.ManagedHooks),
					}
				}
				st.Projects[i].UpdatedAt = now
				out = st.Projects[i]
				return s.commitTransactionWithHookLocked(st, nil, false, true, nil, pendingHealth{}, hookTxID, id)
			}
		}
		if len(st.Projects) >= MaxProjects {
			return fmt.Errorf("%w: project limit reached", ErrInvalidInput)
		}
		p := Project{
			ID:            id,
			Name:          filepath.Base(canonical),
			CanonicalPath: canonical,
			Paused:        false,
			Clients:       map[string]string{},
			ClientScopes:  map[string]ClientScope{},
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if client != "" {
			p.Clients[client] = scope.ConfigPath
			p.ClientScopes[client] = ClientScope{
				ConfigPath:   scope.ConfigPath,
				Categories:   slices.Clone(scope.Categories),
				MCPTools:     slices.Clone(scope.MCPTools),
				ManagedHooks: slices.Clone(scope.ManagedHooks),
			}
		}
		st.Projects = append(st.Projects, p)
		out = p
		return s.commitTransactionWithHookLocked(st, nil, false, true, nil, pendingHealth{}, hookTxID, id)
	})
	return out, err
}

// RecordInstalledHooksOnly records non-authorizing managed hook ownership
// fingerprints without granting collection authorization (used during crash
// recovery if the user concurrently edited the config file or if an install
// was superseded by a later project revoke).
func (s *Store) RecordInstalledHooksOnly(projectPath, client, configPath string, hooks []ManagedHookRecord) error {
	if client == "" || strings.TrimSpace(configPath) == "" || len(hooks) == 0 {
		return nil
	}
	canonical, err := CanonicalProjectPath(projectPath)
	if err != nil {
		return err
	}
	canonCfg, err := CanonicalFilePath(configPath)
	if err != nil {
		canonCfg = configPath
	}
	return s.withLock(func() error {
		st, err := s.loadStateForHookTxLocked("")
		if err != nil {
			return err
		}
		upsertInstalledHookBinding(&st.InstalledHooks, ManagedHookBinding{
			ProjectID:   ProjectIDForPath(canonical),
			ProjectPath: canonical,
			Client:      client,
			ConfigPath:  canonCfg,
			Hooks:       slices.Clone(hooks),
			UpdatedAt:   s.now(),
		}, true)
		st.AuthVersion++
		st.LastHookTxID = ""
		return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
	})
}

// UnregisterClient revokes one client's authorization and clears its managed
// hook bindings for a project (while preserving history and other clients).
func (s *Store) UnregisterClient(projectPath, client string) error {
	return s.UnregisterClientForConfig(projectPath, client, "")
}

// UnregisterClientForConfig removes the managed hook binding for (project, client,
// configPath) and revokes active collection authorization ONLY when the project's
// bound config path matches configPath (or configPath is empty). Passing an
// unrelated config path leaves the original binding and authorization intact.
func (s *Store) UnregisterClientForConfig(projectPath, client, configPath string) error {
	return s.UnregisterClientForConfigWithTx(projectPath, client, configPath, "")
}

// UnregisterClientForConfigWithTx removes a client binding/authorization while
// tagging commit.wal with hookTxID.
func (s *Store) UnregisterClientForConfigWithTx(projectPath, client, configPath, hookTxID string) error {
	canonical, err := CanonicalProjectPath(projectPath)
	if err != nil {
		return err
	}
	canonCfg := ""
	if strings.TrimSpace(configPath) != "" {
		canonCfg, err = CanonicalFilePath(configPath)
		if err != nil {
			return err
		}
	}
	return s.withLock(func() error {
		st, err := s.loadStateForHookTxLocked(hookTxID)
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if _, err := s.commitPendingLocked(&st, &events); err != nil {
			return err
		}
		id := ProjectIDForPath(canonical)
		beforeBindings := len(st.InstalledHooks)
		removeInstalledHookBinding(&st.InstalledHooks, id, canonical, client, canonCfg)
		changed := len(st.InstalledHooks) != beforeBindings

		for i := range st.Projects {
			if st.Projects[i].ID == id || SamePath(st.Projects[i].CanonicalPath, canonical) {
				if sc, ok := st.Projects[i].ClientScopes[client]; ok {
					existingCfg := sc.ConfigPath
					if existingCfg != "" {
						if c, err := CanonicalFilePath(existingCfg); err == nil {
							existingCfg = c
						}
					}
					if canonCfg == "" || existingCfg == "" || SamePath(existingCfg, canonCfg) {
						delete(st.Projects[i].Clients, client)
						delete(st.Projects[i].ClientScopes, client)
						st.Projects[i].UpdatedAt = s.now()
						changed = true
					}
				} else if cfg, ok := st.Projects[i].Clients[client]; ok {
					existingCfg := cfg
					if existingCfg != "" {
						if c, err := CanonicalFilePath(existingCfg); err == nil {
							existingCfg = c
						}
					}
					if canonCfg == "" || existingCfg == "" || SamePath(existingCfg, canonCfg) {
						delete(st.Projects[i].Clients, client)
						st.Projects[i].UpdatedAt = s.now()
						changed = true
					}
				}
				break
			}
		}
		if !changed {
			return nil
		}
		st.AuthVersion++
		st.LastHookTxID = hookTxID
		return s.commitTransactionWithHookLocked(st, nil, false, true, nil, pendingHealth{}, hookTxID, id)
	})
}

// SetPaused updates global or per-project paused state atomically via WAL.
func (s *Store) SetPaused(projectPathOrID string, paused bool) error {
	return s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if _, err := s.commitPendingLocked(&st, &events); err != nil {
			return err
		}
		if strings.TrimSpace(projectPathOrID) == "" {
			st.Settings.Paused = paused
			st.AuthVersion++
			st.LastHookTxID = ""
			return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
		}
		canonical, _ := CanonicalProjectPath(projectPathOrID)
		for i := range st.Projects {
			if st.Projects[i].ID == projectPathOrID || (canonical != "" && SamePath(st.Projects[i].CanonicalPath, canonical)) {
				st.Projects[i].Paused = paused
				st.Projects[i].UpdatedAt = s.now()
				st.AuthVersion++
				st.LastHookTxID = ""
				return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
			}
		}
		return ErrNotFound
	})
}

// RemoveProject removes a project from authorization and optionally deletes its events.
// A confirmed project removal supersedes any earlier interrupted hook install or
// scope update for the same project (preserving non-authorizing hook ownership
// fingerprints so the user can still clean up hooks on disk without re-enabling
// collection on restart).
func (s *Store) RemoveProject(projectID string, deleteEvents bool) error {
	return s.withLock(func() error {
		var preservedFromWAL []ManagedHookBinding
		var walAuthVer uint64
		supersededCommit := false
		supersededHookWAL := false

		// 1. Inspect any pending commit.wal before loading state.json.
		walPath := filepath.Join(s.dir, commitWALFileName)
		if info, statErr := os.Lstat(walPath); statErr == nil {
			if !info.Mode().IsRegular() {
				return &CorruptedError{File: walPath, Reason: "commit journal is not a regular file"}
			}
			raw, rErr := os.ReadFile(walPath)
			if rErr != nil {
				return rErr
			}
			rec, pErr := parseCommitWALEnvelope(walPath, raw)
			if pErr != nil {
				return pErr
			}
			if rec.HookTxID == "" {
				if err := s.applyCommitWALLocked(rec); err != nil {
					return err
				}
			} else if rec.HookProjectID == projectID {
				// Supersede the interrupted hook commit for THIS project while
				// preserving its non-authorizing InstalledHooks fingerprints.
				if rec.State.AuthVersion > walAuthVer {
					walAuthVer = rec.State.AuthVersion
				}
				for _, b := range rec.State.InstalledHooks {
					if b.ProjectID == projectID {
						preservedFromWAL = append(preservedFromWAL, b)
					}
				}
				if err := os.Remove(walPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				supersededCommit = true
			} else {
				return ErrPendingTransaction
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}

		// 2. Inspect any pending hook-tx.wal.
		if meta, exists, mErr := peekHookTxWALMeta(s.dir); mErr != nil {
			return mErr
		} else if exists {
			if meta.ProjectID != projectID {
				return ErrPendingTransaction
			}
			supersededHookWAL = true
			if meta.BaseAuthVersion+1 > walAuthVer {
				walAuthVer = meta.BaseAuthVersion + 1
			}
			if meta.Operation == "install" && len(meta.ManagedRecords) > 0 {
				cfgToCheck := meta.ConfigPath
				bindingCfg := meta.BindingPath
				if bindingCfg == "" {
					bindingCfg = cfgToCheck
				}
				if bindingCfg != "" {
					// Preserve non-authorizing fingerprints when the updated file
					// is on disk so `hooks remove` still cleans it cleanly.
					if cfgRaw, rErr := os.ReadFile(cfgToCheck); rErr == nil {
						sum := sha256.Sum256(cfgRaw)
						if meta.AfterSHA256 == "" || hex.EncodeToString(sum[:]) == meta.AfterSHA256 {
							preservedFromWAL = append(preservedFromWAL, ManagedHookBinding{
								ProjectID:   meta.ProjectID,
								ProjectPath: meta.ProjectPath,
								Client:      meta.Client,
								ConfigPath:  bindingCfg,
								Hooks:       slices.Clone(meta.ManagedRecords),
								UpdatedAt:   s.now(),
							})
						}
					}
				}
			}
		}

		st, err := s.loadStateRawLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if !supersededHookWAL && !supersededCommit {
			if _, err := s.commitPendingLocked(&st, &events); err != nil {
				return err
			}
		}
		idx := -1
		for i, p := range st.Projects {
			if p.ID == projectID {
				idx = i
				break
			}
		}
		if idx < 0 && !supersededCommit && !supersededHookWAL {
			return ErrNotFound
		}
		// Preserve non-authorizing managed hook ownership fingerprints in InstalledHooks
		// before removing active collection authorization so `hooks status`, `hooks remove`,
		// and re-install continue to track on-disk hooks accurately without allowing collection.
		if idx >= 0 {
			removedProj := st.Projects[idx]
			for cl, sc := range removedProj.ClientScopes {
				if len(sc.ManagedHooks) == 0 || strings.TrimSpace(sc.ConfigPath) == "" {
					continue
				}
				canonCfg, cErr := CanonicalFilePath(sc.ConfigPath)
				if cErr != nil {
					canonCfg = sc.ConfigPath
				}
				upsertInstalledHookBinding(&st.InstalledHooks, ManagedHookBinding{
					ProjectID:   removedProj.ID,
					ProjectPath: removedProj.CanonicalPath,
					Client:      cl,
					ConfigPath:  canonCfg,
					Hooks:       slices.Clone(sc.ManagedHooks),
					UpdatedAt:   s.now(),
				}, true)
			}
			st.Projects = append(st.Projects[:idx], st.Projects[idx+1:]...)
		}
		for _, b := range preservedFromWAL {
			upsertInstalledHookBinding(&st.InstalledHooks, b, true)
		}

		if st.ProjectRevokeVersion == nil {
			st.ProjectRevokeVersion = map[string]uint64{}
		}
		nextVer := st.AuthVersion
		if walAuthVer > nextVer {
			nextVer = walAuthVer
		}
		st.AuthVersion = nextVer + 1
		st.LastHookTxID = ""
		st.ProjectRevokeVersion[projectID] = st.AuthVersion

		if deleteEvents {
			now := s.now()
			kept := make([]ActivityEvent, 0, len(events))
			for _, ev := range events {
				if ev.ProjectID == projectID {
					st.tombstoneEvent(ev, now)
					continue
				}
				kept = append(kept, ev)
			}
			events = kept
			keptAlerts := make([]LocalAlert, 0, len(st.Alerts))
			for _, al := range st.Alerts {
				if al.ProjectID != projectID {
					keptAlerts = append(keptAlerts, al)
				}
			}
			st.Alerts = keptAlerts
			if err := s.commitTransactionLocked(st, events, true, true, nil, pendingHealth{}); err != nil {
				return err
			}
		} else {
			if err := s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{}); err != nil {
				return err
			}
		}

		if supersededHookWAL {
			_ = os.Remove(filepath.Join(s.dir, HookTxWALFileName))
			if d, err := os.Open(s.dir); err == nil {
				_ = d.Sync()
				_ = d.Close()
			}
		}
		return nil
	})
}

// UpdateSettings updates retention, size cap, paused flag, and desktop notification preference.
func (s *Store) UpdateSettings(patch func(*Settings)) (Settings, error) {
	var out Settings
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if _, err := s.commitPendingLocked(&st, &events); err != nil {
			return err
		}
		next := st.Settings
		patch(&next)
		if next.RetentionDays < MinRetentionDays || next.RetentionDays > MaxRetentionDays {
			return fmt.Errorf("%w: retention_days must be between %d and %d", ErrInvalidInput, MinRetentionDays, MaxRetentionDays)
		}
		if next.MaxBytes < MinMaxBytes || next.MaxBytes > MaxMaxBytes {
			return fmt.Errorf("%w: max_bytes must be between %d and %d", ErrInvalidInput, MinMaxBytes, MaxMaxBytes)
		}
		if next.Paused != st.Settings.Paused {
			st.AuthVersion++
			st.LastHookTxID = ""
		}
		st.Settings = next
		evPruned, _ := s.applyRetentionLocked(&st, &events)
		out = st.Settings
		return s.commitTransactionLocked(st, events, evPruned, true, nil, pendingHealth{})
	})
	return out, err
}

// StatusSnapshot returns the current store summary, settings, projects, and disk usage.
type StatusSnapshot struct {
	DataDir      string       `json:"data_dir"`
	Settings     Settings     `json:"settings"`
	Projects     []Project    `json:"projects"`
	MCPBindings  []MCPBinding `json:"mcp_bindings"`
	EventCount   int          `json:"event_count"`
	RuleCount    int          `json:"rule_count"`
	AlertCount   int          `json:"alert_count"`
	UnreadAlerts int          `json:"unread_alerts"`
	StorageBytes int64        `json:"storage_bytes"`
	SpoolPending int          `json:"spool_pending"`
	IngestStats  IngestStats  `json:"ingest_stats"`
}

func (s *Store) Status() (StatusSnapshot, error) {
	var snap StatusSnapshot
	err := s.withLock(func() error {
		var st persistedState
		var events []ActivityEvent
		var err error
		if s.hasPendingHookJournalLocked() {
			// Keep live console read endpoints responsive while a hook journal
			// is pending without draining spool or touching commit.wal.
			st, err = s.loadStateRawLocked()
			if err != nil {
				return err
			}
			events, err = s.loadEventsLocked()
			if err != nil {
				return err
			}
		} else {
			st, err = s.loadStateLocked()
			if err != nil {
				return err
			}
			events, err = s.loadEventsLocked()
			if err != nil {
				return err
			}
			if _, err := s.commitPendingLocked(&st, &events); err != nil {
				return err
			}
		}
		unread := 0
		for _, al := range st.Alerts {
			if al.ReadAt == nil {
				unread++
			}
		}
		snap = StatusSnapshot{
			DataDir:      s.dir,
			Settings:     st.Settings,
			Projects:     slices.Clone(st.Projects),
			MCPBindings:  cloneMCPBindings(st.MCPBindings),
			EventCount:   len(events),
			RuleCount:    len(st.Rules),
			AlertCount:   len(st.Alerts),
			UnreadAlerts: unread,
			StorageBytes: s.storageBytesLocked(),
			SpoolPending: s.spoolCountLocked(),
			IngestStats:  st.Stats,
		}
		return nil
	})
	return snap, err
}

func (s *Store) storageBytesLocked() int64 {
	var total int64
	for _, name := range []string{stateFileName, eventsFileName, scopeFileName} {
		if fi, err := os.Stat(filepath.Join(s.dir, name)); err == nil {
			total += fi.Size()
		}
	}
	return total
}

func (s *Store) spoolCountLocked() int {
	entries, err := os.ReadDir(s.SpoolDir())
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

// applyRetentionLocked enforces retention_days on events, alerts, and tombstones,
// and enforces MaxBytes against the ACTUAL encoded byte size of events.jsonl.
func (s *Store) applyRetentionLocked(st *persistedState, events *[]ActivityEvent) (eventsChanged bool, stateChanged bool) {
	now := s.now()
	cutoff := now.Add(-time.Duration(st.Settings.RetentionDays) * 24 * time.Hour)

	// Prune old tombstones.
	for k, ts := range st.Tombstones {
		if ts.Before(cutoff) {
			delete(st.Tombstones, k)
			stateChanged = true
		}
	}
	if len(st.Tombstones) > MaxTombstones {
		type kv struct {
			k string
			t time.Time
		}
		list := make([]kv, 0, len(st.Tombstones))
		for k, t := range st.Tombstones {
			list = append(list, kv{k, t})
		}
		slices.SortFunc(list, func(a, b kv) int { return a.t.Compare(b.t) })
		for _, item := range list[:len(list)-MaxTombstones] {
			delete(st.Tombstones, item.k)
		}
		stateChanged = true
	}

	// Prune expired events.
	kept := make([]ActivityEvent, 0, len(*events))
	for _, ev := range *events {
		if ev.UpdatedAt.Before(cutoff) && ev.ObservedAt.Before(cutoff) {
			eventsChanged = true
			continue
		}
		kept = append(kept, ev)
	}
	*events = kept

	// Enforce exact encoded byte size cap on events.jsonl by trimming oldest events first.
	if st.Settings.MaxBytes > 0 && len(*events) > 0 {
		sizes := make([]int64, len(*events))
		var totalBytes int64
		for i, ev := range *events {
			if line, err := encodeEventLine(ev); err == nil {
				sizes[i] = int64(len(line))
				totalBytes += sizes[i]
			}
		}
		drop := 0
		for drop < len(*events) && totalBytes > st.Settings.MaxBytes {
			totalBytes -= sizes[drop]
			drop++
		}
		if drop > 0 {
			*events = (*events)[drop:]
			eventsChanged = true
		}
	}

	// Build set of surviving event IDs/dedup keys so expired/evicted events do not leave stale alerts behind.
	liveEvents := make(map[string]bool, len(*events))
	for _, ev := range *events {
		liveEvents[ev.ID] = true
		liveEvents[ev.DedupKey] = true
	}

	// Prune stale committed_events marks for evicted/expired events so state.json stays bounded.
	for k := range st.CommittedEvents {
		if !liveEvents[k] {
			delete(st.CommittedEvents, k)
			stateChanged = true
		}
	}

	// Prune expired, orphaned (when retention/cap trimmed events), or excessive alerts.
	keptAlerts := make([]LocalAlert, 0, len(st.Alerts))
	for _, al := range st.Alerts {
		if al.MatchedAt.Before(cutoff) {
			stateChanged = true
			continue
		}
		if eventsChanged && !liveEvents[al.EventID] && !liveEvents[al.DedupKey] {
			stateChanged = true
			continue
		}
		keptAlerts = append(keptAlerts, al)
	}
	if len(keptAlerts) > MaxAlertsRetained {
		keptAlerts = keptAlerts[len(keptAlerts)-MaxAlertsRetained:]
		stateChanged = true
	}
	st.Alerts = keptAlerts

	return eventsChanged, stateChanged
}

// EventFilter narrows listed personal activity events.
type EventFilter struct {
	ProjectID  string
	Source     string
	ActionType string
	Outcome    string
	Tool       string
	Query      string
	Since      *time.Time
	Until      *time.Time
	Limit      int
	Offset     int
}

type EventPage struct {
	Items []ActivityEvent `json:"items"`
	Total int             `json:"total"`
}

func (s *Store) ListEvents(f EventFilter) (EventPage, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	var page EventPage
	err := s.withLock(func() error {
		var st persistedState
		var events []ActivityEvent
		var err error
		if s.hasPendingHookJournalLocked() {
			st, err = s.loadStateRawLocked()
			if err != nil {
				return err
			}
			events, err = s.loadEventsLocked()
			if err != nil {
				return err
			}
		} else {
			st, err = s.loadStateLocked()
			if err != nil {
				return err
			}
			events, err = s.loadEventsLocked()
			if err != nil {
				return err
			}
			if _, err := s.commitPendingLocked(&st, &events); err != nil {
				return err
			}
		}
		q := strings.ToLower(strings.TrimSpace(f.Query))
		filtered := make([]ActivityEvent, 0, len(events))
		for i := len(events) - 1; i >= 0; i-- {
			ev := events[i]
			if f.ProjectID != "" && ev.ProjectID != f.ProjectID {
				continue
			}
			if f.Source != "" && ev.Source != f.Source {
				continue
			}
			if f.ActionType != "" && ev.ActionType != f.ActionType {
				continue
			}
			if f.Outcome != "" && ev.Outcome != f.Outcome {
				continue
			}
			if f.Tool != "" && !strings.EqualFold(ev.ToolName, f.Tool) {
				continue
			}
			if f.Since != nil && ev.ObservedAt.Before(*f.Since) {
				continue
			}
			if f.Until != nil && ev.ObservedAt.After(*f.Until) {
				continue
			}
			if q != "" {
				hay := strings.ToLower(ev.ToolName + " " + ev.RelativePath + " " + ev.Summary + " " + ev.ProjectName + " " + ev.MCPServer + " " + ev.MCPTool)
				if !strings.Contains(hay, q) {
					continue
				}
			}
			filtered = append(filtered, ev)
		}
		page.Total = len(filtered)
		if f.Offset >= len(filtered) {
			page.Items = []ActivityEvent{}
			return nil
		}
		end := min(f.Offset+f.Limit, len(filtered))
		page.Items = filtered[f.Offset:end]
		return nil
	})
	return page, err
}

func (st *persistedState) tombstoneEvent(ev ActivityEvent, now time.Time) {
	st.Tombstones[ev.DedupKey] = now
	if ev.ProxyDedupKey != "" {
		st.Tombstones[ev.ProxyDedupKey] = now
	}
	delete(st.CommittedEvents, ev.DedupKey)
}

// DeleteEvent deletes one record, removes associated alerts, and writes a tombstone
// so a stale spool entry or replay cannot resurrect it. Pending spool items are
// durably committed first so an ErrNotFound never loses queued events.
func (s *Store) DeleteEvent(id string) error {
	return s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if _, err := s.commitPendingLocked(&st, &events); err != nil {
			return err
		}
		idx := -1
		for i, ev := range events {
			if ev.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		target := events[idx]
		st.tombstoneEvent(target, s.now())
		events = append(events[:idx], events[idx+1:]...)
		keptAlerts := make([]LocalAlert, 0, len(st.Alerts))
		for _, al := range st.Alerts {
			if al.EventID != id && al.DedupKey != target.DedupKey {
				keptAlerts = append(keptAlerts, al)
			}
		}
		st.Alerts = keptAlerts
		return s.commitTransactionLocked(st, events, true, true, nil, pendingHealth{})
	})
}

// ClearEvents deletes all events (or all events for one project) with tombstones
// after durably committing any queued spool entries.
func (s *Store) ClearEvents(projectID string) (int, error) {
	var removed int
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		if _, err := s.commitPendingLocked(&st, &events); err != nil {
			return err
		}
		now := s.now()
		kept := make([]ActivityEvent, 0, len(events))
		for _, ev := range events {
			if projectID == "" || ev.ProjectID == projectID {
				st.tombstoneEvent(ev, now)
				removed++
				continue
			}
			kept = append(kept, ev)
		}
		keptAlerts := make([]LocalAlert, 0, len(st.Alerts))
		for _, al := range st.Alerts {
			if projectID != "" && al.ProjectID != projectID {
				keptAlerts = append(keptAlerts, al)
			}
		}
		st.Alerts = keptAlerts
		return s.commitTransactionLocked(st, kept, true, true, nil, pendingHealth{})
	})
	return removed, err
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// ReadBounded reads up to limit bytes and reports whether input exceeded limit.
func ReadBounded(r io.Reader, limit int64) ([]byte, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(raw)) > limit {
		return raw[:limit], true, nil
	}
	return raw, false, nil
}
