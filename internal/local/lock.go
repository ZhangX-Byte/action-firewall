//go:build !js

package local

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultHookLockTimeout           = 10 * time.Second
	DefaultReadLockTimeout           = 1200 * time.Millisecond
	DefaultHookIngestReadLockTimeout = 3500 * time.Millisecond
	DefaultSpoolLockTimeout          = 4 * time.Second
)

func acquireFileLockBounded(f *os.File, exclusive bool, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = DefaultReadLockTimeout
	}
	deadline := time.Now().Add(timeout)
	backoff := 2 * time.Millisecond
	for {
		var err error
		if exclusive {
			err = tryLockFileExclusive(f)
		} else {
			err = tryLockFileShared(f)
		}
		if err == nil {
			return nil
		}
		if !isLockWouldBlock(err) {
			return err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return ErrScopeLockTimeout
		}
		sleep := backoff
		if sleep > rem {
			sleep = rem
		}
		time.Sleep(sleep)
		if backoff < 5*time.Millisecond {
			backoff *= 2
			if backoff > 5*time.Millisecond {
				backoff = 5 * time.Millisecond
			}
		}
	}
}

// WithHookLock acquires the outer cross-process hook coordination lock
// (hook.lock) inside dir for the duration of fn.
//
// Strict global lock hierarchy across the entire local subsystem:
//
//	hook.lock  -->  store.lock
//
// Code holding store.lock NEVER acquires hook.lock, preventing deadlocks.
// When createDir is false and dir does not exist, fn runs without creating dir.
func WithHookLock(dir string, createDir bool, timeout time.Duration, fn func() error) error {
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
	info, statErr := os.Lstat(abs)
	if errors.Is(statErr, os.ErrNotExist) {
		if !createDir {
			return fn()
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return err
		}
		_ = os.Chmod(abs, 0o700)
	} else if statErr != nil {
		return statErr
	} else if !info.IsDir() {
		return fmt.Errorf("refusing non-directory local data path %s", abs)
	}

	lockPath := filepath.Join(abs, HookLockFileName)
	if linfo, err := os.Lstat(lockPath); err == nil && !linfo.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular hook lock file at %s", lockPath)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if timeout <= 0 {
		timeout = DefaultHookLockTimeout
	}
	if err := acquireFileLockBounded(f, true, timeout); err != nil {
		return fmt.Errorf("acquire local hook lock: %w", err)
	}
	defer func() { _ = unlockFile(f) }()
	return fn()
}

// acquireReadLocks takes strictly read-only shared locks (LOCK_SH) on existing
// lock files in global order (hook.lock -> store.lock) without creating any
// directory or file. Holding both shared locks guarantees no live process is
// currently mid-commit in hook-tx.wal or commit.wal, so any journal still
// present on disk is provably an abandoned crash journal.
func acquireReadLocks(absDir string, timeout time.Duration) (func(), error) {
	return acquireNamedReadLocks(absDir, []string{HookLockFileName, lockFileName}, timeout)
}

func acquireStoreReadLockOnly(absDir string, timeout time.Duration) (func(), error) {
	return acquireNamedReadLocks(absDir, []string{lockFileName}, timeout)
}

func acquireNamedReadLocks(absDir string, names []string, timeout time.Duration) (func(), error) {
	if timeout <= 0 {
		timeout = DefaultReadLockTimeout
	}
	deadline := time.Now().Add(timeout)
	var held []*os.File
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			_ = unlockFile(held[i])
			_ = held[i].Close()
		}
	}
	for _, name := range names {
		lockPath := filepath.Join(absDir, name)
		info, err := os.Lstat(lockPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			release()
			return nil, err
		}
		if !info.Mode().IsRegular() {
			release()
			return nil, fmt.Errorf("refusing non-regular lock file at %s", lockPath)
		}
		f, err := os.Open(lockPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			release()
			return nil, err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			_ = f.Close()
			release()
			return nil, ErrScopeLockTimeout
		}
		if err := acquireFileLockBounded(f, false, rem); err != nil {
			_ = f.Close()
			release()
			return nil, err
		}
		held = append(held, f)
	}
	return release, nil
}
