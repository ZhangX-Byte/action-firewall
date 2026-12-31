package setup

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestHandoffWithoutLinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "review.json")
	data := []byte(`{"format":"action-firewall/handoff-v1","items":[{"kind":"record","condition":"none"}]}`)
	unsupported := func(string, string) error { return errors.ErrUnsupported }
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		wg.Go(func() { results <- publishHandoff(path, data, unsupported) })
	}
	wg.Wait()
	close(results)
	saved := 0
	for err := range results {
		if err == nil {
			saved++
		} else if !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || saved != 1 || len(entries) != 1 {
		t.Fatalf("published %d times, %d files: %v", saved, len(entries), err)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("export permissions: %v %v", info, err)
	}
	if err := publishHandoff(path, []byte("replacement"), unsupported); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing export was not protected", err)
	}
	if _, err := ReadHandoffFile(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadHandoffFile(link); err == nil {
			t.Fatal("followed a symlink")
		}
		if err := publishHandoff(link, data, unsupported); !errors.Is(err, os.ErrExist) {
			t.Fatal("expected exclusive creation to reject link", err)
		}
	}
}
