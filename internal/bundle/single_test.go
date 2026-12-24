package bundle

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDir(t *testing.T) {
	root := full().write(t)
	all, err := Load(root, options())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range all {
		got, err := LoadDir(filepath.Dir(want.Path), options())
		if err != nil {
			t.Fatal(err)
		}
		if got.Path != want.Path || got.Engine.Version() != want.Engine.Version() || !bytes.Equal(got.PolicyYAML, want.PolicyYAML) {
			t.Errorf("%+v, want %+v", got, want)
		}
	}
	empty := t.TempDir()
	file := filepath.Join(empty, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{
		empty: "no bundle: ", root: "no bundle.yaml", file: "is not a directory", filepath.Join(empty, "x"): "bundle: ",
	} {
		if b, err := LoadDir(dir, options()); err == nil || !strings.Contains(err.Error(), want) || b.Engine != nil {
			t.Errorf("%s: %v, want %q", dir, err, want)
		}
	}
	reserved := options()
	reserved.Reserved = []string{all[0].Engine.Definition().Tool.Name}
	if _, err := LoadDir(filepath.Dir(all[0].Path), reserved); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Errorf("a reserved name: %v", err)
	}
}
