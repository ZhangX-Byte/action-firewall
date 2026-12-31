package skill

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestManagedInstall(t *testing.T) {
	old, err := Embedded("old", "en")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Embedded("new", "en")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range Clients {
		t.Run(c.Name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "XDG"))
			path := c.Path(dir)
			for _, step := range []struct {
				p          Package
				verb, want string
			}{
				{old, "install", "installed"}, {old, "install", "unchanged"}, {p, "update", "updated"}, {p, "update", "unchanged"},
			} {
				status, err := step.p.Change(step.verb, path)
				if err != nil || status != step.want {
					t.Fatal(step.verb, status, err)
				}
			}
			for _, file := range []string{"SKILL.md", "references/plans.md", "references/gateway.md", "references/local-hooks.md", "references/mcp-connect.md", "references/handoff.md", "agents/openai.yaml"} {
				data, err := os.ReadFile(filepath.Join(path, file))
				if err != nil || len(data) == 0 {
					t.Fatal(file, err)
				}
			}
			if status, err := p.Change("remove", path); err != nil || status != "removed" {
				t.Fatal(status, err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("directory remained")
			}
		})
	}
}

func TestRefuseLinkedInstallDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	root, other := t.TempDir(), t.TempDir()
	if err := os.Symlink(other, filepath.Join(root, ".agents")); err != nil {
		t.Fatal(err)
	}
	pkg, err := Embedded("dev", "en")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pkg.Change("install", Clients[0].Path(root)); err == nil {
		t.Fatal("followed a user symlink")
	}
	if files, err := os.ReadDir(other); err != nil || len(files) != 0 {
		t.Fatal("modified linked directory")
	}
}

func TestPreserveUserFiles(t *testing.T) {
	pkg, _ := Embedded("dev", "en")
	for _, kind := range []string{"unmanaged", "edited", "extra", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			if kind == "unmanaged" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else if _, err := pkg.Change("install", path); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(path, "SKILL.md")
			if kind == "extra" {
				file = filepath.Join(path, "my-other-file")
			}
			if kind == "symlink" {
				if runtime.GOOS == "windows" {
					return
				}
				if err := os.Symlink(dir, filepath.Join(path, "outside")); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(file, []byte("personal"), 0600); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(file)
			for _, verb := range []string{"install", "update", "remove", "export"} {
				if _, err := pkg.Change(verb, path); err == nil {
					t.Fatalf("accepted %s", verb)
				}
				if after, err := os.ReadFile(file); err != nil || string(after) != string(before) {
					t.Fatal("user changes lost")
				}
			}
		})
	}
}
