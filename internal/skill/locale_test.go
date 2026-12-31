package skill

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

func TestDisplayLanguages(t *testing.T) {
	var instructions []byte
	titles, descriptions, prompts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, lang := range []string{"en", "zh", "ja", "ko"} {
		pkg, err := Embedded("test", lang)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name)
		if _, err := pkg.Change("export", path); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(path, "SKILL.md"))
		if err != nil {
			t.Fatal(err)
		}
		parts := bytes.SplitN(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), []byte("---\n"), 3)
		var front struct{ Name, Description string }
		if len(parts) != 3 || yaml.Unmarshal(parts[1], &front) != nil || front.Name != name || !strings.Contains(front.Description, pkg.UI.Description) {
			t.Fatalf("%s: wrong discovery metadata", lang)
		}
		if instructions == nil {
			instructions = parts[2]
		}
		if !bytes.Equal(instructions, parts[2]) {
			t.Fatalf("%s: instructions differ", lang)
		}
		raw, err := os.ReadFile(filepath.Join(path, "agents", "openai.yaml"))
		var meta struct {
			UI Interface `yaml:"interface"`
		}
		if err != nil || yaml.Unmarshal(raw, &meta) != nil || meta.UI != pkg.UI || !strings.Contains(meta.UI.Prompt, "$"+name) {
			t.Fatalf("%s: mismatched UI", lang)
		}
		if n := utf8.RuneCountInString(pkg.UI.Description); n < 25 || n > 64 {
			t.Fatal(lang, n)
		}
		titles[pkg.UI.Title], descriptions[pkg.UI.Description], prompts[pkg.UI.Prompt] = true, true, true
		for _, ref := range []string{"plans.md", "gateway.md", "local-hooks.md", "mcp-connect.md", "handoff.md"} {
			before, err := fs.ReadFile(pkg.files, "references/"+ref)
			after, readErr := os.ReadFile(filepath.Join(path, "references", ref))
			if err != nil || readErr != nil || !bytes.Equal(before, after) {
				t.Fatal(lang, ref)
			}
		}
	}
	if len(titles) != 4 || len(descriptions) != 4 || len(prompts) != 4 {
		t.Fatal("missing translations")
	}
}

func TestPersistentLanguage(t *testing.T) {
	path := filepath.Join(t.TempDir(), name)
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "zh_CN.UTF-8")
	check := func(version, requested, want, verb, outcome string) {
		t.Helper()
		pkg, err := ForPath(version, path, requested)
		if err != nil || pkg.Language() != want {
			t.Fatal(pkg.Language(), err)
		}
		if result, err := pkg.Change(verb, path); err != nil || result != outcome {
			t.Fatal(result, err)
		}
	}
	check("old", "", "zh", "install", "installed")
	t.Setenv("LC_MESSAGES", "ja_JP.utf8")
	check("new", "", "zh", "update", "updated")
	check("new", "", "zh", "install", "unchanged")
	check("new", "auto", "ja", "update", "updated")
	t.Setenv("LC_ALL", "ko-KR")
	check("new", "auto", "ko", "update", "updated")
	t.Setenv("LC_ALL", "C.UTF-8")
	check("new", "", "ko", "update", "unchanged")
	check("new", "auto", "en", "update", "updated")
	check("new", "zh-Hans", "zh", "update", "updated")
	if _, err := ForPath("new", path, "xx"); err == nil {
		t.Fatal("unsupported language accepted")
	}
	file := filepath.Join(path, "agents", "openai.yaml")
	if err := os.WriteFile(file, []byte("custom"), 0600); err != nil {
		t.Fatal(err)
	}
	pkg, err := ForPath("new", path, "ja")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pkg.Change("update", path); err == nil {
		t.Fatal("overwrote a local translation")
	}
	if raw, err := os.ReadFile(file); err != nil || string(raw) != "custom" {
		t.Fatal("edit lost")
	}
}
