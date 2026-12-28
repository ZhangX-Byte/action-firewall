// Package skill installs the assistant files shipped in the running binary.
package skill

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

const name = "action-firewall"
const marker = ".action-firewall-install.json"

type Client struct {
	Name, Folder, Command string
}

var Clients = []Client{
	{"codex", ".agents/skills", "codex"},
	{"claude-code", ".claude/skills", "claude"},
	{"cursor", ".cursor/skills", "cursor"},
	{"antigravity", ".gemini/config/skills", "agy"},
	{"workbuddy", ".codebuddy/skills", "codebuddy"},
	{"opencode", ".config/opencode/skills", "opencode"},
}

func (c Client) Path(home string) string {
	if c.Name == "opencode" && filepath.IsAbs(os.Getenv("XDG_CONFIG_HOME")) {
		return filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "opencode", "skills", name)
	}
	return filepath.Join(home, filepath.FromSlash(c.Folder), name)
}

type manifest struct {
	Version  string `json:"version"`
	Digest   string `json:"digest"`
	Language string `json:"language"`
}

type Package struct {
	files fs.FS
	info  manifest
	UI    Interface
}

func (p Package) Language() string { return p.info.Language }

// Include file paths and additional files, even in previously unknown subdirectories.
// An installation with local edits must survive update and uninstall intact.
func fingerprint(src fs.FS) (string, error) {
	h := sha256.New()
	err := fs.WalkDir(src, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == marker {
			return nil
		}
		if d.IsDir() {
			fmt.Fprintf(h, "dir %q\n", path)
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return errors.New("unexpected skill file")
		}
		data, err := fs.ReadFile(src, path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q %x\n", path, sha256.Sum256(data))
		return nil
	})
	return fmt.Sprintf("%x", h.Sum(nil)), err
}

func safeDir(path string) error {
	// Check the destination and its parents before creating any files.
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err == nil && !info.IsDir() {
			// macOS places both the system temp directory and per-user
			// temporary folders under these root-owned aliases.
			if runtime.GOOS == "darwin" && (p == "/var" || p == "/tmp") {
				if dest, err := filepath.EvalSymlinks(p); err == nil && dest == "/private"+p {
					return nil
				}
			}
			return fmt.Errorf("refusing a symlink or non-directory at %s", p)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

func readManifest(path string) (manifest, bool) {
	file := filepath.Join(path, marker)
	fi, err := os.Lstat(file)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return manifest{}, false
	}
	data, err := os.ReadFile(file)
	var old manifest
	if err != nil || json.Unmarshal(data, &old) != nil || old.Version == "" {
		return manifest{}, false
	}
	return old, true
}

func (p Package) Status(path string) (string, error) {
	if err := safeDir(path); err != nil {
		return "", err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "absent", nil
	}
	old, ok := readManifest(path)
	if !ok {
		return "unmanaged", nil
	}
	sum, err := fingerprint(os.DirFS(path))
	if err != nil || old.Digest != sum {
		return "modified", nil
	}
	if old == p.info {
		return "current", nil
	}
	if old.Language != "" && old.Language != p.info.Language {
		return "different-language", nil
	}
	return "different-version", nil
}

func (p Package) stage(dir string) error {
	if err := fs.WalkDir(p.files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		file := filepath.Join(dir, filepath.FromSlash(path))
		if d.IsDir() {
			return os.MkdirAll(file, 0700)
		}
		data, err := fs.ReadFile(p.files, path)
		if err != nil {
			return err
		}
		return os.WriteFile(file, data, 0600)
	}); err != nil {
		return err
	}
	b, err := json.Marshal(p.info)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, marker), b, 0600)
}

func (p Package) Change(verb, path string) (string, error) {
	if filepath.Base(path) != name || !filepath.IsAbs(path) {
		return "", errors.New("invalid skill destination")
	}
	state, err := p.Status(path)
	if err != nil {
		return "", err
	}
	switch verb {
	case "install", "export":
		if state == "current" {
			return "unchanged", nil
		}
		if state != "absent" {
			return "", fmt.Errorf("destination is %s, preserved existing files", state)
		}
	case "remove":
		if state == "absent" {
			return "unchanged", nil
		}
	case "update":
		if state == "current" {
			return "unchanged", nil
		}
		if state == "absent" {
			return "", errors.New("install the skill before updating it")
		}
	default:
		return "", errors.New("unknown skill command")
	}
	if state == "modified" || state == "unmanaged" {
		return "", fmt.Errorf("skill is %s, preserved existing files", state)
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(parent, ".af-install-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	next := filepath.Join(tmp, "new")
	if verb != "remove" {
		if err := p.stage(next); err != nil {
			return "", err
		}
	}
	// Keep the old folder outside the temporary tree until the swap succeeds.
	backup := tmp + "-previous"
	if state != "absent" {
		if err := os.Rename(path, backup); err != nil {
			return "", err
		}
		if current, err := p.Status(backup); err != nil || current != state {
			return "", restore(path, backup)
		}
	}
	if verb != "remove" {
		if err := os.Rename(next, path); err != nil {
			if state != "absent" {
				return "", errors.Join(err, restore(path, backup))
			}
			return "", err
		}
	}
	if state != "absent" {
		if err := os.RemoveAll(backup); err != nil {
			return "", err
		}
	}
	return map[string]string{"remove": "removed", "install": "installed", "update": "updated", "export": "exported"}[verb], nil
}

func restore(path, backup string) error {
	if err := os.Rename(backup, path); err != nil {
		return fmt.Errorf("old skill kept at %s: %w", backup, err)
	}
	return errors.New("skill changed during update, restored previous installation")
}
