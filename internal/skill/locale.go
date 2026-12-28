package skill

import (
	"bytes"
	"embed"
	"errors"
	"io/fs"
	"os"
	"strings"

	af "github.com/ZhangX-Byte/action-firewall"
	"go.yaml.in/yaml/v3"
)

// English is the checkout's agents/openai.yaml. Ship the other UI files in
// the installer only so discovery always finds one skill per installation.
//
//go:embed locales/*.yaml
var translations embed.FS

type Interface struct {
	Title       string `yaml:"display_name"`
	Description string `yaml:"short_description"`
	Prompt      string `yaml:"default_prompt"`
}

func language(s string) string {
	if i := strings.IndexAny(s, "-_.@"); i >= 0 {
		s = s[:i]
	}
	switch code := strings.ToLower(s); code {
	case "en", "zh", "ja", "ko":
		return code
	}
	return ""
}

func defaultLanguage() string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(key); v != "" {
			if code := language(v); code != "" {
				return code
			}
			break
		}
	}
	return "en"
}

// ForPath keeps the selected language on repeat installs, upgrades and list,
// even when invoked from a shell with a different locale.
func ForPath(version, path, requested string) (Package, error) {
	if err := safeDir(path); err != nil {
		return Package{}, err
	}
	if requested == "" {
		if prior, ok := readManifest(path); ok {
			requested = language(prior.Language)
		}
	}
	return Embedded(version, requested)
}

type localizedFiles struct {
	fs.FS
	entry, metadata []byte
}

func (f localizedFiles) ReadFile(path string) ([]byte, error) {
	switch path {
	case "SKILL.md":
		return f.entry, nil
	case "agents/openai.yaml":
		return f.metadata, nil
	}
	return fs.ReadFile(f.FS, path)
}

func Embedded(version, requested string) (Package, error) {
	lang := language(requested)
	if requested == "" || requested == "auto" {
		lang = defaultLanguage()
	} else if lang == "" {
		return Package{}, errors.New("unsupported skill language, choose en, zh, ja, ko or auto")
	}
	src, err := fs.Sub(af.SkillAssets, ".agents/skills/"+name)
	if err != nil {
		return Package{}, err
	}
	f := localizedFiles{FS: src}
	if lang == "en" {
		f.metadata, err = fs.ReadFile(src, "agents/openai.yaml")
	} else {
		f.metadata, err = translations.ReadFile("locales/" + lang + ".yaml")
	}
	if err != nil {
		return Package{}, err
	}
	var meta struct {
		UI Interface `yaml:"interface"`
	}
	if yaml.Unmarshal(f.metadata, &meta) != nil || meta.UI.Title == "" || meta.UI.Description == "" || !strings.HasPrefix(meta.UI.Prompt, "$"+name+" ") {
		return Package{}, errors.New("invalid bundled skill metadata")
	}
	// Clients that only read SKILL.md use its description for discovery.
	// Keep the name, instructions and both references identical in all locales.
	raw, err := fs.ReadFile(src, "SKILL.md")
	if err != nil {
		return Package{}, err
	}
	sections := bytes.SplitN(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("---\n"), 3)
	var header map[string]any
	if len(sections) != 3 || len(sections[0]) != 0 || yaml.Unmarshal(sections[1], &header) != nil || header["name"] != name {
		return Package{}, errors.New("invalid bundled skill frontmatter")
	}
	header["description"] = "Action Firewall · " + meta.UI.Description
	sections[1], err = yaml.Marshal(header)
	if err != nil {
		return Package{}, err
	}
	f.entry = bytes.Join(sections, []byte("---\n"))
	sum, err := fingerprint(f)
	return Package{files: f, info: manifest{Version: version, Digest: sum, Language: lang}, UI: meta.UI}, err
}
