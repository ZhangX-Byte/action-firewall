// Package setup separates private, human-readable intentions from gateway configuration.
package setup

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

type Plan struct {
	Version   int        `json:"version"`
	Revision  uint64     `json:"revision"`
	Scenarios []Scenario `json:"scenarios"`
	Actions   []Action   `json:"actions"`
}

type Scenario struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Actions     []string `json:"actions"`
}

type Action struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	Tool        string  `json:"tool,omitempty"`
	Record      bool    `json:"record,omitempty"`
	Rules       []Rule  `json:"rules,omitempty"`
	Watches     []Watch `json:"watches,omitempty"`
}

type Rule struct {
	ID       string   `json:"id"`
	When     string   `json:"when"`
	Decision string   `json:"decision"`
	Approver string   `json:"approver,omitempty"`
	Needs    []string `json:"needs,omitempty"`
}

type Watch struct {
	ID     string   `json:"id"`
	When   string   `json:"when"`
	Notify []string `json:"notify,omitempty"`
	Needs  []string `json:"needs,omitempty"`
}

var idPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
var toolPattern = regexp.MustCompile("^[a-z][a-z0-9_]{0,63}$")

// Don't reflect user values, paths or credentials in validation errors.
func validText(s string, max int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= max && !strings.ContainsAny(s, "\x00\r\n") &&
		!strings.Contains(s, "://") && redact.Text(s) == s
}

func unique(values []string, valid func(string) bool) bool {
	seen := map[string]bool{}
	for _, s := range values {
		if seen[s] || !valid(s) {
			return false
		}
		seen[s] = true
	}
	return true
}

func (p Plan) check() error {
	if p.Version != 1 || p.Scenarios == nil || p.Actions == nil || len(p.Actions) > 256 || len(p.Scenarios) > 128 {
		return errors.New("expected version 1 with scenarios and actions arrays (limits 128 and 256)")
	}
	ids, tools := map[string]bool{}, map[string]bool{}
	label := func(s string) bool { return validText(s, 256) }
	for i, a := range p.Actions {
		if !idPattern.MatchString(a.ID) || ids[a.ID] || !label(a.Name) || (a.Description != "" && !validText(a.Description, 1024)) || len(a.Rules) > 64 || len(a.Watches) > 64 {
			return fmt.Errorf("actions[%d]: check id, name and 64-rule limits", i)
		}
		ids[a.ID] = true
		if a.Tool != "" {
			if !toolPattern.MatchString(a.Tool) || tools[a.Tool] {
				return fmt.Errorf("actions[%d]: invalid or repeated tool", i)
			}
			tools[a.Tool] = true
		}
		decisions := map[string]bool{}
		for j, r := range a.Rules {
			if !idPattern.MatchString(r.ID) || decisions[r.ID] || !validText(r.When, 1024) || !unique(r.Needs, label) ||
				(r.Approver != "" && (r.Decision != "approve" || !label(r.Approver))) {
				return fmt.Errorf("actions[%d].rules[%d]: check id, condition, reviewer and dependencies", i, j)
			}
			decisions[r.ID] = true
			switch r.Decision {
			case "allow", "approve", "quarantine", "deny":
			default:
				return fmt.Errorf("actions[%d].rules[%d]: invalid decision", i, j)
			}
		}
		alerts := map[string]bool{}
		for j, w := range a.Watches {
			if !idPattern.MatchString(w.ID) || alerts[w.ID] || !validText(w.When, 1024) || !unique(w.Notify, label) || !unique(w.Needs, label) {
				return fmt.Errorf("actions[%d].watches[%d]: check id, condition, channels and dependencies", i, j)
			}
			alerts[w.ID] = true
		}
	}
	groups := map[string]bool{}
	for i, s := range p.Scenarios {
		if !idPattern.MatchString(s.ID) || groups[s.ID] || !validText(s.Name, 160) || (s.Description != "" && !validText(s.Description, 1000)) ||
			s.Actions == nil || !unique(s.Actions, func(id string) bool { return ids[id] }) {
			return fmt.Errorf("scenarios[%d]: invalid group or missing/duplicate action reference", i)
		}
		groups[s.ID] = true
	}
	return nil
}

const sizeLimit = 1 << 20

func parse(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if len(data) > sizeLimit || !utf8.Valid(data) || !json.Valid(data) || dec.Decode(v) != nil || !unambiguous(json.NewDecoder(bytes.NewReader(data)), 0) {
		return errors.New("expected one UTF-8 JSON document with unique, known fields (max 1 MiB)")
	}
	return nil
}

// encoding/json normally accepts repeated keys, including different case.
func unambiguous(d *json.Decoder, depth int) bool {
	if depth > 16 {
		return false
	}
	tok, err := d.Token()
	if err != nil || tok == nil {
		return false
	}
	if s, ok := tok.(string); ok {
		return redact.Text(s) == s
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			k, ok := key.(string)
			if err != nil || !ok || seen[k] || k != strings.ToLower(k) || !unambiguous(d, depth+1) {
				return false
			}
			seen[k] = true
		}
	case json.Delim('['):
		for d.More() {
			if !unambiguous(d, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = d.Token()
	return err == nil
}

func Read(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, sizeLimit+1))
	if err != nil || len(b) > sizeLimit {
		return nil, errors.New("cannot read input or input exceeds 1 MiB")
	}
	return b, nil
}

func digest(values ...any) string {
	b, err := json.Marshal(values)
	if err != nil {
		panic(err)
	} // only closed JSON-compatible data types
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

type Summary struct {
	Scenarios  int      `json:"scenarios"`
	Actions    int      `json:"actions"`
	Record     int      `json:"record"`
	Rules      int      `json:"rules"`
	Watches    int      `json:"watches"`
	Unbound    []string `json:"unbound,omitempty"`
	Unresolved []string `json:"unresolved,omitempty"`
}

func (p Plan) summary() Summary {
	s := Summary{Scenarios: len(p.Scenarios), Actions: len(p.Actions)}
	for _, a := range p.Actions {
		if a.Record {
			s.Record++
		}
		if a.Tool == "" {
			s.Unbound = append(s.Unbound, a.ID)
		}
		s.Rules += len(a.Rules)
		s.Watches += len(a.Watches)
		for _, r := range a.Rules {
			if len(r.Needs) > 0 || r.Decision == "approve" && r.Approver == "" {
				s.Unresolved = append(s.Unresolved, a.ID+"/rules/"+r.ID)
			}
		}
		for _, w := range a.Watches {
			if len(w.Needs) > 0 {
				s.Unresolved = append(s.Unresolved, a.ID+"/watches/"+w.ID)
			}
		}
	}
	return s
}

type LocalResult struct {
	Status  string   `json:"status"`
	Live    bool     `json:"live"`
	Plan    Plan     `json:"plan"`
	Summary Summary  `json:"summary"`
	Before  *Plan    `json:"before,omitempty"`
	Changes []Change `json:"changes,omitempty"`
	Confirm string   `json:"confirm,omitempty"`
}

type Change struct {
	Path string `json:"path"`
	Op   string `json:"op"`
}

// Index by stable IDs. A changed watch shouldn't be reported as a different
// action or a new approval. The full before/after also preserves list order.
func (p Plan) entries() map[string]string {
	out := make(map[string]string)
	for _, s := range p.Scenarios {
		out["scenarios/"+s.ID] = digest(s)
	}
	for _, a := range p.Actions {
		path := "actions/" + a.ID
		for _, r := range a.Rules {
			out[path+"/rules/"+r.ID] = digest(r)
		}
		for _, w := range a.Watches {
			out[path+"/watches/"+w.ID] = digest(w)
		}
		a.Rules, a.Watches = nil, nil
		out[path] = digest(a)
	}
	return out
}

func changes(current, proposed Plan) []Change {
	before, after := current.entries(), proposed.entries()
	var out []Change
	for path, value := range before {
		if next, ok := after[path]; !ok {
			out = append(out, Change{path, "remove"})
		} else if next != value {
			out = append(out, Change{path, "update"})
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			out = append(out, Change{path, "add"})
		}
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	return out
}

func load(dir string) (Plan, error) {
	empty := Plan{Version: 1, Actions: []Action{}, Scenarios: []Scenario{}}
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil || !fi.IsDir() {
		return Plan{}, errors.New("unsafe plan directory")
	}
	path := filepath.Join(dir, "plan.json")
	fi, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > sizeLimit {
		return Plan{}, errors.New("unsafe saved plan")
	}
	raw, err := os.ReadFile(path)
	var p Plan
	if err != nil || parse(raw, &p) != nil || p.check() != nil || p.Revision == 0 {
		return Plan{}, errors.New("saved plan unreadable or invalid, preserved original")
	}
	return p, nil
}

func Local(cmd, dir string, data []byte, confirm string) (LocalResult, error) {
	var result LocalResult
	dir, err := filepath.Abs(dir)
	if err != nil {
		return result, err
	}
	current, err := load(dir)
	if err != nil {
		return result, err
	}
	if cmd == "inspect" {
		status := "saved_locally"
		if current.Revision == 0 {
			status = "empty"
		}
		return LocalResult{Status: status, Plan: current, Summary: current.summary()}, nil
	}
	var p Plan
	if err := parse(data, &p); err != nil {
		return result, err
	}
	if err := p.check(); err != nil {
		return result, err
	}
	if p.Revision != current.Revision {
		return result, errors.New("stale plan revision, inspect again")
	}
	result = LocalResult{Status: "structure_valid", Plan: p, Summary: p.summary()}
	if cmd == "validate" {
		return result, nil
	}
	if digest(current) == digest(p) {
		result.Status = "unchanged"
		return result, nil
	}
	key := digest("local", dir, current, p)
	if cmd == "plan" {
		result.Status = "preview"
		result.Before = &current
		result.Changes = changes(current, p)
		result.Confirm = key
		return result, nil
	}
	if cmd != "apply" || confirm != key {
		return LocalResult{}, errors.New("change does not match preview, run plan again")
	}
	p.Revision++
	b, err := json.Marshal(p)
	if err != nil || len(b) >= sizeLimit || p.Revision == 0 {
		return LocalResult{}, errors.New("invalid saved size or revision")
	}
	if err := save(dir, current, append(b, '\n')); err != nil {
		return LocalResult{}, err
	}
	result.Plan = p
	result.Status = "saved_locally"
	return result, nil
}

func save(dir string, base Plan, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err == nil {
		// Keep a new project's private plan out of version control without
		// touching a repository's existing ignore rules.
		if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*\n"), 0600); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	lock := filepath.Join(dir, ".write-lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		return errors.New("plan locked or directory not writable")
	}
	defer os.Remove(lock)
	current, err := load(dir)
	if err != nil || digest(current) != digest(base) {
		return errors.New("saved plan changed, inspect again")
	}
	f, err := os.CreateTemp(dir, ".plan-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, "plan.json"))
}
