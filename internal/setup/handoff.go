package setup

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A handoff is a checklist for ONE action, not a serialized local plan. There
// is deliberately no field for identifiers, literals, expressions or URLs.
const handoffFormat = "action-firewall/handoff-v1"

type Handoff struct {
	Format string        `json:"format"`
	Items  []HandoffItem `json:"items"`
}

type HandoffItem struct {
	Kind      string `json:"kind"`
	Condition string `json:"condition"`
	Notify    bool   `json:"notify,omitempty"`
}

var (
	receiptPattern = regexp.MustCompile(`^rel_h_[a-f0-9]{32}$`)
	errHandoff     = errors.New("expected one portable handoff; choose an item and map its condition in the target workspace")
)

func ReadHandoff(data []byte) (Handoff, error) {
	var h Handoff
	if len(data) > 16<<10 || parse(data, &h) != nil || h.Format != handoffFormat || len(h.Items) < 1 || len(h.Items) > 129 {
		return Handoff{}, errHandoff
	}
	for _, item := range h.Items {
		if !slices.Contains([]string{"record", "watch", "allow", "approve", "quarantine", "deny"}, item.Kind) ||
			item.Notify && item.Kind != "watch" ||
			(item.Kind == "record" && item.Condition != "none") ||
			(item.Kind != "record" && !slices.Contains([]string{"remap", "tool", "outcome", "path"}, item.Condition)) {
			return Handoff{}, errHandoff
		}
	}
	return h, nil
}

// ExportHandoff previews without writing. The confirmation binds the selection,
// plan revision and destination. Only the projection is written, never the
// confirmation digest, local action id or any user-authored strings.
func ExportHandoff(dir, action, selection, destination, confirm string) (any, error) {
	if !idPattern.MatchString(action) || strings.TrimSpace(dir) == "" || destination == "" || destination == "-" {
		return nil, errors.New("choose one --action and a new --out file")
	}
	p, err := load(dir)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(p.Actions, func(a Action) bool { return a.ID == action })
	if i < 0 {
		return nil, errors.New("action not found in saved local plan")
	}
	a := p.Actions[i]
	var choices []HandoffItem
	if a.Record {
		choices = append(choices, HandoffItem{Kind: "record", Condition: "none"})
	}
	for _, rule := range a.Rules {
		choices = append(choices, HandoffItem{Kind: rule.Decision, Condition: "remap"})
	}
	for _, w := range a.Watches {
		choices = append(choices, HandoffItem{Kind: "watch", Condition: "remap", Notify: len(w.Notify) > 0})
	}
	if len(choices) == 0 {
		return nil, errors.New("action has no recording, rules or watches to transfer")
	}
	h := Handoff{Format: handoffFormat, Items: choices}
	if selection != "" {
		h.Items = nil
		seen := map[int]bool{}
		for _, s := range strings.Split(selection, ",") {
			n, err := strconv.Atoi(s)
			if err != nil || strconv.Itoa(n) != s || n < 1 || n > len(choices) || seen[n] {
				return nil, errors.New("select distinct item numbers from the full preview, starting at 1")
			}
			h.Items = append(h.Items, choices[n-1])
			seen[n] = true
		}
	}
	path, err := filepath.Abs(destination)
	if err != nil {
		return nil, errors.New("invalid output path")
	}
	key := digest("export-handoff", path, p.Revision, a, selection, h)
	if confirm == "" {
		return map[string]any{"effect": "new_local_file_only", "preview": h, "confirm": key}, nil
	}
	if key != confirm {
		return nil, errors.New("export changed, review again")
	}
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return nil, errHandoff
	}
	if err := publishHandoff(path, append(data, '\n'), os.Link); err != nil {
		return nil, errors.New("cannot save handoff: choose a new file in a writable private directory")
	}
	return map[string]any{"effect": "saved_local_file_only", "items": len(h.Items)}, nil
}

func writeHandoff(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func publishHandoff(path string, data []byte, link func(string, string) error) error {
	// Prefer atomic publication, without replacing an existing file or symlink.
	f, err := os.CreateTemp(filepath.Dir(path), ".af-handoff-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := writeHandoff(f, data); err != nil {
		return err
	}
	if err := link(f.Name(), path); err == nil || errors.Is(err, os.ErrExist) {
		return err
	}
	// Filesystems without links report different errors across platforms.
	// O_EXCL still reserves a fresh name. Readers must wait for confirmation.
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	created, statErr := out.Stat()
	if err := writeHandoff(out, data); err != nil {
		if current, e := os.Lstat(path); e == nil && statErr == nil && os.SameFile(created, current) {
			_ = os.Remove(path)
		}
		return err
	}
	return nil
}

func ReadHandoffFile(path string) (Handoff, error) {
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 16<<10 {
		return Handoff{}, errHandoff
	}
	f, err := os.OpenFile(path, os.O_RDONLY|handoffReadFlags, 0)
	if err != nil {
		return Handoff{}, errHandoff
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(stat, opened) {
		return Handoff{}, errHandoff
	}
	b, err := io.ReadAll(io.LimitReader(f, (16<<10)+1))
	if err != nil {
		return Handoff{}, errHandoff
	}
	return ReadHandoff(b)
}
