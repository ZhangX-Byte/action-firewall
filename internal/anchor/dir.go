package anchor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

// ErrOtherHistory means that the database does not have the last anchor of the directory,
// as after a restore. Nothing is written then: the old lines are evidence.
var ErrOtherHistory = errors.New("the directory has anchors of another history of the database; keep it and give the gateway an empty one")

const (
	dayFormat  = "2006-01-02"
	filePrefix = "anchors-"
	fileSuffix = ".jsonl"
	// A day has 24 lines. Repeated ones are possible, but not many.
	maxDayBytes = 1 << 20
)

// Dir is a directory with one JSONL file for each day (UTC) and one line for each hour. It
// is only ever appended to, so it can be a WORM mount.
//
// Any number of processes may write to it, and one that dies leaves at worst a part of a
// line. What is missing follows from the lines that are there, so whoever comes next goes on
// after the last complete one. Two that write at the same moment repeat a line, which
// readers accept if both say the same.
type Dir struct{ path string }

// OpenDir does not create the directory: it would hide that a mount is missing.
func OpenDir(path string) (*Dir, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", path)
	}
	return &Dir{path}, nil
}

// Sync appends the anchors that the directory lacks, the oldest first, up to the first one
// that was closed after until.
func (d *Dir) Sync(ctx context.Context, from ports.Anchors, until time.Time) error {
	last, found, err := d.last()
	if err != nil {
		return err
	}
	var after time.Time
	if found {
		stored, err := from.ListAnchors(ctx, last.Hour.Add(-time.Second), 1)
		if err != nil {
			return err
		}
		if len(stored) == 0 || !same(stored[0], last) {
			return fmt.Errorf("%w: hour %s", ErrOtherHistory, stamp(last.Hour))
		}
		after = last.Hour
	}
	for {
		page, err := from.ListAnchors(ctx, after, ports.MaxBatch)
		if err != nil {
			return err
		}
		for len(page) > 0 {
			var lines bytes.Buffer
			day, n := page[0].Hour.UTC().Format(dayFormat), 0
			for ; n < len(page) && page[n].Hour.UTC().Format(dayFormat) == day && !page[n].ClosedAt.After(until); n++ {
				line, err := json.Marshal(page[n])
				if err != nil {
					return err
				}
				lines.Write(append(line, '\n'))
			}
			if n == 0 {
				return nil
			}
			if err := d.append(day, lines.Bytes()); err != nil {
				return err
			}
			after, page = page[n-1].Hour, page[n:]
			if len(page) == 0 {
				break
			}
		}
		if next, err := from.ListAnchors(ctx, after, 1); err != nil || len(next) == 0 {
			return err
		}
	}
}

func (d *Dir) file(day string) string { return filepath.Join(d.path, filePrefix+day+fileSuffix) }

func (d *Dir) append(day string, lines []byte) (err error) {
	name := d.file(day)
	existed, torn, err := tornEnd(name)
	if err != nil {
		return err
	}
	if torn {
		lines = append([]byte{'\n'}, lines...)
	}
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(lines); err != nil { // in one call, see Dir
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if !existed {
		if dir, err := os.Open(d.path); err == nil {
			_ = dir.Sync() // not every system can
			_ = dir.Close()
		}
	}
	return nil
}

// tornEnd says whether a file ends within a line.
func tornEnd(name string) (existed, torn bool, err error) {
	f, err := os.Open(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return true, false, err
	}
	end := make([]byte, 1)
	if _, err := f.ReadAt(end, info.Size()-1); err != nil {
		return true, false, err
	}
	return true, end[0] != '\n', nil
}

// days returns the days that have a file, in order.
func (d *Dir) days() ([]string, error) {
	entries, err := os.ReadDir(d.path) // sorted
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		day, isPart := strings.CutPrefix(e.Name(), filePrefix)
		day, isFile := strings.CutSuffix(day, fileSuffix)
		if _, err := time.Parse(dayFormat, day); isPart && isFile && err == nil {
			out = append(out, day)
		}
	}
	return out, nil
}

func (d *Dir) last() (last ports.Anchor, found bool, err error) {
	days, err := d.days()
	for i := len(days) - 1; i >= 0 && !found && err == nil; i-- {
		var c dayCopy
		if c, err = d.read(days[i]); err == nil {
			for _, a := range c.anchors {
				if !found || a.Hour.After(last.Hour) {
					last, found = a, true
				}
			}
		}
	}
	return last, found, err
}

// dayCopy is the content of one file.
type dayCopy struct {
	anchors  map[time.Time]ports.Anchor
	problems []string // lines that no crash explains
}

func (d *Dir) read(day string) (dayCopy, error) {
	c := dayCopy{anchors: map[time.Time]ports.Anchor{}}
	f, err := os.Open(d.file(day))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxDayBytes+1))
	if err != nil {
		return c, err
	}
	if len(raw) > maxDayBytes {
		return c, fmt.Errorf("%s is larger than %d bytes", d.file(day), maxDayBytes)
	}
	var broken []byte // the last line, if it could not be read
	number := 0
	for line := range bytes.Lines(raw) {
		number++
		whole := bytes.HasSuffix(line, []byte{'\n'})
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var a ports.Anchor
		err := json.Unmarshal(line, &a)
		if a.Hour = a.Hour.UTC(); err != nil || a.Hour.Format(dayFormat) != day || !a.Hour.Equal(a.Hour.Truncate(time.Hour)) {
			if broken != nil {
				c.problems = append(c.problems, fmt.Sprintf("%s has a damaged line before line %d", filepath.Base(d.file(day)), number))
			}
			if broken = line; !whole {
				broken = nil // still being written, or left by a crash
			}
			continue
		}
		if broken != nil && !leftover(broken, line) {
			c.problems = append(c.problems, fmt.Sprintf("%s has a damaged line before line %d", filepath.Base(d.file(day)), number))
		}
		broken = nil
		if other, twice := c.anchors[a.Hour]; twice && !same(other, a) {
			c.problems = append(c.problems, fmt.Sprintf("%s has two anchors of hour %s", filepath.Base(d.file(day)), stamp(a.Hour)))
		} else if !twice {
			c.anchors[a.Hour] = a
		}
	}
	if broken != nil {
		c.problems = append(c.problems, fmt.Sprintf("%s ends with a damaged line", filepath.Base(d.file(day))))
	}
	return c, nil
}

// leftover recognizes what a process that died within a line leaves in front of the
// complete one: a part of it, or that part joined with the line of somebody else.
func leftover(broken, line []byte) bool {
	part := bytes.TrimSuffix(broken, line)
	return bytes.HasPrefix(line, part)
}

func same(a, b ports.Anchor) bool {
	return a.Hour.Equal(b.Hour) && a.Chains == b.Chains && a.Events == b.Events && a.Root == b.Root &&
		a.PreviousRoot == b.PreviousRoot && a.ClosedAt.Equal(b.ClosedAt)
}

func stamp(hour time.Time) string { return hour.UTC().Format(time.RFC3339) }
