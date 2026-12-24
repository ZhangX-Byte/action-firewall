package anchor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

var midnight = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func at(hour int) time.Time { return midnight.Add(time.Duration(hour) * time.Hour) }

// closing is when the anchor of an hour can be closed.
func closing(hour int) time.Time { return at(hour + 1).Add(ports.AnchorDelay) }

func happen(t *testing.T, s ports.AuditLog, when time.Time, action, what string) {
	t.Helper()
	if err := s.AppendAudit(t.Context(), audit.Event{EventType: what, OccurredAt: when, TenantID: "acme", ActionID: action}); err != nil {
		t.Fatal(err)
	}
}

func closeUntil(t *testing.T, s Store, dir *Dir, now time.Time) {
	t.Helper()
	if err := (Closer{Store: s, Dir: dir, Now: func() time.Time { return now }}).Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func openDir(t *testing.T) *Dir {
	t.Helper()
	d, err := OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// history has three chains and anchors for the hours 0 to 4: act_a in the hours 0 and 2,
// act_b in hour 1, act_c in hour 3.
func history(t *testing.T, s Store, dir *Dir) {
	t.Helper()
	happen(t, s, at(0).Add(time.Minute), "act_a", "one")
	happen(t, s, at(0).Add(2*time.Minute), "act_a", "two")
	closeUntil(t, s, dir, closing(0))
	happen(t, s, at(1), "act_b", "one")
	closeUntil(t, s, dir, closing(1))
	happen(t, s, at(2), "act_a", "three")
	closeUntil(t, s, dir, closing(2))
	happen(t, s, at(3), "act_c", "one")
	happen(t, s, at(3), "act_c", "two")
	closeUntil(t, s, dir, closing(4))
}

func check(t *testing.T, s Store, dir *Dir) (found []string, compared uint64, missing string) {
	t.Helper()
	c := &Checker{Store: s, Found: func(d string) { found = append(found, d) }}
	if err := c.All(t.Context()); err != nil {
		t.Fatal(err)
	}
	if dir != nil {
		var err error
		if compared, missing, err = c.Compare(t.Context(), dir); err != nil {
			t.Fatal(err)
		}
	}
	if c.Breaks != uint64(len(found)) {
		t.Errorf("%d breaks, told of %v", c.Breaks, found)
	}
	return found, compared, missing
}

func says(found []string, texts ...string) bool {
	return len(found) == len(texts) && !slices.ContainsFunc(texts, func(text string) bool {
		return !slices.ContainsFunc(found, func(f string) bool { return strings.Contains(f, text) })
	})
}

// forged is a store whose content somebody has changed behind the back of the program.
type forged struct {
	Store
	chains  map[string][]audit.Record
	anchors []ports.Anchor
	lines   map[time.Time][]ports.AnchoredChain
}

func forge(t *testing.T, s Store) *forged {
	t.Helper()
	f := &forged{Store: s, chains: map[string][]audit.Record{}, lines: map[time.Time][]ports.AnchoredChain{}}
	heads, err := s.AuditHeads(t.Context(), audit.ChainHead{}, ports.MaxBatch)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range heads {
		if f.chains[h.ActionID], err = s.AuditChain(t.Context(), h.TenantID, h.ActionID, 0, ports.MaxBatch); err != nil {
			t.Fatal(err)
		}
	}
	if f.anchors, err = s.ListAnchors(t.Context(), time.Time{}, ports.MaxBatch); err != nil {
		t.Fatal(err)
	}
	for _, a := range f.anchors {
		if f.lines[a.Hour], err = s.AnchoredChains(t.Context(), a.Hour, audit.ChainHead{}, ports.MaxBatch); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *forged) AuditChain(_ context.Context, _, action string, after uint64, limit int) ([]audit.Record, error) {
	var out []audit.Record
	for _, r := range f.chains[action] {
		if r.Seq > after && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *forged) ListAnchors(_ context.Context, after time.Time, limit int) (out []ports.Anchor, _ error) {
	for _, a := range f.anchors {
		if a.Hour.After(after) && len(out) < limit {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *forged) LatestAnchor(context.Context) (ports.Anchor, bool, error) {
	if len(f.anchors) == 0 {
		return ports.Anchor{}, false, nil
	}
	return f.anchors[len(f.anchors)-1], true, nil
}

func (f *forged) AnchoredChains(_ context.Context, hour time.Time, after audit.ChainHead, _ int) (out []ports.AnchoredChain, _ error) {
	for _, line := range f.lines[hour] {
		line.Stored = ""
		for _, r := range f.chains[line.ActionID] {
			if r.Seq == line.Seq {
				line.Stored = r.EventHash
			}
		}
		if line.ActionID > after.ActionID {
			out = append(out, line)
		}
	}
	return out, nil
}

// rewrite gives a chain other events with hashes that are right.
func rewrite(t *testing.T, old []audit.Record) []audit.Record {
	t.Helper()
	var head audit.ChainHead
	var out []audit.Record
	for _, r := range old {
		ev, err := r.Event()
		if err != nil {
			t.Fatal(err)
		}
		ev.Reason = "FORGED"
		sealed, err := audit.Seal(head, ev)
		if err != nil {
			t.Fatal(err)
		}
		head, out = sealed.Head(), append(out, sealed)
	}
	return out
}

// again computes the anchors from the chains as they are, like somebody who can write to
// all of the database would.
func (f *forged) again() {
	previous := audit.ZeroHash
	for i := range f.anchors {
		a := &f.anchors[i]
		h := ports.NewAnchorHash(previous, a.Hour)
		a.PreviousRoot, a.Chains, a.Events = previous, 0, 0
		kept := f.lines[a.Hour][:0:0]
		for _, line := range f.lines[a.Hour] {
			chain := f.chains[line.ActionID]
			if int(line.Seq) > len(chain) {
				continue
			}
			line.Hash = chain[line.Seq-1].EventHash
			h.Add(line.ChainHead)
			a.Chains++
			a.Events += line.Events
			kept = append(kept, line)
		}
		f.lines[a.Hour], a.Root = kept, h.Root()
		previous = a.Root
	}
}

func TestVerifyFindsWhatIsForged(t *testing.T) {
	for name, tc := range map[string]struct {
		forge  func(*testing.T, *forged)
		found  []string // without the copy
		copied []string // what the comparison adds
	}{
		"nothing": {forge: func(*testing.T, *forged) {}},
		"the end of a chain is cut": {
			forge: func(_ *testing.T, f *forged) { f.chains["act_a"] = f.chains["act_a"][:2] },
			found: []string{"acme/act_a was cut: event 3 of the anchor of hour 2026-12-20T02:00:00Z"}},
		"a chain is removed": {
			forge: func(_ *testing.T, f *forged) { delete(f.chains, "act_c") },
			found: []string{"acme/act_c is gone: it had 2 events in the anchor of hour 2026-12-20T03:00:00Z"}},
		"a chain is written anew": {
			forge: func(t *testing.T, f *forged) { f.chains["act_b"] = rewrite(t, f.chains["act_b"]) },
			found: []string{"acme/act_b was written anew: event 1 is not the one of the anchor of hour 2026-12-20T01:00:00Z"}},
		"an anchor is removed": {
			forge:  func(_ *testing.T, f *forged) { f.anchors = slices.Delete(f.anchors, 2, 3) },
			found:  []string{"anchors from hour 2026-12-20T02:00:00Z to 2026-12-20T02:00:00Z are gone"},
			copied: []string{"hour 2026-12-20T02:00:00Z is gone: only the copy has it"}},
		"the first anchor is removed": {
			forge:  func(_ *testing.T, f *forged) { f.anchors = f.anchors[1:] },
			found:  []string{"anchors before hour 2026-12-20T01:00:00Z are gone"},
			copied: []string{"hour 2026-12-20T00:00:00Z is gone"}},
		"the last anchor is removed": { // only the copy knows
			forge:  func(_ *testing.T, f *forged) { f.anchors = f.anchors[:4] },
			copied: []string{"hour 2026-12-20T04:00:00Z is gone"}},
		"an anchor is changed": {
			forge:  func(_ *testing.T, f *forged) { f.anchors[1].Root = strings.Repeat("a", 64) },
			found:  []string{"hour 2026-12-20T01:00:00Z does not fit", "hour 2026-12-20T02:00:00Z does not continue"},
			copied: []string{"hour 2026-12-20T01:00:00Z was changed"}},
		"a line of an anchor is removed with its chain": {
			forge: func(_ *testing.T, f *forged) { delete(f.chains, "act_b"); f.lines[at(1)] = nil },
			found: []string{"hour 2026-12-20T01:00:00Z does not fit"}},
		"everything is written anew": { // only the copy knows
			forge:  func(t *testing.T, f *forged) { f.chains["act_c"] = rewrite(t, f.chains["act_c"]); f.again() },
			copied: []string{"hour 2026-12-20T03:00:00Z was changed", "hour 2026-12-20T04:00:00Z was changed"}},
		"all traces of a chain are removed": { // only the copy knows
			forge:  func(_ *testing.T, f *forged) { delete(f.chains, "act_c"); f.again() },
			copied: []string{"hour 2026-12-20T03:00:00Z was changed", "hour 2026-12-20T04:00:00Z was changed"}},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir := memory.New(), openDir(t)
			history(t, s, dir)
			f := forge(t, s)
			tc.forge(t, f)
			if found, _, _ := check(t, f, nil); !says(found, tc.found...) {
				t.Errorf("without the copy: %q", found)
			}
			if found, _, missing := check(t, f, dir); !says(found, append(slices.Clone(tc.found), tc.copied...)...) || missing != "" {
				t.Errorf("with the copy: %q, missing %q", found, missing)
			}
		})
	}
}

// The daily run also finds a changed event, and finds it again on every following day.
func TestTheDailyRun(t *testing.T) {
	s := memory.New()
	now := closing(4)
	verify := func(s Store) ports.Verification {
		t.Helper()
		if err := (Verifier{Store: s, Owner: "w1", Now: func() time.Time { return now }}).Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		v, _, err := s.LastVerification(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := verify(s); !v.FinishedAt.IsZero() {
		t.Fatalf("verified nothing: %+v", v)
	}
	history(t, s, nil)
	if v := verify(s); v.Breaks != 0 || !v.Complete || v.Anchors != 5 || v.Chains != 4 || v.Events != 6 || !v.Through.Equal(at(4)) {
		t.Fatalf("first run: %+v", v)
	}
	now = now.Add(23 * time.Hour)
	if v := verify(s); v.FinishedAt.Equal(now) {
		t.Error("verified twice within a day")
	}

	// What is new is read, from the event before it, and as this log is short, all the rest again.
	happen(t, s, at(5), "act_a", "four")
	closeUntil(t, s, nil, closing(6))
	now = now.Add(time.Hour)
	if v := verify(s); v.Breaks != 0 || v.Anchors != 7 || v.Chains != 1+4 || v.Events != 1+6 || !v.Through.Equal(at(6)) {
		t.Fatalf("second run: %+v", v)
	}

	happen(t, s, at(7), "act_d", "one")
	happen(t, s, at(8), "act_e", "one")
	closeUntil(t, s, nil, closing(9))
	f := forge(t, s)
	r := &f.chains["act_e"][0]
	r.Payload = []byte(strings.Replace(string(r.Payload), "one", "two", 1))
	for day := range 2 {
		now = now.Add(24 * time.Hour)
		if v := verify(f); v.Breaks != 1 || !v.Complete || !v.Through.Equal(at(7)) || !strings.Contains(v.Detail, "acme/act_e") {
			t.Fatalf("day %d after the change: %+v", day, v)
		}
	}
}

// interrupted fails or stops at one chain.
type interrupted struct {
	Store
	stop func()
	err  error
}

func (i interrupted) AuditChain(ctx context.Context, tenant, action string, after uint64, limit int) ([]audit.Record, error) {
	if action == "act_c" {
		i.stop()
		return nil, i.err
	}
	return i.Store.AuditChain(ctx, tenant, action, after, limit)
}

func TestAnInterruptedRunGoesOn(t *testing.T) {
	s, now := memory.New(), closing(4)
	history(t, s, nil)
	clock := func() time.Time { return now }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := (Verifier{Store: interrupted{s, cancel, context.Canceled}, Owner: "w1", Now: clock}).Run(ctx); err != nil {
		t.Fatalf("a shutdown is a failure: %v", err)
	}
	v, _, _ := s.LastVerification(t.Context())
	if v.Complete || !v.Through.Equal(at(2)) || v.Detail == "" {
		t.Fatalf("interrupted: %+v", v)
	}
	now = now.Add(resumeAfter)
	if err := (Verifier{Store: s, Owner: "w2", Now: clock}).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if v, _, _ = s.LastVerification(t.Context()); !v.Complete || v.Chains != 1+3 || !v.Through.Equal(at(4)) {
		t.Fatalf("continued: %+v", v)
	}
	now = now.Add(24 * time.Hour)
	if err := (Verifier{Store: interrupted{s, func() {}, errors.New("connection lost")}, Owner: "w1", Now: clock}).Run(t.Context()); err == nil {
		t.Fatal("a chain that could not be read again is no failure")
	}
}

// watched counts what is read of each hour, and fails at one of them.
type watched struct {
	Store
	read  map[time.Time]int
	limit int // of anchors in one run; 0 is none
}

func (w *watched) AnchoredChains(ctx context.Context, hour time.Time, after audit.ChainHead, limit int) ([]ports.AnchoredChain, error) {
	if w.limit > 0 && len(w.read) == w.limit {
		return nil, errors.New("connection lost")
	}
	w.read[hour]++
	return w.Store.AnchoredChains(ctx, hour, after, limit)
}

// A run over the anchors of years may never get to the end if it always begins at the first.
func TestAnInterruptedRunOverOldAnchorsGoesOn(t *testing.T) {
	const hours, perRun = 100, 30
	s, now := memory.New(), closing(hours-1)
	happen(t, s, at(0), "act_a", "one")
	closeUntil(t, s, nil, closing(0))
	closeUntil(t, s, nil, now)
	run := func(limit int) (ports.Verification, map[time.Time]int, error) {
		t.Helper()
		w := &watched{Store: s, read: map[time.Time]int{}, limit: limit}
		err := Verifier{Store: w, Owner: "w1", Now: func() time.Time { return now }}.Run(t.Context())
		v, _, _ := s.LastVerification(t.Context())
		return v, w.read, err
	}
	if v, _, err := run(0); err != nil || !v.Complete || !v.Through.Equal(at(hours-1)) || !v.Rechecked.IsZero() {
		t.Fatalf("first run: %+v, %v", v, err)
	}
	now = now.Add(24 * time.Hour)
	seen := map[time.Time]int{}
	for i := 1; ; i++ {
		v, read, err := run(perRun)
		for hour, n := range read {
			seen[hour] += n
		}
		if i*perRun < hours {
			if err == nil || v.Complete || !v.Rechecked.Equal(at(i*perRun-1)) {
				t.Fatalf("run %d: %+v, %v", i, v, err)
			}
			now = now.Add(resumeAfter)
			continue
		}
		if err != nil || !v.Complete || !v.Rechecked.IsZero() {
			t.Fatalf("last run: %+v, %v", v, err)
		}
		break
	}
	for i := range hours {
		if seen[at(i)] != 1 {
			t.Errorf("hour %d was checked %d times", i, seen[at(i)])
		}
	}
	// The next day it begins at the first one.
	now = now.Add(24 * time.Hour)
	if _, read, err := run(0); err != nil || len(read) != hours {
		t.Errorf("%d anchors on the next day, %v", len(read), err)
	}
}

// Somebody changes an event long after it was verified and leaves its hash. That is found
// within a month, and from then on every day. Nobody has to read the whole log each day for it.
func TestOldEventsAreReadAgain(t *testing.T) {
	const days = 40
	s, now := memory.New(), closing(0)
	for hour := range 24 * days {
		if hour%4 == 0 {
			happen(t, s, at(hour), fmt.Sprintf("act_%d", hour), "one")
		}
		closeUntil(t, s, nil, closing(hour))
	}
	now = closing(24*days - 1)
	var store Store = s
	run := func() ports.Verification {
		t.Helper()
		if err := (Verifier{Store: store, Owner: "w1", Now: func() time.Time { return now }}).Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		v, _, err := s.LastVerification(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(24 * time.Hour)
		return v
	}
	const all = 24 * days / 4
	if v := run(); v.Events != all || v.Breaks != 0 {
		t.Fatalf("first run: %+v", v)
	}
	for _, edited := range []int{0, 500, 24*days - 4} {
		f := forge(t, s)
		var read uint64
		store = f
		for range rereadDays + 1 { // no matter where it stands now
			v := run()
			if v.Breaks != 0 || !v.Complete {
				t.Fatalf("a false alarm: %+v", v)
			}
			if read += v.Events; v.Events > all/20 {
				t.Fatalf("%d of %d events in one run", v.Events, all)
			}
		}
		if read < all {
			t.Errorf("%d of %d events were read in a month", read, all)
		}
		action := fmt.Sprintf("act_%d", edited)
		r := &f.chains[action][0]
		good := *r
		r.Payload = []byte(strings.Replace(string(r.Payload), "one", "two", 1))
		found := 0
		for range rereadDays + 1 {
			if v := run(); v.Breaks > 0 {
				found++
				if v.Breaks != 1 || !strings.Contains(v.Detail, "acme/"+action) {
					t.Fatalf("found %+v", v)
				}
			} else if found > 0 {
				t.Fatalf("the change of %s is not reported any more: %+v", action, v)
			}
		}
		if found == 0 {
			t.Errorf("the change of %s was not found within a month", action)
		}
		*r = good
	}
}

// The end of the anchors was removed together with what they covered.
func TestAnchorsThatWereVerifiedAreMissed(t *testing.T) {
	s, now := memory.New(), closing(4)
	history(t, s, nil)
	if err := (Verifier{Store: s, Owner: "w1", Now: func() time.Time { return now }}).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	f := forge(t, s)
	f.anchors = f.anchors[:2]
	if found, _, _ := check(t, f, nil); !says(found, "after hour 2026-12-20T01:00:00Z are gone") {
		t.Errorf("%q", found)
	}
	f.anchors = nil
	if found, _, _ := check(t, f, nil); !says(found, "all audit anchors are gone") {
		t.Errorf("%q", found)
	}
}

// Events that commit late, a log from before the anchors and one that grows are no breaks.
func TestNoFalseAlarm(t *testing.T) {
	s, dir := memory.New(), openDir(t)
	if found, _, _ := check(t, s, nil); len(found) > 0 {
		t.Errorf("an empty installation: %q", found)
	}
	happen(t, s, at(-2000), "act_old", "one") // long before the first anchor
	if found, _, _ := check(t, s, nil); len(found) > 0 {
		t.Errorf("a log without anchors: %q", found)
	}
	closeUntil(t, s, dir, closing(0))
	happen(t, s, at(0).Add(time.Minute), "act_late", "one") // its hour is closed already
	closeUntil(t, s, dir, closing(1))
	happen(t, s, at(-1), "act_old", "two")
	closeUntil(t, s, dir, closing(3))
	happen(t, s, at(4), "act_new", "one") // not anchored yet
	found, compared, missing := check(t, s, dir)
	if len(found) > 0 || compared != 4 || missing != "" {
		t.Errorf("%q, compared %d, missing %q", found, compared, missing)
	}
	now := closing(3)
	v := Verifier{Store: s, Owner: "w1", Now: func() time.Time { return now }}
	if err := v.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.LastVerification(t.Context()); got.Breaks != 0 || !got.Complete || got.Events != 3 {
		t.Errorf("%+v", got)
	}

	// While the gateway goes on.
	var all sync.WaitGroup
	all.Go(func() {
		for i := range 40 {
			happen(t, s, at(4+i/4), fmt.Sprintf("act_%d", i%5), "more")
			closeUntil(t, s, dir, closing(3+i/4))
		}
	})
	for range 20 {
		if found, _, _ := check(t, s, dir); len(found) > 0 {
			t.Errorf("a running system: %q", found)
		}
	}
	all.Wait()
}

func readAll(t *testing.T, d *Dir) (lines []string) {
	t.Helper()
	days, err := d.days()
	if err != nil {
		t.Fatal(err)
	}
	for _, day := range days {
		raw, err := os.ReadFile(d.file(day))
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")...)
	}
	return lines
}

func TestDirectoryHasOneLineForEachHour(t *testing.T) {
	s, dir := memory.New(), openDir(t)
	closeUntil(t, s, nil, closing(0)) // before the directory was configured
	closeUntil(t, s, dir, closing(0))
	if lines := readAll(t, dir); len(lines) != 0 {
		t.Errorf("wrote next to the worker that has closed it: %q", lines)
	}
	closeUntil(t, s, dir, closing(0).Add(copyGrace))
	closeUntil(t, s, dir, closing(49)) // missed hours, over two days
	closeUntil(t, s, dir, closing(49).Add(time.Hour/2))
	lines := readAll(t, dir)
	if len(lines) != 50 {
		t.Fatalf("%d lines", len(lines))
	}
	for i, line := range lines {
		var a ports.Anchor
		if err := json.Unmarshal([]byte(line), &a); err != nil || !a.Hour.Equal(at(i)) {
			t.Errorf("line %d = %s, %v", i, line, err)
		}
	}
	if days, _ := dir.days(); !slices.Equal(days, []string{"2026-12-20", "2026-12-21", "2026-12-22"}) {
		t.Errorf("files %v", days)
	}
	if found, compared, missing := check(t, s, dir); len(found) > 0 || compared != 50 || missing != "" {
		t.Errorf("%q %d %q", found, compared, missing)
	}
}

func TestDirectoryAfterACrashWithinALine(t *testing.T) {
	for cut := range 3 {
		s, dir := memory.New(), openDir(t)
		history(t, s, dir)
		name := dir.file("2026-12-20")
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		// Nothing but the line break, a part of the line, all but its first byte is missing.
		start := strings.LastIndex(strings.TrimSuffix(string(raw), "\n"), "\n") + 1
		end := []int{len(raw) - 1, start + 40, start + 1}[cut]
		if err := os.WriteFile(name, raw[:end], 0o600); err != nil {
			t.Fatal(err)
		}
		if found, _, missing := check(t, s, dir); len(found) > 0 || missing != "" {
			t.Errorf("cut %d, before the next one: %q %q", cut, found, missing)
		}
		closeUntil(t, s, dir, closing(6))
		if found, compared, missing := check(t, s, dir); len(found) > 0 || compared != 7 || missing != "" {
			t.Errorf("cut %d: %q, %d, %q", cut, found, compared, missing)
		}
	}
}

func TestDamageOfTheCopy(t *testing.T) {
	for name, tc := range map[string]struct {
		change         func(lines []string) []string
		found, missing string
	}{
		"a changed line": {func(l []string) []string { l[1] = strings.Replace(l[1], `"chains":1`, `"chains":2`, 1); return l }, "was changed", ""},
		"garbage":        {func(l []string) []string { l[1] = "garbage"; return l }, "damaged line", "lacks 1 anchors"},
		"a missing line": {func(l []string) []string { return slices.Delete(l, 1, 2) }, "", "lacks 1 anchors from hour 2026-12-20T01"},
		"two versions": {func(l []string) []string { return append(l, strings.Replace(l[1], `"chains":1`, `"chains":2`, 1)) },
			"has two anchors", ""},
		"the same twice":   {func(l []string) []string { return append(l, l[1], l[4]) }, "", ""},
		"no line any more": {func([]string) []string { return nil }, "", "lacks 3 anchors"},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir := memory.New(), openDir(t)
			history(t, s, dir)
			lines := tc.change(readAll(t, dir))
			if err := os.WriteFile(dir.file("2026-12-20"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			found, _, missing := check(t, s, dir)
			if (tc.found == "") != (len(found) == 0) || !strings.Contains(strings.Join(found, "|"), tc.found) || (tc.missing == "") != (missing == "") || !strings.Contains(missing, tc.missing) {
				t.Errorf("%q, missing %q", found, missing)
			}
		})
	}
}

// After a restore the old lines stay as they are.
func TestDirectoryOfAnotherHistory(t *testing.T) {
	before, dir := memory.New(), openDir(t)
	history(t, before, dir)
	lines := readAll(t, dir)
	for _, hours := range []int{2, 9} { // the restored database is behind the directory, or past it
		restored := memory.New()
		happen(t, restored, at(0), "act_x", "one")
		closeUntil(t, restored, nil, closing(0))
		closeUntil(t, restored, nil, closing(hours))
		err := Closer{Store: restored, Dir: dir, Now: func() time.Time { return closing(hours).Add(time.Hour / 2) }}.Close(t.Context())
		if !errors.Is(err, ErrOtherHistory) || !slices.Equal(readAll(t, dir), lines) {
			t.Errorf("%d hours: %v", hours, err)
		}
	}
	if _, err := OpenDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("accepted a directory that is not mounted")
	}
}

func TestTwoWorkersWriteToOneDirectory(t *testing.T) {
	s, dir := memory.New(), openDir(t)
	happen(t, s, at(0), "act_a", "one")
	closeUntil(t, s, nil, closing(0))
	closeUntil(t, s, nil, closing(60))
	var all sync.WaitGroup
	for range 4 {
		all.Go(func() {
			if err := dir.Sync(context.Background(), s, closing(61)); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if found, compared, missing := check(t, s, dir); len(found) > 0 || compared != 61 || missing != "" {
		t.Errorf("%q, %d, %q", found, compared, missing)
	}
}

// ---------------------------------------------------------------------------

type sender func(id string, body []byte) error

func (s sender) Send(_ context.Context, id string, body []byte) error { return s(id, body) }

func TestWebhook(t *testing.T) {
	s, now := memory.New(), closing(1)
	happen(t, s, at(1), "act_a", "one")
	if err := (Closer{Store: s, Webhook: true, Now: func() time.Time { return now }}).Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var got []Body
	var results []string
	var answer error
	w := Webhook{Outbox: s, KeyID: "49ca4a37e817f9c8", Now: func() time.Time { return now }, Told: func(r string) { results = append(results, r) },
		To: sender(func(id string, raw []byte) error {
			var b Body
			if err := json.Unmarshal(raw, &b); err != nil || b.EventID != id {
				t.Errorf("body %s: %v", raw, err)
			}
			got = append(got, b)
			return answer
		})}
	deliver := func() bool {
		t.Helper()
		messages, err := s.ClaimOutbox(t.Context(), Message, now, time.Minute, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range messages {
			if m.Kind != Message {
				t.Errorf("kind %q", m.Kind)
			}
			if err := w.Deliver(t.Context(), m); err != nil {
				t.Fatal(err)
			}
		}
		return len(messages) == 1
	}
	answer = &webhook.Error{Reason: "timeout"}
	if !deliver() || deliver() {
		t.Error("not put off")
	}
	now = now.Add(firstDelay)
	answer = nil
	if !deliver() {
		t.Error("not tried again")
	}
	now = now.Add(time.Hour)
	if deliver() {
		t.Error("delivered twice")
	}
	latest, _, _ := s.LatestAnchor(t.Context())
	if len(got) != 2 || got[0].EventID != got[1].EventID || got[1].Type != "audit.anchor" || !same(got[1].Anchor, latest) {
		t.Errorf("got %+v", got)
	}

	now = closing(2) // the next hour, and a receiver that is down for good
	now = now.Add(time.Hour)
	if err := (Closer{Store: s, Webhook: true, Now: func() time.Time { return now }}).Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	answer = &webhook.Error{Reason: "http_status_401", Permanent: true}
	var log strings.Builder
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(before)
	messages, _ := s.ClaimOutbox(t.Context(), Message, now, time.Minute, 1)
	if err := w.Deliver(t.Context(), messages[0]); err != nil {
		t.Fatal(err)
	}
	answer = errors.New("post https://secret.example/token failed")
	messages, _ = s.ClaimOutbox(t.Context(), Message, now, time.Minute, 1)
	messages[0].Attempts = maxAttempts // the store has 1, so this one is a conflict and no failure
	if err := w.Deliver(t.Context(), messages[0]); err != nil {
		t.Errorf("an outdated claim: %v", err)
	}
	// The runbook has these words. Without the key id nobody sees that a rotation is the reason.
	if text := log.String(); strings.Count(text, "gives up a message") != 1 || !strings.Contains(text, "reason=http_status_401") || !strings.Contains(text, "key_id=49ca4a37e817f9c8") {
		t.Errorf("log: %s", text)
	}
	if want := []string{"retry", "sent", "dead"}; !slices.Equal(results, want) {
		t.Errorf("counted %v, want %v", results, want)
	}
	chain, err := s.AuditChain(t.Context(), "~installation", ports.AnchorAudit, 0, 10)
	if err != nil || len(chain) != 1 || !strings.Contains(string(chain[0].Payload), "http_status_401") {
		t.Errorf("audit %v, %v", chain, err)
	}
}
