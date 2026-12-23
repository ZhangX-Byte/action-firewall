// Package metrics counts for Prometheus: a registry and the text format 0.0.4, no more.
//
// No label may hold a tenant, a person or an action. The values of a label are a closed
// set or capped in number; every other value counts as "other", so that no request can
// make a registry grow. A nil registry gives nil metrics, on which every method does
// nothing: whoever counts need not know whether metrics are on.
package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

const (
	// Other stands for all values that a label does not hold.
	Other = "other"
	// ContentType is that of the text format.
	ContentType = "text/plain; version=0.0.4; charset=utf-8"

	upName    = "action_firewall_metrics_source_up"
	maxSeries = 10_000 // of one metric
	maxValue  = 128    // bytes of a label value
)

var (
	metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelName  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	identities = []string{"tenant", "tenant_id", "actor", "actor_id", "subject", "agent", "approver", "action", "action_id", "intent", "le"}
)

// Label is made by Closed or Capped.
type Label struct {
	name   string
	values []string
	max    int
}

// Closed is a label with only these values.
func Closed(name string, values ...string) Label { return Label{name: name, values: values} }

// Capped is a label that keeps the first max different values, e.g. names of tools.
func Capped(name string, max int) Label { return Label{name: name, max: max} }

// Registry holds metrics. Wrong names and labels are mistakes in the program and panic
// when it registers them; nothing panics later.
type Registry struct {
	mu      sync.Mutex
	metrics map[string]*family
	sources []*source
	up      *Gauge
}

func New() *Registry { return &Registry{metrics: map[string]*family{}} }

type family struct {
	name, help, kind string
	labels           []Label
	buckets          []float64
	sourced          bool

	mu     sync.Mutex
	seen   []map[string]bool // values in use, by label
	series map[string]*series
}

type series struct {
	values []string
	value  float64 // of a histogram: the sum
	counts []uint64
	count  uint64
}

type (
	Counter   struct{ f *family }
	Gauge     struct{ f *family }
	Histogram struct{ f *family }
)

// Counter registers a counter. If all labels are closed, its series start at 0, so that
// the first event already is an increase.
func (r *Registry) Counter(name, help string, labels ...Label) *Counter {
	if r == nil {
		return nil
	}
	return &Counter{r.register(name, help, "counter", nil, labels)}
}

func (r *Registry) Gauge(name, help string, labels ...Label) *Gauge {
	if r == nil {
		return nil
	}
	return &Gauge{r.register(name, help, "gauge", nil, labels)}
}

// Histogram registers a histogram with these upper bounds; +Inf is added.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...Label) *Histogram {
	if r == nil {
		return nil
	}
	return &Histogram{r.register(name, help, "histogram", buckets, labels)}
}

func (r *Registry) register(name, help, kind string, buckets []float64, labels []Label) *family {
	f := &family{name: name, help: help, kind: kind, labels: labels, buckets: slices.Clone(buckets), series: map[string]*series{}}
	if !metricName.MatchString(name) {
		panic(fmt.Sprintf("metrics: %q is not a name", name))
	}
	size, closed := 1, true
	for i, l := range labels {
		if !labelName.MatchString(l.name) || strings.HasPrefix(l.name, "__") || slices.Contains(identities, l.name) ||
			slices.ContainsFunc(labels[:i], func(o Label) bool { return o.name == l.name }) {
			panic(fmt.Sprintf("metrics: %s must not have the label %q", name, l.name))
		}
		if (len(l.values) == 0) == (l.max <= 0) {
			panic(fmt.Sprintf("metrics: the label %s of %s has no limit", l.name, name))
		}
		size *= len(l.values) + l.max + 1
		if size > maxSeries {
			panic(fmt.Sprintf("metrics: %s could have more than %d series", name, maxSeries))
		}
		closed = closed && l.max == 0
		f.seen = append(f.seen, map[string]bool{})
	}
	for i, b := range buckets {
		if math.IsNaN(b) || math.IsInf(b, 0) || i > 0 && b <= buckets[i-1] {
			panic(fmt.Sprintf("metrics: the buckets of %s are not in order", name))
		}
	}
	if closed && kind != "gauge" {
		f.start(nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range f.names() {
		for _, other := range r.metrics {
			if slices.Contains(other.names(), n) {
				panic(fmt.Sprintf("metrics: %s is registered twice", n))
			}
		}
	}
	r.metrics[name] = f
	return f
}

// names are those that the text uses for the metric.
func (f *family) names() []string {
	if f.kind != "histogram" {
		return []string{f.name}
	}
	return []string{f.name, f.name + "_bucket", f.name + "_sum", f.name + "_count"}
}

func (f *family) start(values []string) {
	if len(values) == len(f.labels) {
		f.at(values)
		return
	}
	for _, v := range f.labels[len(values)].values {
		f.start(append(slices.Clone(values), v))
	}
}

// at returns the series of the values. f.mu is held, or f is not shared yet.
func (f *family) at(values []string) *series {
	held := make([]string, len(f.labels))
	for i, l := range f.labels {
		held[i] = Other
		if i >= len(values) {
			continue
		}
		v := strings.ToValidUTF8(values[i], "?")
		switch {
		case slices.Contains(l.values, v), f.seen[i][v]:
			held[i] = v
		case l.max > 0 && len(v) <= maxValue && len(f.seen[i]) < l.max:
			f.seen[i][v] = true
			held[i] = v
		}
	}
	id := strings.Join(held, "\x00")
	s := f.series[id]
	if s == nil {
		s = &series{values: held, counts: make([]uint64, len(f.buckets))}
		f.series[id] = s
	}
	return s
}

// Inc adds 1. The values are in the order of the labels.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Add ignores what is not an increase.
func (c *Counter) Add(n float64, values ...string) {
	if c == nil || !(n >= 0) || math.IsInf(n, 0) {
		return
	}
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	c.f.at(values).value += n
}

func (g *Gauge) Set(v float64, values ...string) {
	if g == nil {
		return
	}
	g.f.mu.Lock()
	defer g.f.mu.Unlock()
	g.f.at(values).value = v
}

func (g *Gauge) Add(n float64, values ...string) {
	if g == nil {
		return
	}
	g.f.mu.Lock()
	defer g.f.mu.Unlock()
	g.f.at(values).value += n
}

// Observe ignores NaN, which would spoil the sum for ever.
func (h *Histogram) Observe(v float64, values ...string) {
	if h == nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	s := h.f.at(values)
	s.value += v
	s.count++
	if i, _ := slices.BinarySearch(h.f.buckets, v); i < len(s.counts) {
		s.counts[i]++
	}
}

// ObserveSince observes seconds.
func (h *Histogram) ObserveSince(start, now time.Time, values ...string) {
	h.Observe(max(0, now.Sub(start).Seconds()), values...)
}

// ---------------------------------------------------------------------------
// Gauges that are read when somebody asks

// Reading collects the values of one read. They count only if the read ends in time and
// without an error, and then they replace all earlier ones.
type Reading struct {
	gauges []*Gauge
	values []reading
}

type reading struct {
	f      *family
	value  float64
	labels []string
}

// Set gives the value of a gauge that belongs to the source.
func (r *Reading) Set(g *Gauge, v float64, values ...string) {
	if slices.Contains(r.gauges, g) {
		r.values = append(r.values, reading{g.f, v, slices.Clone(values)})
	}
}

type source struct {
	name   string
	limit  time.Duration
	read   func(context.Context, *Reading) error
	gauges []*Gauge

	mu      sync.Mutex
	running *run
	failed  bool
}

type run struct {
	done chan struct{}
	r    Reading
	err  error
}

// Source reads gauges on every scrape, next to all other sources. If read fails or needs
// longer than limit, the text does not have these gauges, instead of old values, and
// action_firewall_metrics_source_up is 0 for the name. A read that ignores its context
// is not started a second time before it has ended.
func (r *Registry) Source(name string, limit time.Duration, read func(context.Context, *Reading) error, gauges ...*Gauge) {
	if r == nil {
		return
	}
	if limit <= 0 || read == nil || len(gauges) == 0 || slices.Contains(gauges, nil) {
		panic(fmt.Sprintf("metrics: the source %s is incomplete", name))
	}
	r.mu.Lock()
	first := r.up == nil
	r.mu.Unlock()
	if first {
		r.up = r.Gauge(upName, "1 if the last read of these gauges succeeded in time.", Capped("source", 100))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sources {
		if s.name == name {
			panic(fmt.Sprintf("metrics: the source %s is registered twice", name))
		}
	}
	for _, g := range gauges {
		if g.f.sourced {
			panic(fmt.Sprintf("metrics: %s belongs to two sources", g.f.name))
		}
		g.f.sourced = true
	}
	r.sources = append(r.sources, &source{name: name, limit: limit, read: read, gauges: gauges})
}

// refresh returns the names of the gauges that have no value now.
func (s *source) refresh() (missing []string) {
	s.mu.Lock()
	now := s.running
	if now == nil {
		now = &run{done: make(chan struct{}), r: Reading{gauges: s.gauges}}
		s.running = now
		go s.run(now)
	}
	s.mu.Unlock()
	timer := time.NewTimer(s.limit)
	defer timer.Stop()
	err := context.DeadlineExceeded
	select {
	case <-now.done:
		err = now.err
	case <-timer.C:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil && !s.failed {
		slog.Warn("action-firewall could not read metrics", "source", s.name, "error", redact.Text(err.Error()))
	}
	s.failed = err != nil
	if err != nil {
		for _, g := range s.gauges {
			missing = append(missing, g.f.name)
		}
		return missing
	}
	return nil
}

func (s *source) run(now *run) {
	// Not with the context of a scrape: another one may wait for the same read.
	ctx, cancel := context.WithTimeout(context.Background(), s.limit)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			now.err = fmt.Errorf("panic: %v", p)
		}
		if now.err == nil {
			now.err = ctx.Err()
		}
		if now.err == nil {
			for _, g := range s.gauges {
				g.f.replace(now.r.values)
			}
		}
		s.mu.Lock()
		s.running = nil
		s.mu.Unlock()
		close(now.done)
	}()
	now.err = s.read(ctx, &now.r)
}

func (f *family) replace(values []reading) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.series = map[string]*series{}
	for i := range f.seen {
		f.seen[i] = map[string]bool{}
	}
	for _, v := range values {
		if v.f == f {
			// Several values may be "other".
			f.at(v.labels).value += v.value
		}
	}
}

// ---------------------------------------------------------------------------
// Text format 0.0.4

// Text reads the sources and returns everything.
func (r *Registry) Text() []byte {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	sources := slices.Clone(r.sources)
	r.mu.Unlock()
	missing := make([][]string, len(sources))
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			missing[i] = s.refresh()
			up := 1.0
			if missing[i] != nil {
				up = 0
			}
			r.up.Set(up, s.name)
		}()
	}
	wg.Wait()
	hidden := slices.Concat(missing...)
	r.mu.Lock()
	families := maps.Clone(r.metrics)
	r.mu.Unlock()
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(families)) {
		if !slices.Contains(hidden, name) {
			families[name].write(&b)
		}
	}
	return []byte(b.String())
}

var (
	helpText  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelText = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

func (f *family) write(b *strings.Builder) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.series) == 0 {
		return
	}
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", f.name, helpText.Replace(f.help), f.name, f.kind)
	for _, id := range slices.Sorted(maps.Keys(f.series)) {
		s := f.series[id]
		if f.kind != "histogram" {
			f.line(b, "", s.values, "", number(s.value))
			continue
		}
		var sum uint64
		for i, bound := range f.buckets {
			sum += s.counts[i]
			f.line(b, "_bucket", s.values, number(bound), strconv.FormatUint(sum, 10))
		}
		f.line(b, "_bucket", s.values, "+Inf", strconv.FormatUint(s.count, 10))
		f.line(b, "_sum", s.values, "", number(s.value))
		f.line(b, "_count", s.values, "", strconv.FormatUint(s.count, 10))
	}
}

func (f *family) line(b *strings.Builder, suffix string, values []string, bound, value string) {
	pairs := make([]string, 0, len(values)+1)
	for i, v := range values {
		pairs = append(pairs, f.labels[i].name+`="`+labelText.Replace(v)+`"`)
	}
	if bound != "" {
		pairs = append(pairs, `le="`+bound+`"`)
	}
	b.WriteString(f.name + suffix)
	if len(pairs) > 0 {
		b.WriteString("{" + strings.Join(pairs, ",") + "}")
	}
	b.WriteString(" " + value + "\n")
}

func number(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

// Handler serves the text for GET and HEAD, on whatever path it is mounted.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(r.Text())
	})
}
