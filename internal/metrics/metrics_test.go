package metrics

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTextFormat(t *testing.T) {
	r := New()
	decisions := r.Counter("af_decisions_total", "Decisions\nby \\ tool.", Capped("tool", 2), Closed("decision", "allow", "deny"))
	decisions.Inc("sql", "allow")
	decisions.Add(2, `we"i\rd`+"\n", "deny")
	decisions.Add(-1, "sql", "allow")
	r.Gauge("af_age_seconds", "Age.").Set(1.5)
	h := r.Histogram("af_seconds", "Duration.", []float64{0.1, 1, 10}, Closed("tool", "sql"))
	for _, v := range []float64{0.1, 0.5, 100} {
		h.Observe(v, "sql")
	}
	want := `# HELP af_age_seconds Age.
# TYPE af_age_seconds gauge
af_age_seconds 1.5
# HELP af_decisions_total Decisions\nby \\ tool.
# TYPE af_decisions_total counter
af_decisions_total{tool="sql",decision="allow"} 1
af_decisions_total{tool="we\"i\\rd\n",decision="deny"} 2
# HELP af_seconds Duration.
# TYPE af_seconds histogram
af_seconds_bucket{tool="sql",le="0.1"} 1
af_seconds_bucket{tool="sql",le="1"} 2
af_seconds_bucket{tool="sql",le="10"} 2
af_seconds_bucket{tool="sql",le="+Inf"} 3
af_seconds_sum{tool="sql"} 100.6
af_seconds_count{tool="sql"} 3
`
	if got := string(r.Text()); got != want {
		t.Errorf("text:\n%s\nwant:\n%s", got, want)
	}
}

func TestLabelsAreBounded(t *testing.T) {
	r := New()
	c := r.Counter("c_total", "", Capped("tool", 3), Closed("result", "ok"))
	for i := range 1000 {
		c.Inc(fmt.Sprint("tool", i), fmt.Sprint("result", i))
	}
	c.Inc("tool1", "ok")
	c.Inc(strings.Repeat("x", 1000)) // too long, and a value is missing
	text := string(r.Text())
	if n := strings.Count(text, "\nc_total{"); n != 5 {
		t.Errorf("%d series:\n%s", n, text)
	}
	for _, line := range []string{`c_total{tool="other",result="other"} 998`, `c_total{tool="tool1",result="ok"} 1`} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("no line %s in\n%s", line, text)
		}
	}
}

func TestClosedCountersStartAtZero(t *testing.T) {
	r := New()
	r.Counter("dead_total", "", Closed("channel", "a", "b"))
	if text := string(r.Text()); !strings.Contains(text, `dead_total{channel="b"} 0`) {
		t.Error(text)
	}
}

func TestASlowOrFailingSourceDoesNotBlockTheOthers(t *testing.T) {
	r := New()
	slow, broken, panics, good := r.Gauge("slow", ""), r.Gauge("broken", ""), r.Gauge("panics", ""), r.Gauge("good", "", Capped("state", 5))
	slow.Set(7) // an old value must not look like a new one
	release, started := make(chan struct{}), atomic.Int32{}
	r.Source("slow", 50*time.Millisecond, func(_ context.Context, out *Reading) error { // ignores its context
		started.Add(1)
		<-release
		out.Set(slow, 1)
		return nil
	}, slow)
	r.Source("broken", time.Minute, func(_ context.Context, out *Reading) error {
		out.Set(broken, 1)
		return errors.New("no database")
	}, broken)
	r.Source("panics", time.Minute, func(context.Context, *Reading) error { panic("x") }, panics)
	states := []string{"PENDING", "UNKNOWN"}
	r.Source("good", time.Minute, func(_ context.Context, out *Reading) error {
		for i, s := range states {
			out.Set(good, float64(i+1), s)
		}
		out.Set(slow, 9) // belongs to another source
		return nil
	}, good)
	begin := time.Now()
	text := string(r.Text())
	if took := time.Since(begin); took > 10*time.Second {
		t.Errorf("a scrape took %s", took)
	}
	for _, line := range []string{`good{state="PENDING"} 1`, `good{state="UNKNOWN"} 2`, upName + `{source="slow"} 0`,
		upName + `{source="broken"} 0`, upName + `{source="panics"} 0`, upName + `{source="good"} 1`} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("no line %s in\n%s", line, text)
		}
	}
	for _, name := range []string{"slow ", "broken ", "panics "} {
		if strings.Contains(text, "\n"+name) {
			t.Errorf("%s has a value in\n%s", name, text)
		}
	}
	states = states[:1]
	if text := string(r.Text()); strings.Contains(text, "UNKNOWN") {
		t.Errorf("a state without actions has kept its value:\n%s", text)
	}
	if n := started.Load(); n != 1 {
		t.Errorf("the slow read was started %d times at once", n)
	}
	close(release)
}

func TestConcurrentUse(t *testing.T) {
	r := New()
	c, g := r.Counter("c_total", "", Capped("tool", 5)), r.Gauge("g", "")
	h := r.Histogram("h", "", []float64{1})
	r.Source("s", time.Minute, func(_ context.Context, out *Reading) error { out.Set(g, 1); return nil }, g)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 50 {
				c.Inc(fmt.Sprint(i))
				h.Observe(1)
				r.Text()
			}
		})
	}
	wg.Wait()
	if text := string(r.Text()); !strings.Contains(text, "h_count 400\n") || !strings.Contains(text, `c_total{tool="other"} 150`) {
		t.Error(text)
	}
}

func TestNilRegistry(t *testing.T) {
	var r *Registry
	r.Counter("c", "").Inc()
	r.Gauge("g", "").Set(1)
	r.Gauge("g", "").Add(1)
	r.Histogram("h", "", nil).Observe(1)
	r.Source("s", 0, nil)
	if r.Text() != nil {
		t.Error("a nil registry has text")
	}
}

func TestMistakesInTheProgramPanic(t *testing.T) {
	for name, register := range map[string]func(r *Registry){
		"name":     func(r *Registry) { r.Counter("a-b", "") },
		"tenant":   func(r *Registry) { r.Counter("a", "", Capped("tenant", 5)) },
		"le":       func(r *Registry) { r.Counter("a", "", Capped("le", 5)) },
		"no limit": func(r *Registry) { r.Counter("a", "", Closed("tool")) },
		"twice":    func(r *Registry) { r.Counter("a", ""); r.Gauge("a", "") },
		"suffix":   func(r *Registry) { r.Histogram("a", "", nil); r.Gauge("a_sum", "") },
		"buckets":  func(r *Registry) { r.Histogram("a", "", []float64{2, 1}) },
		"series":   func(r *Registry) { r.Counter("a", "", Capped("x", 200), Capped("y", 200)) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("was accepted")
				}
			}()
			register(New())
		})
	}
}

func TestHandler(t *testing.T) {
	r := New()
	r.Counter("c_total", "x")
	w := httptest.NewRecorder()
	r.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != 200 || w.Header().Get("Content-Type") != ContentType || !strings.Contains(w.Body.String(), "c_total 0\n") {
		t.Errorf("%d %v %s", w.Code, w.Header(), w.Body)
	}
	w = httptest.NewRecorder()
	r.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}
