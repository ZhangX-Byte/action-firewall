package faulttest

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// scrape reads the metrics of a process that has ACTION_FIREWALL_METRICS_ADDR=127.0.0.1:0.
func (p *process) scrape(t *testing.T) string {
	t.Helper()
	_, rest, _ := strings.Cut(p.logs.String(), "action-firewall offers metrics")
	_, rest, found := strings.Cut(rest, "address=")
	address, _, _ := strings.Cut(rest, " ")
	if !found {
		t.Fatalf("no address of the metrics:\n%s", p.logs)
	}
	res, err := http.Get("http://" + address + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("metrics = %s, %v", res.Status, err)
	}
	return string(body)
}

// metric is the value of one line, or -1 if there is none.
func (p *process) metric(t *testing.T, name string) float64 {
	t.Helper()
	for line := range strings.Lines(p.scrape(t)) {
		if value, ok := strings.CutPrefix(line, name+" "); ok {
			n, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	return -1
}

func (p *process) hasMetric(t *testing.T, name string, want float64, limit time.Duration) {
	t.Helper()
	eventually(t, limit, fmt.Sprintf("%s is %v", name, want), func() error {
		if got := p.metric(t, name); got != want {
			return fmt.Errorf("it is %v", got)
		}
		return nil
	})
}

// The database does not answer any more, and nobody is told. The metrics say so in time, and
// scrapes do not pile up connections.
func TestMetricsWhileTheDatabaseHangs(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_METRICS_ADDR=127.0.0.1:0", "ACTION_FIREWALL_SYNC_WAIT=0s")
	link := newProxy(t, in.dsn)
	api := in.serve("api", link)
	const up = `action_firewall_metrics_source_up{source="actions"}`
	open := func() int {
		link.mu.Lock()
		defer link.mu.Unlock()
		return len(link.conns)
	}
	resume := link.hang()
	before := open()
	for range 20 {
		began := time.Now()
		text := api.scrape(t)
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("a scrape took %s", took)
		}
		if !strings.Contains(text, up+" 0\n") || strings.Contains(text, "\naction_firewall_actions{") {
			t.Errorf("while the database hangs:\n%s", text)
		}
		time.Sleep(time.Second)
	}
	after := open()
	t.Logf("%d connections before and %d after 20 scrapes", before, after)
	if after > before+60 { // the pool of an API process has 28, and each is counted twice
		t.Errorf("%d connections, before there were %d", after, before)
	}
	resume()
	api.hasMetric(t, up, 1, time.Minute)
	in.serve("worker", nil)
	in.order("order_after", 100, 0).mustSubmit(t, api, 20, 200)
	in.settle(recoveryTime)
	in.verify()
}

// An API process with other files than the workers says so after a minute, and no more once
// they have the same.
func TestFilesApart(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_METRICS_ADDR=127.0.0.1:0")
	old := in.serve("worker", nil)
	in.deploy(rules{above: 400})
	api := in.serve("api", nil)
	const apart = `action_firewall_policy_files_apart{tool="refund_order"}`
	if got := api.metric(t, apart); got != 0 {
		t.Errorf("at the start it is %v", got)
	}
	began := time.Now()
	api.hasMetric(t, apart, 1, 90*time.Second)
	if took := time.Since(began); took < 45*time.Second {
		t.Errorf("it said so after %s", took)
	}
	in.serve("worker", nil)
	old.kill()
	api.hasMetric(t, apart, 0, 15*time.Second)
	in.order("order_after", 100, 0).mustSubmit(t, api, 20, 200)
	in.settle(recoveryTime)
	in.verify()
}

// Many old messages are removed next to submissions. ACTION_FIREWALL_RETENTION_ROWS says how
// many there are.
func TestRetentionNextToSubmissions(t *testing.T) {
	t.Parallel()
	rows := 150_000
	if text := os.Getenv("ACTION_FIREWALL_RETENTION_ROWS"); text != "" {
		var err error
		if rows, err = strconv.Atoi(text); err != nil {
			t.Fatal(err)
		}
	}
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	for left := rows; left > 0; left -= 50_000 {
		if _, err := in.db.Exec(`INSERT INTO outbox_events (event_id, tenant_id, action_id, kind, payload, next_at, attempts, delivered_at, created_at)
WITH RECURSIVE n AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
SELECT UUID(), 'past', 'past', 'approval', '{"round":1}', d.at, 1, d.at, d.at FROM n a JOIN n b JOIN (SELECT UTC_TIMESTAMP(6) - INTERVAL 40 DAY AS at) d LIMIT ?`, min(left, 50_000)); err != nil {
			t.Fatal(err)
		}
	}
	const round = 200 * 500 // what one round removes at most
	api, worker := in.serve("api", nil), in.serve("worker", nil)
	stop := in.stream(api, "busy")
	defer stop()
	began := time.Now()
	eventually(t, 5*time.Minute, "the first round ends", func() error {
		if n := in.number(`SELECT COUNT(*) FROM outbox_events WHERE tenant_id = 'past'`); n > max(0, rows-round) {
			return fmt.Errorf("%d are left", n)
		}
		return nil
	})
	most := stop()
	t.Logf("%d of %d messages were removed in %s; next to it a submission took up to %s", min(rows, round), rows, time.Since(began).Round(time.Second), most.Round(time.Millisecond))
	if most > 2*time.Second {
		t.Errorf("a submission took %s", most)
	}
	if logs := worker.logs.String(); strings.Contains(logs, "Lock wait timeout") {
		t.Error(errors.New("somebody has waited too long for a lock"))
	}
	in.settle(recoveryTime)
	in.verify()
}
