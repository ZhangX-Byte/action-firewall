package setup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const first = `{"version":1,"revision":0,"scenarios":[],"actions":[{"id":"a","name":"调整排班","record":true}]}`

func TestOfflinePlans(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "empty")
	got, err := Local("inspect", dir, nil, "")
	if err != nil || got.Status != "empty" || got.Live || got.Summary.Actions != 0 {
		t.Fatal(got, err)
	}
	preview, err := Local("plan", dir, []byte(first), "")
	if err != nil || preview.Confirm == "" || preview.Summary.Record != 1 || preview.Summary.Rules != 0 || preview.Live {
		t.Fatal(preview, err)
	}
	if _, err := Local("apply", dir, []byte(strings.Replace(first, "排班", "时间", 1)), preview.Confirm); err == nil {
		t.Fatal("accepted a different proposal")
	}
	if _, err := Local("apply", dir+"2", []byte(first), preview.Confirm); err == nil {
		t.Fatal("accepted confirmation across projects")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("preview created files")
	}
	var wg sync.WaitGroup
	success := make(chan LocalResult, 8)
	for range 8 {
		wg.Go(func() {
			res, err := Local("apply", dir, []byte(first), preview.Confirm)
			if err == nil {
				success <- res
			}
		})
	}
	wg.Wait()
	if len(success) != 1 {
		t.Fatalf("%d successful concurrent writes", len(success))
	}
	got = <-success
	if got.Plan.Revision != 1 || got.Status != "saved_locally" || got.Live {
		t.Fatal(got)
	}
	if ignore, err := os.ReadFile(filepath.Join(dir, ".gitignore")); err != nil || string(ignore) != "*\n" {
		t.Fatal("new plan not private by default")
	}
	data, _ := json.Marshal(got.Plan)
	if res, err := Local("plan", dir, data, ""); err != nil || res.Status != "unchanged" {
		t.Fatal(res, err)
	}
	got.Plan.Actions[0].Rules = []Rule{{ID: "review", Decision: "approve", When: "a holiday"}}
	got.Plan.Actions[0].Watches = []Watch{{ID: "alert", When: "a long shift", Needs: []string{"hours"}}}
	got.Plan.Scenarios = []Scenario{{ID: "s", Name: "排班", Actions: []string{"a"}}}
	data, _ = json.Marshal(got.Plan)
	preview, err = Local("plan", dir, data, "")
	if err != nil || len(preview.Summary.Unresolved) != 2 || preview.Before.Revision != 1 {
		t.Fatal(err, preview)
	}
	if len(preview.Changes) != 3 || preview.Changes[1] != (Change{"actions/a/watches/alert", "add"}) {
		t.Fatal(preview.Changes)
	}
	if _, err := Local("apply", dir, data, preview.Confirm); err != nil {
		t.Fatal(err)
	}
	res, err := Local("inspect", dir, nil, "")
	if err != nil || res.Plan.Revision != 2 || res.Summary.Watches != 1 || res.Summary.Rules != 1 || res.Live {
		t.Fatal(res, err)
	}
	if _, err := Local("apply", dir, data, preview.Confirm); err == nil {
		t.Fatal("stale revision accepted")
	}
}

func TestInvalidProposals(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{
		first + "{}",
		strings.Replace(first, `"id":"a"`, `"id":"af_syn_example"`, 1),
		strings.Replace(first, `"record":true`, `"tool":"af_live_synthetic"`, 1),
		strings.Replace(first, "调整排班", "Bearer secret-fixture", 1),
		strings.Replace(first, "调整排班", "https://private.invalid", 1),
		strings.Replace(first, `"version":1`, `"version":0,"version":1`, 1),
		strings.Replace(first, `"version":1`, `"Version":0,"version":1`, 1),
		strings.Replace(first, `"version":1`, `"version":1,"endpoint":"test"`, 1),
		strings.Replace(first, `"scenarios":[]`, `"scenarios":[{"id":"s","name":"group","actions":["gone"]}]`, 1),
		strings.Replace(first, `"record":true`, `"watches":[{"id":"x","when":"all","decision":"approve"}]`, 1),
		strings.Replace(first, `"record":true`, `"rules":[{"id":"x","when":"all","decision":"deny","approver":"bob"}]`, 1),
		strings.Replace(first, `"record":true`, `"rules":[{"id":"x","when":"all","decision":"notify"}]`, 1),
	} {
		if _, err := Local("plan", dir, []byte(bad), ""); err == nil || strings.Contains(err.Error(), "secret-fixture") {
			t.Fatal("invalid input accepted or echoed")
		}
	}
	dest := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(dest, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Local("plan", dir, []byte(first), ""); err == nil {
		t.Fatal("ignored corrupt saved file")
	}
	if _, err := Read(bytes.NewReader(make([]byte, sizeLimit+1))); err == nil {
		t.Fatal("accepted oversized input")
	}
}
