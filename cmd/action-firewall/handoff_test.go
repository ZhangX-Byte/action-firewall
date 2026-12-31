package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortableHandoffCLI(t *testing.T) {
	dir := t.TempDir()
	const input = `{"version":1,"revision":1,"actions":[{"id":"private","name":"private-name","record":true,"rules":[{"id":"private-id","when":"private-condition","decision":"approve","approver":"private-boss"}],"watches":[{"id":"private-watch","when":"private-condition","notify":["private-channel"]}]},{"id":"secret-other","name":"private-project"}],"scenarios":[]}`
	if err := os.WriteFile(filepath.Join(dir, "plan.json"), []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "new.json")
	args := []string{"handoff", "--dir", dir, "--action", "private", "--out", path, "--items", "2,3"}
	var b bytes.Buffer
	var p struct {
		Confirm string `json:"confirm"`
	}
	if err := run(args, nil, &b); err != nil || json.Unmarshal(b.Bytes(), &p) != nil || p.Confirm == "" || strings.Contains(b.String(), "private") {
		t.Fatal(err, b.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("preview wrote an export")
	}
	write := append(args, "--confirm", p.Confirm)
	if err := run(append(write, "--items", "1"), nil, &b); err == nil {
		t.Fatal("stale selection accepted")
	}
	if err := run(write, nil, &b); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(got), "private") || strings.Contains(string(got), "record") || !strings.Contains(string(got), "approve") || !strings.Contains(string(got), "notify") {
		t.Fatal(err, string(got))
	}
	if err := run(write, nil, &b); err == nil {
		t.Fatal("replaced existing export")
	}
	read := []string{"handoff", "--file", path}
	if err := run(read, nil, &b); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"kind":"watch","kind":"deny"`, `"path":"private"`, `"notify":"private"`, `"kind":"custom"`} {
		raw := strings.Replace(string(got), `"kind": "approve"`, bad, 1)
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := run(read, nil, &b); err == nil {
			t.Fatal("untrusted document accepted", bad)
		}
	}
}
