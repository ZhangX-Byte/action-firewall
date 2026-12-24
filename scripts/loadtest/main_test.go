package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The usage shows the defaults of all flags. The DSN of the environment is none of them.
func TestTheUsageHasNoPassword(t *testing.T) {
	t.Setenv("ACTION_FIREWALL_MYSQL_DSN", "user:hunter2@tcp(192.0.2.1:3306)/af_load_1")
	usage, err := os.Create(filepath.Join(t.TempDir(), "usage"))
	if err != nil {
		t.Fatal(err)
	}
	defer usage.Close()
	stderr := os.Stderr
	os.Stderr = usage
	err = run(t.Context(), []string{"-mistyped"}, io.Discard)
	os.Stderr = stderr
	if err == nil {
		t.Error("an unknown flag was accepted")
	}
	text, readErr := os.ReadFile(usage.Name())
	if readErr != nil || !strings.Contains(string(text), "-dsn") || strings.Contains(string(text)+err.Error(), "hunter2") {
		t.Errorf("%v, %v: %s", err, readErr, text)
	}

	// It is used nevertheless: its address is not on this machine.
	if err := run(t.Context(), []string{"-start", "none"}, io.Discard); err == nil || !strings.Contains(err.Error(), "-allow-remote") {
		t.Errorf("the DSN of the environment: %v", err)
	}
}
