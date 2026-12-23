package inspect

import (
	"slices"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

func TestConfigCheck(t *testing.T) {
	var def envelope.ActionDefinition
	def.Arguments.Required = []string{"sql", "rows"}
	def.Arguments.Properties = map[string]envelope.ArgumentField{"sql": {Type: "string"}, "note": {Type: "string"}, "rows": {Type: "integer"}}
	for name, tc := range map[string]struct {
		edit func(*Config)
		want string // part of the error
	}{
		"minimal":            {func(*Config) {}, ""},
		"full":               {func(c *Config) { c.AllowTables, c.AllowFunctions = []string{"orders", "shop.Orders"}, []string{"now"} }, ""},
		"kind":               {func(c *Config) { c.Kind = "sql/postgres" }, "kind"},
		"no kind":            {func(c *Config) { c.Kind = "" }, "kind"},
		"unknown argument":   {func(c *Config) { c.Argument = "query" }, "argument"},
		"optional argument":  {func(c *Config) { c.Argument = "note" }, "argument"},
		"number":             {func(c *Config) { c.Argument = "rows" }, "argument"},
		"no statements":      {func(c *Config) { c.AllowStatements = nil }, "allow_statements"},
		"unknown statement":  {func(c *Config) { c.AllowStatements = []string{"SELECT", "GRANT"} }, "GRANT"},
		"lower case":         {func(c *Config) { c.AllowStatements = []string{"select"} }, "select"},
		"no table":           {func(c *Config) { c.AllowTables = []string{} }, "allow_tables"},
		"table without name": {func(c *Config) { c.AllowTables = []string{"t", ""} }, "allow_tables"},
		"upper case":         {func(c *Config) { c.AllowFunctions = []string{"NOW"} }, "NOW"},
	} {
		c := Config{Kind: KindMySQL, Argument: "sql", AllowStatements: []string{"UPDATE", "SELECT"}}
		tc.edit(&c)
		err := c.Check(def)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Check = %v, want an error about %q", name, err, tc.want)
		}
	}
}

func TestCanonicalConfig(t *testing.T) {
	c := Config{AllowStatements: []string{"UPDATE", "SELECT", "UPDATE"}}
	got := c.Canonical()
	if !slices.Equal(got.AllowStatements, []string{"SELECT", "UPDATE"}) || got.AllowTables != nil {
		t.Errorf("Canonical = %+v", got)
	}
	if !slices.Equal(c.AllowStatements, []string{"UPDATE", "SELECT", "UPDATE"}) {
		t.Errorf("Canonical changed its receiver: %+v", c)
	}
}
