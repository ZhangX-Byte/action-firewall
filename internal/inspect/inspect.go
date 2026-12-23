// Package inspect is the border between the policy engine and whatever can parse
// an argument (ADR 0001 section 10). It knows no parser: package mysqlsql below it
// does, and only native builds link that one.
package inspect

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

// KindMySQL is the only Config.Kind so far.
const KindMySQL = "sql/mysql"

// Refusal is an error of Inspector.Inspect. Its text is the reason code of the
// denial.
type Refusal string

func (r Refusal) Error() string { return string(r) }

const (
	Unparseable         Refusal = "SQL_UNPARSEABLE"
	MultipleStatements  Refusal = "SQL_MULTIPLE_STATEMENTS"
	StatementNotAllowed Refusal = "SQL_STATEMENT_NOT_ALLOWED"
	FileAccess          Refusal = "SQL_FILE_ACCESS"
	VariableNotAllowed  Refusal = "SQL_VARIABLE_NOT_ALLOWED"
	FunctionNotAllowed  Refusal = "SQL_FUNCTION_NOT_ALLOWED"
	TableNotAllowed     Refusal = "SQL_TABLE_NOT_ALLOWED"
)

// Statements lists the values of Report.Statement. Nothing else can be allowed.
func Statements() []string {
	return []string{"SELECT", "INSERT", "REPLACE", "UPDATE", "DELETE", "CREATE_TABLE", "ALTER_TABLE", "DROP_TABLE",
		"TRUNCATE_TABLE", "CREATE_INDEX", "DROP_INDEX"}
}

// Inspector parses one argument. It is bound to its Config, may be used by several
// goroutines, and always gives the same answer to the same text.
type Inspector interface {
	Config() Config
	// Inspect returns a Refusal if the text must not be executed, whatever the rules
	// say. Any other error counts as Unparseable, and so does a panic, but text that
	// is nested too deeply must be refused before it exhausts the stack, which no
	// caller can recover from. It runs while a submission holds database locks.
	Inspect(text string) (Report, error)
}

// Report is what rules can read about an accepted statement. The lists are sorted
// and have no duplicates. Evaluations and audit events contain it as JSON.
type Report struct {
	// Statement is one of Statements, and of Config.AllowStatements. INSERT ... ON
	// DUPLICATE KEY UPDATE is a REPLACE.
	Statement       string   `json:"statement"`
	HasWhere        bool     `json:"has_where"` // of the statement itself, like the next two
	WhereIsConstant bool     `json:"where_is_constant"`
	HasLimit        bool     `json:"has_limit"`
	HasSubquery     bool     `json:"has_subquery"` // any query besides the statement itself
	LocksRows       bool     `json:"locks_rows"`
	Tables          []string `json:"tables"`    // as written, t or db.t
	Functions       []string `json:"functions"` // in lower case
	// BoundColumns are the columns, without qualifier and in lower case, that every
	// affected row must match by = or IN with literals.
	BoundColumns []string `json:"bound_columns"`
}

// Config is the inspect section of a bundle. All of it is part of the policy
// version.
type Config struct {
	Kind            string   `yaml:"kind" json:"kind"`
	Argument        string   `yaml:"argument" json:"argument"`
	AllowStatements []string `yaml:"allow_statements" json:"allow_statements"`
	// AllowTables replaces the default, which is every table outside the system
	// schemas. Names are compared exactly as written.
	AllowTables []string `yaml:"allow_tables" json:"allow_tables,omitempty"`
	// AllowFunctions adds to the built-in list of harmless functions.
	AllowFunctions []string `yaml:"allow_functions" json:"allow_functions,omitempty"`
}

// Check validates the configuration for a tool.
func (c Config) Check(def envelope.ActionDefinition) error {
	if c.Kind != KindMySQL {
		return fmt.Errorf("inspect.kind must be %s, not %q", KindMySQL, c.Kind)
	}
	// Without the argument there is nothing to inspect, so it cannot be optional.
	if def.Arguments.Properties[c.Argument].Type != "string" || !slices.Contains(def.Arguments.Required, c.Argument) {
		return fmt.Errorf("inspect.argument must name a required string argument, not %q", c.Argument)
	}
	if len(c.AllowStatements) == 0 {
		return fmt.Errorf("inspect.allow_statements must not be empty")
	}
	for _, s := range c.AllowStatements {
		if !slices.Contains(Statements(), s) {
			return fmt.Errorf("inspect.allow_statements: %q cannot be allowed", s)
		}
	}
	// An empty list could mean every table or none.
	if c.AllowTables != nil && len(c.AllowTables) == 0 {
		return fmt.Errorf("inspect.allow_tables must name a table or be left out")
	}
	if slices.Contains(c.AllowTables, "") {
		return fmt.Errorf("inspect.allow_tables has an empty name")
	}
	for _, f := range c.AllowFunctions {
		if f == "" || f != strings.ToLower(f) {
			return fmt.Errorf("inspect.allow_functions: %q must be a name in lower case", f)
		}
	}
	return nil
}

// Canonical is a copy whose lists are sorted and without duplicates, since their
// order has no meaning.
func (c Config) Canonical() Config {
	for _, list := range []*[]string{&c.AllowStatements, &c.AllowTables, &c.AllowFunctions} {
		*list = slices.Clone(*list)
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return c
}
