//go:build !js

package main

import (
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect/mysqlsql"
)

// inspectors are the parsers that a bundle can use. The browser demo has none, which
// saves it the megabytes of the SQL parser.
func inspectors() map[string]func(inspect.Config) inspect.Inspector {
	return map[string]func(inspect.Config) inspect.Inspector{
		inspect.KindMySQL: func(c inspect.Config) inspect.Inspector { return mysqlsql.New(c) },
	}
}
