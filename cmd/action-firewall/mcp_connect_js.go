//go:build js

package main

import (
	"errors"
	"io"
)

func runMCPConnectCommand(string, []string, io.Reader, io.Writer) error {
	return errors.New("mcp discover/connect/proxy is not available in WebAssembly mode")
}
