//go:build js

package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
)

type unsupportedMCPExecutor struct{}

func (unsupportedMCPExecutor) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	return nil, fmt.Errorf("%w: mcp/v1 downstream executor is not available in WebAssembly mode", executor.ErrNotSent)
}

func mcpBundleExecutor(bundle.Executor, string) executor.Executor {
	return unsupportedMCPExecutor{}
}
