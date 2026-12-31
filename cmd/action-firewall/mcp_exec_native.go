//go:build !js

package main

import (
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
)

func mcpBundleExecutor(e bundle.Executor, token string) executor.Executor {
	return mcpexec.New(mcpexec.Config{
		Endpoint:                e.Endpoint,
		ToolName:                e.MCPTool,
		QueryToolName:           e.MCPQueryTool,
		DownstreamToken:         token,
		ToolContractSHA256:      e.MCPToolContractSHA256,
		QueryToolContractSHA256: e.MCPQueryToolContractSHA256,
		AllowLoopback:           e.MCPAllowLoopback,
		VerifiesCredential:      e.VerifiesCredential,
	})
}
