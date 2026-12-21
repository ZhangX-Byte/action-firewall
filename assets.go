// Package actionfirewall embeds default policy definitions, blueprints, and
// replay fixtures so standalone binaries (such as `action-firewall demo`) run
// from any working directory with zero external YAML/JSONL files.
package actionfirewall

import "embed"

// DefaultAssets bundles the default refund action definition, policy,
// blueprints, and offline replay fixture JSONL.
//
//go:embed policies/refund.yaml blueprints/*.yaml examples/refund-demo/action-definition.yaml examples/refund-demo/cases.jsonl
var DefaultAssets embed.FS
