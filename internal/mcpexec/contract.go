//go:build !js

// Package mcpexec implements a trusted downstream MCP executor and read-only
// reconciler (protocol "mcp/v1") for Action Firewall workers.
//
// Trust boundary: mcpexec is instantiated ONLY from deployment-owned action
// bundles on trusted gateway/worker processes. It connects strictly over
// Streamable HTTP (never spawning arbitrary user-supplied local commands),
// uses an isolated downstream token separate from caller/console credentials,
// disables all transport-level retries (MaxRetries: -1), and applies strict
// structured result mapping so lost/ambiguous outcomes enter UNKNOWN and are
// reconciled only via an explicit read-only query tool or manual evidence.
package mcpexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ToolContractVersion identifies the canonical contract hashing scheme.
// Version 2 pins the complete model-visible tool definition (name, title,
// full verbatim description, canonicalized input/output schemas with exact
// JSON number preservation, annotations/capability hints, icons, and _meta)
// to detect Tool Poisoning and schema/capability drift.
//
// Note: contract pinning verifies declared tool metadata changes; it cannot
// prove that an upstream server's internal implementation code never changed.
const ToolContractVersion = 2

type canonicalToolContract struct {
	ContractVersion int                  `json:"contract_version"`
	Name            string               `json:"name"`
	Title           string               `json:"title,omitempty"`
	Description     string               `json:"description,omitempty"`
	InputSchema     any                  `json:"input_schema"`
	OutputSchema    any                  `json:"output_schema,omitempty"`
	Annotations     *canonicalAnnotation `json:"annotations,omitempty"`
	Icons           []canonicalIcon      `json:"icons,omitempty"`
	Meta            any                  `json:"_meta,omitempty"`
}

type canonicalAnnotation struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"read_only_hint,omitempty"`
	DestructiveHint *bool  `json:"destructive_hint,omitempty"`
	IdempotentHint  bool   `json:"idempotent_hint,omitempty"`
	OpenWorldHint   *bool  `json:"open_world_hint,omitempty"`
}

type canonicalIcon struct {
	Source   string   `json:"src,omitempty"`
	MIMEType string   `json:"mime_type,omitempty"`
	Sizes    []string `json:"sizes,omitempty"`
	Theme    string   `json:"theme,omitempty"`
}

// ToolContractSHA256 computes a deterministic SHA-256 digest (v2) over a
// tool's complete declared contract: name, title, full verbatim description,
// canonicalized input/output schemas (preserving exact large JSON integers),
// capability annotations, icons, and _meta.
//
// Free-form descriptions are hashed solely to detect post-confirmation
// tampering / Tool Poisoning and are NEVER used as an authorization allow
// criterion.
func ToolContractSHA256(tool *mcp.Tool) (string, error) {
	if tool == nil || tool.Name == "" {
		return "", fmt.Errorf("tool is required for contract digest")
	}
	inSchema, err := normalizeSchema(tool.InputSchema)
	if err != nil {
		return "", fmt.Errorf("canonicalize input schema for %q: %w", tool.Name, err)
	}
	var outSchema any
	if tool.OutputSchema != nil {
		outSchema, err = normalizeSchema(tool.OutputSchema)
		if err != nil {
			return "", fmt.Errorf("canonicalize output schema for %q: %w", tool.Name, err)
		}
	}
	var ann *canonicalAnnotation
	if tool.Annotations != nil {
		ann = &canonicalAnnotation{
			Title:           tool.Annotations.Title,
			ReadOnlyHint:    tool.Annotations.ReadOnlyHint,
			DestructiveHint: tool.Annotations.DestructiveHint,
			IdempotentHint:  tool.Annotations.IdempotentHint,
			OpenWorldHint:   tool.Annotations.OpenWorldHint,
		}
	}
	var icons []canonicalIcon
	if len(tool.Icons) > 0 {
		icons = make([]canonicalIcon, len(tool.Icons))
		for i, ic := range tool.Icons {
			icons[i] = canonicalIcon{
				Source:   ic.Source,
				MIMEType: ic.MIMEType,
				Sizes:    ic.Sizes,
				Theme:    string(ic.Theme),
			}
		}
	}
	var meta any
	if len(tool.Meta) > 0 {
		meta, err = normalizeJSONValue(tool.Meta)
		if err != nil {
			return "", fmt.Errorf("canonicalize _meta for %q: %w", tool.Name, err)
		}
	}
	contract := canonicalToolContract{
		ContractVersion: ToolContractVersion,
		Name:            tool.Name,
		Title:           tool.Title,
		Description:     tool.Description,
		InputSchema:     inSchema,
		OutputSchema:    outSchema,
		Annotations:     ann,
		Icons:           icons,
		Meta:            meta,
	}
	// Go's encoding/json deterministically sorts map keys while preserving
	// exact json.Number lexemes decoded with UseNumber().
	raw, err := json.Marshal(contract)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func normalizeSchema(v any) (any, error) {
	if v == nil {
		return map[string]any{"type": "object"}, nil
	}
	return normalizeJSONValue(v)
}

func normalizeJSONValue(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing JSON data in contract value")
	}
	if err := validateExactJSONValue(decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}
