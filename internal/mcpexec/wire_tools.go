//go:build !js

package mcpexec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	exactCaptureMetaKey    = "__af_exact_capture_id"
	maxExactCapturedPages  = 512
	maxWireToolListBytes   = 16 << 20 // 16 MiB
	defaultMaxToolListPage = 32
)

// ExactListToolsPage holds one wire-decoded page of tools/list results where
// every JSON number in inputSchema, outputSchema, and _meta is preserved as
// an exact json.Number (avoiding float64 precision loss above 2^53).
type ExactListToolsPage struct {
	NextCursor string
	Tools      []*mcp.Tool
}

// ExactToolListCapture stores single-use wire-captured tools/list pages keyed
// by a monotonic token injected into the in-memory SDK response copy. Because
// each token can only be consumed once (and wire ttlMs is stripped to 0),
// SDK-cached tools/list responses can NEVER pass ListToolsExact.
type ExactToolListCapture struct {
	mu    sync.Mutex
	seq   uint64
	pages map[string]ExactListToolsPage
}

// NewExactToolListCapture creates a new per-session wire capture store.
func NewExactToolListCapture() *ExactToolListCapture {
	return &ExactToolListCapture{
		pages: make(map[string]ExactListToolsPage),
	}
}

func (c *ExactToolListCapture) store(page ExactListToolsPage) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pages == nil {
		c.pages = make(map[string]ExactListToolsPage)
	}
	if len(c.pages) >= maxExactCapturedPages {
		// Evict stale unconsumed entries if a caller aborted mid-pagination.
		clear(c.pages)
	}
	c.seq++
	id := "afcap_" + strconv.FormatUint(c.seq, 10)
	c.pages[id] = page
	return id
}

func (c *ExactToolListCapture) take(id string) (ExactListToolsPage, bool) {
	if id == "" {
		return ExactListToolsPage{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	page, ok := c.pages[id]
	if ok {
		delete(c.pages, id)
	}
	return page, ok
}

// ListToolsExact paginates tools/list directly from the live upstream session,
// consuming single-use wire-captured pages with exact json.Number fidelity.
// It fails closed on SDK cache hits, transport failures, duplicate tool names,
// cursor loops, or incomplete pagination.
func ListToolsExact(ctx context.Context, sess *mcp.ClientSession, capture *ExactToolListCapture, maxPages int) (map[string]*mcp.Tool, error) {
	if sess == nil {
		return nil, errors.New("upstream MCP session is not connected")
	}
	if capture == nil {
		return nil, errors.New("exact tools/list capture is required")
	}
	if maxPages <= 0 {
		maxPages = defaultMaxToolListPage
	}
	toolsFound := map[string]*mcp.Tool{}
	seenCursors := map[string]bool{}
	cursor := ""
	for pageIdx := 0; pageIdx < maxPages; pageIdx++ {
		lr, err := sess.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, fmt.Errorf("list upstream tools: %w", err)
		}
		var capID string
		if lr != nil && lr.Meta != nil {
			capID, _ = lr.Meta[exactCaptureMetaKey].(string)
		}
		exactPage, ok := capture.take(capID)
		if !ok {
			return nil, errors.New("upstream tools/list response was not freshly captured from wire")
		}
		for _, t := range exactPage.Tools {
			if t == nil || strings.TrimSpace(t.Name) == "" {
				continue
			}
			if _, dup := toolsFound[t.Name]; dup {
				return nil, fmt.Errorf("upstream MCP server advertised duplicate tool name %q", t.Name)
			}
			toolsFound[t.Name] = t
		}
		if exactPage.NextCursor == "" {
			return toolsFound, nil
		}
		if pageIdx == maxPages-1 || seenCursors[exactPage.NextCursor] {
			return nil, errors.New("upstream MCP tool list pagination was incomplete or looped")
		}
		seenCursors[exactPage.NextCursor] = true
		cursor = exactPage.NextCursor
	}
	return nil, errors.New("upstream MCP tool list pagination exceeded page limit")
}

// WrapStdioTransportForExactTools wraps a non-HTTP mcp.Transport (such as
// mcp.IOTransport for stdio) so every tools/list response is captured directly
// from raw JSON-RPC bytes (preserving exact json.Number integers) and has its
// ttlMs stripped to 0 so the SDK never serves cached tools/list pages.
func WrapStdioTransportForExactTools(inner mcp.Transport, capture *ExactToolListCapture) mcp.Transport {
	return &exactToolListTransport{inner: inner, capture: capture}
}

type exactToolListTransport struct {
	inner   mcp.Transport
	capture *ExactToolListCapture
}

func (t *exactToolListTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &exactToolListConn{
		inner:          conn,
		capture:        t.capture,
		pendingListIDs: make(map[string]struct{}),
	}, nil
}

type exactToolListConn struct {
	inner          mcp.Connection
	capture        *ExactToolListCapture
	mu             sync.Mutex
	pendingListIDs map[string]struct{}
}

func canonicalRPCID(id jsonrpc.ID) string {
	if !id.IsValid() {
		return ""
	}
	switch v := id.Raw().(type) {
	case string:
		return "s:" + v
	case int64:
		return "i:" + strconv.FormatInt(v, 10)
	case float64:
		return "f:" + strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return fmt.Sprintf("o:%v", v)
	}
}

func canonicalJSONRPCIDValue(v any) string {
	switch id := v.(type) {
	case string:
		return "s:" + id
	case json.Number:
		return "i:" + id.String()
	case int64:
		return "i:" + strconv.FormatInt(id, 10)
	case float64:
		return "f:" + strconv.FormatFloat(id, 'f', -1, 64)
	default:
		return ""
	}
}

func (c *exactToolListConn) Write(ctx context.Context, msg jsonrpc.Message) error {
	var trackedKey string
	if req, ok := msg.(*jsonrpc.Request); ok && req != nil && req.Method == "tools/list" && req.ID.IsValid() {
		trackedKey = canonicalRPCID(req.ID)
		c.mu.Lock()
		c.pendingListIDs[trackedKey] = struct{}{}
		c.mu.Unlock()
	}
	err := c.inner.Write(ctx, msg)
	if err != nil && trackedKey != "" {
		c.mu.Lock()
		delete(c.pendingListIDs, trackedKey)
		c.mu.Unlock()
	}
	return err
}

func (c *exactToolListConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	msg, err := c.inner.Read(ctx)
	if err != nil || msg == nil {
		return msg, err
	}
	resp, ok := msg.(*jsonrpc.Response)
	if !ok || resp == nil || !resp.ID.IsValid() {
		return msg, nil
	}
	key := canonicalRPCID(resp.ID)
	c.mu.Lock()
	_, isList := c.pendingListIDs[key]
	if isList {
		delete(c.pendingListIDs, key)
	}
	c.mu.Unlock()
	if !isList || resp.Error != nil || len(bytes.TrimSpace(resp.Result)) == 0 {
		return msg, nil
	}
	rewritten, okRewrite := interceptRawListToolsResult(resp.Result, c.capture)
	if !okRewrite {
		// Fail closed: strip ttlMs without storing a capture ID so ListToolsExact
		// rejects malformed or unparseable wire responses.
		stripped := stripTTLFromResult(resp.Result)
		respCopy := *resp
		respCopy.Result = stripped
		return &respCopy, nil
	}
	respCopy := *resp
	respCopy.Result = rewritten
	return &respCopy, nil
}

func (c *exactToolListConn) Close() error      { return c.inner.Close() }
func (c *exactToolListConn) SessionID() string { return c.inner.SessionID() }

// InspectHTTPListToolsRequest peeks at an outgoing HTTP MCP request body and
// returns the set of canonical JSON-RPC IDs corresponding to tools/list calls.
// It restores req.Body so the underlying transport sends identical bytes.
func InspectHTTPListToolsRequest(req *http.Request) map[string]struct{} {
	if req == nil || req.Body == nil || req.Method != http.MethodPost {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxWireToolListBytes))
	if err != nil {
		return nil
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || !bytes.Contains(trimmed, []byte(`"tools/list"`)) {
		return nil
	}

	ids := map[string]struct{}{}
	extractOne := func(raw []byte) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return
		}
		if m, _ := obj["method"].(string); m != "tools/list" {
			return
		}
		if key := canonicalJSONRPCIDValue(obj["id"]); key != "" {
			ids[key] = struct{}{}
		}
	}
	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(trimmed, &batch) == nil {
			for _, item := range batch {
				extractOne(item)
			}
		}
	} else {
		extractOne(trimmed)
	}
	if len(ids) == 0 {
		return nil
	}
	return ids
}

// InterceptHTTPListToolsResponse intercepts a Streamable HTTP MCP response
// (either application/json or text/event-stream SSE) for tools/list requests,
// capturing exact wire JSON numbers into capture and stripping ttlMs so the
// SDK never serves cached tools/list results on subsequent verifications.
func InterceptHTTPListToolsResponse(resp *http.Response, listReqIDs map[string]struct{}, capture *ExactToolListCapture) error {
	if resp == nil || resp.Body == nil || len(listReqIDs) == 0 || capture == nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxWireToolListBytes+1))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if len(rawBody) > maxWireToolListBytes {
		return errors.New("upstream tools/list HTTP response exceeded maximum allowed size")
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	var rewritten []byte
	if strings.Contains(ct, "text/event-stream") {
		rewritten = rewriteSSEListToolsBody(rawBody, listReqIDs, capture)
	} else {
		rewritten = rewriteJSONListToolsBody(rawBody, listReqIDs, capture)
	}
	resp.Body = io.NopCloser(bytes.NewReader(rewritten))
	resp.ContentLength = int64(len(rewritten))
	resp.Header.Del("Content-Length")
	return nil
}

func rewriteSSEListToolsBody(raw []byte, listReqIDs map[string]struct{}, capture *ExactToolListCapture) []byte {
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), maxWireToolListBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if bytes.HasPrefix(line, []byte("data:")) {
			payload := bytes.TrimSpace(line[len("data:"):])
			if len(payload) > 0 && (payload[0] == '{' || payload[0] == '[') {
				updated := rewriteJSONListToolsBody(payload, listReqIDs, capture)
				out.WriteString("data: ")
				out.Write(updated)
				out.WriteByte('\n')
				continue
			}
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	if sc.Err() != nil {
		return raw
	}
	return out.Bytes()
}

func rewriteJSONListToolsBody(raw []byte, listReqIDs map[string]struct{}, capture *ExactToolListCapture) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return raw
		}
		changed := false
		for i, item := range batch {
			if updated, ok := rewriteSingleJSONRPCResponse(item, listReqIDs, capture); ok {
				batch[i] = updated
				changed = true
			}
		}
		if !changed {
			return raw
		}
		enc, err := json.Marshal(batch)
		if err != nil {
			return raw
		}
		return enc
	}
	if updated, ok := rewriteSingleJSONRPCResponse(trimmed, listReqIDs, capture); ok {
		return updated
	}
	return raw
}

func rewriteSingleJSONRPCResponse(raw []byte, listReqIDs map[string]struct{}, capture *ExactToolListCapture) ([]byte, bool) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, false
	}
	idRaw, hasID := env["id"]
	if !hasID {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(idRaw))
	dec.UseNumber()
	var idVal any
	if err := dec.Decode(&idVal); err != nil {
		return nil, false
	}
	if _, wanted := listReqIDs[canonicalJSONRPCIDValue(idVal)]; !wanted {
		return nil, false
	}
	if errRaw, hasErr := env["error"]; hasErr && len(bytes.TrimSpace(errRaw)) > 0 && string(bytes.TrimSpace(errRaw)) != "null" {
		return nil, false
	}
	resRaw, hasRes := env["result"]
	if !hasRes || len(bytes.TrimSpace(resRaw)) == 0 {
		return nil, false
	}
	rewritten, ok := interceptRawListToolsResult(resRaw, capture)
	if !ok {
		env["result"] = stripTTLFromResult(resRaw)
	} else {
		env["result"] = rewritten
	}
	enc, err := json.Marshal(env)
	if err != nil {
		return nil, false
	}
	return enc, true
}

func interceptRawListToolsResult(raw json.RawMessage, capture *ExactToolListCapture) (json.RawMessage, bool) {
	page, err := decodeExactListToolsResult(raw)
	if err != nil {
		return nil, false
	}
	capID := capture.store(page)
	rewritten, err := rewriteListToolsResultForSDK(raw, capID)
	if err != nil {
		_, _ = capture.take(capID)
		return nil, false
	}
	return rewritten, true
}

func stripTTLFromResult(raw json.RawMessage) json.RawMessage {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return raw
	}
	delete(top, "ttlMs")
	enc, err := json.Marshal(top)
	if err != nil {
		return raw
	}
	return enc
}

func rewriteListToolsResultForSDK(raw json.RawMessage, captureID string) (json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return nil, errors.New("tools/list result must be a JSON object")
	}
	// Always remove ttlMs so SDK v1.9.1+ (protocol 2026-07-28) never caches
	// tools/list responses across live contract verifications.
	delete(top, "ttlMs")

	meta := map[string]any{}
	if existingMeta, ok := top["_meta"]; ok && len(bytes.TrimSpace(existingMeta)) > 0 && string(bytes.TrimSpace(existingMeta)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(existingMeta))
		dec.UseNumber()
		if err := dec.Decode(&meta); err != nil {
			meta = map[string]any{}
		}
	}
	meta[exactCaptureMetaKey] = captureID
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	top["_meta"] = metaBytes
	return json.Marshal(top)
}

func decodeExactListToolsResult(raw json.RawMessage) (ExactListToolsPage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ExactListToolsPage{}, errors.New("empty tools/list result")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return ExactListToolsPage{}, fmt.Errorf("decode tools/list result: %w", err)
	}
	if dec.More() {
		return ExactListToolsPage{}, errors.New("trailing data in tools/list result")
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return ExactListToolsPage{}, errors.New("tools/list result must be a JSON object")
	}
	var page ExactListToolsPage
	if rawCursor, exists := obj["nextCursor"]; exists && rawCursor != nil {
		s, ok := rawCursor.(string)
		if !ok {
			return ExactListToolsPage{}, errors.New("nextCursor must be a string")
		}
		page.NextCursor = s
	}
	rawTools, hasTools := obj["tools"]
	if !hasTools || rawTools == nil {
		return page, nil
	}
	arr, ok := rawTools.([]any)
	if !ok {
		return ExactListToolsPage{}, errors.New("tools field must be an array")
	}
	page.Tools = make([]*mcp.Tool, 0, len(arr))
	for i, elem := range arr {
		toolObj, ok := elem.(map[string]any)
		if !ok || toolObj == nil {
			return ExactListToolsPage{}, fmt.Errorf("tools[%d] must be a JSON object", i)
		}
		tool, err := decodeExactToolObject(toolObj)
		if err != nil {
			return ExactListToolsPage{}, fmt.Errorf("tools[%d]: %w", i, err)
		}
		page.Tools = append(page.Tools, tool)
	}
	return page, nil
}

func decodeExactToolObject(obj map[string]any) (*mcp.Tool, error) {
	name, ok := obj["name"].(string)
	if !ok || strings.TrimSpace(name) == "" {
		return nil, errors.New("tool name must be a non-empty string")
	}
	tool := &mcp.Tool{Name: name}
	if v, exists := obj["title"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("tool title must be a string")
		}
		tool.Title = s
	}
	if v, exists := obj["description"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("tool description must be a string")
		}
		tool.Description = s
	}
	if v, exists := obj["inputSchema"]; exists && v != nil {
		if _, isObj := v.(map[string]any); !isObj {
			return nil, errors.New("tool inputSchema must be a JSON object")
		}
		if err := validateExactJSONValue(v); err != nil {
			return nil, fmt.Errorf("inputSchema: %w", err)
		}
		tool.InputSchema = v
	}
	if v, exists := obj["outputSchema"]; exists && v != nil {
		if err := validateExactJSONValue(v); err != nil {
			return nil, fmt.Errorf("outputSchema: %w", err)
		}
		tool.OutputSchema = v
	}
	if v, exists := obj["_meta"]; exists && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("tool _meta must be a JSON object")
		}
		if err := validateExactJSONValue(m); err != nil {
			return nil, fmt.Errorf("_meta: %w", err)
		}
		tool.Meta = mcp.Meta(m)
	}
	if v, exists := obj["annotations"]; exists && v != nil {
		annObj, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("tool annotations must be a JSON object")
		}
		ann := &mcp.ToolAnnotations{}
		if t, ok := annObj["title"]; ok && t != nil {
			s, ok := t.(string)
			if !ok {
				return nil, errors.New("annotations.title must be a string")
			}
			ann.Title = s
		}
		if ro, ok := annObj["readOnlyHint"]; ok && ro != nil {
			b, ok := ro.(bool)
			if !ok {
				return nil, errors.New("annotations.readOnlyHint must be a boolean")
			}
			ann.ReadOnlyHint = b
		}
		if dh, ok := annObj["destructiveHint"]; ok && dh != nil {
			b, ok := dh.(bool)
			if !ok {
				return nil, errors.New("annotations.destructiveHint must be a boolean")
			}
			ann.DestructiveHint = &b
		}
		if ih, ok := annObj["idempotentHint"]; ok && ih != nil {
			b, ok := ih.(bool)
			if !ok {
				return nil, errors.New("annotations.idempotentHint must be a boolean")
			}
			ann.IdempotentHint = b
		}
		if ow, ok := annObj["openWorldHint"]; ok && ow != nil {
			b, ok := ow.(bool)
			if !ok {
				return nil, errors.New("annotations.openWorldHint must be a boolean")
			}
			ann.OpenWorldHint = &b
		}
		tool.Annotations = ann
	}
	if v, exists := obj["icons"]; exists && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return nil, errors.New("tool icons must be an array")
		}
		icons := make([]mcp.Icon, 0, len(arr))
		for _, rawIcon := range arr {
			icObj, ok := rawIcon.(map[string]any)
			if !ok {
				return nil, errors.New("tool icon entry must be a JSON object")
			}
			ic := mcp.Icon{}
			if s, ok := icObj["src"].(string); ok {
				ic.Source = s
			}
			if s, ok := icObj["mimeType"].(string); ok {
				ic.MIMEType = s
			}
			if s, ok := icObj["theme"].(string); ok {
				ic.Theme = mcp.IconTheme(s)
			}
			if szs, ok := icObj["sizes"].([]any); ok {
				for _, sz := range szs {
					if s, ok := sz.(string); ok {
						ic.Sizes = append(ic.Sizes, s)
					}
				}
			}
			icons = append(icons, ic)
		}
		tool.Icons = icons
	}
	return tool, nil
}

func validateExactJSONValue(v any) error {
	switch x := v.(type) {
	case nil, bool, string:
		return nil
	case json.Number:
		s := strings.TrimSpace(x.String())
		if s == "" {
			return errors.New("empty JSON number")
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return nil
		}
		if _, err := strconv.ParseUint(s, 10, 64); err == nil {
			return nil
		}
		if _, err := strconv.ParseFloat(s, 64); err != nil {
			return fmt.Errorf("invalid JSON number %q", s)
		}
		return nil
	case map[string]any:
		for _, val := range x {
			if err := validateExactJSONValue(val); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for _, elem := range x {
			if err := validateExactJSONValue(elem); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}
