// Package mcpclient connects local developer tools to a running Action Firewall.
package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type callerTransport struct {
	base    http.RoundTripper
	token   string
	version atomic.Value
	status  atomic.Int32
}

func (t *callerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Header.Set("Authorization", "Bearer "+t.token)
	if v, ok := t.version.Load().(string); ok && req.Header.Get("MCP-Protocol-Version") == "" {
		req.Header.Set("MCP-Protocol-Version", v)
	}
	resp, err := t.base.RoundTrip(req)
	if resp != nil {
		t.status.Store(int32(resp.StatusCode))
	}
	return resp, err
}

type writer struct{ io.Writer }

func (writer) Close() error { return nil }

type frame struct {
	msg jsonrpc.Message
	err error
}

func frames(ctx context.Context, c mcp.Connection) <-chan frame {
	ch := make(chan frame)
	go func() {
		defer close(ch)
		for {
			msg, err := c.Read(ctx)
			select {
			case <-ctx.Done():
				return
			case ch <- frame{msg, err}:
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

// Bridge relays SDK messages without decoding tool arguments, tool schemas or
// results into maps. The gateway owns authentication and every tool decision.
func Bridge(parent context.Context, in io.Reader, out io.Writer, endpoint, token string) error {
	ctx, cancel := context.WithCancel(parent)
	// A subscriptions/listen response stays open for the life of the client.
	// Bound connection setup without imposing a deadline on an active SSE feed.
	auth := &callerTransport{token: token, base: http.DefaultTransport}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := base.Clone()
		tr.ResponseHeaderTimeout = 90 * time.Second
		defer tr.CloseIdleConnections()
		auth.base = tr
	}
	transport := &mcp.StreamableClientTransport{
		Endpoint: endpoint, MaxRetries: -1, DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: auth,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	up, err := transport.Connect(ctx)
	if err != nil {
		cancel()
		return errors.New("cannot open MCP gateway transport")
	}
	defer up.Close()
	local, err := (&mcp.IOTransport{Reader: io.NopCloser(in), Writer: writer{out}}).Connect(ctx)
	if err != nil {
		cancel()
		return errors.New("cannot open MCP stdio transport")
	}
	defer local.Close()
	defer cancel()
	requests, replies := frames(ctx, local), frames(ctx, up)
	pending := make(map[jsonrpc.ID]string)
	var drain <-chan time.Time
	for requests != nil || len(pending) != 0 {
		select {
		case <-ctx.Done():
			return nil
		case <-drain:
			return errors.New("MCP gateway did not finish before shutdown")
		case f := <-requests:
			if errors.Is(f.err, io.EOF) {
				// A piped client can close stdin before reading the final response.
				requests = nil
				drain = time.After(5 * time.Second)
				for id, method := range pending {
					if method == "subscriptions/listen" {
						delete(pending, id)
					}
				}
				continue
			}
			if f.err != nil || f.msg == nil {
				return errors.New("invalid MCP stdio message")
			}
			if req, ok := f.msg.(*jsonrpc.Request); ok && req.IsCall() {
				if _, dup := pending[req.ID]; dup {
					return errors.New("duplicate in-flight MCP request ID")
				}
				pending[req.ID] = req.Method
			}
			if err := up.Write(ctx, f.msg); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				switch auth.status.Load() {
				case 401, 403:
					return errors.New("MCP gateway refused the caller. Check AF_CALLER_TOKEN and gateway mode")
				case 301, 302, 303, 307, 308:
					return errors.New("MCP gateway redirect refused")
				}
				return errors.New("MCP gateway request failed. Check the endpoint and that the gateway is running")
			}
		case f := <-replies:
			if f.err != nil || f.msg == nil {
				return errors.New("MCP gateway disconnected")
			}
			if resp, ok := f.msg.(*jsonrpc.Response); ok {
				// A transparent bridge runs no second ClientSession. Carry the
				// negotiated version into HTTP for clients using initialize.
				if pending[resp.ID] == "initialize" && resp.Error == nil {
					var init mcp.InitializeResult
					if json.Unmarshal(resp.Result, &init) == nil && init.ProtocolVersion != "" {
						auth.version.Store(init.ProtocolVersion)
					}
				}
				delete(pending, resp.ID)
			}
			if err := local.Write(ctx, f.msg); err != nil {
				return errors.New("cannot write MCP stdio response")
			}
		}
	}
	return nil
}
