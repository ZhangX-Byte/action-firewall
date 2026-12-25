package mcpclient

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An open subscription must neither hold up a tools/list response nor keep
// an orphaned stdio process running after the editor closes its input.
func TestSubscriptionLifecycle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Method string }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("missing caller")
		}
		if req.Method != "initialize" && r.Header.Get("MCP-Protocol-Version") != "2025-11-25" {
			t.Error("missing negotiated version")
		}
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"test","version":"1"}}}`)
		case "subscriptions/listen":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintln(w, `data: {"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{}}`)
			fmt.Fprintln(w)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":3,"result":{"tools":[]}}`)
		default:
			t.Error(req.Method)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	in, send := io.Pipe()
	out, receive := io.Pipe()
	defer send.Close()
	defer out.Close()
	done := make(chan error, 1)
	go func() {
		err := Bridge(ctx, in, receive, srv.URL+"/mcp", "synthetic")
		receive.CloseWithError(err)
		done <- err
	}()
	scanner := bufio.NewScanner(out)
	for i, method := range []string{"initialize", "subscriptions/listen", "tools/list"} {
		if _, err := fmt.Fprintf(send, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":%q,\"params\":{}}\n", i+1, method); err != nil {
			t.Fatal(err)
		}
		if !scanner.Scan() || !json.Valid(scanner.Bytes()) || strings.Contains(scanner.Text(), "synthetic") {
			t.Fatal("invalid response", scanner.Err())
		}
	}
	send.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("open subscription prevented shutdown")
	}
}
