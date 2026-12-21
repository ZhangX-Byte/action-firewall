//go:build js && wasm

// This entry point runs inside a dedicated Web Worker. No listener, disk,
// production configuration or external downstream is available to this demo.
package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall/js"

	"action-firewall/internal/api"
	"action-firewall/internal/audit"
	"action-firewall/internal/demobackend"
)

const backendURL = "https://demo.invalid"

// Keep the normal HTTP fact and executor adapters (including credentials and
// If-Match), but dispatch their requests directly to the synthetic backend.
type localTransport struct{ backend http.Handler }

func (t localTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	if req.URL.Scheme != "https" || req.URL.Host != "demo.invalid" {
		return nil, errors.New("external requests disabled")
	}
	rec := httptest.NewRecorder()
	t.backend.ServeHTTP(rec, req)
	return rec.Result(), nil
}

// The worker processes requests synchronously, one message at a time.
type tabAudit struct {
	*audit.Writer
	buf bytes.Buffer
}

func (a *tabAudit) Reset() error {
	a.buf.Reset()
	return nil
}

func (a *tabAudit) read(q audit.Query) ([]audit.Event, int, error) {
	return audit.ReadEvents(bytes.NewReader(a.buf.Bytes()), q)
}

func main() {
	factToken, err := randomBytesHex(16)
	if err != nil {
		panic(err)
	}
	secret, err := randomBytesHex(32)
	if err != nil {
		panic(err)
	}
	http.DefaultTransport = localTransport{demobackend.New(factToken, []byte(secret)).Handler()}
	log := &tabAudit{}
	log.Writer = audit.New(&log.buf)
	rt, err := assembleDemo(backendURL, factToken, secret, log, api.Options{ReadAudit: log.read})
	if err != nil {
		panic(err)
	}

	dispatch := js.FuncOf(func(_ js.Value, args []js.Value) any {
		msg := args[0]
		method, path := msg.Get("method").String(), msg.Get("path").String()
		body := msg.Get("body").String()
		req, err := http.NewRequest(method, path, strings.NewReader(body))
		if err != nil || req.URL.IsAbs() || req.URL.Host != "" || !strings.HasPrefix(req.URL.Path, "/api/v1/") ||
			(method != http.MethodGet && method != http.MethodPost) || len(body) > 1<<20 {
			return map[string]any{"status": 400, "body": `{"error":"invalid_demo_request"}`}
		}
		req.Header.Set("Authorization", msg.Get("authorization").String())
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		rt.handler.ServeHTTP(rec, req)
		return map[string]any{"status": rec.Code, "body": rec.Body.String(), "type": rec.Header().Get("Content-Type")}
	})
	js.Global().Call("demoReady", dispatch)
	select {}
}
