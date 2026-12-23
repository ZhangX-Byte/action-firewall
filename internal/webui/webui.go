// Package webui embeds the compiled React console assets into the Go binary.
// A minimal placeholder dist/index.html is checked into the repository so
// `go test ./...` succeeds even when Node.js is not installed.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

// Handler returns an http.Handler serving the embedded SPA with proper cache
// headers and React Router fallback to index.html for client-side routes.
// API/control paths (/api/, /v1/, /v2/, /mcp, /healthz, /readyz) are never rewritten
// to index.html.
func Handler() (http.Handler, error) {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if isReservedPrefix(p) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
			return
		}
		clean := strings.TrimPrefix(path.Clean("/"+p), "/")
		if clean == "" {
			clean = "index.html"
		}
		if info, err := fs.Stat(sub, clean); err == nil && !info.IsDir() {
			if strings.HasPrefix(clean, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else if clean == "index.html" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			fileServer.ServeHTTP(w, r)
			return
		}
		// Extensionless SPA route -> fall back to index.html.
		if path.Ext(clean) != "" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(sub, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}), nil
}

func isReservedPrefix(p string) bool {
	return p == "/mcp" || strings.HasPrefix(p, "/mcp/") ||
		p == "/healthz" || p == "/readyz" ||
		strings.HasPrefix(p, "/api/") || p == "/api" ||
		strings.HasPrefix(p, "/v1/") || p == "/v1" ||
		strings.HasPrefix(p, "/v2/") || p == "/v2"
}
