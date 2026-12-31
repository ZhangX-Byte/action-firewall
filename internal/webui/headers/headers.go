// Package headers applies the same browser protections to both self-hosted
// consoles without pulling embedded assets into the WASM API.
package headers

import "net/http"

// Apply runs before authentication and routing, including error responses.
// React uses style attributes for status marks and adjustable pane widths.
// Scripts, stylesheets and network requests stay on the console origin.
func Apply(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; form-action 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
}
