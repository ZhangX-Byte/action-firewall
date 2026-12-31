//go:build !js

// Package localapi serves the loopback-only personal mode HTTP API under
// /api/local/v1/*, strictly separated from production (/api/v1/*) and Demo
// (/api/v1/demo/*) routes and credentials.
package localapi

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/localhooks"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpconnect"
	"github.com/ZhangX-Byte/action-firewall/internal/setup"
	"github.com/ZhangX-Byte/action-firewall/internal/webui/headers"
)

const (
	MaxTeamOrigins    = 16
	sessionCookieName = "af_local_session"
	csrfHeaderName    = "X-AF-Local-CSRF"
	maxBodyBytes      = 64 << 10
)

type Options struct {
	Store       *local.Store
	Version     string
	BoundHost   string // e.g. "127.0.0.1"
	BoundPort   int
	UI          http.Handler
	BinaryPath  string
	DefaultProj string
	TeamOrigins []string // operator-supplied bookmarks, not proxy destinations
}

type sessionRecord struct {
	ID        string
	CSRFToken string
	CreatedAt time.Time
}

type Server struct {
	opts          Options
	mu            sync.Mutex
	launchCode    string // single-use launch code for initial browser open
	launchUsed    bool
	pairingCode   string // terminal-printed pairing code for additional browser tabs/unlocks
	startedAt     time.Time
	sessions      map[string]sessionRecord
	allowedHosts  map[string]bool
	allowedOrigin map[string]bool
	mux           *http.ServeMux
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// TeamOrigin is shared by flag parsing and the server constructor.
func TeamOrigin(raw string) (string, error) {
	if !setup.ValidOrigin(raw) {
		return "", errors.New("expected a team HTTPS origin or HTTP loopback IP")
	}
	u, _ := url.Parse(raw)
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
		if ip.To4() == nil {
			host = "[" + host + "]"
		}
	} else {
		// Reject shorthand numeric hosts that browsers normalize to an IP.
		last := strings.TrimSuffix(host, ".")
		last = last[strings.LastIndexByte(last, '.')+1:]
		if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") || strings.ContainsAny(u.Host, "[]") {
			return "", errors.New("invalid team host")
		}
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return "", errors.New("invalid team port")
		}
		if !(u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80) {
			host += ":" + strconv.Itoa(int(n))
		}
	}
	return u.Scheme + "://" + host, nil
}

// New constructs a loopback-only local mode HTTP server with fresh random
// per-process session credentials.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("localapi requires a store")
	}
	if len(opts.TeamOrigins) > MaxTeamOrigins {
		return nil, errors.New("too many team origins")
	}
	bound := strings.Trim(opts.BoundHost, "[]")
	if ip := net.ParseIP(bound); ip != nil {
		bound = ip.String()
	}
	seen := make(map[string]bool)
	var teams []string
	for _, raw := range opts.TeamOrigins {
		origin, err := TeamOrigin(raw)
		if err != nil || seen[origin] {
			return nil, errors.New("invalid or duplicate team origin")
		}
		u, _ := url.Parse(origin)
		// Cookies do not isolate ports. Check even for non-CLI callers.
		if bound == "" || strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(bound, ".")) {
			return nil, errors.New("use different hostnames for personal and team consoles (e.g. [::1] and 127.0.0.1)")
		}
		seen[origin] = true
		teams = append(teams, origin)
	}
	opts.TeamOrigins = teams
	launchCode, err := randomHex(20)
	if err != nil {
		return nil, err
	}
	pairingCode, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	allowedHosts := map[string]bool{}
	allowedOrigin := map[string]bool{}
	if opts.BoundPort > 0 {
		for _, host := range []string{opts.BoundHost, "127.0.0.1", "localhost", "[::1]"} {
			if host == "" {
				continue
			}
			hp := fmt.Sprintf("%s:%d", host, opts.BoundPort)
			allowedHosts[strings.ToLower(hp)] = true
			allowedOrigin["http://"+strings.ToLower(hp)] = true
		}
	}

	s := &Server{
		opts:          opts,
		launchCode:    launchCode,
		pairingCode:   pairingCode,
		startedAt:     time.Now().UTC(),
		sessions:      map[string]sessionRecord{},
		allowedHosts:  allowedHosts,
		allowedOrigin: allowedOrigin,
		mux:           http.NewServeMux(),
	}
	s.mount()
	return s, nil
}

// LaunchCode returns the one-time browser launch code (single-use).
func (s *Server) LaunchCode() string { return s.launchCode }

// PairingCode returns the per-process terminal pairing code for manual unlock.
func (s *Server) PairingCode() string { return s.pairingCode }

func (s *Server) Handler() http.Handler {
	return s.guardLoopbackAndOrigin(s.mux)
}

func (s *Server) mount() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "mode": "local", "version": s.opts.Version})
	})

	// Explicitly refuse all production and demo endpoints with 404.
	notFound := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
	s.mux.HandleFunc("/api/v1/", notFound)
	s.mux.HandleFunc("/v1/", notFound)
	s.mux.HandleFunc("/v2/", notFound)
	s.mux.HandleFunc("/mcp", notFound)
	s.mux.HandleFunc("/mcp/", notFound)

	// Minimal mode probe (returns no private data, no tokens, no projects, no events).
	s.mux.HandleFunc("GET /api/local/v1/mode", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":    "local",
			"version": s.opts.Version,
		})
	})

	// Exchange one-time launch code or terminal pairing code for an HttpOnly SameSite=Strict cookie + CSRF token.
	s.mux.HandleFunc("POST /api/local/v1/session/exchange", s.handleExchange)
	s.mux.HandleFunc("GET /api/local/v1/session", s.requireSession(false, s.handleSession))
	s.mux.HandleFunc("POST /api/local/v1/session/logout", s.requireSession(true, s.handleLogout))

	// Authenticated personal mode endpoints.
	s.mux.HandleFunc("GET /api/local/v1/status", s.requireSession(false, s.handleStatus))
	s.mux.HandleFunc("GET /api/local/v1/events", s.requireSession(false, s.handleListEvents))
	s.mux.HandleFunc("DELETE /api/local/v1/events/{id}", s.requireSession(true, s.handleDeleteEvent))
	s.mux.HandleFunc("POST /api/local/v1/events/clear", s.requireSession(true, s.handleClearEvents))

	s.mux.HandleFunc("GET /api/local/v1/rules", s.requireSession(false, s.handleListRules))
	s.mux.HandleFunc("POST /api/local/v1/rules", s.requireSession(true, s.handleCreateRule))
	s.mux.HandleFunc("PUT /api/local/v1/rules/{id}", s.requireSession(true, s.handleUpdateRule))
	s.mux.HandleFunc("DELETE /api/local/v1/rules/{id}", s.requireSession(true, s.handleDeleteRule))
	s.mux.HandleFunc("POST /api/local/v1/rules/preview", s.requireSession(true, s.handlePreviewRule))

	s.mux.HandleFunc("GET /api/local/v1/alerts", s.requireSession(false, s.handleListAlerts))
	s.mux.HandleFunc("POST /api/local/v1/alerts/{id}/read", s.requireSession(true, s.handleMarkAlertRead))
	s.mux.HandleFunc("POST /api/local/v1/alerts/read", s.requireSession(true, s.handleMarkAllAlertsRead))

	s.mux.HandleFunc("PATCH /api/local/v1/settings", s.requireSession(true, s.handlePatchSettings))
	s.mux.HandleFunc("PATCH /api/local/v1/projects/{id}", s.requireSession(true, s.handlePatchProject))
	s.mux.HandleFunc("DELETE /api/local/v1/projects/{id}", s.requireSession(true, s.handleDeleteProject))

	s.mux.HandleFunc("GET /api/local/v1/mcp/bindings", s.requireSession(false, s.handleListMCPBindings))
	s.mux.HandleFunc("PATCH /api/local/v1/mcp/bindings/{id}", s.requireSession(true, s.handlePatchMCPBinding))
	s.mux.HandleFunc("PATCH /api/local/v1/mcp/bindings/{id}/tools/{tool}", s.requireSession(true, s.handlePatchMCPToolMode))
	s.mux.HandleFunc("DELETE /api/local/v1/mcp/bindings/{id}", s.requireSession(true, s.handleDeleteMCPBinding))

	if s.opts.UI != nil {
		s.mux.Handle("/", s.opts.UI)
	}
}

func (s *Server) guardLoopbackAndOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers on every response.
		headers.Apply(w.Header())

		// Verify Host header against allowed loopback host:port (prevents DNS rebinding).
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if !s.isAllowedHost(host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_host"})
			return
		}

		// Verify Origin header if supplied (blocks cross-origin browser requests).
		if origin := strings.ToLower(strings.TrimSpace(r.Header.Get("Origin"))); origin != "" {
			if !s.isAllowedOrigin(origin) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_origin"})
				return
			}
		}

		// Verify Fetch Metadata when present on API endpoints (blocks cross-site CSRF / leaks).
		if strings.HasPrefix(r.URL.Path, "/api/local/") {
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
				if sfs != "same-origin" && sfs != "none" {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross_site_forbidden"})
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedHost(host string) bool {
	if len(s.allowedHosts) > 0 {
		return s.allowedHosts[host]
	}
	// Fallback for httptest where BoundPort may be 0: allow loopback hosts only.
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) isAllowedOrigin(origin string) bool {
	if len(s.allowedOrigin) > 0 {
		return s.allowedOrigin[origin]
	}
	if !strings.HasPrefix(origin, "http://") {
		return false
	}
	return s.isAllowedHost(strings.TrimPrefix(origin, "http://"))
}

func (s *Server) requireSession(needCSRF bool, next func(http.ResponseWriter, *http.Request, sessionRecord)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "local_session_required"})
			return
		}
		s.mu.Lock()
		rec, ok := s.sessions[cookie.Value]
		s.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "local_session_required"})
			return
		}
		if needCSRF {
			got := r.Header.Get(csrfHeaderName)
			if subtle.ConstantTimeCompare([]byte(got), []byte(rec.CSRFToken)) != 1 {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_csrf"})
				return
			}
		}
		next(w, r, rec)
	}
}

func (s *Server) handleExchange(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	code := strings.TrimSpace(body.Code)
	if code == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_code"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	validLaunch := !s.launchUsed && subtle.ConstantTimeCompare([]byte(code), []byte(s.launchCode)) == 1
	validPairing := subtle.ConstantTimeCompare([]byte(code), []byte(s.pairingCode)) == 1
	if !validLaunch && !validPairing {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_code"})
		return
	}
	if validLaunch {
		s.launchUsed = true
	}

	sid, err := randomHex(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session_error"})
		return
	}
	csrf, err := randomHex(24)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session_error"})
		return
	}
	rec := sessionRecord{ID: sid, CSRFToken: csrf, CreatedAt: time.Now().UTC()}
	if len(s.sessions) >= 32 {
		// Evict oldest session if too many tabs opened.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range s.sessions {
			if oldestKey == "" || v.CreatedAt.Before(oldestTime) {
				oldestKey, oldestTime = k, v.CreatedAt
			}
		}
		delete(s.sessions, oldestKey)
	}
	s.sessions[sid] = rec

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/api/local",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"mode":          "local",
		"version":       s.opts.Version,
		"csrf_token":    csrf,
	})
}

func (s *Server) handleSession(w http.ResponseWriter, _ *http.Request, rec sessionRecord) {
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"mode":          "local",
		"version":       s.opts.Version,
		"csrf_token":    rec.CSRFToken,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request, rec sessionRecord) {
	s.mu.Lock()
	delete(s.sessions, rec.ID)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/api/local",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	snap, err := s.opts.Store.Status()
	if err != nil {
		writeStoreError(w, err)
		return
	}
	projDir := strings.TrimSpace(r.URL.Query().Get("project_path"))
	if projDir == "" && len(snap.Projects) > 0 {
		projDir = snap.Projects[0].CanonicalPath
	}
	if projDir == "" {
		projDir = s.opts.DefaultProj
	}
	var hookStatuses []localhooks.ClientStatus
	if projDir != "" {
		hookStatuses, _ = localhooks.InspectStatus(localhooks.Options{
			ProjectDir: projDir,
			DataDir:    s.opts.Store.Dir(),
			BinaryPath: s.opts.BinaryPath,
		})
	}
	// P1-6: Sanitize MCP bindings inside store snapshot before returning via HTTP API.
	for i := range snap.MCPBindings {
		snap.MCPBindings[i] = mcpconnect.SanitizeBindingForDisplay(snap.MCPBindings[i])
	}
	mcpStatuses, _ := mcpconnect.InspectBindingsWithOptions(s.opts.Store.Dir(), mcpconnect.InspectOptions{
		BootTime: s.startedAt,
	})
	if mcpStatuses == nil {
		mcpStatuses = []mcpconnect.BindingStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":          "local",
		"version":       s.opts.Version,
		"team_origins":  s.opts.TeamOrigins,
		"store":         snap,
		"hook_statuses": hookStatuses,
		"mcp_bindings":  mcpStatuses,
	})
}

func (s *Server) handleListMCPBindings(w http.ResponseWriter, _ *http.Request, _ sessionRecord) {
	items, err := mcpconnect.InspectBindingsWithOptions(s.opts.Store.Dir(), mcpconnect.InspectOptions{
		BootTime: s.startedAt,
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if items == nil {
		items = []mcpconnect.BindingStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handlePatchMCPBinding(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	bindingID := r.PathValue("id")
	var body struct {
		Paused *bool `json:"paused"`
	}
	if err := decodeJSON(r, &body); err != nil || body.Paused == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	updated, err := s.opts.Store.SetMCPBindingPaused(bindingID, *body.Paused)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mcpconnect.SanitizeBindingForDisplay(updated))
}

func (s *Server) handlePatchMCPToolMode(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	bindingID := r.PathValue("id")
	toolName := r.PathValue("tool")
	var body struct {
		Mode string `json:"mode"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	updated, err := s.opts.Store.UpdateMCPToolMode(bindingID, toolName, body.Mode)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mcpconnect.SanitizeBindingForDisplay(updated))
}

func (s *Server) handleDeleteMCPBinding(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	bindingID := r.PathValue("id")
	binding, err := s.opts.Store.GetMCPBinding(bindingID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// P1-5: If the client config still points to this Action Firewall proxy OR
	// is temporarily unreadable/unparseable (ConfigRefUnknown), NEVER destroy
	// the recovery record and NEVER silently restore direct bypass. Disable
	// (pause) the binding immediately so all active sessions are blocked while
	// keeping recovery metadata intact for reversible CLI detach!
	refState := mcpconnect.InspectBindingConfigRef(binding)
	if refState != mcpconnect.ConfigRefAbsent {
		if _, err := s.opts.Store.SetMCPBindingPaused(bindingID, true); err != nil {
			writeStoreError(w, err)
			return
		}
		stateLabel := "present"
		if refState == mcpconnect.ConfigRefUnknown {
			stateLabel = "unknown"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"disabled":       true,
			"removed":        false,
			"config_state":   stateLabel,
			"detach_command": mcpconnect.FormatDetachCommand(binding.Client, binding.ServerName, binding.ConfigPath, s.opts.Store.Dir()),
		})
		return
	}
	if err := s.opts.Store.RemoveMCPBinding(bindingID); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "disabled": false, "removed": true})
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := local.EventFilter{
		ProjectID:  q.Get("project_id"),
		Source:     q.Get("source"),
		ActionType: q.Get("action_type"),
		Outcome:    q.Get("outcome"),
		Tool:       q.Get("tool"),
		Query:      q.Get("q"),
		Limit:      limit,
		Offset:     offset,
	}
	if raw := q.Get("since"); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			f.Since = &t
		}
	}
	if raw := q.Get("until"); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			f.Until = &t
		}
	}
	page, err := s.opts.Store.ListEvents(f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleDeleteEvent(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	id := r.PathValue("id")
	if err := s.opts.Store.DeleteEvent(id); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleClearEvents(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	var body struct {
		ProjectID string `json:"project_id"`
	}
	_ = decodeJSON(r, &body)
	removed, err := s.opts.Store.ClearEvents(body.ProjectID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
}

func (s *Server) handleListRules(w http.ResponseWriter, _ *http.Request, _ sessionRecord) {
	rules, err := s.opts.Store.ListRules()
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rules})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	var rule local.ReminderRule
	if err := decodeJSON(r, &rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	created, err := s.opts.Store.CreateRule(rule)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateRule(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	id := r.PathValue("id")
	var rule local.ReminderRule
	if err := decodeJSON(r, &rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	updated, err := s.opts.Store.UpdateRule(id, rule)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	id := r.PathValue("id")
	if err := s.opts.Store.DeleteRule(id); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePreviewRule(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	var rule local.ReminderRule
	if err := decodeJSON(r, &rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	prev, err := s.opts.Store.PreviewRule(rule)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	q := r.URL.Query()
	unreadOnly := q.Get("unread_only") == "1" || q.Get("unread_only") == "true"
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	page, err := s.opts.Store.ListAlerts(unreadOnly, q.Get("rule_id"), limit, offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleMarkAlertRead(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	id := r.PathValue("id")
	if err := s.opts.Store.MarkAlertRead(id); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMarkAllAlertsRead(w http.ResponseWriter, _ *http.Request, _ sessionRecord) {
	updated, err := s.opts.Store.MarkAllAlertsRead()
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": updated})
}

func (s *Server) handlePatchSettings(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	var body struct {
		RetentionDays        *int   `json:"retention_days"`
		MaxBytes             *int64 `json:"max_bytes"`
		Paused               *bool  `json:"paused"`
		DesktopNotifyEnabled *bool  `json:"desktop_notify_enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	updated, err := s.opts.Store.UpdateSettings(func(st *local.Settings) {
		if body.RetentionDays != nil {
			st.RetentionDays = *body.RetentionDays
		}
		if body.MaxBytes != nil {
			st.MaxBytes = *body.MaxBytes
		}
		if body.Paused != nil {
			st.Paused = *body.Paused
		}
		if body.DesktopNotifyEnabled != nil {
			st.DesktopNotifyEnabled = *body.DesktopNotifyEnabled
		}
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handlePatchProject(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	id := r.PathValue("id")
	var body struct {
		Paused *bool `json:"paused"`
	}
	if err := decodeJSON(r, &body); err != nil || body.Paused == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	err := local.WithHookLock(s.opts.Store.Dir(), false, local.DefaultHookLockTimeout, func() error {
		return s.opts.Store.SetPaused(id, *body.Paused)
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request, _ sessionRecord) {
	id := r.PathValue("id")
	deleteEvents := r.URL.Query().Get("delete_events") == "1" || r.URL.Query().Get("delete_events") == "true"
	// Acquire the shared cross-process hook lock so a live console revoke
	// serializes strictly with any concurrent CLI hook install/remove/recovery.
	err := local.WithHookLock(s.opts.Store.Dir(), false, local.DefaultHookLockTimeout, func() error {
		return s.opts.Store.RemoveProject(id, deleteEvents)
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing JSON")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeStoreError(w http.ResponseWriter, err error) {
	var ce *local.CorruptedError
	switch {
	case errors.As(err, &ce):
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store_corrupted", "detail": ce.Error()})
	case errors.Is(err, local.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	case errors.Is(err, local.ErrInvalidInput):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_input", "detail": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
	}
}
