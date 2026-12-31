//go:build !js

package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
)

func TestNewValidatesAndOwnsTeamOrigins(t *testing.T) {
	store, err := local.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{
		{"http://insecure.example"}, {"https://user@team.example"}, {"https://team.example/path"},
		{"https://127.0.0.1:443"}, {"http://[::ffff:127.0.0.1]:80"}, {"https://127.1"},
		{"https://team.example:443/", "https://TEAM.example"}, make([]string, MaxTeamOrigins+1),
	} {
		if _, err := New(Options{Store: store, BoundHost: "127.0.0.1", TeamOrigins: bad}); err == nil {
			t.Fatal("invalid team accepted by constructor")
		}
	}
	if _, err := New(Options{Store: store, BoundHost: "[::1]", TeamOrigins: []string{"http://[0:0:0:0:0:0:0:1]:9999"}}); err == nil {
		t.Fatal("same IPv6 host accepted")
	}
	bookmarks := []string{"https://Team.example:443/", "http://[::1]:9999"}
	s, err := New(Options{Store: store, BoundHost: "127.0.0.1", TeamOrigins: bookmarks})
	if err != nil {
		t.Fatal(err)
	}
	bookmarks[0] = "http://bad.example"
	if s.opts.TeamOrigins[0] != "https://team.example" {
		t.Fatal("server retained mutable or noncanonical configuration")
	}
}

func TestLocalAPISecurityIsolationAndWorkflow(t *testing.T) {
	base := t.TempDir()
	st, err := local.Open(filepath.Join(base, "data"))
	if err != nil {
		t.Fatal(err)
	}
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	proj, err := st.RegisterProject(projDir, "claude-code", "")
	if err != nil {
		t.Fatal(err)
	}

	srv, err := New(Options{
		Store:       st,
		Version:     "1.7.0-test",
		BoundHost:   "127.0.0.1",
		BoundPort:   8787,
		TeamOrigins: []string{"https://review.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	do := func(method, path, body string, headers map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, bytes.NewBufferString(body))
		req.Host = "127.0.0.1:8787"
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Demo & enterprise routes MUST strictly 404.
	for _, p := range []string{"/api/v1/demo/bootstrap", "/api/v1/meta", "/v1/actions/submit", "/v2/actions", "/mcp"} {
		rec := do(http.MethodGet, p, "", nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s in local mode, got %d", p, rec.Code)
		}
	}

	// 2. Host DNS-rebinding & external Origin & cross-site Sec-Fetch-Site MUST be refused (403).
	badHostReq := httptest.NewRequest(http.MethodGet, "http://evil.example:8787/api/local/v1/mode", nil)
	badHostReq.Host = "evil.example:8787"
	badHostRec := httptest.NewRecorder()
	h.ServeHTTP(badHostRec, badHostReq)
	if csp := badHostRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'self';") {
		t.Fatalf("missing browser protections on rejected host: %q", csp)
	}
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Host, got %d", badHostRec.Code)
	}

	badOrigin := do(http.MethodGet, "/api/local/v1/mode", "", map[string]string{"Origin": "https://evil.example"}, nil)
	if badOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Origin, got %d", badOrigin.Code)
	}

	badSite := do(http.MethodGet, "/api/local/v1/mode", "", map[string]string{"Sec-Fetch-Site": "cross-site"}, nil)
	if badSite.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", badSite.Code)
	}

	// 3. Unauthenticated reads/writes MUST be rejected (401).
	for _, path := range []string{"/api/local/v1/mode", "/api/local/v1/status", "/api/local/v1/session"} {
		if rec := do(http.MethodGet, path, "", nil, nil); strings.Contains(rec.Body.String(), "review.example") {
			t.Fatalf("disclosed team origin to unauthenticated %s", path)
		}
	}
	if rec := do(http.MethodGet, "/api/local/v1/events", "", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated GET events, got %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/local/v1/rules", `{"name":"x"}`, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated POST rules, got %d", rec.Code)
	}

	// 4. Exchange single-use launch code -> sets HttpOnly SameSite=Strict cookie + CSRF token.
	exRec := do(http.MethodPost, "/api/local/v1/session/exchange", `{"code":"`+srv.LaunchCode()+`"}`, map[string]string{
		"Origin":         "http://127.0.0.1:8787",
		"Sec-Fetch-Site": "same-origin",
	}, nil)
	if exRec.Code != http.StatusOK {
		t.Fatalf("exchange failed: %d %s", exRec.Code, exRec.Body.String())
	}
	cookies := exRec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict cookie, got %+v", cookies)
	}
	var exBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(exRec.Body.Bytes(), &exBody); err != nil || exBody.CSRFToken == "" {
		t.Fatalf("missing csrf_token: %s", exRec.Body.String())
	}

	// Launch code MUST be single-use: replaying it returns 401.
	replayEx := do(http.MethodPost, "/api/local/v1/session/exchange", `{"code":"`+srv.LaunchCode()+`"}`, nil, nil)
	if replayEx.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed launch code, got %d", replayEx.Code)
	}

	// 5. Missing/bad CSRF header on state-changing POST MUST return 403.
	noCSRF := do(http.MethodPost, "/api/local/v1/rules", `{"name":"Watch prod","enabled":true,"path_pattern":"config/prod.yaml","path_match":"exact"}`, nil, cookies)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRF.Code)
	}

	// 6. Authenticated + CSRF rule creation, event ingest, alert read, pause, delete.
	authedHeaders := map[string]string{
		csrfHeaderName:   exBody.CSRFToken,
		"Origin":         "http://127.0.0.1:8787",
		"Sec-Fetch-Site": "same-origin",
	}
	status := do(http.MethodGet, "/api/local/v1/status", "", authedHeaders, cookies)
	if status.Code != 200 || !strings.Contains(status.Body.String(), `"team_origins":["https://review.example"]`) {
		t.Fatal("authenticated workspace switcher did not receive the configured origin")
	}
	createRule := do(http.MethodPost, "/api/local/v1/rules", `{"name":"Watch prod","enabled":true,"project_id":"`+proj.ID+`","path_pattern":"config/prod.yaml","path_match":"exact"}`, authedHeaders, cookies)
	if createRule.Code != http.StatusCreated {
		t.Fatalf("create rule failed: %d %s", createRule.Code, createRule.Body.String())
	}

	ev := local.ActivityEvent{
		DedupKey:     "api-ev-1",
		Source:       "claude-code",
		ProjectID:    proj.ID,
		ProjectName:  proj.Name,
		ToolName:     "Edit",
		ActionType:   "file_edit",
		RelativePath: "config/prod.yaml",
		Outcome:      "reported_ok",
		Phase:        "post",
		Summary:      "Edit config/prod.yaml",
	}
	res, err := st.Ingest(ev)
	if err != nil || res.AlertsAdded != 1 {
		t.Fatalf("ingest failed: %+v err=%v", res, err)
	}

	evList := do(http.MethodGet, "/api/local/v1/events", "", authedHeaders, cookies)
	if evList.Code != http.StatusOK || !bytes.Contains(evList.Body.Bytes(), []byte("config/prod.yaml")) {
		t.Fatalf("unexpected events response: %d %s", evList.Code, evList.Body.String())
	}

	alList := do(http.MethodGet, "/api/local/v1/alerts", "", authedHeaders, cookies)
	if alList.Code != http.StatusOK || !bytes.Contains(alList.Body.Bytes(), []byte(`"evidence_tier":"client_reported"`)) || !bytes.Contains(alList.Body.Bytes(), []byte(`"verification_status":"unverified"`)) {
		t.Fatalf("expected client_reported + unverified on alerts API: %d %s", alList.Code, alList.Body.String())
	}

	// Pause via settings PATCH.
	pauseRec := do(http.MethodPatch, "/api/local/v1/settings", `{"paused":true,"retention_days":14}`, authedHeaders, cookies)
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("patch settings failed: %d %s", pauseRec.Code, pauseRec.Body.String())
	}

	// Delete event via API.
	delRec := do(http.MethodDelete, "/api/local/v1/events/"+res.Event.ID, "", authedHeaders, cookies)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete event failed: %d %s", delRec.Code, delRec.Body.String())
	}
}
