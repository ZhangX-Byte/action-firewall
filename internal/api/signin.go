package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/oidc"
)

// The way of a person to a token. Nobody is signed in here, so an answer says no more than
// what the person can do next.
func (s *Server) mountSignIn() {
	provider := s.opts.SignIn
	s.mux.HandleFunc("GET /api/v1/sign-in", func(w http.ResponseWriter, _ *http.Request) {
		names := []string{}
		if provider != nil {
			names = provider.SignIns()
		}
		writeJSON(w, http.StatusOK, map[string]any{"providers": names})
	})
	if provider == nil {
		return
	}
	s.mux.HandleFunc("POST /api/v1/sign-in/start", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Provider    string `json:"provider"`
			RedirectURI string `json:"redirect_uri"`
			Again       bool   `json:"again"` // after somebody has signed out
		}
		if !decodeSignIn(w, r, &body) {
			return
		}
		to, err := provider.StartSignIn(r.Context(), body.Provider, body.RedirectURI, body.Again)
		if err != nil {
			writeSignInError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"url": to.URL, "state": to.State, "verifier": to.Verifier})
	})
	s.mux.HandleFunc("POST /api/v1/sign-in/finish", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Provider    string `json:"provider"`
			Code        string `json:"code"`
			Verifier    string `json:"verifier"`
			RedirectURI string `json:"redirect_uri"`
			Issuer      string `json:"iss"`
		}
		if !decodeSignIn(w, r, &body) {
			return
		}
		session, err := provider.FinishSignIn(r.Context(), body.Provider, body.Code, body.Verifier, body.RedirectURI, body.Issuer)
		writeSession(w, session, err)
	})
	s.mux.HandleFunc("POST /api/v1/sign-in/renew", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Provider     string `json:"provider"`
			RefreshToken string `json:"refresh_token"`
		}
		if !decodeSignIn(w, r, &body) {
			return
		}
		session, err := provider.RenewSignIn(r.Context(), body.Provider, body.RefreshToken)
		writeSession(w, session, err)
	})
}

func decodeSignIn(w http.ResponseWriter, r *http.Request, dst any) bool {
	w.Header().Set("Cache-Control", "no-store")
	if err := decodeStrictJSON(r.Body, 64<<10, dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return false
	}
	return true
}

func writeSession(w http.ResponseWriter, session oidc.Session, err error) {
	if err != nil {
		writeSignInError(w, err)
		return
	}
	body := map[string]any{"token": session.Token, "expires_in": int64(session.ExpiresIn / time.Second)}
	if session.RefreshToken != "" {
		body["refresh_token"] = session.RefreshToken
	}
	writeJSON(w, http.StatusOK, body)
}

func writeSignInError(w http.ResponseWriter, err error) {
	status, code := http.StatusUnauthorized, "sign_in_failed"
	switch {
	case errors.Is(err, oidc.ErrNoAccess):
		status, code = http.StatusForbidden, "no_access"
	case errors.Is(err, oidc.ErrMethodMissing):
		status, code = http.StatusForbidden, "second_factor_required"
	case errors.Is(err, oidc.ErrSignInUnavailable):
		status, code = http.StatusBadGateway, "sign_in_unavailable"
	case errors.Is(err, oidc.ErrTooManySignIns):
		w.Header().Set("Retry-After", "5")
		status, code = http.StatusTooManyRequests, "too_many_sign_ins"
	}
	writeJSON(w, status, map[string]any{"error": code})
}
