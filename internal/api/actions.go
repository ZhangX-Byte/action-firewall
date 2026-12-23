package api

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
)

// maxPreferredWait bounds "Prefer: wait=N".
const maxPreferredWait = 30

type callerHandler func(http.ResponseWriter, *http.Request, identity.Binding)

// requireCaller authenticates a caller. Every request gets a trace id.
func (s *Server) requireCaller(next callerHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		binding, err := identity.Binding{}, identity.ErrUnauthenticated
		if cred := bearerOrAPIKey(r); cred != "" {
			if binding, err = s.opts.CallerAuth.Authenticate(r.Context(), cred); err == nil {
				err = binding.Validate()
			}
		}
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="action-firewall"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if binding.TraceID == "" {
			binding.TraceID = firewall.NewTraceID()
		}
		next(w, r, binding)
	})
}

// decodeAction strictly decodes ONLY UntrustedAction; any spoofed trusted_context /
// tenant_id / actor / nonce / idempotency_key field is rejected.
func decodeAction(w http.ResponseWriter, r *http.Request, binding identity.Binding) (action envelope.UntrustedAction, ok bool) {
	if err := decodeStrictJSON(r.Body, 64<<10, &action); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":    "invalid_action_body",
			"detail":   "body must contain only UntrustedAction fields (tool, target, arguments, evidence_refs, intent_summary)",
			"actor_id": binding.Actor.ID,
		})
		return action, false
	}
	return action, true
}

// handleCreateAction is POST /v2/actions (ADR 0001 section 9). The action is
// committed when it answers, even if nobody has executed it yet.
func (s *Server) handleCreateAction(w http.ResponseWriter, r *http.Request, binding identity.Binding) {
	action, ok := decodeAction(w, r, binding)
	if !ok {
		return
	}
	seconds, preferred := preferredWait(r.Header)
	wait := time.Duration(seconds) * time.Second
	sub, err := s.opts.Service.Submit(r.Context(), firewall.SubmitRequest{Binding: binding, Action: action, Wait: &wait})
	if err != nil {
		writeSubmitError(w, r, binding.TraceID, err)
		return
	}
	if sub.IdempotencyConflict {
		// Who holds the slot is somebody else's business.
		writeJSON(w, http.StatusConflict, map[string]any{"error": "IDEMPOTENCY_CONFLICT", "action_id": sub.ActionID})
		return
	}
	if preferred {
		w.Header().Set("Preference-Applied", "wait="+strconv.Itoa(seconds))
	}
	w.Header().Set("Location", "/v2/actions/"+url.PathEscape(sub.ActionID))
	out, status := sub.Status(), http.StatusOK
	if !out.Terminal {
		status = http.StatusAccepted
	}
	writeJSON(w, status, out)
}

func (s *Server) handleActionStatus(w http.ResponseWriter, r *http.Request, binding identity.Binding) {
	sub, err := s.opts.Service.Status(r.Context(), binding, r.PathValue("action_id"))
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sub.Status())
}

func (s *Server) handleCancelAction(w http.ResponseWriter, r *http.Request, binding identity.Binding) {
	sub, err := s.opts.Service.Cancel(r.Context(), binding, r.PathValue("action_id"))
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sub.Status())
}

// preferredWait reads "Prefer: wait=N" (RFC 7240). The first one counts, and a
// malformed one is ignored like any preference that a server does not honour.
func preferredWait(h http.Header) (seconds int, ok bool) {
	for pref := range strings.SplitSeq(strings.Join(h.Values("Prefer"), ","), ",") {
		pref, _, _ = strings.Cut(pref, ";")
		name, value, _ := strings.Cut(pref, "=")
		if !strings.EqualFold(strings.TrimSpace(name), "wait") {
			continue
		}
		n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(value), `"`))
		if err != nil || n < 0 {
			return 0, false
		}
		return min(n, maxPreferredWait), true
	}
	return 0, false
}
