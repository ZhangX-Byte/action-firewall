package sdk

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const factsProtocol = "facts/v2"

// ErrNotFound is what FactProvider.Lookup returns for a target that does not exist. The
// gateway does not permit an action without facts.
var ErrNotFound = errors.New("not found")

// FactsRequest asks about the target of one action.
type FactsRequest struct {
	TenantID string
	Target   Target
	// Requested are the names of the facts that the definition of the tool lists.
	Requested  []string
	ActionID   string
	ActionHash string
	Tool       Tool
	// Arguments is a JSON object with those arguments that the bundle sends
	// (facts.send_arguments). The model has written them.
	Arguments json.RawMessage
}

// Facts are what the service knows about a target.
type Facts struct {
	// Values needs every requested fact. Others are left out of the answer.
	Values map[string]any
	// Version changes whenever the target does, like an ETag: 1 to 256 printable ASCII
	// characters. The execution gets it back as Execution.FactVersion.
	Version string
	// ObservedAt is when the values were true. The zero value means now. Facts from a
	// cache need the time they were read.
	ObservedAt time.Time
}

// FactProvider answers the gateway in facts/v2. The gateway asks at the submission and
// again right before the execution.
type FactProvider struct {
	// Token is the bearer token of the gateway, the value of facts.token_env.
	Token string
	// Lookup must not change anything. Its context ends when the gateway stops waiting.
	Lookup func(context.Context, FactsRequest) (Facts, error)
	Now    func() time.Time // time.Now if nil
	Logger *slog.Logger     // slog.Default() if nil
}

type factsBody struct {
	Protocol       string          `json:"protocol"`
	TenantID       string          `json:"tenant_id"`
	Target         Target          `json:"target"`
	RequestedFacts []string        `json:"requested_facts"`
	ActionID       string          `json:"action_id"`
	ActionHash     string          `json:"action_hash"`
	Tool           Tool            `json:"tool"`
	Arguments      json.RawMessage `json:"arguments"`
}

type factsAnswer struct {
	Protocol      string         `json:"protocol"`
	ActionHash    string         `json:"action_hash"`
	TenantID      string         `json:"tenant_id"`
	Target        Target         `json:"target"`
	Facts         map[string]any `json:"facts"`
	SourceVersion string         `json:"source_version"`
	ObservedAt    time.Time      `json:"observed_at"`
}

// Handler is for the facts.endpoint of the bundle.
func (p FactProvider) Handler() (http.Handler, error) {
	if p.Token == "" || p.Lookup == nil {
		return nil, errors.New("a fact provider needs a token and a lookup function")
	}
	now, log := clock(p.Now), logger(p.Logger)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !onlyPOST(w, r) {
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+p.Token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var body factsBody
		if !readJSON(w, r, &body) {
			return
		}
		if body.Protocol != factsProtocol || body.ActionHash == "" {
			writeError(w, http.StatusBadRequest, "the_protocol_is_not_"+factsProtocol)
			return
		}
		facts, err := p.Lookup(r.Context(), FactsRequest{TenantID: body.TenantID, Target: body.Target, Requested: body.RequestedFacts,
			ActionID: body.ActionID, ActionHash: body.ActionHash, Tool: body.Tool, Arguments: body.Arguments})
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		var raw []byte
		if err == nil {
			raw, err = answerFacts(body, facts, now())
		}
		if err != nil {
			log.ErrorContext(r.Context(), "facts cannot be answered", "action_id", body.ActionID, "tool", body.Tool.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "facts_unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}), nil
}

// answerFacts finds what the gateway would refuse, because here the log can say why.
func answerFacts(q factsBody, f Facts, now time.Time) ([]byte, error) {
	if f.Version == "" || len(f.Version) > 256 || strings.TrimSpace(f.Version) != f.Version ||
		strings.ContainsFunc(f.Version, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		return nil, errors.New("the version of the facts has to be 1 to 256 printable ASCII characters")
	}
	if f.ObservedAt.IsZero() {
		f.ObservedAt = now
	}
	values := make(map[string]any, len(q.RequestedFacts))
	for _, name := range q.RequestedFacts {
		value, ok := f.Values[name]
		if !ok {
			return nil, fmt.Errorf("the requested fact %q is missing", name)
		}
		values[name] = value
	}
	return marshal(factsAnswer{Protocol: factsProtocol, ActionHash: q.ActionHash, TenantID: q.TenantID, Target: q.Target,
		Facts: values, SourceVersion: f.Version, ObservedAt: f.ObservedAt.UTC()})
}
