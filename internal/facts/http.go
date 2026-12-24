package facts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

const (
	DefaultMaxResponseBytes = 256 << 10
	DefaultTimeout          = 5 * time.Second
)

// HTTPProvider calls a customer-owned POST /facts endpoint.
type HTTPProvider struct {
	Client   *http.Client
	Endpoint string // full URL ending in /facts
	Token    string // short-lived bearer token
	MaxBytes int64
	Rules    Rules
	Now      func() time.Time
	// Protocol is ProtocolV1 if it is empty.
	Protocol string
	// SendArguments names the arguments that a facts/v2 endpoint may see.
	SendArguments []string
}

// requestV2 and answerV2 are the bodies of facts/v2.
type requestV2 struct {
	Protocol string `json:"protocol"`
	Query
	ActionHash string           `json:"action_hash"`
	Tool       envelope.ToolRef `json:"tool"`
	Arguments  json.RawMessage  `json:"arguments"`
}

type answerV2 struct {
	Protocol   string `json:"protocol"`
	ActionHash string `json:"action_hash"`
	Snapshot
}

func (p HTTPProvider) request(q Query) ([]byte, error) {
	switch p.Protocol {
	case "", ProtocolV1:
		payload, err := json.Marshal(q)
		if err != nil {
			return nil, err
		}
		// The facts/v1 wire format predates this implementation and records an
		// invalid UTF-8 byte as the escaped replacement character. encoding/json
		// emits that replacement character as UTF-8, which is semantically equal
		// JSON but changes the byte-level protocol. Preserve the recorded form.
		return bytes.ReplaceAll(payload, []byte("\xef\xbf\xbd"), []byte(`\ufffd`)), nil
	case ProtocolV2:
	default:
		return nil, fmt.Errorf("unknown fact protocol %q", p.Protocol)
	}
	if q.ActionHash == "" || q.Tool.Name == "" {
		return nil, errors.New("a facts/v2 query needs the action hash and the tool")
	}
	send := map[string]json.RawMessage{}
	if len(p.SendArguments) > 0 {
		var all map[string]json.RawMessage
		if err := json.Unmarshal(q.Arguments, &all); err != nil {
			return nil, fmt.Errorf("arguments of a facts/v2 query: %w", err)
		}
		for _, name := range p.SendArguments {
			if value, ok := all[name]; ok {
				send[name] = value
			}
		}
	}
	arguments, err := json.Marshal(send)
	if err != nil {
		return nil, err
	}
	return json.Marshal(requestV2{Protocol: ProtocolV2, Query: q, ActionHash: q.ActionHash, Tool: q.Tool, Arguments: arguments})
}

// answer decodes the body of an answer. One of facts/v2 counts only if it says that
// it is one and which action it is for.
func (p HTTPProvider) answer(q Query, body []byte) (Snapshot, error) {
	var a answerV2
	var into any = &a.Snapshot
	if p.Protocol == ProtocolV2 {
		into = &a
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return Snapshot{}, fmt.Errorf("decode fact snapshot: %w", err)
	}
	if dec.More() {
		return Snapshot{}, errors.New("trailing data in fact snapshot")
	}
	if p.Protocol != ProtocolV2 {
		return a.Snapshot, nil
	}
	if _, err := dec.Token(); err != io.EOF { // More overlooks a closing bracket
		return Snapshot{}, errors.New("trailing data in fact snapshot")
	}
	if a.Protocol != ProtocolV2 {
		return Snapshot{}, fmt.Errorf("the fact provider does not answer with %s", ProtocolV2)
	}
	if a.ActionHash != q.ActionHash {
		return Snapshot{}, errors.New("the fact provider answers for another action")
	}
	return a.Snapshot, nil
}

func (p HTTPProvider) Fetch(ctx context.Context, q Query) (Snapshot, error) {
	if p.Endpoint == "" || p.Token == "" {
		return Snapshot{}, errors.New("fact provider is not configured")
	}
	payload, err := p.request(q)
	if err != nil {
		return Snapshot{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return Snapshot{}, unreachable(q, err)
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: DefaultTimeout}
	if p.Client != nil {
		client = *p.Client
		if _, bounded := ctx.Deadline(); !bounded && client.Timeout <= 0 {
			client.Timeout = DefaultTimeout
		}
	}
	// Only the configured endpoint may see the token and say what is true.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return Snapshot{}, unreachable(q, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("fact provider returned HTTP %d", res.StatusCode)
	}
	limit := p.MaxBytes
	if limit <= 0 {
		limit = DefaultMaxResponseBytes
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return Snapshot{}, unreachable(q, err)
	}
	if int64(len(body)) > limit {
		return Snapshot{}, errors.New("fact provider response too large")
	}
	s, err := p.answer(q, body)
	if err != nil {
		return Snapshot{}, err
	}
	if s.Facts, err = Normalize(s.Facts); err != nil {
		return Snapshot{}, err
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	return Verify(q, s, now(), p.Rules)
}

// unreachable hides the cause, which names the endpoint: the error goes to the audit log
// and to approvers. The log of the process has the cause without the URL, whose path or
// query may be a secret.
func unreachable(q Query, cause error) error {
	var withURL *url.Error
	if errors.As(cause, &withURL) {
		cause = withURL.Err
	}
	slog.Warn("action-firewall fact provider failed", "tenant_id", q.TenantID, "action_id", q.ActionID, "error", redact.Text(cause.Error()))
	var timeout interface{ Timeout() bool }
	if errors.As(cause, &timeout) && timeout.Timeout() {
		return errors.New("fact provider did not answer in time")
	}
	return errors.New("fact provider cannot be reached")
}

// Handler adapts a lookup function into a POST /facts endpoint. It is intended for
// customer-side services and tests. It answers each request in the protocol that was
// used to ask; lookup can tell them apart by Query.ActionHash, which is empty in
// facts/v1.
func Handler(token string, lookup func(context.Context, Query) (Snapshot, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		q, ok := readQuery(io.LimitReader(r.Body, 64<<10))
		if !ok {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s, err := lookup(r.Context(), q)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if q.ActionHash == "" {
			_ = json.NewEncoder(w).Encode(s)
			return
		}
		_ = json.NewEncoder(w).Encode(answerV2{Protocol: ProtocolV2, ActionHash: q.ActionHash, Snapshot: s})
	})
}

// readQuery tries facts/v1 first, so that nothing changes for requests that v0.4
// understood. It did not know the field protocol, so no request can be both.
func readQuery(body io.Reader) (Query, bool) {
	var read bytes.Buffer
	dec := json.NewDecoder(io.TeeReader(body, &read))
	dec.DisallowUnknownFields()
	var v1 Query
	if dec.Decode(&v1) == nil {
		return v1, true
	}
	dec = json.NewDecoder(io.MultiReader(&read, body))
	dec.DisallowUnknownFields()
	var v2 requestV2
	if dec.Decode(&v2) != nil || v2.Protocol != ProtocolV2 || v2.ActionHash == "" || v2.Tool.Name == "" || len(v2.Arguments) == 0 {
		return Query{}, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return Query{}, false
	}
	q := v2.Query
	q.ActionHash, q.Tool, q.Arguments = v2.ActionHash, v2.Tool, v2.Arguments
	return q, true
}
