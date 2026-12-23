package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// State is where an action is. Later versions may add states.
type State string

const (
	StateCreated         State = "CREATED"
	StatePendingApproval State = "PENDING_APPROVAL" // people have to approve it
	StateApproved        State = "APPROVED"         // permitted, not executed yet
	StateRechecking      State = "RECHECKING"
	StateExecuting       State = "EXECUTING"
	StateSucceeded       State = "SUCCEEDED"
	StateFailed          State = "FAILED"
	StateRejected        State = "REJECTED"
	StateExpired         State = "EXPIRED"
	StateQuarantined     State = "QUARANTINED" // a person has to look at it
	StateUnknown         State = "UNKNOWN"     // executed or not, nobody knows yet
)

// Action is what a caller wants to do. Who the caller is follows from the token.
type Action struct {
	Tool   Tool   `json:"tool"` // the version may be empty
	Target Target `json:"target"`
	// Arguments is a struct, a map or a json.RawMessage that gives a JSON object.
	Arguments     any      `json:"arguments"`
	EvidenceRefs  []string `json:"evidence_refs,omitempty"`
	IntentSummary string   `json:"intent_summary,omitempty"`
}

// ActionStatus is what the gateway says about an action.
type ActionStatus struct {
	ActionID string `json:"action_id"`
	State    State  `json:"state"`
	Decision string `json:"decision,omitempty"`
	// Reason is a code, such as the reason_code of the rule that decided.
	Reason string `json:"reason_code,omitempty"`
	// Replayed means that the same action had been submitted before. This is that one.
	Replayed bool `json:"replayed"`
	// Terminal means that nothing about the action will change. As long as it is false,
	// no state is a result, not even UNKNOWN.
	Terminal       bool            `json:"terminal"`
	ApprovalRoutes []string        `json:"approval_routes,omitempty"`
	ExpiresAt      *time.Time      `json:"expires_at,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	FailureClass   string          `json:"failure_class,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// Error is an answer of the gateway other than a status.
type Error struct {
	HTTPStatus int
	// Code is for programs: "IDEMPOTENCY_CONFLICT" if another action has taken the place of
	// this one, "not_found", "unauthorized", "temporarily_unavailable" and others.
	Code     string
	ActionID string // of the refused submission, if there is one
	TraceID  string // finds the cause in the log of the gateway
}

func (e *Error) Error() string {
	s := fmt.Sprintf("action firewall: HTTP %d %s", e.HTTPStatus, e.Code)
	if e.TraceID != "" {
		s += " (trace " + e.TraceID + ")"
	}
	return s
}

// Client submits actions for one caller. It is safe for concurrent use.
type Client struct {
	base  string
	token string
	http  http.Client
}

// NewClient needs the address of the gateway, such as https://firewall.example.com, and the
// token of the caller. client may be nil; its redirect policy is not used.
func NewClient(baseURL, token string, client *http.Client) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the address of the gateway is no http(s) URL") // it is not repeated, it may have a password
	}
	if token == "" {
		return nil, errors.New("the client needs the token of a caller")
	}
	c := &Client{base: strings.TrimRight(u.String(), "/"), token: token, http: http.Client{Timeout: 30 * time.Second}}
	if client != nil {
		c.http = *client
	}
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// Submit hands an action to the gateway and returns without waiting for its execution.
// Refused actions are no error: they have a status with the reason.
//
// If Submit fails with anything else than an *Error, the action may have arrived. The same
// action can be submitted again: it is not executed twice, but returned with Replayed.
func (c *Client) Submit(ctx context.Context, a Action) (ActionStatus, error) {
	body, err := json.Marshal(a)
	if err != nil {
		return ActionStatus{}, err
	}
	return c.call(ctx, http.MethodPost, "/v2/actions", body)
}

// Status reads an own action.
func (c *Client) Status(ctx context.Context, actionID string) (ActionStatus, error) {
	if actionID == "" {
		return ActionStatus{}, errors.New("no action id")
	}
	return c.call(ctx, http.MethodGet, "/v2/actions/"+url.PathEscape(actionID), nil)
}

// Wait asks until the action is Terminal or ctx ends, also while people decide, which can
// take as long as ActionStatus.ExpiresAt says. If ctx ends first it returns the last status
// it has seen and an error that wraps that of ctx. Failures of the network and of the
// gateway do not end it.
func (c *Client) Wait(ctx context.Context, actionID string) (ActionStatus, error) {
	var last ActionStatus
	var failure error
	for pause := 250 * time.Millisecond; ; pause = min(pause*3/2, 5*time.Second) {
		s, err := c.Status(ctx, actionID)
		var answer *Error
		switch {
		case err == nil && s.Terminal:
			return s, nil
		case err == nil:
			last, failure = s, nil
		case actionID == "", errors.As(err, &answer) && answer.HTTPStatus < 500 && answer.HTTPStatus != http.StatusTooManyRequests:
			return last, err
		case ctx.Err() == nil:
			failure = err
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			if failure != nil {
				return last, fmt.Errorf("%w; the last answer was: %w", ctx.Err(), failure)
			}
			return last, ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) call(ctx context.Context, method, path string, body []byte) (ActionStatus, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return ActionStatus{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return ActionStatus{}, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return ActionStatus{}, err
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted {
		e := &Error{HTTPStatus: res.StatusCode, Code: "unexpected_answer"}
		var said struct {
			Error    string `json:"error"`
			ActionID string `json:"action_id"`
			TraceID  string `json:"trace_id"`
		}
		if json.Unmarshal(raw, &said) == nil && said.Error != "" {
			e.Code, e.ActionID, e.TraceID = said.Error, said.ActionID, said.TraceID
		}
		return ActionStatus{}, e
	}
	var s ActionStatus
	if err := json.Unmarshal(raw, &s); err != nil || s.ActionID == "" || s.State == "" {
		return ActionStatus{}, errors.New("action firewall: the answer is not the status of an action")
	}
	return s, nil
}
