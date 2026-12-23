package loadgen

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Downstream is the demo backend on an address of its own.
type Downstream struct {
	*demobackend.Backend
	server *http.Server
	URL    string // on this machine
}

func (s Setup) credentials() []byte { return []byte(s.secret("credential")) }

// Listen starts the downstream of the setup.
func (s Setup) Listen(address string) (*Downstream, error) {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return s.ServeBackend(ln)
}

// ServeBackend is Listen for a listener that exists already.
func (s Setup) ServeBackend(ln net.Listener) (*Downstream, error) {
	if _, err := keys.NewRing(s.credentials(), nil); err != nil {
		return nil, err
	}
	b := demobackend.New(s.secret("facts"), s.credentials())
	d := &Downstream{Backend: b, URL: "http://" + ln.Addr().String(), server: &http.Server{Handler: b.Handler(), ReadHeaderTimeout: 5 * time.Second}}
	go func() { _ = d.server.Serve(ln) }()
	return d, nil
}

func (d *Downstream) Close() { _ = d.server.Close() }

// client talks to the gateway like a caller or an approver.
type client struct {
	setup Setup
	http  *http.Client
}

func newClient(s Setup, connections int) *client {
	return &client{setup: s, http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		MaxIdleConns: 2 * connections, MaxIdleConnsPerHost: 2 * connections, IdleConnTimeout: 30 * time.Second,
	}}}
}

type answer struct {
	Status   int
	ActionID string        `json:"action_id"`
	State    staging.State `json:"state"`
	Reason   string        `json:"reason_code"`
	Replayed bool          `json:"replayed"`
	Error    string        `json:"error"`
}

func (c *client) do(ctx context.Context, method, url, token, body string) (a answer, err error) {
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return a, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return a, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, fmt.Errorf("%s: HTTP %d without JSON", method, res.StatusCode)
	}
	a.Status = res.StatusCode
	return a, nil
}

// refund is one business action: a caller gets the money of an order back, once.
type refund struct {
	order  string
	caller int
	amount int64
}

func (c *client) submit(ctx context.Context, gateway string, r refund) (answer, error) {
	body := fmt.Sprintf(`{"tool":{"name":"refund_order"},"target":{"type":"order","id":%q},"arguments":{"amount":%d,"currency":"CNY"}}`, r.order, r.amount)
	a, err := c.do(ctx, http.MethodPost, gateway+"/v2/actions", c.setup.callerToken(r.caller), body)
	if err == nil && (a.Status != http.StatusOK && a.Status != http.StatusAccepted || a.ActionID == "") {
		err = fmt.Errorf("submit: HTTP %d %s", a.Status, a.Error)
	}
	return a, err
}

func (c *client) status(ctx context.Context, gateway string, caller int, id string) (answer, error) {
	a, err := c.do(ctx, http.MethodGet, gateway+"/v2/actions/"+id, c.setup.callerToken(caller), "")
	if err == nil && a.Status != http.StatusOK && a.Status != http.StatusAccepted {
		err = fmt.Errorf("status: HTTP %d %s", a.Status, a.Error)
	}
	return a, err
}

func (c *client) review(ctx context.Context, gateway, id, what, body string) (answer, error) {
	a, err := c.do(ctx, http.MethodPost, gateway+"/api/v1/intents/"+id+"/"+what, c.setup.approverToken(), body)
	if err == nil && a.Status != http.StatusOK {
		err = fmt.Errorf("%s: HTTP %d %s", what, a.Status, a.Error)
	}
	return a, err
}

func (c *client) approve(ctx context.Context, gateway, id string) (answer, error) {
	return c.review(ctx, gateway, id, "approve", `{"route_id":"finance"}`)
}

func (c *client) reject(ctx context.Context, gateway, id string) (answer, error) {
	return c.review(ctx, gateway, id, "reject", `{"reason":"load test"}`)
}

// settled is true once no worker will change the action soon.
func settled(st staging.State) bool {
	switch st {
	case staging.Succeeded, staging.Failed, staging.Rejected, staging.Expired, staging.Quarantined, staging.PendingApproval, staging.Unknown:
		return true
	}
	return false
}

// follow asks for an action until done accepts its state. The pauses stay below a tenth
// of the time that has passed, because the load test measures with them.
func (c *client) follow(ctx context.Context, gateway string, caller int, id string, done func(staging.State) bool) (answer, error) {
	start, pause := time.Now(), 20*time.Millisecond
	for {
		a, err := c.status(ctx, gateway, caller, id)
		if err == nil && done(a.State) {
			return a, nil
		}
		select {
		case <-ctx.Done():
			if err == nil {
				err = fmt.Errorf("%s is still %s", id, a.State)
			}
			return a, err
		case <-time.After(pause):
		}
		pause = min(pause*3/2, max(50*time.Millisecond, time.Since(start)/10), time.Second)
	}
}
