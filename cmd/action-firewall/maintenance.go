package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/anchor"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/oidc"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
)

const (
	anchorInterval       = time.Minute
	verificationInterval = 5 * time.Minute // how often it asks whether a day is over
	retentionInterval    = 10 * time.Minute

	defaultOutboxRetention = 30 * 24 * time.Hour
	// Receivers may need a message that long to find out what they have missed.
	minOutboxRetention = 24 * time.Hour
	maxOutboxRetention = 10 * 365 * 24 * time.Hour
)

// maintenance are the settings of ADR 0001 section 11 that have nothing to do with a
// single action.
type maintenance struct {
	OutboxRetention time.Duration
	AnchorDir       string
	AnchorWebhook   *webhook.Sender // nil without one
	AnchorKeys      *keys.Ring
	MetricsAddr     string // empty: off
}

func loadMaintenance(addr string, demoMode bool) (m maintenance, err error) {
	if m.OutboxRetention, err = durationSetting("ACTION_FIREWALL_OUTBOX_RETENTION", defaultOutboxRetention, minOutboxRetention, maxOutboxRetention); err != nil {
		return maintenance{}, err
	}
	if m.AnchorWebhook, m.AnchorKeys, err = loadWebhook("ACTION_FIREWALL_ANCHOR_WEBHOOK_URL", demoMode); err != nil {
		return maintenance{}, err
	}
	m.AnchorDir = strings.TrimSpace(os.Getenv("ACTION_FIREWALL_ANCHOR_DIR"))
	if m.MetricsAddr = strings.TrimSpace(os.Getenv("ACTION_FIREWALL_METRICS_ADDR")); m.MetricsAddr != "" {
		_, port, err := net.SplitHostPort(m.MetricsAddr)
		if err != nil || port == "" {
			return maintenance{}, fmt.Errorf("ACTION_FIREWALL_METRICS_ADDR must be an address such as 127.0.0.1:9464, got %q", m.MetricsAddr)
		}
		if m.MetricsAddr == addr && port != "0" {
			return maintenance{}, errors.New("ACTION_FIREWALL_METRICS_ADDR must not be the address of the API: the numbers are not for callers")
		}
	}
	return m, nil
}

// maintain returns what a worker does besides its actions.
func maintain(store ports.Store, m maintenance, executorID string, counts *gatewayMetrics) (jobs []worker.Job, deliver map[string]func(context.Context, ports.OutboxEvent) error, err error) {
	owner, err := identity.RandomID(executorID + ":")
	if err != nil {
		return nil, nil, err
	}
	closer := anchor.Closer{Store: store, Now: time.Now}
	if m.AnchorDir != "" {
		if closer.Dir, err = anchor.OpenDir(m.AnchorDir); err != nil {
			return nil, nil, fmt.Errorf("ACTION_FIREWALL_ANCHOR_DIR: %w", err)
		}
	}
	if m.AnchorWebhook != nil {
		closer.Webhook = true
		deliver = map[string]func(context.Context, ports.OutboxEvent) error{
			anchor.Message: anchor.Webhook{Outbox: store, To: m.AnchorWebhook, KeyID: m.AnchorKeys.Current().ID(), Now: time.Now,
				Told: func(result string) { counts.Delivered(anchor.Message, result) }}.Deliver,
		}
	}
	if closer.Dir == nil && !closer.Webhook {
		slog.Warn("action-firewall keeps the audit anchors only in its database: whoever can write to all of it can forge them. " +
			"Set ACTION_FIREWALL_ANCHOR_DIR or ACTION_FIREWALL_ANCHOR_WEBHOOK_URL to have a copy elsewhere")
	}
	jobs = []worker.Job{
		{Name: "anchors", Every: anchorInterval, Run: closer.Close},
		{Name: "verification", Every: verificationInterval, Run: anchor.Verifier{Store: store, Owner: owner, Now: time.Now}.Run},
		{Name: "retention", Every: retentionInterval, Run: worker.Retention{Store: store, Outbox: m.OutboxRetention, Now: time.Now}.Run},
	}
	for i, job := range jobs {
		jobs[i].Run = func(ctx context.Context) error {
			err := job.Run(ctx)
			if err != nil && ctx.Err() == nil {
				counts.jobFailed(job.Name)
			}
			return err
		}
	}
	return jobs, deliver, nil
}

// The YAML library repeats a value of the wrong type.
var quotedValue = regexp.MustCompile("`[^`]*`")

// loadSignIn returns nil without ACTION_FIREWALL_OIDC_CONFIG. Its errors name the file and
// the field, but no value from the file.
func loadSignIn(demoMode bool) (*oidc.Provider, error) {
	const name = "ACTION_FIREWALL_OIDC_CONFIG"
	path := strings.TrimSpace(os.Getenv(name))
	if path == "" {
		return nil, nil
	}
	if demoMode {
		return nil, errors.New(name + " cannot be used with ACTION_FIREWALL_DEMO_MODE, whose tokens are public")
	}
	cfg, err := oidc.LoadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", name, quotedValue.ReplaceAllString(err.Error(), "a value"))
	}
	provider, err := oidc.New(cfg, oidc.Options{})
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", name, path, err)
	}
	return provider, nil
}

// signingKeys are those of any webhook; all have the same secret.
func (m maintenance) signingKeys(others *keys.Ring) *keys.Ring { return cmp.Or(others, m.AnchorKeys) }
