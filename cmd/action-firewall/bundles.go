package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
)

// ACTION_FIREWALL_FACT_TOKEN has a default in demo mode, unlike all other variables
// that a bundle may name.
const gatewayFactToken = "ACTION_FIREWALL_FACT_TOKEN"

var (
	demoTools    = []string{"settle_payee_balance", "execute_sql", "merge_pull_request"}
	demoChannels = []string{"team-db-alerts", "team-ci-alerts", "security-alerts", "finance-alerts"}
)

func demoChannelConfigs() map[string]notify.ChannelConfig {
	allowTrue := true
	allowFalse := false
	return map[string]notify.ChannelConfig{
		"team-db-alerts": {
			Type:         "slack",
			URL:          "https://preview.invalid/team-db-alerts",
			Tenants:      []string{"*"},
			AllowSummary: &allowTrue,
		},
		"team-ci-alerts": {
			Type:         "feishu",
			URL:          "https://preview.invalid/team-ci-alerts",
			Tenants:      []string{"*"},
			AllowSummary: &allowFalse,
		},
		"security-alerts": {
			Type:         "wecom",
			URL:          "https://preview.invalid/security-alerts",
			Tenants:      []string{"*"},
			AllowSummary: &allowFalse,
		},
		"finance-alerts": {
			Type:         "slack",
			URL:          "https://preview.invalid/finance-alerts",
			Tenants:      []string{"*"},
			AllowSummary: &allowTrue,
		},
	}
}

// bundleSettings are what a bundle has to fit to (ADR 0001 section 10).
type bundleSettings struct {
	Timing         timing
	Demo           bool
	FactToken      string
	Channels       []string // of ACTION_FIREWALL_NOTIFY_CHANNELS
	ChannelConfigs map[string]notify.ChannelConfig
	// Note receives what is only unusual without a running gateway: a token or secret
	// variable that is not set and a channel although there are none. nil makes them mistakes.
	// It is told about ignored directories, too, which are otherwise logged.
	Note func(string)
}

func (s bundleSettings) token(variable string) string {
	if variable == gatewayFactToken {
		return s.FactToken
	}
	return envOr(variable, "")
}

// credentialKeys returns the secrets that sign for a bundle with executor.secret_env. Its
// downstream knows them, so none of them may be a secret of the gateway.
func (s bundleSettings) credentialKeys(variable string) (*keys.Ring, error) {
	ring, err := bundle.CredentialKeys(variable, os.Getenv, refusePlaceholder(s.Demo))
	if err != nil {
		return nil, err
	}
	for _, name := range append([]string{"ACTION_FIREWALL_WEBHOOK_SECRET"}, gatewaySecrets...) {
		for _, name := range []string{name, name + bundle.PreviousSuffix} {
			global, err := keys.NewRing([]byte(os.Getenv(name)), nil)
			if err == nil && ring.Shares(global) { // an invalid one cannot be the same
				return nil, fmt.Errorf("%s has the value of %s, a secret of the gateway", variable, name)
			}
		}
	}
	return ring, nil
}

// loadBundles reads the actions directory and checks everything that can be checked
// without a database.
func loadBundles(dir string, s bundleSettings) ([]bundle.Bundle, error) {
	opts := bundle.Options{
		Inspectors: inspectors(),
		Reserved:   []string{firewall.StatusToolName},
		Warn:       func(text string) { slog.Warn("action-firewall: " + text) },
		CheckToken: func(variable string) error {
			token := s.token(variable)
			if token == "" && s.Note != nil {
				s.Note(variable + " is not set")
				return nil
			}
			if token == "" {
				return errors.New("is not set")
			}
			return checkFactToken(token, s.Demo)
		},
		CheckSecret: func(variable string) error {
			_, err := s.credentialKeys(variable)
			if errors.Is(err, bundle.ErrSecretNotSet) && s.Note != nil {
				s.Note(err.Error())
				return nil
			}
			return err
		},
		CheckTimeout: func(d time.Duration) error {
			return firewall.CheckTiming(d, s.Timing.CredentialTTL, s.Timing.ExecutionWindow, s.Timing.Poll+s.Timing.Sweep)
		},
	}
	if s.Note != nil {
		opts.Warn = s.Note
	}
	if s.Demo {
		opts.Reserved = append(opts.Reserved, demoTools...)
	}
	bundles, err := bundle.Load(dir, opts)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, b := range bundles {
		for _, channel := range b.Engine.NotifyChannels() {
			switch {
			case slices.Contains(s.Channels, channel):
			case len(s.Channels) == 0 && s.Note != nil:
				s.Note(fmt.Sprintf("%s: the notify channel %q is unknown, since ACTION_FIREWALL_NOTIFY_CHANNELS is not set", b.PolicyPath, channel))
			default:
				errs = append(errs, fmt.Errorf("%s: notify channel %q is not in ACTION_FIREWALL_NOTIFY_CHANNELS", b.PolicyPath, channel))
			}
		}
		if b.Watches != nil {
			for _, target := range b.Watches.NotifyTargets() {
				switch {
				case slices.Contains(s.Channels, target.Channel):
					if target.IncludeSummary && len(s.ChannelConfigs) > 0 {
						if cfg, ok := s.ChannelConfigs[target.Channel]; ok && !cfg.AllowsWatchSummary() {
							errs = append(errs, fmt.Errorf("%s: notify channel %q does not allow summary export (set allow_summary: true on the server channel)", b.WatchesPath, target.Channel))
						}
					}
				case len(s.Channels) == 0 && s.Note != nil:
					s.Note(fmt.Sprintf("%s: the notify channel %q is unknown, since ACTION_FIREWALL_NOTIFY_CHANNELS is not set", b.WatchesPath, target.Channel))
				default:
					errs = append(errs, fmt.Errorf("%s: notify channel %q is not in ACTION_FIREWALL_NOTIFY_CHANNELS", b.WatchesPath, target.Channel))
				}
			}
		}
	}
	return bundles, errors.Join(errs...)
}

// registerBundles makes the adapters that the bundles describe.
func registerBundles(svc *firewall.Service, bundles []bundle.Bundle, s bundleSettings) error {
	for _, b := range bundles {
		var provider facts.Provider
		if f := b.Facts; f != nil {
			provider = facts.HTTPProvider{
				Endpoint: f.Endpoint, Token: s.token(f.TokenEnv), Protocol: f.Protocol, SendArguments: f.SendArguments,
				Rules: facts.Rules{MaxAge: f.MaxAge, MaxSkew: 5 * time.Second, RequireAll: true},
			}
			if s.Demo {
				provider = demoFacts{provider}
			}
		}
		var credentials *keys.Ring
		if b.Executor.SecretEnv != "" {
			var err error
			if credentials, err = s.credentialKeys(b.Executor.SecretEnv); err != nil {
				return fmt.Errorf("%s: %w", b.Path, err)
			}
		}
		if err := svc.RegisterBundle(b, provider, bundleExecutor(b.Executor, s), credentials); err != nil {
			return fmt.Errorf("%s: %w", b.Path, err)
		}
	}
	return nil
}

func bundleExecutor(e bundle.Executor, s bundleSettings) executor.Executor {
	if e.Protocol == bundle.ExecutorMCP {
		token := ""
		if e.MCPTokenEnv != "" {
			token = s.token(e.MCPTokenEnv)
		}
		return mcpBundleExecutor(e, token)
	}
	send := executor.HTTPExecutor{Endpoint: e.Endpoint}
	if e.Protocol != executor.ProtocolV2 {
		return send
	}
	return executor.HTTPQueryExecutor{HTTPExecutor: send, QueryEndpoint: e.QueryEndpoint, VerifiesCredential: e.VerifiesCredential}
}

// actionsDirectory reads -actions-dir, which replaces -definition and -policy. A
// variable of theirs does not count then: docker-compose.yml always sets them.
func actionsDirectory(flags *flag.FlagSet, dir string) (string, error) {
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	dir = strings.TrimSpace(dir)
	switch {
	case dir == "" && given["actions-dir"]:
		return "", errors.New("-actions-dir needs a directory")
	case dir != "" && (given["definition"] || given["policy"] || given["watches"]):
		return "", errors.New("-definition and -policy (or -watches) cannot be used with an actions directory: its bundles have their own files")
	}
	return dir, nil
}

// warnIgnored helps somebody who has moved to bundles but not all settings with them.
func warnIgnored(demo bool) {
	names := []string{"ACTION_FIREWALL_FACT_ENDPOINT", "ACTION_FIREWALL_EXEC_ENDPOINT", "ACTION_FIREWALL_QUERY_ENDPOINT", "ACTION_FIREWALL_VERIFIES_CREDENTIAL"}
	names = slices.DeleteFunc(names, func(name string) bool { return os.Getenv(name) == "" })
	if len(names) > 0 && !demo { // the demo tools use them
		slog.Warn("the bundles of the actions directory do not use these settings", "variables", names)
	}
}

// bundleFixtures leaves out the cases of the refund policy, which is not loaded with
// an actions directory, and those that only happen to have the name of a bundle.
func bundleFixtures(svc *firewall.Service) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		reg, _ := svc.Registration(name)
		if _, isBundle := reg.Bundle(); isBundle || name == "refund" || name == "refund_order" {
			return nil, fmt.Errorf("no built-in fixture registered for %q", name)
		}
		return loadBuiltinFixture(name)
	}
}

func runBundle(args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "check" || strings.HasPrefix(args[1], "-") {
		return errors.New("usage: action-firewall bundle check DIR")
	}
	demo := demoModeSet()
	times, err := loadTiming()
	if err != nil {
		return err
	}
	channels, err := parseNotifyChannels(os.Getenv("ACTION_FIREWALL_NOTIFY_CHANNELS"))
	if err != nil {
		return err
	}
	var notes []string
	settings := bundleSettings{
		Timing: times, Demo: demo, FactToken: demoFactToken(demo),
		Channels:       channelNames(channels, demo),
		ChannelConfigs: channels,
		Note:           func(note string) { notes = append(notes, note) },
	}
	bundles, err := loadBundles(args[1], settings)
	slices.Sort(notes)
	for _, note := range slices.Compact(notes) {
		fmt.Fprintln(out, "note:", note)
	}
	if err != nil {
		return err
	}
	for _, b := range bundles {
		tool := b.Engine.Definition().Tool
		uses := []string{b.Executor.Protocol}
		if b.Facts != nil {
			uses = append(uses, b.Facts.Protocol)
		}
		if inspector := b.Engine.Inspector(); inspector != nil {
			uses = append(uses, inspector.Config().Kind)
		}
		if ring, err := settings.credentialKeys(b.Executor.SecretEnv); err == nil {
			uses = append(uses, "credential key "+ring.Current().ID())
		}
		if b.Watches != nil {
			fmt.Fprintf(out, "ok: %s %s in %s (%s; rules: %d, watches: %d, limits: %d, policy: %s)\n",
				tool.Name, tool.Version, b.Path, strings.Join(uses, ", "), b.Engine.Count(), b.Watches.Count(), len(b.Engine.Limits()), b.Engine.Version())
		} else {
			fmt.Fprintf(out, "ok: %s %s in %s (%s; rules: %d, limits: %d, policy: %s)\n",
				tool.Name, tool.Version, b.Path, strings.Join(uses, ", "), b.Engine.Count(), len(b.Engine.Limits()), b.Engine.Version())
		}
	}
	return nil
}

func channelNames(configured map[string]notify.ChannelConfig, demo bool) []string {
	if len(configured) == 0 && demo {
		return demoChannels
	}
	return slices.Sorted(maps.Keys(configured))
}

func demoFactToken(demo bool) string {
	if demo {
		return envOr(gatewayFactToken, "demo-fact-token-0123456789")
	}
	return envOr(gatewayFactToken, "")
}
