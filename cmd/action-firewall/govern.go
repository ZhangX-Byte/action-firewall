package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
)

// Commands for operators of an installation (ADR 0001 section 11). They work on the
// database, next to running processes or without any.

func runPolicy(args []string, out io.Writer) error {
	const usage = "usage: action-firewall policy use-file TOOL -reason TEXT [-by NAME]"
	if len(args) < 2 || args[0] != "use-file" || strings.HasPrefix(args[1], "-") {
		return errors.New(usage)
	}
	tool := args[1]
	flags := flag.NewFlagSet("policy use-file", flag.ContinueOnError)
	reason := flags.String("reason", "", "why, for the audit log")
	by := flags.String("by", operatorName(), "who, for the audit log")
	if err := flags.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || strings.TrimSpace(*reason) == "" || strings.TrimSpace(*by) == "" {
		return errors.New(usage)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	db, err := openDatabase(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	done, err := firewall.UsePolicyFile(ctx, mysql.New(db), tool, strings.TrimSpace(*by), *reason, time.Now())
	if errors.Is(err, release.ErrTransition) {
		return fmt.Errorf("no release is active for %s: it uses its policy file already, or there is no such tool", tool)
	}
	if errors.Is(err, ports.ErrPolicyBusy) {
		return fmt.Errorf("nothing has changed: %w. Somebody keeps a decision about %s open. That ends within a minute; try again", err, tool)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s uses its policy file again (activation %d); release %s is retired\n", tool, done.Head.Seq, done.Retired.ID)
	return nil
}

// operatorName is only a help for whoever reads the audit log: nobody has checked it.
func operatorName() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return "cli:" + u.Username
	}
	return "cli"
}

// Exit codes of secrets rekey-slots.
const (
	exitNotConverted = 1
	exitInterrupted  = 2
)

func runSecrets(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "rekey-slots" {
		return errors.New("usage: action-firewall secrets rekey-slots [-definition FILE -policy FILE | -actions-dir DIR]")
	}
	flags := flag.NewFlagSet("secrets rekey-slots", flag.ContinueOnError)
	files := addActionFlags(flags)
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &exitError{exitInterrupted, err}
	}
	if flags.NArg() != 0 {
		return &exitError{exitInterrupted, errors.New("secrets rekey-slots takes no arguments")}
	}
	complete, err := rekeySlots(flags, files, out)
	switch {
	case err != nil:
		return &exitError{exitInterrupted, err}
	case !complete:
		return &exitError{exitNotConverted, errors.New("keep ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS: some slots could not be converted")}
	}
	return nil
}

func rekeySlots(flags *flag.FlagSet, files *actionFiles, out io.Writer) (complete bool, err error) {
	demo := demoModeSet()
	const name = "ACTION_FIREWALL_IDEMPOTENCY_SECRET"
	if os.Getenv(name) == "" || os.Getenv(name+bundle.PreviousSuffix) == "" { // demo mode must not make one up
		return false, fmt.Errorf("%s and %s are required", name, name+bundle.PreviousSuffix)
	}
	idempotency, err := loadSecret(name, "", demo)
	if err != nil {
		return false, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	db, err := openDatabase(ctx)
	if err != nil {
		return false, err
	}
	defer db.Close()
	svc, err := keyDeriver(mysql.New(db), idempotency, flags, files, demo)
	if err != nil {
		return false, err
	}
	r, err := svc.RekeySlots(ctx, func(tenantID, actionID string, outcome ports.RekeyOutcome) {
		fmt.Fprintf(out, "%s: tenant %s, action %s\n", outcome, tenantID, actionID)
	})
	fmt.Fprintf(out, "%d slots converted, %d needed nothing, %d taken by another action meanwhile, %d without a key, %d conflicts\n",
		r.Converted, r.Current, r.Moved, r.NoKey, r.Conflicts)
	if len(r.Unknown) > 0 {
		fmt.Fprintln(out, "there are slots of secrets that are not set here, with the key ids", strings.Join(r.Unknown, ", "))
	}
	return r.Complete(), err
}

// keyDeriver knows the tools that serve has. Keys are derived from their definitions;
// nothing is asked, sent or decided.
func keyDeriver(store firewall.Store, idempotency secret, flags *flag.FlagSet, files *actionFiles, demo bool) (*firewall.Service, error) {
	dir, err := actionsDirectory(flags, *files.dir)
	if err != nil {
		return nil, err
	}
	var engines []*policy.Engine
	if dir == "" {
		engine, _, err := compileFiles(*files.definition, *files.policy)
		if err != nil {
			return nil, err
		}
		engines = append(engines, engine)
	} else {
		times, err := loadTiming()
		if err != nil {
			return nil, err
		}
		channels, err := parseNotifyChannels(os.Getenv("ACTION_FIREWALL_NOTIFY_CHANNELS"))
		if err != nil {
			return nil, err
		}
		bundles, err := loadBundles(dir, bundleSettings{Timing: times, Demo: demo, FactToken: demoFactToken(demo),
			Channels: channelNames(channels, demo), ChannelConfigs: channels,
			Note: func(string) {}})
		if err != nil {
			return nil, err
		}
		for _, b := range bundles {
			engines = append(engines, b.Engine)
		}
	}
	names := slices.Clone(demoChannels)
	for _, engine := range engines {
		names = append(names, engine.NotifyChannels()...)
	}
	nobody, err := notify.NewPreviewDispatcher(names)
	if err != nil {
		return nil, err
	}
	svc, err := firewall.New(firewall.Config{Store: store, ChannelNotifier: nobody, Queued: true, WithoutWorker: true, DemoMode: demo,
		IdempotencySecret: idempotency.Current, PreviousIdempotencySecret: idempotency.Previous})
	if err != nil {
		return nil, err
	}
	for _, engine := range engines {
		if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Facts: facts.HTTPProvider{}}); err != nil {
			return nil, err
		}
	}
	if !demo {
		return svc, nil
	}
	return svc, errors.Join(registerDemoSettlement(svc, "", "", nil), registerDemoSQL(svc, "", "", nil), registerDemoCIMerge(svc, "", "", nil))
}

// actionFiles are the flags that say which tools there are.
type actionFiles struct{ definition, policy, watches, dir *string }

func addActionFlags(flags *flag.FlagSet) *actionFiles {
	return &actionFiles{
		definition: flags.String("definition", envOr("ACTION_FIREWALL_DEFINITION_PATH", "examples/refund-demo/action-definition.yaml"), "action definition YAML"),
		policy:     flags.String("policy", envOr("ACTION_FIREWALL_POLICY_PATH", "policies/refund.yaml"), "policy YAML"),
		watches:    flags.String("watches", os.Getenv("ACTION_FIREWALL_WATCHES_PATH"), "optional watches YAML (single-tool mode)"),
		dir:        flags.String("actions-dir", os.Getenv("ACTION_FIREWALL_ACTIONS_DIR"), "directory of action bundles, instead of -definition and -policy"),
	}
}

func runWatch(args []string, out io.Writer) error {
	const usage = "usage:\n  action-firewall watch use-file -tenant TENANT TOOL -reason TEXT [-by NAME]\n  action-firewall watch reconcile -tenant TENANT [-limit N]"
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "use-file":
		flags := flag.NewFlagSet("watch use-file", flag.ContinueOnError)
		tenant := flags.String("tenant", "", "tenant ID whose active watch release should revert to disk file")
		reason := flags.String("reason", "", "why, for the audit log")
		by := flags.String("by", operatorName(), "who, for the audit log")
		fileVersion := flags.String("file-version", "watch-file", "watch_version label recorded for the file activation")
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		// flag stops at TOOL. Accept both the documented trailing flags
		// and the flags-first form used by scripts.
		tool := strings.TrimSpace(flags.Arg(0))
		if tool == "" {
			return errors.New(usage)
		}
		if err := flags.Parse(flags.Args()[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if flags.NArg() != 0 || strings.TrimSpace(*tenant) == "" || strings.TrimSpace(*reason) == "" || strings.TrimSpace(*by) == "" {
			return errors.New(usage)
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		db, err := openDatabase(ctx)
		if err != nil {
			return err
		}
		defer db.Close()
		store := mysql.New(db)
		head, found, err := store.WatchHead(ctx, strings.TrimSpace(*tenant), tool)
		if err != nil {
			return err
		}
		if !found || head.ReleaseID == "" {
			return fmt.Errorf("no online watch release is active for tenant %s tool %s", *tenant, tool)
		}
		next, _, err := firewall.UseWatchFile(ctx, store, ports.UseWatchFileInput{
			TenantID:         strings.TrimSpace(*tenant),
			ToolName:         tool,
			ExpectedSeq:      head.Seq,
			FileWatchVersion: strings.TrimSpace(*fileVersion),
			ActivatedBy:      strings.TrimSpace(*by),
			Reason:           strings.TrimSpace(*reason),
			Now:              time.Now().UTC(),
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "tenant %s tool %s uses its watches.yaml file again (seq %d)\n", next.TenantID, next.ToolName, next.Seq)
		return nil

	case "reconcile":
		flags := flag.NewFlagSet("watch reconcile", flag.ContinueOnError)
		tenant := flags.String("tenant", "", "tenant ID whose sealed audit watch_hits should be reconciled into action_alerts")
		limit := flags.Int("limit", 200, "maximum evaluated audit events to scan (1..1000)")
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if flags.NArg() != 0 || strings.TrimSpace(*tenant) == "" || *limit < 1 || *limit > 1000 {
			return errors.New(usage)
		}
		demo := demoModeSet()
		idem, err := loadSecret("ACTION_FIREWALL_IDEMPOTENCY_SECRET", "", demo)
		if err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		db, err := openDatabase(ctx)
		if err != nil {
			return err
		}
		defer db.Close()
		// keyDeriver deliberately installs a preview-only dispatcher. Recovery
		// needs the actual channel permissions, but must only enqueue messages.
		channels, err := parseNotifyChannels(os.Getenv("ACTION_FIREWALL_NOTIFY_CHANNELS"))
		if err != nil {
			return err
		}
		if demo && len(channels) == 0 {
			channels = demoChannelConfigs()
		}
		reg, err := notify.NewRegistry(channels)
		if err != nil {
			return err
		}
		dispatcher := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg,
			ShadowNotify: shadowNotificationsEnabled()})
		defer dispatcher.Close(context.Background())
		svc, err := firewall.New(firewall.Config{Store: mysql.New(db), ChannelNotifier: dispatcher,
			Queued: true, WithoutWorker: true, DemoMode: demo,
			IdempotencySecret: idem.Current, PreviousIdempotencySecret: idem.Previous})
		if err != nil {
			return err
		}
		n, err := svc.ReconcileWatchAlerts(ctx, strings.TrimSpace(*tenant), *limit)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "reconciled %d watch alert action(s) for tenant %s\n", n, strings.TrimSpace(*tenant))
		return nil

	default:
		return errors.New(usage)
	}
}
