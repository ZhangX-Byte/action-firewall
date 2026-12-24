package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

const (
	firstSecret  = "0123456789abcdef0123456789abcdef" // of every rig
	secondSecret = "fedcba9876543210fedcba9876543210"
	thirdSecret  = "00000000000000001111111111111111"
)

// withSecrets is a process on the same store with other idempotency secrets.
func (r *rig) withSecrets(t *testing.T, current, previous string, exec executor.Executor) *rig {
	t.Helper()
	o := newRig(t, exec, nil, func(c *Config) {
		queuedMode(c)
		c.IdempotencySecret, c.PreviousIdempotencySecret = []byte(current), []byte(previous)
	})
	o.store, o.svc.store = r.store, r.store
	return o
}

func (r *rig) again(t *testing.T, target, amount, as string) Submission {
	t.Helper()
	req := rigRequest(target, amount)
	req.ActionID = as
	sub, err := r.svc.Submit(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func TestARotationOfTheIdempotencySecret(t *testing.T) {
	logBuffer(t)
	exec := &countingExec{}
	before := newQueuedRig(t, exec, nil)
	before.submit(t, "db1", "5")
	before.work(t) // done, and still blocks
	before.submit(t, "db2", "500")
	before.submit(t, "db3", "5") // permitted

	if err := before.withSecrets(t, secondSecret, "", exec).svc.CheckSlots(t.Context()); !errors.Is(err, ErrOrphanedSlots) ||
		!strings.Contains(err.Error(), keys.ID([]byte(firstSecret))) || strings.Contains(err.Error(), firstSecret) {
		t.Fatalf("too early: %v", err)
	}

	both := before.withSecrets(t, secondSecret, firstSecret, exec)
	if err := both.svc.CheckSlots(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"db1", "db2"} {
		amount := map[string]string{"db1": "5", "db2": "500"}[target]
		if sub := both.again(t, target, amount, "act_again"); !sub.Replayed || sub.ActionID != "act_"+target {
			t.Errorf("%s was submitted twice: %+v", target, sub)
		}
	}
	both.work(t) // takes the second slot of db3 as well
	both.wantState(t, "act_db3", staging.Succeeded, "")
	if sub := both.submit(t, "db4", "5"); sub.Intent.State != staging.Approved {
		t.Error(sub.Intent.State)
	}
	if sub := before.again(t, "db4", "5", "act_other"); !sub.Replayed {
		t.Error("a process with only the old secret does not see an action of one with both")
	}
	if err := before.approve(t, "act_db2", "ops", "bob"); err != nil { // tokens of both are the same here
		t.Error(err)
	}
	both.work(t)
	both.wantState(t, "act_db2", staging.Succeeded, "")

	report, err := both.svc.RekeySlots(t.Context(), nil)
	if err != nil || !report.Complete() || report.Converted == 0 {
		t.Fatalf("report = %+v, %v", report, err)
	}
	if again, err := both.svc.RekeySlots(t.Context(), nil); err != nil || !again.Complete() || again.Converted != 0 {
		t.Errorf("a second run = %+v, %v", again, err)
	}
	after := before.withSecrets(t, secondSecret, "", exec)
	if err := after.svc.CheckSlots(t.Context()); err != nil {
		t.Error(err)
	}
	for target, amount := range map[string]string{"db1": "5", "db2": "500", "db3": "5", "db4": "5"} {
		if sub := after.again(t, target, amount, "act_late"); !sub.Replayed || sub.ActionID != "act_"+target {
			t.Errorf("%s was submitted twice after the rotation: %s %s", target, sub.ActionID, sub.Intent.State)
		}
	}
	if _, err := after.svc.RekeySlots(t.Context(), nil); !errors.Is(err, ErrNoRotation) {
		t.Errorf("without a previous secret: %v", err)
	}
	if exec.calls != 4 { // each action once
		t.Errorf("%d executions", exec.calls)
	}
}

// A slot whose key cannot be derived is counted, never guessed.
func TestRekeySlotsReportsWhatItCannotConvert(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	r.submit(t, "db1", "500")
	r.submit(t, "db2", "500")
	if _, err := r.svc.Reject(t.Context(), "acme", "act_db2", "bob", "no"); err != nil {
		t.Fatal(err)
	}
	third := r.withSecrets(t, thirdSecret, "", exec)
	third.submit(t, "db3", "500")

	both := r.withSecrets(t, secondSecret, firstSecret, exec)
	def := both.reg().Engine.Definition()
	def.Idempotency.Scope = envelope.ScopeActor
	both.useDefinition(t, def, rigPolicy, exec, nil)
	var told []string
	report, err := both.svc.RekeySlots(t.Context(), func(_, actionID string, outcome ports.RekeyOutcome) {
		told = append(told, actionID+" "+string(outcome))
	})
	if err != nil || report.Complete() || report.NoKey != 1 || report.Converted != 1 || !slices.Equal(report.Unknown, []string{keys.ID([]byte(thirdSecret))}) ||
		!slices.Equal(told, []string{"act_db1 NO_KEY"}) {
		t.Errorf("report = %+v, %v, told %v", report, err, told)
	}
}

func TestApprovalTokensDuringARotation(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	r.submit(t, "db1", "500")
	token, err := r.svc.IssueApprovalToken(t.Context(), "acme", "act_db1", "ops")
	if err != nil {
		t.Fatal(err)
	}
	cb := ApprovalCallback{TenantID: "acme", ActionID: "act_db1", ApprovedBy: "bob", Token: token}
	log, without := logBuffer(t), r.withSecrets(t, secondSecret, "", exec)
	if _, err := without.svc.Approve(t.Context(), cb); !errors.Is(err, staging.ErrInvalidToken) {
		t.Errorf("without the previous secret: %v", err)
	}
	if n := len(without.events("approval.invalid_token")); n != 1 || strings.Count(log.String(), "refused an approval token") != 1 {
		t.Errorf("%d events, log: %s", n, log)
	}
	// A broken link is no matter of secrets, and an action that does not exist has no events.
	broken, nowhere := cb, cb
	broken.Token += "x"
	nowhere.ActionID = "act_nowhere"
	for _, cb := range []ApprovalCallback{broken, nowhere} {
		if _, err := r.svc.Approve(t.Context(), cb); !errors.Is(err, staging.ErrInvalidToken) {
			t.Errorf("%+v: %v", cb, err)
		}
	}
	if n := len(r.events("approval.invalid_token")); n != 1 || strings.Count(log.String(), "refused an approval token") != 1 {
		t.Errorf("%d events, log: %s", n, log)
	}
	if _, err := r.withSecrets(t, secondSecret, firstSecret, exec).svc.Approve(t.Context(), cb); err != nil {
		t.Errorf("with the previous secret: %v", err)
	}
}

// Three rotations in a row. key_id names the newest secret that finds the holder, so the
// key of a slot itself may be older than both secrets of a process.
func TestRotationsInARow(t *testing.T) {
	const fourthSecret = "22222222222222223333333333333333"
	for name, open := range map[string]func(*testing.T) Store{
		"memory": func(*testing.T) Store { return memory.New() },
		"mysql":  privateMySQL,
	} {
		t.Run(name, func(t *testing.T) {
			log := logBuffer(t)
			exec, now := &countingExec{}, time.Now().UTC()
			clock := func() time.Time { return now }
			r := newQueuedRig(t, exec, nil)
			r.store.Store = open(t)
			r.svc.now = clock
			amounts := map[string]string{"done": "5", "waits": "500", "runs": "5"}
			r.submit(t, "done", amounts["done"])
			r.work(t)
			r.submit(t, "waits", amounts["waits"])
			r.submit(t, "runs", amounts["runs"])
			r.crash("SettleExecution")
			claimed, err := r.svc.Claim(t.Context(), 1)
			if err != nil || len(claimed) != 1 {
				t.Fatal(claimed, err)
			}
			_, _ = r.svc.Process(t.Context(), claimed[0])
			r.store.hook = nil
			r.wantState(t, "act_runs", staging.Executing, "")

			secrets := []string{firstSecret, secondSecret, thirdSecret, fourthSecret}
			last := r
			for i, secret := range secrets[1:] {
				before := secrets[i]
				both := r.withSecrets(t, secret, before, exec)
				both.svc.now = clock
				replays := func(p *rig, when string) {
					t.Helper()
					if err := p.svc.CheckSlots(t.Context()); err != nil {
						t.Errorf("rotation %d, %s: %v", i+1, when, err)
					}
					for target, amount := range amounts {
						if sub := p.again(t, target, amount, "act_again"); !sub.Replayed || sub.ActionID != "act_"+target {
							t.Errorf("rotation %d, %s: %s was submitted twice", i+1, when, target)
						}
					}
				}
				replays(both, "with both")
				report, err := both.svc.RekeySlots(t.Context(), func(_, id string, outcome ports.RekeyOutcome) { t.Errorf("rotation %d: %s %s", i+1, id, outcome) })
				if err != nil || !report.Complete() || report.Converted == 0 {
					t.Fatalf("rotation %d: %+v, %v", i+1, report, err)
				}
				if again, err := both.svc.RekeySlots(t.Context(), nil); err != nil || !again.Complete() || again.Converted != 0 {
					t.Errorf("rotation %d, a second run: %+v, %v", i+1, again, err)
				}
				replays(both, "after the conversion")
				last = r.withSecrets(t, secret, "", exec)
				last.svc.now = clock
				replays(last, "with the new one")
				if err := r.withSecrets(t, before, "", exec).svc.CheckSlots(t.Context()); !errors.Is(err, ErrOrphanedSlots) {
					t.Errorf("rotation %d: the old secret alone is accepted: %v", i+1, err)
				}
			}
			if strings.Contains(log.String(), "cannot derive the keys") {
				t.Errorf("log: %s", log)
			}
			// Everything goes on with the last secret.
			if err := last.approve(t, "act_waits", "ops", "bob"); err != nil {
				t.Fatal(err)
			}
			last.work(t)
			last.wantState(t, "act_waits", staging.Succeeded, "")
			now = now.Add(r.svc.executionTimeout + ports.ExecutionLeaseMargin + time.Minute)
			last.svc.Sweep(t.Context())
			last.wantState(t, "act_runs", staging.Unknown, ports.ReasonExecutionLeaseExpired)
			if exec.calls != 3 {
				t.Errorf("%d executions", exec.calls)
			}
		})
	}
}

// Two slots of which nobody knows that they belong together must not be handed to the
// store (mutant M29).
func TestSlotsOfAChangedDefinition(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	it := r.submit(t, "db1", "5").Intent
	var env envelope.ActionEnvelope
	if err := json.Unmarshal(it.ActionPayload, &env); err != nil {
		t.Fatal(err)
	}
	both := r.withSecrets(t, secondSecret, firstSecret, exec)
	def := both.reg().Engine.Definition()
	if slots, err := both.svc.slotsOf(it, env, def); err != nil || len(slots) != 2 || slots[1].Key != it.IdempotencyKey {
		t.Fatalf("slots = %+v, %v", slots, err)
	}
	def.Idempotency.Scope = envelope.ScopeActor
	if slots, err := both.svc.slotsOf(it, env, def); err != nil || slots != nil {
		t.Errorf("slots of another definition = %+v, %v", slots, err)
	}
}

// Whatever stays as it was needs the previous secret (mutant M31).
func TestWhenARotationIsComplete(t *testing.T) {
	for _, tc := range []struct {
		r    RekeyReport
		want bool
	}{
		{RekeyReport{Converted: 3, Current: 2, Moved: 1}, true},
		{RekeyReport{Converted: 3, NoKey: 1}, false},
		{RekeyReport{Converted: 3, Conflicts: 1}, false},
		{RekeyReport{Converted: 3, Unknown: []string{"k"}}, false},
	} {
		if tc.r.Complete() != tc.want {
			t.Errorf("%+v is complete: %v", tc.r, !tc.want)
		}
	}
}

// A downstream with a secret of the gateway could sign credentials for other tools,
// approvals or messages, or find out what others submit (mutant M22).
func TestABundleMayNotHaveAnySecretOfTheGateway(t *testing.T) {
	const shared, own = "44444444444444445555555555555555", "66666666666666667777777777777777"
	for name, set := range map[string]func(c *Config, current, previous []byte){
		"idempotency": func(c *Config, current, previous []byte) {
			c.IdempotencySecret, c.PreviousIdempotencySecret = current, previous
		},
		"approval": func(c *Config, current, previous []byte) {
			c.ApprovalSecret, c.PreviousApprovalSecret = current, previous
		},
		"credential": func(c *Config, current, previous []byte) {
			c.CredentialSecret, c.PreviousCredentialSecret = current, previous
		},
		"webhook": func(c *Config, current, previous []byte) {
			ring, err := keys.NewRing(current, previous)
			if err != nil {
				t.Fatal(err)
			}
			c.WebhookKeys = ring
		},
	} {
		for _, previous := range []bool{false, true} {
			current, former := []byte(shared), []byte(nil)
			if previous {
				current, former = []byte(secondSecret), []byte(shared)
			}
			r := newRig(t, &countingExec{}, nil, func(c *Config) {
				queuedMode(c)
				c.ApprovalSecret, c.CredentialSecret = []byte(thirdSecret), []byte(thirdSecret)
				set(c, current, former)
			})
			reg := r.reg()
			r.svc.tools.remove("run_change")
			b := bundle.Bundle{Engine: reg.Engine, Access: open(), Facts: &bundle.Facts{Protocol: facts.ProtocolV2, MaxAge: time.Minute},
				Executor: bundle.Executor{Protocol: executor.ProtocolV2, SecretEnv: "RUN_CHANGE_SECRET"}}
			for _, bundleSecrets := range [][2]string{{shared, ""}, {own, shared}} {
				ring, err := keys.NewRing([]byte(bundleSecrets[0]), []byte(bundleSecrets[1]))
				if err != nil {
					t.Fatal(err)
				}
				if err := r.svc.RegisterBundle(b, reg.Facts, reg.Executor, ring); err == nil || strings.Contains(err.Error(), shared) {
					t.Errorf("%s secret, previous: %v: %v", name, previous, err)
				}
			}
			ring, err := keys.NewRing([]byte(own), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.svc.RegisterBundle(b, reg.Facts, reg.Executor, ring); err != nil {
				t.Errorf("%s secret: a secret of its own: %v", name, err)
			}
		}
	}
}

func TestABundleSignsWithItsOwnSecret(t *testing.T) {
	var sent executor.Request
	exec := execFunc(func(_ context.Context, r executor.Request) (json.RawMessage, error) {
		sent = r
		return json.RawMessage(`{}`), nil
	})
	r := newQueuedRig(t, exec, nil)
	reg := r.reg()
	r.svc.tools.remove("run_change")
	b := bundle.Bundle{Engine: reg.Engine, Access: open(), Facts: &bundle.Facts{Protocol: facts.ProtocolV2, MaxAge: time.Minute},
		Executor: bundle.Executor{Protocol: executor.ProtocolV2, SecretEnv: "RUN_CHANGE_SECRET"}}
	ring, err := keys.NewRing([]byte(thirdSecret), nil)
	if err != nil {
		t.Fatal(err)
	}
	global, err := keys.NewRing([]byte(secondSecret), []byte(firstSecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.svc.RegisterBundle(b, reg.Facts, exec, nil); err == nil {
		t.Error("the secret of the gateway would sign for the tool, and nobody would notice")
	}
	if err := r.svc.RegisterBundle(b, reg.Facts, exec, global); err == nil || strings.Contains(err.Error(), firstSecret) {
		t.Errorf("a secret of the gateway was accepted: %v", err)
	}
	without := b
	without.Executor.SecretEnv = ""
	if err := r.svc.RegisterBundle(without, reg.Facts, exec, ring); err == nil {
		t.Error("a secret that the bundle does not name was accepted")
	}
	if err := r.svc.RegisterBundle(b, reg.Facts, exec, ring); err != nil {
		t.Fatal(err)
	}
	r.submit(t, "db1", "5")
	r.work(t)
	if _, err := executor.VerifyCredential([]byte(thirdSecret), sent.Credential, time.Now()); err != nil || sent.CredentialKeyID != ring.Current().ID() {
		t.Errorf("credential of key %s: %v", sent.CredentialKeyID, err)
	}
	if got := r.svc.KeyIDs()["credential of run_change"]; !slices.Equal(got, []string{ring.Current().ID()}) {
		t.Errorf("key ids = %v", got)
	}
	// A release changes the policy and not the secret.
	r.activate(t, allAllowed)
	r.submit(t, "db2", "500")
	r.work(t)
	if sent.Envelope.ActionID != "act_db2" || sent.CredentialKeyID != ring.Current().ID() {
		t.Errorf("%s is signed with %s", sent.Envelope.ActionID, sent.CredentialKeyID)
	}
}
