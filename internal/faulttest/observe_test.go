package faulttest

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Whether a policy had been replaced when a transaction began cannot be seen
// afterwards: the program stores the times of its own clocks. So the database itself
// keeps a record, in the same transactions. It has what the policy of the tool was at
// that moment, whatever the program believed.
var observers = []string{
	`CREATE TABLE seen (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  what VARCHAR(16) NOT NULL,
  action_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  policy_version VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  round INT NOT NULL,
  state VARCHAR(32) NOT NULL,
  seq BIGINT NULL,
  release_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
  current_version VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL
)`,
	`CREATE TRIGGER seen_first AFTER INSERT ON policy_versions FOR EACH ROW ` + observe("announced", "''", "NEW.policy_version", "0", "''", "NEW.tool_name"),
	`CREATE TRIGGER seen_again AFTER UPDATE ON policy_versions FOR EACH ROW ` + observe("announced", "''", "NEW.policy_version", "0", "''", "NEW.tool_name"),
	`CREATE TRIGGER seen_stored AFTER INSERT ON action_intents FOR EACH ROW ` + observeAction("stored"),
	`CREATE TRIGGER seen_changed AFTER UPDATE ON action_intents FOR EACH ROW
BEGIN
  IF NEW.policy_version <> OLD.policy_version THEN ` + observeAction("changed") + `; END IF;
  -- A test that makes a deadline pass changes nothing else.
  IF NEW.expires_at <> OLD.expires_at AND (NEW.version <> OLD.version OR NOT NEW.next_run_at <=> OLD.next_run_at)
    AND (OLD.state = 'PENDING_APPROVAL' AND NEW.state = 'PENDING_APPROVAL' OR OLD.state = 'RECHECKING' AND NEW.state = 'APPROVED')
  THEN ` + observeAction("prolonged") + `; END IF;
END`,
	`CREATE TRIGGER seen_sent AFTER INSERT ON execution_attempts FOR EACH ROW
INSERT INTO seen (what, action_id, policy_version, round, state, seq, release_id, current_version)
SELECT 'sent', i.action_id, i.policy_version, i.approval_round, i.state, h.seq, h.release_id, ` + currentVersion("i.tool_name") + `
FROM action_intents i JOIN policy_heads h USING (tool_name) WHERE i.tenant_id = NEW.tenant_id AND i.action_id = NEW.action_id`,
}

func currentVersion(tool string) string {
	return `(SELECT policy_version FROM policy_versions WHERE tool_name = ` + tool + ` ORDER BY current_since DESC LIMIT 1)`
}

func observe(what, action, version, round, state, tool string) string {
	return `INSERT INTO seen (what, action_id, policy_version, round, state, seq, release_id, current_version) VALUES ('` + what + `', ` +
		strings.Join([]string{action, version, round, state}, ", ") + `, (SELECT seq FROM policy_heads WHERE tool_name = ` + tool + `),
  (SELECT release_id FROM policy_heads WHERE tool_name = ` + tool + `), ` + currentVersion(tool) + `)`
}

func observeAction(what string) string {
	return observe(what, "NEW.action_id", "NEW.policy_version", "NEW.approval_round", "NEW.state", "NEW.tool_name")
}

type observation struct {
	What, Action, Version, State string
	Round                        uint32
	Seq                          uint64
	Release, Current             string
}

func (in *install) seen() (out []observation) {
	in.t.Helper()
	rows, err := in.db.Query(`SELECT what, action_id, policy_version, state, round, COALESCE(seq, 0), COALESCE(release_id, ''), COALESCE(current_version, '') FROM seen ORDER BY id`)
	if err != nil {
		in.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var o observation
		if err := rows.Scan(&o.What, &o.Action, &o.Version, &o.State, &o.Round, &o.Seq, &o.Release, &o.Current); err != nil {
			in.t.Fatal(err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		in.t.Fatal(err)
	}
	return out
}

// verifyPolicies: every decision was made under the policy that was active when it was
// stored, and only a process with the current version has replaced one. While no release is
// active each process has its own files. One without a worker does not announce them.
func (in *install) verifyPolicies(intents []staging.Intent) {
	in.t.Helper()
	seen := in.seen()
	// The versions that each release has had; "" stands for the files. With other limits
	// a release has another version than in its validation.
	versions := map[string][]string{"": slices.Clone(in.files)}
	rows, err := in.db.Query(`SELECT release_id, state, COALESCE(policy_version, '') FROM policy_releases`)
	if err != nil {
		in.t.Fatal(err)
	}
	defer rows.Close()
	var active []string
	for rows.Next() {
		var id, state, version string
		if err := rows.Scan(&id, &state, &version); err != nil {
			in.t.Fatal(err)
		}
		if versions[id] = append(versions[id], version); state == string(release.Active) {
			active = append(active, id)
		}
	}
	if err := rows.Err(); err != nil {
		in.t.Fatal(err)
	}
	for _, o := range seen {
		if o.What == "announced" {
			versions[o.Release] = append(versions[o.Release], o.Version)
		}
	}
	first := map[string]observation{}
	for _, o := range seen {
		switch {
		case o.What == "announced":
			continue
		case o.What == "prolonged":
			in.t.Errorf("%s has got more time in %s", o.Action, o.State)
		case !slices.Contains(versions[o.Release], o.Version):
			in.t.Errorf("%s was %s under %s, which was not the policy after activation %d", o.Action, o.What, o.Version, o.Seq)
		case o.What == "changed" && o.Version != o.Current:
			in.t.Errorf("%s was given the version %s, but the current one was %s", o.Action, o.Version, o.Current)
		}
		if o.What == "stored" {
			first[o.Action] = o
		}
		if o.What == "sent" {
			in.verifyPermit(o)
		}
	}
	for _, it := range intents {
		in.verifyRounds(it, first[it.ActionID].State == string(staging.PendingApproval))
	}

	heads, err := in.store.PolicyHeads(context.Background(), []string{"refund_order"})
	if err != nil {
		in.t.Fatal(err)
	}
	activations, err := in.store.ListActivations(context.Background(), "refund_order", ports.MaxBatch)
	if err != nil {
		in.t.Fatal(err)
	}
	last := ""
	for i, a := range activations { // the latest one first
		if want := heads[0].Seq - uint64(i); a.Seq != want {
			in.t.Errorf("activation %d has the seq %d", want, a.Seq)
		}
	}
	if len(activations) > 0 {
		last = activations[0].ReleaseID
	}
	if last != heads[0].ReleaseID || uint64(len(activations)) != heads[0].Seq || strings.Join(active, " ") != last {
		in.t.Errorf("the head is at %d %q, the last of %d activations was %q, and active are %q", heads[0].Seq, heads[0].ReleaseID, len(activations), last, active)
	}
	records, err := in.store.AuditChain(context.Background(), release.AuditTenant, release.AuditAction("refund_order"), 0, ports.MaxBatch)
	if err != nil {
		in.t.Fatal(err)
	}
	told := map[uint64]int{}
	for _, r := range records {
		if ev := in.event(r); slices.Contains([]string{"policy.activated", "policy.rolled_back", "policy.files_restored"}, ev.EventType) {
			told[number(ev.Details["seq"])]++
		}
	}
	for _, a := range activations {
		if told[a.Seq] != 1 {
			in.t.Errorf("the audit log tells %d times of activation %d", told[a.Seq], a.Seq)
		}
	}
}

func number(v any) uint64 {
	var n uint64
	_ = json.Unmarshal([]byte(toJSON(v)), &n)
	return n
}

func (in *install) event(r audit.Record) audit.Event {
	in.t.Helper()
	ev, err := r.Event()
	if err != nil {
		in.t.Errorf("event %d of %s: %v", r.Seq, r.ActionID, err)
	}
	return ev
}

// routeOf names who has to approve what a rule finds. Every policy of these tests uses
// the ids like this.
var routeOf = map[string]string{"approval": "finance", "daily-free": "finance", "high-value": "security"}

// verifyPermit: whoever had to agree to an execution did so in its last round and under
// the policy that sent it.
func (in *install) verifyPermit(o observation) {
	in.t.Helper()
	records, err := in.store.AuditChain(context.Background(), tenant, o.Action, 0, ports.MaxBatch)
	if err != nil {
		in.t.Fatal(err)
	}
	released := map[string]bool{}
	var allowed audit.Event
	for _, r := range records {
		switch ev := in.event(r); ev.EventType {
		case "quarantine.reviewed":
			released[ev.PolicyVersion] = true
		case "recheck.allowed":
			allowed = ev
		}
	}
	var details struct {
		Hits []struct {
			RuleID   string `json:"rule_id"`
			Decision string
		}
	}
	if err := json.Unmarshal([]byte(toJSON(allowed.Details)), &details); err != nil || len(details.Hits) == 0 || allowed.PolicyVersion != o.Version {
		in.t.Errorf("%s was sent under %s after this recheck: %+v (%v)", o.Action, o.Version, allowed, err)
	}
	for _, hit := range details.Hits {
		switch hit.Decision {
		case "allow":
		case "approve":
			route, known := routeOf[hit.RuleID]
			if n := in.number(`SELECT COUNT(*) FROM approval_grants WHERE action_id = ? AND route_id = ? AND round = ? AND policy_version = ?`,
				o.Action, route, o.Round, o.Version); !known || n != 1 {
				in.t.Errorf("%s was sent in round %d, but %s has given %d approvals", o.Action, o.Round, hit.RuleID, n)
			}
		case "quarantine":
			if !released[o.Version] {
				in.t.Errorf("%s was sent, but nobody has released what %s found", o.Action, hit.RuleID)
			}
		default:
			in.t.Errorf("%s was sent although %s says %s", o.Action, hit.RuleID, hit.Decision)
		}
	}
}

// verifyRounds: people were asked exactly once in each round.
func (in *install) verifyRounds(it staging.Intent, askedFirst bool) {
	in.t.Helper()
	want := map[uint32]int{}
	for round := uint32(1); round <= it.ApprovalRound; round++ {
		if round > 1 || askedFirst {
			want[round] = 1
		}
	}
	got := map[uint32]int{}
	rows, err := in.db.Query(`SELECT JSON_EXTRACT(payload, '$.round') FROM outbox_events WHERE action_id = ? AND kind = 'approval'`, it.ActionID)
	if err != nil {
		in.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var round uint32
		if err := rows.Scan(&round); err != nil {
			in.t.Fatal(err)
		}
		got[round]++
	}
	if err := rows.Err(); err != nil {
		in.t.Fatal(err)
	}
	if toJSON(got) != toJSON(want) {
		in.t.Errorf("%s is in round %d, and people were asked %v times by round, want %v", it.ActionID, it.ApprovalRound, got, want)
	}
}

// verifySlots: a process with the present secrets finds every action that blocks others,
// and each slot says truly which secret finds its holder.
func (in *install) verifySlots(intents []staging.Intent) {
	in.t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(in.read(definitionFile)), func(string) bool { return true })
	if err != nil {
		in.t.Fatal(err)
	}
	type slot struct{ holder, keyID string }
	slots := map[string]slot{}
	rows, err := in.db.Query(`SELECT idempotency_key, COALESCE(current_action_id, ''), COALESCE(key_id, '') FROM idempotency_slots WHERE tenant_id = ?`, tenant)
	if err != nil {
		in.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var s slot
		if err := rows.Scan(&key, &s.holder, &s.keyID); err != nil {
			in.t.Fatal(err)
		}
		slots[key] = s
	}
	if err := rows.Err(); err != nil {
		in.t.Fatal(err)
	}
	for _, it := range intents {
		if it.State == staging.Rejected && it.Version == 0 {
			continue // it never had one
		}
		var env envelope.ActionEnvelope
		if err := json.Unmarshal(it.ActionPayload, &env); err != nil {
			in.t.Fatal(err)
		}
		held, found, keyIDs := map[string]bool{}, false, map[string]bool{}
		for _, secret := range in.secrets {
			key, err := env.IdempotencyKey([]byte(secret), def)
			if err != nil {
				in.t.Fatal(err)
			}
			if s := slots[key]; s.holder == it.ActionID {
				id := keys.ID([]byte(secret))
				held[id], keyIDs[s.keyID] = true, true
				found = found || slices.Contains(in.present, secret)
				delete(slots, key)
			}
		}
		if staging.ReleasesIdempotencySlot(it.State, it.FailureClass) {
			continue // somebody else may have it now
		}
		if !found {
			in.t.Errorf("%s is %s, but holds none of its slots under the present secrets", it.ActionID, it.State)
		}
		for id := range keyIDs {
			if !held[id] {
				in.t.Errorf("a slot of %s names the secret %s, which does not find it", it.ActionID, id)
			}
		}
	}
	for key, s := range slots {
		if s.holder != "" {
			in.t.Errorf("the slot %s is held by %s, which has another key", key, s.holder)
		}
	}
}

// useSecrets sets the idempotency secrets of the processes that are started from now on.
func (in *install) useSecrets(current, previous string) {
	const name = "ACTION_FIREWALL_IDEMPOTENCY_SECRET"
	in.env = append(in.env[:len(in.env):len(in.env)], name+"="+current, name+"_PREVIOUS="+previous)
	in.present = nil
	for _, secret := range []string{current, previous} {
		if secret == "" {
			continue
		}
		if in.present = append(in.present, secret); !slices.Contains(in.secrets, secret) {
			in.secrets = append(in.secrets, secret)
		}
	}
}

// ---------------------------------------------------------------------------

// waitsForLock waits until n transactions of this installation wait for a lock.
func (in *install) waitsForLock(n int) {
	in.t.Helper()
	eventually(in.t, 10*time.Second, "somebody waits for a lock", func() error {
		// InnoDB keeps its answer for as long as somebody asks more often than every 100ms.
		time.Sleep(150 * time.Millisecond)
		if got := in.number(`SELECT COUNT(*) FROM information_schema.innodb_trx t JOIN performance_schema.processlist p ON p.id = t.trx_mysql_thread_id
WHERE t.trx_state = 'LOCK WAIT' AND p.db = DATABASE()`); got < n {
			return fmt.Errorf("%d transactions wait", got)
		}
		return nil
	})
}
