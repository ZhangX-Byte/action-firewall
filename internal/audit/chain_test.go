package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

func chainEvent(eventType string) Event {
	return Event{
		EventID: "evt_" + eventType, EventType: eventType, TenantID: "tenant_a", ActionID: "act_1",
		OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.FixedZone("CST", 8*3600)),
		Details:    map[string]any{"z": 1, "a": "<审批>"},
	}
}

func seal(t *testing.T, types ...string) []Record {
	t.Helper()
	var out []Record
	var head ChainHead
	for _, eventType := range types {
		r, err := Seal(head, chainEvent(eventType))
		if err != nil {
			t.Fatal(err)
		}
		out, head = append(out, r), r.Head()
	}
	return out
}

// The hash rule is a contract: changing it needs a new format version.
func TestSealFormat(t *testing.T) {
	records := seal(t, "one", "two")
	const payload = `{"action_id":"act_1","details":{"a":"\u003c审批\u003e","z":1},"event_id":"evt_one","event_type":"one",` +
		`"occurred_at":"2026-01-01T19:04:05.123456Z","tenant_id":"tenant_a"}`
	first, second := records[0], records[1]
	if string(first.Payload) != payload {
		t.Fatalf("payload = %s", first.Payload)
	}
	genesis := strings.Repeat("0", 64)
	sum := sha256.Sum256([]byte("1" + genesis + payload))
	if first.Seq != 1 || first.PrevHash != genesis || first.EventHash != hex.EncodeToString(sum[:]) || first.FormatVersion != 1 {
		t.Fatalf("first record = %+v", first)
	}
	if second.Seq != 2 || second.PrevHash != first.EventHash {
		t.Fatalf("second record = %+v", second)
	}
	if ev, err := first.Event(); err != nil || ev.EventHash != first.EventHash || !ev.OccurredAt.Equal(first.OccurredAt) ||
		ev.Details["a"] != "<审批>" {
		t.Fatalf("Event = %+v, %v", ev, err)
	}
}

// Computed with sha256sum, not with this package.
func TestChainHashGoldenValues(t *testing.T) {
	const first = "ef2f4d2deddb0e6fa7e607d4dc706ef8d0bd627f525fe6ec820348d8d9182dd1"
	if ZeroHash != strings.Repeat("0", 64) {
		t.Fatalf("ZeroHash = %s", ZeroHash)
	}
	if got := ChainHash(1, ZeroHash, []byte(`{"a":1}`)); got != first {
		t.Errorf("first hash = %s, want %s", got, first)
	}
	if got := ChainHash(1, first, []byte(`{"a":"审批"}`)); got != "efd2fea1a078bb9d0966ca540249dbee04dd136d621e023aab9da54abba0e56b" {
		t.Errorf("second hash = %s", got)
	}
	if got := ChainHash(2, ZeroHash, []byte(`{"a":1}`)); got == first {
		t.Error("the format version is not part of the hash")
	}
}

func TestCanonicalGoldenValue(t *testing.T) {
	type nested struct {
		ZField int64   `json:"z_field"`
		AField float64 `json:"a_field"`
	}
	ev := Event{
		EventID: "evt_1", EventType: "action.executed", TenantID: "tenant_a", ActionID: "act_1", ActorID: "user_1",
		SubjectID: "sub_1", AgentID: "agent_1", TraceID: "trc_1", Tool: "refund_order", State: "SUCCEEDED", Decision: "allow",
		Reason: "sent with Bearer abcdefghijkl", MatchedRules: []string{"b", "a"}, TokenID: "apr_1", TokenHash: "h1",
		PolicyVersion: "v1", ActionHash: "h2", FactHash: "h3", EventHash: "never part of the payload",
		OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.FixedZone("CST", 8*3600)),
		Details: map[string]any{
			"struct": nested{ZField: math.MaxInt64, AField: 0.1}, "big": uint64(math.MaxUint64), "beyond_float": int64(1<<53 + 1),
			"decimal": json.Number("12345678901234567890.123456789"), "raw": json.RawMessage(`{ "z": 1.0, "a": [9007199254740993, null, true] }`),
			"note": []string{"password=hunter2"}, "text": "tab\t\"quote\" <b>&\u2028 审批",
		},
	}
	const want = `{"action_hash":"h2","action_id":"act_1","actor_id":"user_1","agent_id":"agent_1","decision":"allow",` +
		`"details":{"beyond_float":9007199254740993,"big":18446744073709551615,"decimal":12345678901234567890.123456789,"note":["password=[REDACTED]"],` +
		`"raw":{"a":[9007199254740993,null,true],"z":1.0},"struct":{"a_field":0.1,"z_field":9223372036854775807},` +
		`"text":"tab\t\"quote\" \u003cb\u003e\u0026\u2028 审批"},` +
		`"event_id":"evt_1","event_type":"action.executed","fact_snapshot_hash":"h3","matched_rules":["b","a"],` +
		`"occurred_at":"2026-01-01T19:04:05.123456Z","policy_version":"v1","reason_code":"sent with Bearer [REDACTED]","state":"SUCCEEDED",` +
		`"subject_id":"sub_1","tenant_id":"tenant_a","token_hash":"h1","token_id":"apr_1","tool":"refund_order","trace_id":"trc_1"}`
	got, err := Canonical(ev)
	if err != nil || string(got) != want {
		t.Fatalf("Canonical = %s, %v\nwant %s", got, err, want)
	}
	// What was stored can be read, shown and sealed again without a change.
	var back Event
	if back, err = (Record{Payload: got}).Event(); err != nil {
		t.Fatal(err)
	}
	if again, err := Canonical(back); err != nil || string(again) != want {
		t.Fatalf("Canonical of the decoded event = %s, %v", again, err)
	}
}

func TestCanonicalIgnoresFieldAndMapOrder(t *testing.T) {
	type ab struct{ A, B int }
	type ba struct{ B, A int }
	ev := chainEvent("x")
	want := ""
	for i := range 50 {
		details := map[string]any{}
		for j := range 20 {
			details[string(rune('a'+(i+j)%20))] = (i + j) % 20
		}
		details["s"] = any(ab{1, 2})
		if i%2 == 1 {
			details["s"] = ba{2, 1}
		}
		ev.Details = details
		got, err := Canonical(ev)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			want = string(got)
		}
		if string(got) != want {
			t.Fatalf("round %d: %s\nwant %s", i, got, want)
		}
	}
	ev.Details = map[string]any{"x": math.NaN()}
	if got, err := Canonical(ev); err == nil {
		t.Fatalf("NaN became %s", got)
	}
}

func TestSealRefusesUnusableEvents(t *testing.T) {
	secret, noTime, noType, otherChain := chainEvent("x"), chainEvent("x"), chainEvent(""), chainEvent("x")
	secret.Details = map[string]any{"approval_token": "abc"}
	noTime.OccurredAt = time.Time{}
	otherChain.ActionID = "act_2"
	head := seal(t, "one")[0].Head()
	for name, ev := range map[string]Event{"secret": secret, "no time": noTime, "no type": noType, "other chain": otherChain} {
		if r, err := Seal(head, ev); err == nil {
			t.Errorf("%s was sealed: %+v", name, r)
		}
	}
	if _, err := Seal(head, secret); !errors.Is(err, ErrSensitiveField) {
		t.Errorf("a sensitive field must be reported as such, got %v", err)
	}
	anonymous := chainEvent("x")
	anonymous.EventID = ""
	a, errA := Seal(head, anonymous)
	b, errB := Seal(head, anonymous)
	if errA != nil || errB != nil || a.EventID == "" || a.EventID == b.EventID {
		t.Errorf("generated ids %q and %q, %v, %v", a.EventID, b.EventID, errA, errB)
	}
}

func TestVerifyChainDetectsTampering(t *testing.T) {
	intact := seal(t, "one", "two", "three")
	head, err := VerifyChain(ChainHead{}, intact)
	if err != nil || head != intact[2].Head() {
		t.Fatalf("VerifyChain = %+v, %v", head, err)
	}
	// Page by page gives the same answer.
	half, err := VerifyChain(ChainHead{}, intact[:1])
	if err != nil {
		t.Fatal(err)
	}
	if head, err := VerifyChain(half, intact[1:]); err != nil || head.Seq != 3 {
		t.Fatalf("second page = %+v, %v", head, err)
	}

	recompute := func(r *Record) { r.EventHash = ChainHash(r.FormatVersion, r.PrevHash, r.Payload) }
	for _, tc := range []struct {
		name   string
		kind   BreakKind
		seq    uint64
		tamper func([]Record) []Record
	}{
		{"payload", BreakEdited, 2, func(r []Record) []Record {
			r[1].Payload = []byte(strings.Replace(string(r[1].Payload), "two", "TWO", 1))
			return r
		}},
		{"payload with a new hash", BreakLink, 3, func(r []Record) []Record {
			r[1].Payload = []byte(strings.Replace(string(r[1].Payload), `"z":1`, `"z":2`, 1))
			recompute(&r[1])
			return r
		}},
		{"payload that is no event", BreakEdited, 3, func(r []Record) []Record {
			r[2].Payload = []byte(`[]`)
			recompute(&r[2])
			return r
		}},
		{"event_type", BreakEdited, 2, func(r []Record) []Record { r[1].EventType = "other"; return r }},
		{"event_id", BreakEdited, 2, func(r []Record) []Record { r[1].EventID = "other"; return r }},
		{"occurred_at", BreakEdited, 2, func(r []Record) []Record { r[1].OccurredAt = r[1].OccurredAt.Add(time.Second); return r }},
		{"event_hash", BreakEdited, 3, func(r []Record) []Record { r[2].EventHash = strings.Repeat("a", 64); return r }},
		{"prev_hash", BreakLink, 2, func(r []Record) []Record { r[1].PrevHash = ZeroHash; return r }},
		{"format_version", BreakFormat, 2, func(r []Record) []Record { r[1].FormatVersion = 2; return r }},
		{"moved to another action", BreakEdited, 1, func(r []Record) []Record {
			for i := range r {
				r[i].ActionID = "act_2"
			}
			return r
		}},
		{"one record of another action", BreakLink, 2, func(r []Record) []Record { r[1].ActionID = "act_2"; return r }},
		{"removed in the middle", BreakGap, 3, func(r []Record) []Record { return append(r[:1], r[2]) }},
		{"removed at the start", BreakGap, 2, func(r []Record) []Record { return r[1:] }},
		{"removed and renumbered", BreakLink, 1, func(r []Record) []Record { r = r[1:]; r[0].Seq, r[1].Seq = 1, 2; return r }},
		{"swapped", BreakReorder, 3, func(r []Record) []Record { r[1], r[2] = r[2], r[1]; return r }},
		{"swapped and renumbered", BreakLink, 2, func(r []Record) []Record {
			r[1], r[2] = r[2], r[1]
			r[1].Seq, r[2].Seq = 2, 3
			return r
		}},
		{"repeated at the end", BreakReorder, 3, func(r []Record) []Record { return append(r, r[2]) }},
		{"repeated", BreakReorder, 1, func(r []Record) []Record { return []Record{r[0], r[0], r[1]} }},
	} {
		tampered := tc.tamper(slices.Clone(intact))
		_, err := VerifyChain(ChainHead{}, tampered)
		var broken *BreakError
		if !errors.Is(err, ErrBrokenChain) || !errors.As(err, &broken) || broken.Kind != tc.kind || broken.Seq != tc.seq {
			t.Errorf("%s: got %v, want a %s at seq %d", tc.name, err, tc.kind, tc.seq)
		}
	}
}
