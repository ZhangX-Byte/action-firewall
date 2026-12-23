package facts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

var observed = time.Date(2026, 12, 22, 1, 2, 3, 456000000, time.UTC)

// queryV2 is what the firewall asks: it tells every provider everything, whatever
// the protocol of the endpoint is.
func queryV2() Query {
	return Query{
		TenantID: "tenant_a", Target: envelope.TargetRef{Type: "order", ID: "order:1"},
		RequestedFacts: []string{"owner_id", "paid_amount"}, ActionID: "act_1",
		ActionHash: "hash_1", Tool: envelope.ToolRef{Name: "refund_order", Version: "2"},
		Arguments: json.RawMessage(`{"amount":9007199254740993,"note":"private <b>","currency":"CNY"}`),
	}
}

// exchange records the request of a provider and gives a fixed answer.
type exchange struct {
	request *http.Request
	body    string
	answer  string
}

func (x *exchange) client() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		x.request, x.body = r, string(raw)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(x.answer))}, err
	})}
}

func (x *exchange) provider(protocol string) HTTPProvider {
	return HTTPProvider{Client: x.client(), Endpoint: "http://facts.test/facts", Token: "tok_1", Protocol: protocol,
		Rules: Rules{MaxAge: time.Minute, MaxSkew: 5 * time.Second, RequireAll: true}, Now: func() time.Time { return observed }}
}

// The bytes were recorded from v0.4.0. Section 12 of ADR 0001 allows no change.
func TestRequestsOfV1AreThoseOfV04(t *testing.T) {
	odd := Query{TenantID: "a<&>\u2028\u00e9", Target: envelope.TargetRef{Type: "t", ID: "\x00\xff\"\\"}, ActionHash: "h", Arguments: json.RawMessage(`{}`)}
	for _, tc := range []struct {
		q    Query
		want string
	}{
		{queryV2(), `{"tenant_id":"tenant_a","target":{"type":"order","id":"order:1"},"requested_facts":["owner_id","paid_amount"],"action_id":"act_1"}`},
		{odd, "{\"tenant_id\":\"a\\u003c\\u0026\\u003e\\u2028é\",\"target\":{\"type\":\"t\",\"id\":\"\\u0000\\ufffd\\\"\\\\\"},\"requested_facts\":null,\"action_id\":\"\"}"},
	} {
		for _, protocol := range []string{"", ProtocolV1} {
			var x exchange
			p := x.provider(protocol)
			p.SendArguments = []string{"amount"}
			_, _ = p.Fetch(context.Background(), tc.q)
			header := http.Header{"Authorization": {"Bearer tok_1"}, "Content-Type": {"application/json"}}
			if x.request == nil || x.body != tc.want || !reflect.DeepEqual(x.request.Header, header) || x.request.Method != "POST" ||
				x.request.URL.String() != "http://facts.test/facts" || x.request.ContentLength != int64(len(tc.want)) {
				t.Errorf("protocol %q: request %+v with body\n%s, want\n%s", protocol, x.request, x.body, tc.want)
			}
		}
	}
}

func lookup(_ context.Context, q Query) (Snapshot, error) {
	if q.ActionID == "gone" {
		return Snapshot{}, errors.New("secret reason")
	}
	return Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"b": "<x>", "a": int64(9007199254740993), "c": 1.5, "n": nil},
		SourceVersion: "v1", ObservedAt: observed}, nil
}

func post(h http.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/facts", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer tok_1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const v1Body = `{"tenant_id":"tenant_a","target":{"type":"order","id":"order:1"},"requested_facts":["owner_id"],"action_id":"act_1"`

// Also recorded from v0.4.0.
func TestAnswersOfV1AreThoseOfV04(t *testing.T) {
	const facts = `"facts":{"a":9007199254740993,"b":"\u003cx\u003e","c":1.5,"n":null},"source_version":"v1","observed_at":"2026-12-22T01:02:03.456Z"}` + "\n"
	const good = `{"tenant_id":"tenant_a","target":{"type":"order","id":"order:1"},` + facts
	const empty = `{"tenant_id":"","target":{"type":"","id":""},` + facts
	h := Handler("tok_1", lookup)
	for body, want := range map[string]struct {
		status int
		body   string
	}{
		v1Body + `}`:           {200, good},
		v1Body + `} trailing`:  {200, good},
		`{}`:                   {200, empty},
		`null`:                 {200, empty},
		`{"action_id":"gone"}`: {404, "not found\n"},
		v1Body + `,"extra":1}`: {400, "bad request\n"},
		v1Body + `,"tool":{}}`: {400, "bad request\n"},
		`[]`:                   {400, "bad request\n"},
		``:                     {400, "bad request\n"},
		`{`:                    {400, "bad request\n"},
		`{"tenant_id":1}`:      {400, "bad request\n"},
		`{"tenant_id":"` + strings.Repeat("x", 70000) + `"}`: {400, "bad request\n"},
		v1Body + `,"action_hash":"h"}`:                       {400, "bad request\n"},
		v1Body + `,"protocol":"facts/v1"}`:                   {400, "bad request\n"},
	} {
		w := post(h, body)
		if w.Code != want.status || w.Body.String() != want.body {
			t.Errorf("%.150s: HTTP %d %q, want %d %q", body, w.Code, w.Body, want.status, want.body)
		}
		if w.Code == 200 && !reflect.DeepEqual(w.Header(), http.Header{"Content-Type": {"application/json"}}) {
			t.Errorf("header = %v", w.Header())
		}
	}
}

func TestV1RefusesTheFieldsOfV2(t *testing.T) {
	const v1 = `{"tenant_id":"tenant_a","target":{"type":"order","id":"order:1"},"facts":{"owner_id":"u1","paid_amount":5},"source_version":"v1","observed_at":"2026-12-22T01:02:03Z"`
	x := exchange{answer: v1 + `}`}
	if _, err := x.provider(ProtocolV1).Fetch(context.Background(), queryV2()); err != nil {
		t.Fatal(err)
	}
	for _, more := range []string{`,"protocol":"facts/v1"}`, `,"action_hash":"hash_1"}`, `,"protocol":"facts/v2","action_hash":"hash_1"}`} {
		x.answer = v1 + more
		if _, err := x.provider("").Fetch(context.Background(), queryV2()); err == nil {
			t.Errorf("an answer with %s was accepted", more)
		}
	}
}

func TestRequestOfV2(t *testing.T) {
	const common = `{"protocol":"facts/v2","tenant_id":"tenant_a","target":{"type":"order","id":"order:1"},"requested_facts":["owner_id","paid_amount"],` +
		`"action_id":"act_1","action_hash":"hash_1","tool":{"name":"refund_order","version":"2"},"arguments":`
	for name, tc := range map[string]struct {
		send []string
		want string
	}{
		"nothing":  {nil, `{}}`},
		"some":     {[]string{"currency", "amount"}, `{"amount":9007199254740993,"currency":"CNY"}}`},
		"optional": {[]string{"reason", "currency"}, `{"currency":"CNY"}}`},
	} {
		var x exchange
		p := x.provider(ProtocolV2)
		p.SendArguments = tc.send
		_, _ = p.Fetch(context.Background(), queryV2())
		if x.body != common+tc.want {
			t.Errorf("%s: body\n%s, want\n%s", name, x.body, common+tc.want)
		}
	}
	for name, change := range map[string]func(*HTTPProvider, *Query){
		"no action hash":          func(_ *HTTPProvider, q *Query) { q.ActionHash = "" },
		"no tool":                 func(_ *HTTPProvider, q *Query) { q.Tool = envelope.ToolRef{} },
		"no arguments":            func(_ *HTTPProvider, q *Query) { q.Arguments = nil },
		"arguments not an object": func(_ *HTTPProvider, q *Query) { q.Arguments = json.RawMessage(`["amount"]`) },
		"unknown protocol":        func(p *HTTPProvider, _ *Query) { p.Protocol = "facts/v3" },
	} {
		var x exchange
		p, q := x.provider(ProtocolV2), queryV2()
		p.SendArguments = []string{"amount"}
		change(&p, &q)
		if _, err := p.Fetch(context.Background(), q); err == nil || x.request != nil {
			t.Errorf("%s: err = %v, sent = %t", name, err, x.request != nil)
		}
	}
}

func TestAnswerOfV2HasToNameProtocolAndAction(t *testing.T) {
	good := map[string]any{
		"protocol": "facts/v2", "action_hash": "hash_1", "tenant_id": "tenant_a", "target": map[string]any{"type": "order", "id": "order:1"},
		"facts": map[string]any{"owner_id": "u1", "paid_amount": 5}, "source_version": "v1", "observed_at": "2026-12-22T01:02:03Z",
	}
	hash, err := Hash(Snapshot{TenantID: "tenant_a", Target: queryV2().Target, Facts: map[string]any{"owner_id": "u1", "paid_amount": 5}, SourceVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	set := func(key string, value any) func(map[string]any) { return func(m map[string]any) { m[key] = value } }
	without := func(key string) func(map[string]any) { return func(m map[string]any) { delete(m, key) } }
	for name, tc := range map[string]struct {
		change func(map[string]any)
		ok     bool
	}{
		"right":                  {func(map[string]any) {}, true},
		"right with its hash":    {set("snapshot_hash", hash), true},
		"no protocol":            {without("protocol"), false},
		"empty protocol":         {set("protocol", ""), false},
		"v1":                     {set("protocol", "facts/v1"), false},
		"other case":             {set("protocol", "FACTS/V2"), false},
		"no action hash":         {without("action_hash"), false},
		"null action hash":       {set("action_hash", nil), false},
		"hash of other action":   {set("action_hash", "hash_2"), false},
		"plain v1 answer":        {func(m map[string]any) { delete(m, "protocol"); delete(m, "action_hash") }, false},
		"wrong snapshot hash":    {set("snapshot_hash", "00"), false},
		"other tenant":           {set("tenant_id", "tenant_b"), false},
		"other target":           {set("target", map[string]any{"type": "order", "id": "order:2"}), false},
		"fact is missing":        {set("facts", map[string]any{"owner_id": "u1"}), false},
		"fact not asked for":     {set("facts", map[string]any{"owner_id": "u1", "paid_amount": 5, "x": 1}), false},
		"no source version":      {without("source_version"), false},
		"stale":                  {set("observed_at", "2026-12-22T01:01:00Z"), false},
		"from the future":        {set("observed_at", "2026-12-22T01:02:30Z"), false},
		"field it does not know": {set("arguments", map[string]any{}), false},
	} {
		m := maps.Clone(good)
		tc.change(m)
		raw, _ := json.Marshal(m)
		x := exchange{answer: string(raw)}
		snap, err := x.provider(ProtocolV2).Fetch(context.Background(), queryV2())
		if (err == nil) != tc.ok || tc.ok && (snap.Facts["paid_amount"] != int64(5) || snap.SnapshotHash != hash) || !tc.ok && snap.Facts != nil {
			t.Errorf("%s: %+v, %v", name, snap, err)
		}
	}
	raw, _ := json.Marshal(good)
	for _, more := range []string{"}", "{}", " x"} {
		x := exchange{answer: string(raw) + more}
		if _, err := x.provider(ProtocolV2).Fetch(context.Background(), queryV2()); err == nil {
			t.Errorf("an answer followed by %q was accepted", more)
		}
	}
}

func TestHandlerSpeaksBothProtocols(t *testing.T) {
	var got Query
	h := Handler("tok_1", func(_ context.Context, q Query) (Snapshot, error) {
		got = q
		return Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"owner_id": "u1", "paid_amount": 5}, SourceVersion: "v1", ObservedAt: observed}, nil
	})
	p := HTTPProvider{Client: handlerClient(h), Endpoint: "http://facts.test/facts", Token: "tok_1", Now: func() time.Time { return observed },
		SendArguments: []string{"amount"}, Rules: Rules{MaxAge: time.Minute, RequireAll: true}}

	want := queryV2()
	want.Arguments = json.RawMessage(`{"amount":9007199254740993}`)
	p.Protocol = ProtocolV2
	if snap, err := p.Fetch(context.Background(), queryV2()); err != nil || snap.Facts["owner_id"] != "u1" || !reflect.DeepEqual(got, want) {
		t.Errorf("facts/v2: %+v, %v, the service saw %+v", snap, err, got)
	}
	want.ActionHash, want.Tool, want.Arguments = "", envelope.ToolRef{}, nil
	p.Protocol = ProtocolV1
	if snap, err := p.Fetch(context.Background(), queryV2()); err != nil || snap.Facts["owner_id"] != "u1" || !reflect.DeepEqual(got, want) {
		t.Errorf("facts/v1: %+v, %v, the service saw %+v", snap, err, got)
	}

	const v2 = v1Body + `,"protocol":"facts/v2","action_hash":"h","tool":{"name":"refund_order","version":"2"},"arguments":{}`
	if w := post(h, v2+`}`); w.Code != 200 || !strings.HasPrefix(w.Body.String(), `{"protocol":"facts/v2","action_hash":"h","tenant_id":"tenant_a",`) {
		t.Errorf("HTTP %d %s", w.Code, w.Body)
	}
	for name, body := range map[string]string{
		"another version": strings.Replace(v2, "facts/v2", "facts/v3", 1) + `}`,
		"no action hash":  strings.Replace(v2, `"h"`, `""`, 1) + `}`,
		"no tool":         v1Body + `,"protocol":"facts/v2","action_hash":"h","arguments":{}}`,
		"no arguments":    v1Body + `,"protocol":"facts/v2","action_hash":"h","tool":{"name":"refund_order","version":"2"}}`,
		"unknown field":   v2 + `,"extra":1}`,
		"trailing data":   v2 + `} x`,
	} {
		if w := post(h, body); w.Code != 400 || w.Body.String() != "bad request\n" {
			t.Errorf("%s: HTTP %d %s", name, w.Code, w.Body)
		}
	}
}
