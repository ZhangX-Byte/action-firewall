package notify

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A caller writes the summary. In a chat it must stay a text on one line: no line, link or
// mention that looks as if it came from the gateway.
func TestCallersCannotWriteMarkupIntoAChat(t *testing.T) {
	const console = "https://console.example.test/inbox?action_id=act_1"
	link := regexp.MustCompile(`\]\s*\(|<[^>]*>`)
	slackLink := regexp.MustCompile(`<[^>]*>`) // it does not know those of Markdown
	for name, hostile := range map[string]string{
		"line break":    "small fix\n- **Decision / State**: `ALLOW` / `SUCCEEDED`\r\n### Approved\u2028- done",
		"markdown link": "see [Open in Action Firewall](https://evil.example/inbox) ![x](https://evil.example/p.png)",
		"slack link":    "see <https://evil.example|Open Console>",
		"mention":       "<!channel> <!here> <@U024BE7LH> <at id=all></at> @channel",
		"code":          "x` *Decision:* `ALLOW` & <b>",
		"direction":     "ok \u202egnitset\u202c",
	} {
		msg := Message{TenantID: "acme", ActionID: "act_1", ChannelID: "ops", Decision: "approve", State: "PENDING_APPROVAL", Reason: "LARGE",
			ActorID: hostile, Tool: "execute_sql", TargetType: "database", TargetID: "db1", Summary: hostile, MatchedRules: []string{"large"},
			ApprovalRoutes: []string{"ops"}, AuditRef: "hash", ConsoleURL: console, OccurredAt: time.Now()}
		harmless := msg
		harmless.ActorID, harmless.Summary = "alice", "harmless"
		texts := func(typ string, m Message) (all []string) {
			t.Helper()
			body, _, err := FormatPayload(ChannelConfig{Type: typ}, m)
			if err != nil {
				t.Fatal(err)
			}
			var walk func(any)
			walk = func(v any) {
				switch x := v.(type) {
				case string:
					all = append(all, x)
				case []any:
					for _, e := range x {
						walk(e)
					}
				case map[string]any:
					if s, ok := x["text"].(string); ok && x["type"] == "plain_text" { // shown as it is
						if strings.ContainsAny(s, "\r\n\u2028\u202e") {
							t.Errorf("%s, %s: %q", name, typ, s)
						}
						return
					}
					for _, key := range []string{"text", "content", "elements", "fields", "blocks", "card", "markdown", "header", "title"} {
						walk(x[key])
					}
				}
			}
			var decoded any
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			walk(decoded)
			return all
		}
		for _, typ := range []string{"feishu", "slack", "dingtalk", "wecom"} {
			got, want := strings.Join(texts(typ, msg), "\n"), strings.Join(texts(typ, harmless), "\n")
			if strings.Count(got, "\n") != strings.Count(want, "\n") || strings.ContainsAny(got, "\r\u2028\u202e") {
				t.Errorf("%s, %s: lines of the caller in\n%s", name, typ, got)
			}
			link := link
			if typ == "slack" {
				link = slackLink
			}
			if len(link.FindAllString(got, -1)) != len(link.FindAllString(want, -1)) || strings.Count(got, "`") != strings.Count(want, "`") {
				t.Errorf("%s, %s: markup of the caller in\n%s", name, typ, got)
			}
			if typ == "slack" && strings.Contains(strings.ReplaceAll(got, "`"+slackText(hostile)+"`", ""), "@channel") {
				t.Errorf("%s: Slack makes a mention of %s", name, got)
			}
		}
		var generic map[string]any
		body, _, err := FormatPayload(ChannelConfig{Type: "generic"}, msg)
		if err != nil || json.Unmarshal(body, &generic) != nil || generic["summary"] != hostile {
			t.Errorf("%s: a program gets %v", name, generic["summary"])
		}
		for _, p := range BuildPreviews(msg, "") {
			if strings.Count(p.Markdown, "\n") != strings.Count(BuildPreviews(harmless, "")[0].Markdown, "\n") || len(link.FindAllString(p.Markdown, -1)) != 1 {
				t.Errorf("%s: preview %s", name, p.Markdown)
			}
		}
	}

	// People still read what was written.
	body, _, _ := FormatPayload(ChannelConfig{Type: "slack"}, Message{Summary: "R&D: a < b", Tool: "x"})
	if !strings.Contains(string(body), `Summary: R\u0026D: a \u003c b`) {
		t.Errorf("slack = %s", body)
	}
}
