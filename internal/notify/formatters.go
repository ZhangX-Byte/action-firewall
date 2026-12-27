package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

// FormatPayload renders one redacted informational notification for the
// channel's target platform without any external dependencies.
func FormatPayload(cfg ChannelConfig, msg Message) ([]byte, map[string]string, error) {
	return formatPayload(cfg, msg, msg.OccurredAt)
}

// formatPayload takes the time for platforms whose signature expires.
func formatPayload(cfg ChannelConfig, msg Message, signedAt time.Time) ([]byte, map[string]string, error) {
	markup := markdownText
	switch cfg.Type {
	case "generic":
		markup = func(s string) string { return s } // JSON, without markup
	case "slack":
		markup = slackText
	}
	msg = msg.with(markup)
	title := buildTitle(msg)
	markdown := buildMarkdownBody(title, msg)
	headers := map[string]string{}

	switch cfg.Type {
	case "generic":
		payload := map[string]any{
			"title":                    title,
			"channel_id":               msg.ChannelID,
			"tenant_id":                msg.TenantID,
			"action_id":                msg.ActionID,
			"decision":                 msg.Decision,
			"state":                    msg.State,
			"reason_code":              msg.Reason,
			"actor_id":                 msg.ActorID,
			"tool":                     msg.Tool,
			"target":                   map[string]string{"type": msg.TargetType, "id": msg.TargetID},
			"matched_rules":            msg.MatchedRules,
			"approval_routes":          msg.ApprovalRoutes,
			"self_approval_disallowed": msg.SelfApprovalDisallowed,
			"audit_ref":                msg.AuditRef,
			"console_url":              msg.ConsoleURL,
			"shadow_mode":              msg.ShadowMode,
			"occurred_at":              msg.OccurredAt.UTC().Format("2006-01-02T15:04:05Z"),
		}
		if msg.Summary != "" {
			payload["summary"] = truncate(msg.Summary, 256)
		} else if msg.Watch == nil {
			payload["summary"] = ""
		}
		if msg.Watch != nil {
			payload["watch"] = msg.Watch
			payload["executed"] = msg.Watch.Executed
		}
		if msg.WaitingSince != nil {
			payload["reminder"], payload["waiting_since"] = true, msg.WaitingSince
			payload["expires_at"] = msg.ExpiresAt
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
		if cfg.Secret != "" {
			mac := hmac.New(sha256.New, []byte(cfg.Secret))
			_, _ = mac.Write(body)
			headers["X-ActionFirewall-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		return body, headers, nil

	case "feishu":
		template := "blue"
		if msg.Watch != nil {
			switch strings.ToLower(msg.Watch.Severity) {
			case "critical", "high":
				template = "red"
			case "warning":
				template = "orange"
			}
		} else {
			switch msg.Decision {
			case "deny":
				template = "red"
			case "approve":
				template = "orange"
			case "quarantine":
				template = "purple"
			case "allow":
				template = "green"
			}
		}
		elements := []any{
			map[string]any{
				"tag":     "markdown",
				"content": markdown,
			},
		}
		if msg.ConsoleURL != "" {
			elements = append(elements, map[string]any{
				"tag": "action",
				"actions": []any{
					map[string]any{
						"tag":  "button",
						"type": "primary",
						"text": map[string]any{"tag": "plain_text", "content": "Open in Action Firewall Console"},
						"url":  msg.ConsoleURL,
					},
				},
			})
		}
		payload := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"template": template,
					"title":    map[string]any{"tag": "plain_text", "content": title},
				},
				"elements": elements,
			},
		}
		if cfg.Secret != "" {
			ts := strconv.FormatInt(signedAt.Unix(), 10)
			payload["timestamp"] = ts
			payload["sign"] = feishuSign(ts, cfg.Secret)
		}
		body, err := json.Marshal(payload)
		return body, headers, err

	case "slack":
		decisionField := fmt.Sprintf("*Decision:*\n`%s` (%s)", strings.ToUpper(msg.Decision), msg.State)
		reasonField := fmt.Sprintf("*Reason:*\n`%s`", msg.Reason)
		if msg.Watch != nil {
			decisionField = fmt.Sprintf("*At %s:*\n`%s` / `%s` (executed: `%v`)",
				msg.Watch.Stage, strings.ToUpper(msg.Decision), watchStateText(msg), msg.Watch.Executed)
			reasonField = fmt.Sprintf("*Watch Severity:*\n`%s` (%d matched)", strings.ToUpper(msg.Watch.Severity), len(msg.Watch.Rules))
		}
		blocks := []any{
			map[string]any{
				"type": "header",
				"text": map[string]any{"type": "plain_text", "text": truncate(slackPlain.Replace(title), 150)},
			},
			map[string]any{
				"type": "section",
				"fields": []any{
					map[string]any{"type": "mrkdwn", "text": decisionField},
					map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Actor:*\n`%s`", msg.ActorID)},
					map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Action:*\n`%s` -> `%s/%s`", msg.Tool, msg.TargetType, msg.TargetID)},
					map[string]any{"type": "mrkdwn", "text": reasonField},
				},
			},
		}
		if msg.Watch != nil && len(msg.Watch.Rules) > 0 {
			var lines []string
			for _, r := range msg.Watch.Rules {
				line := fmt.Sprintf("• `[%s]` *%s* (`%s`)", strings.ToUpper(r.Severity), r.Name, r.ID)
				if len(r.MatchedFields) > 0 {
					line += fmt.Sprintf(" — fields: `%s`", strings.Join(r.MatchedFields, ", "))
				}
				lines = append(lines, line)
			}
			blocks = append(blocks, map[string]any{
				"type": "section",
				"text": map[string]any{"type": "mrkdwn", "text": strings.Join(lines, "\n")},
			})
		}
		metaLines := []string{fmt.Sprintf("Action ID: `%s`", msg.ActionID)}
		if waits := waiting(msg); waits != "" {
			metaLines = append(metaLines, waits)
		}
		if len(msg.MatchedRules) > 0 {
			metaLines = append(metaLines, fmt.Sprintf("Rules: `%s`", strings.Join(msg.MatchedRules, ", ")))
		}
		if len(msg.ApprovalRoutes) > 0 {
			metaLines = append(metaLines, fmt.Sprintf("Routes: `%s`", strings.Join(msg.ApprovalRoutes, ", ")))
		}
		if msg.AuditRef != "" {
			metaLines = append(metaLines, fmt.Sprintf("Audit Ref: `%s`", truncate(msg.AuditRef, 24)))
		}
		meta := []any{map[string]any{"type": "mrkdwn", "text": strings.Join(metaLines, " · ")}}
		if msg.Summary != "" { // Slack makes mentions of words such as @channel in other texts
			meta = append(meta, map[string]any{"type": "plain_text", "text": "Summary: " + truncate(slackPlain.Replace(msg.Summary), 240)})
		}
		blocks = append(blocks, map[string]any{"type": "context", "elements": meta})
		if msg.ConsoleURL != "" {
			blocks = append(blocks, map[string]any{
				"type": "actions",
				"elements": []any{
					map[string]any{
						"type": "button",
						"text": map[string]any{"type": "plain_text", "text": "Open Console"},
						"url":  msg.ConsoleURL,
					},
				},
			})
		}
		payload := map[string]any{
			"text":   title,
			"blocks": blocks,
		}
		body, err := json.Marshal(payload)
		return body, headers, err

	case "dingtalk":
		payload := map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"title": title,
				"text":  markdown,
			},
		}
		body, err := json.Marshal(payload)
		return body, headers, err

	case "wecom":
		payload := map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"content": markdown,
			},
		}
		body, err := json.Marshal(payload)
		return body, headers, err

	default:
		return nil, nil, fmt.Errorf("unsupported channel type %q", cfg.Type)
	}
}

// Callers choose the summary and parts of the other texts. In a chat they must not look like
// lines, links or mentions of the gateway.
var (
	markdownPlain = strings.NewReplacer("`", "'", "[", "［", "]", "］", "<", "＜", ">", "＞")
	slackMarkup   = strings.NewReplacer("`", "'", "&", "&amp;", "<", "&lt;", ">", "&gt;")
	slackPlain    = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">")
)

func markdownText(s string) string { return markdownPlain.Replace(oneLine(s)) }
func slackText(s string) string    { return slackMarkup.Replace(oneLine(s)) }
func oneLine(s string) string      { return strings.Join(strings.Fields(redact.Visible(s)), " ") }

func buildTitle(msg Message) string {
	prefix := ""
	if msg.ShadowMode {
		prefix = "[SHADOW MODE] "
	}
	if msg.Watch != nil {
		lead := msg.Tool
		if len(msg.Watch.Rules) == 1 && msg.Watch.Rules[0].Name != "" {
			lead = truncate(msg.Watch.Rules[0].Name, 64)
		} else if len(msg.Watch.Rules) > 1 && msg.Watch.Rules[0].Name != "" {
			lead = fmt.Sprintf("%s +%d more", truncate(msg.Watch.Rules[0].Name, 48), len(msg.Watch.Rules)-1)
		}
		return fmt.Sprintf("%sAction Firewall Watch · %s · %s (%s)",
			prefix, strings.ToUpper(msg.Watch.Severity), lead, msg.ActionID)
	}
	if msg.WaitingSince != nil {
		prefix += "Still waiting · "
	}
	return fmt.Sprintf("%sAction Firewall · %s · %s (%s)",
		prefix, strings.ToUpper(msg.Decision), msg.Tool, msg.ActionID)
}

func watchStateText(msg Message) string {
	if msg.Watch != nil && !msg.Watch.Executed && msg.State == "APPROVED" {
		return "APPROVED (permitted, not yet executed)"
	}
	return msg.State
}

func buildMarkdownBody(title string, msg Message) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### %s\n", title)
	fmt.Fprintf(&b, "- **Action ID**: `%s`\n", msg.ActionID)
	if msg.Watch != nil {
		fmt.Fprintf(&b, "- **Stage**: `%s` (executed: `%v`)\n", msg.Watch.Stage, msg.Watch.Executed)
		fmt.Fprintf(&b, "- **Decision / State at match**: `%s` / `%s`\n", strings.ToUpper(msg.Decision), watchStateText(msg))
		for _, r := range msg.Watch.Rules {
			if len(r.MatchedFields) > 0 {
				fmt.Fprintf(&b, "- **Watch**: `[%s]` %s (`%s` · fields: `%s`)\n",
					strings.ToUpper(r.Severity), r.Name, r.ID, strings.Join(r.MatchedFields, ", "))
			} else {
				fmt.Fprintf(&b, "- **Watch**: `[%s]` %s (`%s`)\n",
					strings.ToUpper(r.Severity), r.Name, r.ID)
			}
		}
	} else {
		fmt.Fprintf(&b, "- **Decision / State**: `%s` / `%s`\n", strings.ToUpper(msg.Decision), msg.State)
		fmt.Fprintf(&b, "- **Reason**: `%s`\n", msg.Reason)
	}
	fmt.Fprintf(&b, "- **Actor**: `%s`\n", msg.ActorID)
	fmt.Fprintf(&b, "- **Target**: `%s/%s`\n", msg.TargetType, msg.TargetID)
	if waits := waiting(msg); waits != "" {
		fmt.Fprintf(&b, "- **%s**\n", waits)
	}
	if len(msg.MatchedRules) > 0 {
		fmt.Fprintf(&b, "- **Matched Rules**: `%s`\n", strings.Join(msg.MatchedRules, ", "))
	}
	if len(msg.ApprovalRoutes) > 0 {
		fmt.Fprintf(&b, "- **Approval Routes**: `%s`\n", strings.Join(msg.ApprovalRoutes, ", "))
	}
	if len(msg.SelfApprovalDisallowed) > 0 {
		b.WriteString("- **Self-Approval**: disabled (teammate or +1 required)\n")
	}
	if msg.Summary != "" {
		fmt.Fprintf(&b, "- **Summary**: %s\n", truncate(msg.Summary, 240))
	}
	if msg.AuditRef != "" {
		fmt.Fprintf(&b, "- **Audit Ref**: `%s`\n", truncate(msg.AuditRef, 24))
	}
	if msg.ConsoleURL != "" {
		fmt.Fprintf(&b, "- **Console**: [Open in Action Firewall](%s)\n", msg.ConsoleURL)
	}
	return b.String()
}

// waiting is empty unless the message is a reminder.
func waiting(msg Message) string {
	if msg.WaitingSince == nil {
		return ""
	}
	text := "Waiting for approval since " + msg.WaitingSince.UTC().Format(time.RFC3339)
	if msg.ExpiresAt != nil {
		text += ", expires at " + msg.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return text
}

func feishuSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// truncate cuts at most maxLen bytes, and never inside a character.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	for maxLen > 0 && !utf8.RuneStart(s[maxLen]) {
		maxLen--
	}
	return s[:maxLen] + "..."
}
