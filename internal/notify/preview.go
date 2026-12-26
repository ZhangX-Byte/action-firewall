package notify

import (
	"encoding/json"
	"fmt"
)

// Preview holds the display-safe rendered notification payload for one platform
// in Demo Preview mode. No webhook URL, signing secret, or approval token is
// ever included.
type Preview struct {
	Platform string          `json:"platform"`
	Title    string          `json:"title"`
	Markdown string          `json:"markdown"`
	Payload  json.RawMessage `json:"payload"`
}

// NewPreviewDispatcher creates a zero-network Dispatcher for Demo mode that
// validates logical policy notify channel IDs without ever performing outbound
// HTTP requests. Production deployments MUST NOT use this constructor.
func NewPreviewDispatcher(channelIDs []string) (*Dispatcher, error) {
	t := true
	channels := make(map[string]ChannelConfig, len(channelIDs))
	for _, id := range channelIDs {
		if !validChannelID.MatchString(id) {
			return nil, fmt.Errorf("invalid notify channel id %q", id)
		}
		channels[id] = ChannelConfig{
			Type:         "generic",
			URL:          "https://preview.invalid/disabled",
			Tenants:      []string{"*"},
			AllowSummary: &t,
		}
	}
	return NewPreviewDispatcherWithConfig(channels)
}

// NewPreviewDispatcherWithConfig creates a zero-network Demo preview Dispatcher
// with explicit per-channel tenant scopes and allow_summary privacy ceilings.
func NewPreviewDispatcherWithConfig(cfg map[string]ChannelConfig) (*Dispatcher, error) {
	normalized := make(map[string]ChannelConfig, len(cfg))
	for id, ch := range cfg {
		if ch.Type == "" {
			ch.Type = "generic"
		}
		if ch.URL == "" {
			ch.URL = "https://preview.invalid/disabled"
		}
		normalized[id] = ch
	}
	reg, err := NewRegistry(normalized)
	if err != nil {
		return nil, err
	}
	return &Dispatcher{
		registry:    reg,
		previewOnly: true,
	}, nil
}

// BuildPreviews renders redacted, display-safe notification previews for all 5
// supported platforms using the exact production FormatPayload formatters.
func BuildPreviews(msg Message, consoleBase string) []Preview {
	sanitized := sanitizeMessage(msg, consoleBase)
	shown := sanitized.with(markdownText)
	title := buildTitle(shown)
	markdown := buildMarkdownBody(title, shown)
	platforms := []string{"feishu", "slack", "wecom", "dingtalk", "generic"}
	out := make([]Preview, 0, len(platforms))
	for _, p := range platforms {
		body, _, err := FormatPayload(ChannelConfig{Type: p}, sanitized)
		if err != nil {
			continue
		}
		out = append(out, Preview{
			Platform: p,
			Title:    title,
			Markdown: markdown,
			Payload:  json.RawMessage(body),
		})
	}
	return out
}
