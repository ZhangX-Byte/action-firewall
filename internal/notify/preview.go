package notify

import (
	"encoding/json"
	"fmt"
	"slices"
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
	channels := make(map[string]ChannelConfig, len(channelIDs))
	for _, id := range channelIDs {
		if !validChannelID.MatchString(id) {
			return nil, fmt.Errorf("invalid notify channel id %q", id)
		}
		channels[id] = ChannelConfig{
			Type: "generic",
			URL:  "https://preview.invalid/disabled",
		}
	}
	return &Dispatcher{
		registry:    &Registry{channels: channels},
		previewOnly: true,
	}, nil
}

// BuildPreviews renders redacted, display-safe notification previews for all 5
// supported platforms using the exact production FormatPayload formatters.
func BuildPreviews(msg Message, consoleBase string) []Preview {
	sanitized := sanitizeMessage(msg, consoleBase)
	title := buildTitle(sanitized)
	markdown := buildMarkdownBody(title, sanitized)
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

// ContainsChannel reports whether channelID is in the slice.
func ContainsChannel(channels []string, channelID string) bool {
	return slices.Contains(channels, channelID)
}
