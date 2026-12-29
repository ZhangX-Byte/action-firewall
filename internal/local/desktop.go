//go:build !js

package local

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

// DesktopNotifier sends an optional OS-local desktop notification without ever
// opening external network channels.
type DesktopNotifier interface {
	Send(title, body string) (status string, errMsg string)
}

type defaultDesktopNotifier struct{}

func (defaultDesktopNotifier) Send(title, body string) (string, string) {
	if os.Getenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY") == "1" {
		return DesktopUnsupported, "desktop notifications disabled in headless environment"
	}
	title = truncateString(redact.Text(cleanField(title, 120)), 120)
	body = truncateString(redact.Text(cleanField(body, 200)), 200)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	switch runtime.GOOS {
	case "darwin":
		bin, err := exec.LookPath("osascript")
		if err != nil {
			return DesktopUnsupported, "osascript not available"
		}
		// Pass title and body via argv so zero AppleScript string interpolation occurs.
		cmd := exec.CommandContext(ctx, bin,
			"-e", "on run argv",
			"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
			"-e", "end run",
			"--", title, body,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			lower := strings.ToLower(msg)
			if strings.Contains(lower, "not authorized") || strings.Contains(lower, "not permitted") || strings.Contains(lower, "-1743") {
				return DesktopUnauthorized, "macOS notification permission denied"
			}
			if strings.Contains(lower, "no user interaction") || strings.Contains(lower, "windowserver") {
				return DesktopUnsupported, "no active desktop session"
			}
			return DesktopFailed, truncateString(redact.Text(msg), 160)
		}
		return DesktopDelivered, ""

	case "linux":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return DesktopUnsupported, "no active desktop session"
		}
		bin, err := exec.LookPath("notify-send")
		if err != nil {
			return DesktopUnsupported, "notify-send not installed"
		}
		cmd := exec.CommandContext(ctx, bin, "--", title, body)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return DesktopFailed, truncateString(redact.Text(strings.TrimSpace(string(out))), 160)
		}
		return DesktopDelivered, ""

	default:
		return DesktopUnsupported, "desktop notifications are not supported on this platform"
	}
}
