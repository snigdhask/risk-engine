package enrich

import (
	"context"
	"strings"
)

type UAEnricher struct{}

func NewUAEnricher() *UAEnricher {
	return &UAEnricher{}
}

func (u *UAEnricher) Name() string { return "user_agent" }

func (u *UAEnricher) Enrich(ctx context.Context, ec *EventContext) error {
	if ec.UserAgent == "" {
		return nil
	}

	ua := strings.ToLower(ec.UserAgent)

	ec.Signals["ua_is_bot"] = isBot(ua)
	ec.Signals["ua_is_mobile"] = isMobile(ua)
	ec.Signals["ua_browser"] = detectBrowser(ua)
	ec.Signals["ua_os"] = detectOS(ua)

	return nil
}

func isBot(ua string) bool {
	bots := []string{"bot", "crawler", "spider", "curl", "wget", "python-requests", "go-http-client", "headlesschrome"}
	for _, b := range bots {
		if strings.Contains(ua, b) {
			return true
		}
	}
	return false
}

func isMobile(ua string) bool {
	mobile := []string{"mobile", "android", "iphone", "ipad"}
	for _, m := range mobile {
		if strings.Contains(ua, m) {
			return true
		}
	}
	return false
}

func detectBrowser(ua string) string {
	switch {
	case strings.Contains(ua, "firefox"):
		return "firefox"
	case strings.Contains(ua, "edg"):
		return "edge"
	case strings.Contains(ua, "chrome") && !strings.Contains(ua, "edg"):
		return "chrome"
	case strings.Contains(ua, "safari") && !strings.Contains(ua, "chrome"):
		return "safari"
	default:
		return "other"
	}
}

func detectOS(ua string) string {
	switch {
	case strings.Contains(ua, "windows"):
		return "windows"
	case strings.Contains(ua, "mac os"):
		return "macos"
	case strings.Contains(ua, "linux"):
		return "linux"
	case strings.Contains(ua, "android"):
		return "android"
	case strings.Contains(ua, "iphone") || strings.Contains(ua, "ipad"):
		return "ios"
	default:
		return "other"
	}
}
