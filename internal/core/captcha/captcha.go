package captcha

import "fmt"

// Placeholder for captcha v2 logic.
// Full implementation ported from internal/core/captcha_v2.go and captcha_v2_slider.go.
const (
	CaptchaV2APIVersion    = "5.131"
	CaptchaV2ScriptVersion = "1.1.1324"
)

type VkCaptchaError struct {
	ErrorCode      int
	ErrorMsg       string
	CaptchaSid     string
	CaptchaImg     string
	RedirectURI    string
	SessionToken   string
	CaptchaTs      string
	CaptchaAttempt string
}

func (e *VkCaptchaError) Error() string {
	if e == nil {
		return "VK captcha required"
	}
	if e.ErrorCode != 0 && e.ErrorCode != 14 {
		if e.ErrorMsg != "" {
			return fmt.Sprintf("VK API error %d: %s", e.ErrorCode, e.ErrorMsg)
		}
		return fmt.Sprintf("VK API error %d", e.ErrorCode)
	}
	if e.RedirectURI != "" {
		return fmt.Sprintf("VK captcha required: redirect_uri, sid=%q", e.CaptchaSid)
	}
	if e.CaptchaImg != "" {
		return fmt.Sprintf("VK captcha required: captcha_img, sid=%q", e.CaptchaSid)
	}
	if e.CaptchaSid != "" {
		return fmt.Sprintf("VK captcha required: sid=%q", e.CaptchaSid)
	}
	if e.ErrorMsg != "" {
		return fmt.Sprintf("VK captcha required: %s", e.ErrorMsg)
	}
	return "VK captcha required"
}
