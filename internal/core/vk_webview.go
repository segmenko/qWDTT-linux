package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	chromedp "github.com/chromedp/chromedp"
	network "github.com/chromedp/cdproto/network"
)

// vkWebViewTurnResult holds TURN creds scraped from the browser.
type vkWebViewTurnResult struct {
	Username string
	Password string
	URLs     []string
}

// vkCookie stores a single cookie for persistence.
type vkCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"httpOnly"`
}

// vkCookiePath returns the persistent VK cookie file path.
func vkCookiePath() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.Getenv("HOME")
	}
	return filepath.Join(base, "qwdtt", "vk_webview_cookies.json")
}

// loadVkCookies loads stored VK cookies from disk.
func loadVkCookies() []vkCookie {
	data, err := os.ReadFile(vkCookiePath())
	if err != nil {
		return nil
	}
	var fc vkWebViewCookies
	if err := json.Unmarshal(data, &fc); err != nil {
		return nil
	}
	return fc.Cookies
}

// saveVkCookies persists VK cookies to disk.
func saveVkCookies(cookies []vkCookie) error {
	path := vkCookiePath()
	fc := vkWebViewCookies{Cookies: cookies}
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// vkWebViewCookies stores cookies extracted from the browser session.
type vkWebViewCookies struct {
	Cookies []vkCookie `json:"cookies"`
}

// scrapeVkTurnCreds launches a headless Chrome via CDP, loads stored cookies,
// navigates to the VK call join URL, auto-joins the call, and scrapes TURN
// credentials from network responses (mirrors Android WebView flow).
func scrapeVkTurnCreds(ctx context.Context, callHash string, cookies []vkCookie) (*vkWebViewTurnResult, error) {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", new(bool)),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-blink-features=AutomationControlled", true),
		chromedp.Flag("disable-features=IsolateOrigins,site-per-process", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("no-default-browser-check", true),
		chromedp.Flag("disable-background-timer-throttling", true),
		chromedp.Flag("disable-backgrounding-occluded-windows", true),
		chromedp.Flag("disable-renderer-backgrounding", true),
		chromedp.Flag("remote-debugging-port", "0"),
		chromedp.UserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"),
		chromedp.WindowSize(1920, 1080),
	)

	allocCtx, cancel := chromedp.NewExecAllocator(ctx, opts...)
	defer cancel()

	brCtx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()

	turnResult := make(chan vkWebViewTurnResult, 1)

	chromedp.ListenTarget(brCtx, func(ev interface{}) {
		switch ev := ev.(type) {
		case *network.EventResponseReceived:
			resp := ev.Response
			if resp == nil {
				return
			}
			urlStr := resp.URL
			if !strings.Contains(urlStr, "vk.ru") && !strings.Contains(urlStr, "vk.com") {
				return
			}
			if resp.MimeType != "" && !strings.Contains(resp.MimeType, "json") && !strings.Contains(resp.MimeType, "text") {
				return
			}
			go func() {
				body, err := network.GetResponseBody(ev.RequestID).Do(brCtx)
				if err != nil || len(body) == 0 {
					return
				}
				bodyStr := string(body)
				if !strings.Contains(bodyStr, "turn_server") {
					return
				}
				var obj map[string]interface{}
				if err := json.Unmarshal([]byte(body), &obj); err != nil {
					return
				}
				ts, ok := obj["turn_server"].(map[string]interface{})
				if !ok {
					if resp, ok := obj["response"].(map[string]interface{}); ok {
						ts, ok = resp["turn_server"].(map[string]interface{})
					}
					if !ok {
						return
					}
				}
				username, _ := ts["username"].(string)
				password, _ := ts["credential"].(string)
				urlsRaw, _ := ts["urls"].([]interface{})
				var urls []string
				for _, u := range urlsRaw {
					if s, ok := u.(string); ok {
						clean := strings.Split(s, "?")[0]
						clean = strings.TrimPrefix(strings.TrimPrefix(clean, "turn:"), "turns:")
						if clean != "" {
							urls = append(urls, clean)
						}
					}
				}
				if username != "" && password != "" && len(urls) > 0 {
					select {
					case turnResult <- vkWebViewTurnResult{Username: username, Password: password, URLs: urls}:
					default:
					}
				}
			}()
		}
	})

	if err := chromedp.Run(brCtx, network.Enable()); err != nil {
		return nil, fmt.Errorf("failed to enable network domain: %w", err)
	}

	if len(cookies) > 0 {
		var cookieActions []chromedp.Action
		for _, c := range cookies {
			c := c
			cookieActions = append(cookieActions, chromedp.ActionFunc(func(ctx context.Context) error {
				return network.SetCookie(c.Name, c.Value).
					WithDomain(c.Domain).
					WithPath(c.Path).
					WithSecure(c.Secure).
					WithHTTPOnly(c.HTTPOnly).
					Do(ctx)
			}))
		}
		if err := chromedp.Run(brCtx, cookieActions...); err != nil {
			log.Printf("[VK WebView] Warning: failed to set cookies: %v", err)
		}
	}

	joinURL := "https://vk.ru/call/join/" + callHash
	log.Printf("[VK WebView] Navigating to %s", joinURL)

	actions := []chromedp.Action{
		chromedp.Navigate(joinURL),
		chromedp.Sleep(3 * time.Second),
		chromedp.ActionFunc(func(ctx context.Context) error {
			js := `
				(function() {
					var buttons = document.querySelectorAll('button, a, [role="button"]');
					for (var i = 0; i < buttons.length; i++) {
						var t = (buttons[i].innerText || buttons[i].textContent || '').toLowerCase();
						if (t.indexOf('присоединиться') !== -1 || t.indexOf('join') !== -1 || t.indexOf('continue in browser') !== -1) {
							buttons[i].click();
							return true;
						}
					}
					return false;
				})();
			`
			return chromedp.Evaluate(js, nil).Do(ctx)
		}),
		chromedp.Sleep(5 * time.Second),
	}

	if err := chromedp.Run(brCtx, actions...); err != nil {
		return nil, fmt.Errorf("failed to navigate and join call: %w", err)
	}

	select {
	case result := <-turnResult:
		log.Printf("[VK WebView] TURN creds scraped (urls=%d)", len(result.URLs))
		return &result, nil
	case <-time.After(30 * time.Second):
		return nil, fmt.Errorf("VK WebView: no TURN creds received within 30s")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// extractCookiesFromCDP extracts cookies from a CDP context for persistence.
func extractCookiesFromCDP(ctx context.Context) ([]vkCookie, error) {
	var cookies []*network.Cookie
	err := chromedp.ActionFunc(func(ctx context.Context) error {
		var err error
		cookies, err = network.GetAllCookies().Do(ctx)
		return err
	}).Do(ctx)
	if err != nil {
		return nil, err
	}
	var out []vkCookie
	for _, c := range cookies {
		out = append(out, vkCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			Secure:   c.Secure,
			HTTPOnly: c.HTTPOnly,
		})
	}
	return out, nil
}

// setCookiesFromList sets cookies on a CDP context.
func setCookiesOnCDP(ctx context.Context, cookies []vkCookie) error {
	var actions []chromedp.Action
	for _, c := range cookies {
		c := c
		actions = append(actions, chromedp.ActionFunc(func(ctx context.Context) error {
			return network.SetCookie(c.Name, c.Value).
				WithDomain(c.Domain).
				WithPath(c.Path).
				WithSecure(c.Secure).
				WithHTTPOnly(c.HTTPOnly).
				Do(ctx)
		}))
	}
	return chromedp.Run(ctx, actions...)
}
