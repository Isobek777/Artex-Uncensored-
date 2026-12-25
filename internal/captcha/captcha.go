// Package captcha drives third-party CAPTCHA solving services for the shared
// browser. It returns a token for the page to inject; the service never touches
// ARTEX's browser. Two providers are wired: 2Captcha and Anti-Captcha.
//
// Privacy: solving requires sending the sitekey and the page URL to the chosen
// provider (that is how these services work). The provider is opt-in via
// ARTEX_CAPTCHA_SOLVER + ARTEX_CAPTCHA_API_KEY; when unset, the operator handoff
// is used and nothing is sent anywhere.
package captcha

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Kind is the CAPTCHA type a page reports. Values map to provider methods.
type Kind string

const (
	ReCAPTCHAV2 Kind = "recaptcha_v2"
	ReCAPTCHAV3 Kind = "recaptcha_v3"
	HCaptcha    Kind = "hcaptcha"
	Turnstile   Kind = "turnstile"
	Image       Kind = "image" // generic text/image challenge; not wired
)

// NormalizeKind maps the server's detection wording onto a solver Kind.
func NormalizeKind(serverKind string) (Kind, error) {
	s := strings.ToLower(serverKind)
	switch {
	case strings.Contains(s, "recaptcha"):
		// The page's own probe distinguishes v2 (interactive/bubble) from v3
		// (score badge) when available; default to v2, the common interactive
		// challenge, unless the caller already said v3.
		return ReCAPTCHAV2, nil
	case strings.Contains(s, "hcaptcha"):
		return HCaptcha, nil
	case strings.Contains(s, "turnstile"):
		return Turnstile, nil
	default:
		return Image, fmt.Errorf("unsupported CAPTCHA kind %q", serverKind)
	}
}

// Request is one solving job.
type Request struct {
	Kind    Kind
	SiteKey string
	PageURL string
	Action  string // reCAPTCHA v3 action
}

// Solver returns a token for a challenge.
type Solver interface {
	Solve(ctx context.Context, req Request) (string, error)
}

// NewFromEnv builds a solver from ARTEX_CAPTCHA_SOLVER / ARTEX_CAPTCHA_API_KEY.
// It returns (nil, nil) when neither is set (operator handoff) and an error for
// an unknown provider or a missing key.
func NewFromEnv() (Solver, error) {
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_CAPTCHA_SOLVER")))
	key := strings.TrimSpace(os.Getenv("ARTEX_CAPTCHA_API_KEY"))
	if provider == "" && key == "" {
		return nil, nil
	}
	if key == "" {
		return nil, fmt.Errorf("ARTEX_CAPTCHA_SOLVER is set but ARTEX_CAPTCHA_API_KEY is empty")
	}
	switch provider {
	case "2captcha", "2captcha.com":
		return &twoCaptcha{apiKey: key}, nil
	case "anticaptcha", "anti-captcha", "anti_captcha":
		return &antiCaptcha{apiKey: key}, nil
	default:
		return nil, fmt.Errorf("unknown ARTEX_CAPTCHA_SOLVER %q (want 2captcha or anticaptcha)", provider)
	}
}

// ---------------------------------------------------------------------------
// 2Captcha (https://2captcha.com)
// ---------------------------------------------------------------------------

const (
	twoCaptchaSubmit = "https://2captcha.com/in.php"
	twoCaptchaRes    = "https://2captcha.com/res.php"
	twoCaptchaWait   = 120 * time.Second
)

type twoCaptcha struct{ apiKey string }

func (s *twoCaptcha) Solve(ctx context.Context, req Request) (string, error) {
	form := url.Values{}
	form.Set("key", s.apiKey)
	form.Set("pageurl", req.PageURL)
	form.Set("json", "1")
	form.Set("recv_timeout", "120")
	switch req.Kind {
	case ReCAPTCHAV2, ReCAPTCHAV3:
		form.Set("method", "userrecaptcha")
		form.Set("googlekey", req.SiteKey)
		if req.Kind == ReCAPTCHAV3 && req.Action != "" {
			form.Set("action", req.Action)
		}
	case HCaptcha:
		form.Set("method", "hcaptcha")
		form.Set("sitekey", req.SiteKey)
	case Turnstile:
		form.Set("method", "turnstile")
		form.Set("sitekey", req.SiteKey)
	default:
		return "", fmt.Errorf("2captcha: unsupported CAPTCHA kind %q", req.Kind)
	}
	id, err := submitTwoCaptchaForm(ctx, form)
	if err != nil {
		return "", err
	}
	return twoCaptchaPoll(ctx, s.apiKey, id)
}

// submitTwoCaptchaForm posts a new solving task to 2Captcha's in.php endpoint.
func submitTwoCaptchaForm(ctx context.Context, form url.Values) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := http.Post(twoCaptchaSubmit, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Status  int    `json:"status"`
		Request string `json:"request"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("2captcha submit: %s", strings.TrimSpace(string(body)))
	}
	if out.Status != 0 {
		return "", fmt.Errorf("2captcha submit error: %s", out.Request)
	}
	return out.Request, nil
}

func twoCaptchaPoll(ctx context.Context, apiKey, id string) (string, error) {
	deadline := time.Now().Add(twoCaptchaWait)
	delay := 2 * time.Second
	for time.Now().Before(deadline) {
		q := url.Values{}
		q.Set("key", apiKey)
		q.Set("method", "get")
		q.Set("id", id)
		q.Set("json", "1")
		resp, err := http.Get(twoCaptchaRes + "?" + q.Encode())
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			var out struct {
				Status  int    `json:"status"`
				Request string `json:"request"`
			}
			if err := json.Unmarshal(body, &out); err == nil {
				if out.Status == 1 {
					return out.Request, nil
				}
				if strings.Contains(strings.ToUpper(out.Request), "ERROR") {
					return "", fmt.Errorf("2captcha error: %s", out.Request)
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(delay):
		}
		if delay < 10*time.Second {
			delay *= 2
		}
	}
	return "", fmt.Errorf("2captcha: timed out waiting for token")
}

// ---------------------------------------------------------------------------
// Anti-Captcha (https://api.anti-captcha.com)
// ---------------------------------------------------------------------------

const antiCaptchaAPI = "https://api.anti-captcha.com/"

type antiCaptcha struct{ apiKey string }

func (s *antiCaptcha) Solve(ctx context.Context, req Request) (string, error) {
	task, err := antiTaskPayload(req)
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]any{"clientKey": s.apiKey, "task": task})
	id, err := antiCreateTask(ctx, body)
	if err != nil {
		return "", err
	}
	return antiGetResult(ctx, id)
}

// antiTaskPayload builds the Anti-Captcha task object, including its type.
func antiTaskPayload(req Request) (map[string]any, error) {
	task := map[string]any{"websiteURL": req.PageURL, "websiteKey": req.SiteKey}
	switch req.Kind {
	case ReCAPTCHAV2:
		task["type"] = "XRecaptchaV2Task"
	case ReCAPTCHAV3:
		task["type"] = "XRecaptchaV3Task"
		if req.Action != "" {
			task["action"] = req.Action
		}
	case HCaptcha:
		task["type"] = "HCaptchaTask"
	case Turnstile:
		task["type"] = "TurnstileTask"
	default:
		return nil, fmt.Errorf("anti-captcha: unsupported CAPTCHA kind %q", req.Kind)
	}
	return task, nil
}

func antiCreateTask(ctx context.Context, body []byte) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := http.Post(antiCaptchaAPI+"createTask", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		ErrorId   int    `json:"errorId"`
		TaskID    string `json:"taskId"`
		ErrorDesc string `json:"errorDescription"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("anti-captcha createTask: %s", strings.TrimSpace(string(raw)))
	}
	if out.ErrorId != 0 {
		return "", fmt.Errorf("anti-captcha createTask: %s", out.ErrorDesc)
	}
	return out.TaskID, nil
}

func antiGetResult(ctx context.Context, taskID string) (string, error) {
	deadline := time.Now().Add(twoCaptchaWait)
	for time.Now().Before(deadline) {
		body, _ := json.Marshal(map[string]any{"taskId": taskID})
		resp, err := http.Post(antiCaptchaAPI+"getTaskResult", "application/json", bytes.NewReader(body))
		if err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			var out struct {
				ErrorId  int  `json:"errorId"`
				Ready    bool `json:"ready"`
				Solution struct {
					Token string `json:"token"`
				} `json:"solution"`
			}
			if err := json.Unmarshal(raw, &out); err == nil {
				if out.ErrorId != 0 {
					return "", fmt.Errorf("anti-captcha getTaskResult error")
				}
				if out.Ready {
					if out.Solution.Token == "" {
						return "", fmt.Errorf("anti-captcha: empty token")
					}
					return out.Solution.Token, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return "", fmt.Errorf("anti-captcha: timed out waiting for token")
}
