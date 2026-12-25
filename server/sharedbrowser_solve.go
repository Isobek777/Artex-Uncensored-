package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/captcha"
	"github.com/Autumn-27/artex/internal/totp"
)

// autoSolveConfig enables automatic CAPTCHA/TOTP solving for the shared browser.
// A nil solver means CAPTCHA uses the operator handoff; a nil store means 2FA
// does. Either may be set independently.
type autoSolveConfig struct {
	solver captcha.Solver
	totp   *totp.Store
}

// newAutoSolveConfig builds the auto-solve configuration from the environment
// and the data directory. It returns nil when neither CAPTCHA solving nor TOTP
// is configured, keeping the operator handoff as the only path. A missing app
// key or an undecryptable secrets file disables that half loudly but does not
// block server start; the other half still works.
func newAutoSolveConfig(dataDir string) *autoSolveConfig {
	path := filepath.Join(dataDir, "totp-secrets.enc")
	if v := strings.TrimSpace(os.Getenv("ARTEX_TOTP_SECRETS")); v != "" {
		path = v
	}
	solver, err := captcha.NewFromEnv()
	if err != nil {
		log.Printf("[browser] CAPTCHA auto-solve disabled: %v", err)
		solver = nil
	}
	store, err := totp.NewStore(path)
	if err != nil {
		log.Printf("[browser] TOTP auto-solve disabled (%v); add secrets with 'artex totp add'", err)
		store = nil
	}
	if solver == nil && store == nil {
		return nil
	}
	return &autoSolveConfig{solver: solver, totp: store}
}

// solveProbe runs in the page and returns what the auto-solver needs: the
// CAPTCHA sitekey, code-like inputs (indexed among all visible inputs, in DOM
// order) and visible text for 2FA detection.
const solveProbe = `(() => {
  const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const captchaSitekey = (() => {
    const el = document.querySelector('.g-recaptcha[data-sitekey], .h-captcha[data-sitekey], .cf-turnstile[data-sitekey], #recaptcha-anchor[data-sitekey], [data-sitekey]');
    return el ? (el.getAttribute('data-sitekey') || '') : '';
  })();
  const visible = Array.from(document.querySelectorAll('input')).filter(vis);
  const otpInputs = visible.map((el, i) => ({
    i, type: el.type, name: el.name, id: el.id,
    autocomplete: el.autocomplete, inputmode: el.inputmode,
    maxlength: el.maxLength, placeholder: el.placeholder,
    ariaLabel: el.getAttribute('aria-label'), value: el.value
  })).filter(f => /^(tel|text|email|number)$/.test(f.type) &&
    (f.inputmode === 'numeric' || f.autocomplete === 'one-time-code' ||
     (f.maxlength > 0 && f.maxlength <= 10) ||
     /code|otp|token|pin|verif|confirm/i.test(((f.name || '') + ' ' + (f.id || '') + ' ' + (f.placeholder || '') + ' ' + (f.ariaLabel || '')).toLowerCase())));
  const text = (document.body && document.body.innerText || '').slice(0, 3000);
  return JSON.stringify({ captchaSitekey, otpInputs, text, host: location.host, href: location.href });
})()`

type solveProbeResult struct {
	CaptchaSitekey string          `json:"captchaSitekey"`
	OtpInputs      []solveOtpInput `json:"otpInputs"`
	Text           string          `json:"text"`
	Host           string          `json:"host"`
	Href           string          `json:"href"`
}

type solveOtpInput struct {
	I            int    `json:"i"`
	Type         string `json:"type"`
	Name         string `json:"name"`
	ID           string `json:"id"`
	Autocomplete string `json:"autocomplete"`
	Inputmode    string `json:"inputmode"`
	Maxlength    int    `json:"maxlength"`
	Placeholder  string `json:"placeholder"`
	AriaLabel    string `json:"ariaLabel"`
	Value        string `json:"value"`
}

// runSolveProbe evaluates solveProbe in the page's main frame.
func (b *sharedBrowser) runSolveProbe(ctx context.Context, targetID string) (*solveProbeResult, error) {
	sid, conn, err := b.session(ctx, targetID)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := conn.Call(cctx, sid, "Runtime.evaluate", map[string]any{
		"expression":    solveProbe,
		"returnByValue": true,
	})
	if err != nil {
		return nil, err
	}
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	var out solveProbeResult
	if err := json.Unmarshal([]byte(r.Result.Value), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// looksLike2FA reports whether the page shows a two-factor prompt. It requires
// both a code-like input and 2FA wording so a numeric card field is not mistaken
// for 2FA.
func looksLike2FA(text string, otp []solveOtpInput) bool {
	low := strings.ToLower(text)
	has2FAText := strings.Contains(low, "verification code") ||
		strings.Contains(low, "two-factor") ||
		strings.Contains(low, "2fa") ||
		strings.Contains(low, "authenticator") ||
		strings.Contains(low, "one-time code") ||
		strings.Contains(low, "security code") ||
		strings.Contains(low, "confirmation code") ||
		strings.Contains(low, " otp") ||
		strings.Contains(low, "otp")
	codeLike := false
	for _, f := range otp {
		if f.Inputmode == "numeric" || f.Autocomplete == "one-time-code" ||
			(f.Maxlength > 0 && f.Maxlength <= 8) ||
			strings.Contains(strings.ToLower(f.Name+f.ID+f.Placeholder+f.AriaLabel), "code") {
			codeLike = true
			break
		}
	}
	if len(otp) == 0 {
		// A clear prompt with no detected field (e.g. a modal) still counts when
		// the wording is unmistakable.
		return has2FAText && (strings.Contains(low, "enter") || strings.Contains(low, "sent") || strings.Contains(low, "code"))
	}
	return has2FAText && codeLike
}

// autoSolveCaptcha solves the CAPTCHA on targetID's page and injects the token.
// It returns true only when the page stops reporting a human check after a
// settle, i.e. the site accepted the token (reCAPTCHA v3 or a widget needing
// interaction may not clear, and that falls back to the operator).
func (b *sharedBrowser) autoSolveCaptcha(ctx context.Context, targetID, kind string) bool {
	if b.auto == nil || b.auto.solver == nil {
		return false
	}
	probe, err := b.runSolveProbe(ctx, targetID)
	if err != nil || probe.CaptchaSitekey == "" {
		return false
	}
	k, err := captcha.NormalizeKind(kind)
	if err != nil {
		return false
	}
	// Bound the whole solve so a hung provider cannot block a tool call.
	solveCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	token, err := b.auto.solver.Solve(solveCtx, captcha.Request{
		Kind:    k,
		SiteKey: probe.CaptchaSitekey,
		PageURL: probe.Href,
	})
	if err != nil {
		log.Printf("[browser] captcha solve failed (%s): %v", kind, err)
		return false
	}
	if err := b.injectCaptchaToken(ctx, targetID, token, k); err != nil {
		log.Printf("[browser] captcha inject failed: %v", err)
		return false
	}
	time.Sleep(2 * time.Second)
	return b.inspectTab(ctx, targetID, probe.Href) == ""
}

// injectCaptchaToken sets the provider's response field and fires input/change
// so frameworks and the site's listeners see the token. Each provider stores the
// token in a differently named hidden field.
func (b *sharedBrowser) injectCaptchaToken(ctx context.Context, targetID, token string, k captcha.Kind) error {
	sid, conn, err := b.session(ctx, targetID)
	if err != nil {
		return err
	}
	tokJSON, _ := json.Marshal(token)
	fields := map[captcha.Kind][]string{
		captcha.ReCAPTCHAV2: {`textarea[name="g-recaptcha-response"]`, `#g-recaptcha-response`, `input[name="g-recaptcha-response"]`},
		captcha.ReCAPTCHAV3: {`textarea[name="g-recaptcha-response"]`, `#g-recaptcha-response`, `input[name="g-recaptcha-response"]`},
		captcha.HCaptcha:    {`input[name="h-captcha-response"]`, `textarea[name="h-captcha-response"]`},
		captcha.Turnstile:   {`input[name="cf-turnstile-response"]`, `textarea[name="cf-turnstile-response"]`},
	}
	selectors, ok := fields[k]
	if !ok {
		return fmt.Errorf("no injector for %q", k)
	}
	var sb strings.Builder
	sb.WriteString(`(() => { const t = `)
	sb.Write(tokJSON)
	sb.WriteString(`; const sels = `)
	selsJSON, _ := json.Marshal(selectors)
	sb.Write(selsJSON)
	sb.WriteString(`; let done = false; for (const sel of sels) { const el = document.querySelector(sel); if (el) { el.value = t; el.dispatchEvent(new Event('input', {bubbles:true})); el.dispatchEvent(new Event('change', {bubbles:true})); done = true; } } return done; })()`)
	_, err = conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": sb.String(), "returnByValue": true})
	return err
}

// autoSolveTotp finds a 2FA prompt, fills the current TOTP code for the page
// host, submits when a clear control exists, and reports success when the prompt
// is gone or the field now holds the code.
func (b *sharedBrowser) autoSolveTotp(ctx context.Context, targetID string) bool {
	if b.auto == nil || b.auto.totp == nil {
		return false
	}
	probe, err := b.runSolveProbe(ctx, targetID)
	if err != nil || !looksLike2FA(probe.Text, probe.OtpInputs) {
		return false
	}
	code, _, ok, err := b.auto.totp.Code(probe.Host, time.Now())
	if err != nil || !ok {
		return false // no TOTP secret for this host: operator handoff
	}
	if !b.fillOtp(ctx, targetID, probe.OtpInputs, code) {
		return false
	}
	b.clickOtpSubmit(ctx, targetID)
	time.Sleep(2 * time.Second)
	probe2, err := b.runSolveProbe(ctx, targetID)
	if err != nil {
		return false
	}
	if !looksLike2FA(probe2.Text, probe2.OtpInputs) {
		return true // prompt gone / navigated
	}
	for _, f := range probe2.OtpInputs {
		if f.Value == code {
			return true // filled; the site may need its own final click
		}
	}
	return false
}

// fillOtp writes code into the code-like input at index IDX among visible inputs
// using the framework-aware value setter so React/Vue controlled inputs update.
func (b *sharedBrowser) fillOtp(ctx context.Context, targetID string, inputs []solveOtpInput, code string) bool {
	if len(inputs) == 0 {
		return false
	}
	pick := -1
	for _, f := range inputs {
		if f.Inputmode == "numeric" || f.Autocomplete == "one-time-code" ||
			(f.Maxlength > 0 && f.Maxlength <= 8) ||
			strings.Contains(strings.ToLower(f.Name+f.ID+f.Placeholder+f.AriaLabel), "code") {
			pick = f.I
			break
		}
	}
	if pick < 0 {
		pick = inputs[0].I
	}
	script := fmt.Sprintf(`(() => {
	  const code = %s;
	  const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
	    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
	  const visible = Array.from(document.querySelectorAll('input')).filter(vis);
	  const el = visible[%d];
	  if (!el) return false;
	  const setter = Object.getOwnPropertyDescriptor(el.constructor.prototype, 'value');
	  const set = setter ? setter.set : Object.prototype.valueOf;
	  set.call(el, code);
	  el.dispatchEvent(new Event('input', {bubbles:true}));
	  el.dispatchEvent(new Event('change', {bubbles:true}));
	  return true;
	})()`, jsString(code), pick)
	sid, conn, err := b.session(ctx, targetID)
	if err != nil {
		return false
	}
	_, err = conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": script, "returnByValue": true})
	return err == nil
}

// clickOtpSubmit clicks the first clear submit/verify/next control so the filled
// code is sent. It is best-effort: a missed click still leaves the code filled.
func (b *sharedBrowser) clickOtpSubmit(ctx context.Context, targetID string) bool {
	script := `(() => {
	  const controls = Array.from(document.querySelectorAll('button, input[type=submit], input[type=button], [role=button]'));
	  const want = /^(verify|verification|submit|confirm|continue|next|done|ok|log ?in|sign ?in)$/i;
	  for (const el of controls) {
	    const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
	    if (r.width === 0 || r.height === 0 || s.visibility === 'hidden' || s.display === 'none') continue;
	    const txt = (el.innerText || el.value || el.getAttribute('aria-label') || '').trim();
	    if (txt.length > 40) continue;
	    if (want.test(txt) || /verify|submit|continue|next|sign ?in|log ?in/i.test(txt)) { el.click(); return true; }
	  }
	  return false;
	})()`
	sid, conn, err := b.session(ctx, targetID)
	if err != nil {
		return false
	}
	_, err = conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": script, "returnByValue": true})
	return err == nil
}

// jsString renders s as a quoted JavaScript string literal.
func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// needsHuman returns the first tab that needs a human, with its kind and URL.
// It prefers a CAPTCHA the scanner already detected, then probes tabs for a 2FA
// OTP prompt. targetID is "" when nothing needs a human.
func (b *sharedBrowser) needsHuman(ctx context.Context) (targetID, kind, url string) {
	b.scanCaptchas(ctx)
	b.mu.Lock()
	var firstID string
	var firstKind, firstURL string
	for id, c := range b.captcha {
		if firstID == "" || c.Since.Before(b.captcha[firstID].Since) {
			firstID, firstKind, firstURL = id, c.Kind, c.URL
		}
	}
	b.mu.Unlock()
	if firstID != "" {
		if _, ok := b.pages[firstID]; ok {
			return firstID, firstKind, firstURL
		}
	}
	// 2FA: probe each tab. looksLike2FA already requires 2FA wording plus a
	// code-like input, so a plain short numeric field is not mistaken for 2FA.
	// No TOTP secret is required here: autoSolveTotp falls back to the operator
	// handoff when a host has no enrolment.
	for id, p := range b.pages {
		if strings.HasPrefix(p.URL, "about:") || strings.HasPrefix(p.URL, "chrome") {
			continue
		}
		probe, err := b.runSolveProbe(ctx, id)
		if err != nil {
			continue
		}
		if !looksLike2FA(probe.Text, probe.OtpInputs) {
			continue
		}
		return id, "2FA", p.URL
	}
	return "", "", ""
}
