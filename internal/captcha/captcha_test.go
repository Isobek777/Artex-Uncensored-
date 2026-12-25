package captcha

import (
	"strings"
	"testing"
)

func TestNormalizeKind(t *testing.T) {
	cases := map[string]Kind{
		"reCAPTCHA":            ReCAPTCHAV2,
		"HCaptcha":             HCaptcha,
		"Cloudflare Turnstile": Turnstile,
	}
	for in, want := range cases {
		got, err := NormalizeKind(in)
		if err != nil || got != want {
			t.Errorf("NormalizeKind(%q) = %v err=%v, want %v", in, got, err, want)
		}
	}
	if _, err := NormalizeKind("Google unusual-traffic check"); err == nil {
		t.Errorf("NormalizeKind accepted an unsolvable kind")
	}
}

func TestNewFromEnvEmpty(t *testing.T) {
	t.Setenv("ARTEX_CAPTCHA_SOLVER", "")
	t.Setenv("ARTEX_CAPTCHA_API_KEY", "")
	s, err := NewFromEnv()
	if err != nil || s != nil {
		t.Errorf("NewFromEnv with no config = %v, %v; want nil, nil", s, err)
	}
}

func TestNewFromEnvMissingKey(t *testing.T) {
	t.Setenv("ARTEX_CAPTCHA_SOLVER", "2captcha")
	t.Setenv("ARTEX_CAPTCHA_API_KEY", "")
	if _, err := NewFromEnv(); err == nil {
		t.Fatalf("NewFromEnv with solver but no key succeeded; want error")
	} else if !strings.Contains(err.Error(), "ARTEX_CAPTCHA_API_KEY is empty") {
		t.Errorf("error = %q, want it to name the missing API key", err)
	}
}
