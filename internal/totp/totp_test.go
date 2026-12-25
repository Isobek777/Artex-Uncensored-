package totp

import (
	"encoding/base32"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func b32dec(t *testing.T, s string) []byte {
	t.Helper()
	k, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		k2, err2 := base32.StdEncoding.DecodeString(s)
		if err2 != nil {
			t.Fatalf("bad base32 %q: %v", s, err)
		}
		return k2
	}
	return k
}

func key(t *testing.T, b []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(b)
}

// RFC 6238 vectors: secret "12345678901234567890" = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
func TestRFC6238Vectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	key := b32dec(t, secret)
	cases := []struct {
		tm   int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, c := range cases {
		if got := totpCode(key, time.Unix(c.tm, 0), 8, 30); got != c.want {
			t.Errorf("T=%d 8-digit = %s, want %s", c.tm, got, c.want)
		}
	}
	// public 6-digit helper at T=59
	if got, err := Totp(secret, time.Unix(59, 0)); err != nil || got != "287082" {
		t.Errorf("Totp T=59 = %s err=%v, want 287082", got, err)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	t.Setenv("ARTEX_SECRET_KEY", key(t, make([]byte, 32)))
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.enc")
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := s.Add("Example.COM", "gezdgnbvgy3tqojqgezdgnbvgy3tqojq", "Example"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	code, _, ok, err := s.Code("app.example.com", time.Unix(59, 0))
	if err != nil || !ok {
		t.Fatalf("Code(app.example.com) ok=%v err=%v", ok, err)
	}
	if want := "287082"; code != want {
		t.Errorf("code = %s, want %s", code, want)
	}
	raw, _ := os.ReadFile(path)
	if len(raw) < 7 || string(raw[:7]) != "enc:v1:" {
		t.Errorf("secrets file not sealed: %.20q", raw)
	}
	s2, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if _, _, ok, _ := s2.Code("example.com", time.Unix(59, 0)); !ok {
		t.Errorf("reload lost the entry")
	}
	// wrong key must fail loudly
	other := make([]byte, 32)
	other[0] = 1
	t.Setenv("ARTEX_SECRET_KEY", key(t, other))
	if _, err := NewStore(path); err == nil {
		t.Errorf("NewStore with wrong key succeeded; want error")
	}
}

func TestNormalizeSecret(t *testing.T) {
	for in, want := range map[string]string{
		"gezd gn bv gy3t qojq gezd gnbv gy3t qojq": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
		"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ=":        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
	} {
		got, err := normalizeSecret(in)
		if err != nil || got != want {
			t.Errorf("normalizeSecret(%q) = %q err=%v, want %q", in, got, err, want)
		}
	}
	if _, err := normalizeSecret("!!!notbase32!!!"); err == nil {
		t.Errorf("normalizeSecret accepted invalid base32")
	}
}

func TestTotpPaddedAccepted(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ="
	got, err := Totp(secret, time.Unix(59, 0))
	if err != nil || got != "287082" {
		t.Errorf("Totp padded = %s err=%v, want 287082", got, err)
	}
}
