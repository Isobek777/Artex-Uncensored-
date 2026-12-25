// Package totp implements RFC 6238 TOTP codes and an encrypted at-rest store for
// the shared browser's automatic 2FA.
//
// Secrets are sealed with the app's AES-256-GCM key (ARTEX_SECRET_KEY, else
// keyDir/secret.key) — the same key DB secrets use — so the file never sits in
// the data directory in the clear. The file format is "enc:v1:<base64>" so it
// decrypts with the same key DB secrets do.
package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

const (
	secretPrefix = "enc:v1:"
	aad          = "totp.secrets"
	// defaultDigits/period match authenticator apps (Google Auth, Authy, ...).
	defaultDigits = 6
	defaultPeriod = int64(30)
	fileVersion   = 1
)

// Entry is one TOTP enrolment keyed by a lowercase host or domain.
type Entry struct {
	Secret string `json:"secret"` // base32, uppercase, no padding
	Issuer string `json:"issuer,omitempty"`
}

type secretFile struct {
	Version int              `json:"version"`
	Secrets map[string]Entry `json:"secrets"`
}

// Store holds TOTP entries in memory and persists them encrypted to path.
type Store struct {
	mu      sync.RWMutex
	path    string
	key     []byte
	secrets map[string]Entry
}

// NewStore loads (or creates empty) the TOTP secrets store at path. It returns
// an error when the app key is unavailable or the file cannot be decrypted, so
// a wrong key is a hard failure rather than silently empty secrets.
func NewStore(path string) (*Store, error) {
	key, err := loadAppSecretKey()
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, key: key, secrets: map[string]Entry{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func loadAppSecretKey() ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SECRET_KEY")); v != "" {
		return parseAppSecretKey(v)
	}
	path := filepath.Join(config.KeyDir(), "secret.key")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no app secret key: set ARTEX_SECRET_KEY or restore %s", path)
		}
		return nil, fmt.Errorf("read secret key %s: %w", path, err)
	}
	return parseAppSecretKey(string(data))
}

// parseAppSecretKey accepts 32 bytes encoded as base64 or hex (mirrors db).
func parseAppSecretKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if k, err := base64.StdEncoding.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	return nil, errors.New("must be 32 bytes, base64 or hex encoded")
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // empty store on first run
		}
		return err
	}
	plain, err := openSealed(s.key, raw)
	if err != nil {
		return err
	}
	var f secretFile
	if err := json.Unmarshal(plain, &f); err != nil {
		return fmt.Errorf("parse %s: %w", s.path, err)
	}
	if f.Secrets == nil {
		f.Secrets = map[string]Entry{}
	}
	s.secrets = f.Secrets
	return nil
}

func (s *Store) save() error {
	f := secretFile{Version: fileVersion, Secrets: s.secrets}
	plain, err := json.Marshal(f)
	if err != nil {
		return err
	}
	sealed, err := seal(s.key, plain)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := gcm.Seal(nonce, nonce, plaintext, []byte(aad))
	return []byte(secretPrefix + base64.StdEncoding.EncodeToString(out)), nil
}

func openSealed(key, raw []byte) ([]byte, error) {
	if !strings.HasPrefix(string(raw), secretPrefix) {
		return nil, errors.New("secrets file is not encrypted (missing enc:v1: prefix)")
	}
	body, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(string(raw), secretPrefix))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(body) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("sealed payload too short")
	}
	nonce, ct := body[:gcm.NonceSize()], body[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("decrypt secrets: wrong key or corrupt file: %w", err)
	}
	return plain, nil
}

// Add stores secret for host, creating the file if needed.
func (s *Store) Add(host, secret, issuer string) error {
	norm, err := normalizeSecret(secret)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secrets == nil {
		s.secrets = map[string]Entry{}
	}
	s.secrets[strings.ToLower(strings.TrimSpace(host))] = Entry{Secret: norm, Issuer: issuer}
	return s.save()
}

// Remove deletes the entry for host.
func (s *Store) Remove(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secrets == nil {
		return nil
	}
	delete(s.secrets, strings.ToLower(strings.TrimSpace(host)))
	return s.save()
}

// List returns a copy of the stored entries.
func (s *Store) List() map[string]Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Entry, len(s.secrets))
	for k, v := range s.secrets {
		out[k] = v
	}
	return out
}

// Code returns the current TOTP code for host, trying the exact host then its
// parent domains. ok=false when no entry matches.
func (s *Store) Code(host string, at time.Time) (code, issuer string, ok bool, err error) {
	for _, cand := range hostCandidates(host) {
		s.mu.RLock()
		e, found := s.secrets[cand]
		s.mu.RUnlock()
		if !found {
			continue
		}
		code, err = Totp(e.Secret, at)
		if err != nil {
			return "", "", false, err
		}
		return code, e.Issuer, true, nil
	}
	return "", "", false, nil
}

// hostCandidates returns host plus each parent domain, most specific first.
func hostCandidates(host string) []string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil
	}
	parts := strings.Split(host, ".")
	out := make([]string, 0, len(parts))
	for i := 0; i < len(parts); i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// normalizeSecret upper-cases, strips spaces/dashes/trailing padding, and validates base32.
func normalizeSecret(secret string) (string, error) {
	s := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(secret)))
	s = strings.TrimRight(s, "=")
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s); err != nil {
		return "", fmt.Errorf("invalid TOTP secret (not base32): %w", err)
	}
	return s, nil
}

// Totp returns the current 6-digit code for secretBase32 at time t.
func Totp(secretBase32 string, at time.Time) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(secretBase32))
	s = strings.TrimRight(s, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		if key2, err2 := base32.StdEncoding.DecodeString(s); err2 == nil {
			key = key2
		} else {
			return "", fmt.Errorf("invalid base32 TOTP secret: %w", err)
		}
	}
	return totpCode(key, at, defaultDigits, defaultPeriod), nil
}

// totpCode is the HOTP step of RFC 6238 for the given digits/period.
func totpCode(key []byte, at time.Time, digits int, period int64) string {
	if digits != 6 && digits != 8 {
		digits = 6
	}
	steps := uint64(at.Unix() / period)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], steps)
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := int(sum[len(sum)-1] & 0x0f)
	var bin [4]byte
	binary.BigEndian.PutUint32(bin[:], binary.BigEndian.Uint32(sum[offset:offset+4])&0x7fffffff)
	otp := binary.BigEndian.Uint32(bin[:]) % uint32(math.Pow10(digits))
	return fmt.Sprintf("%0*d", digits, otp)
}
