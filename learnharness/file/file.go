// Package file provides path-based file attachments without copying file bytes.
package file

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Attachment describes a file by path, size, and content hash.
type Attachment struct {
	Path       string    `json:"path"`
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	MIME       string    `json:"mime,omitempty"`
	AccessedAt time.Time `json:"accessed_at"`
}

// Options configures a Store.
type Options struct {
	Roots        []string // allowed directories; empty allows any path
	MaxBytes     int64    // maximum file size; 0 means no limit
	ManifestPath string   // optional JSON manifest path
}

// Store tracks attachments by path.
type Store struct {
	mu       sync.RWMutex
	opts     Options
	manifest string
	items    map[string]Attachment
}

// New creates a Store.
func New(opts Options) (*Store, error) {
	s := &Store{opts: opts, items: make(map[string]Attachment)}
	s.manifest = opts.ManifestPath
	if s.manifest != "" {
		if err := s.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) allowed(path string) bool {
	if len(s.opts.Roots) == 0 {
		return true
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	for _, root := range s.opts.Roots {
		r, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(r, abs)
		if err != nil {
			continue
		}
		if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
			return true
		}
	}
	return false
}

// Attach validates and records a file by path. The file is not copied.
func (s *Store) Attach(path string) (Attachment, error) {
	if strings.TrimSpace(path) == "" {
		return Attachment{}, errors.New("file: path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Attachment{}, err
	}
	if !s.allowed(abs) {
		return Attachment{}, fmt.Errorf("file: %q is outside the allowed roots", path)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return Attachment{}, err
	}
	if info.IsDir() {
		return Attachment{}, fmt.Errorf("file: %q is a directory", path)
	}
	if s.opts.MaxBytes > 0 && info.Size() > s.opts.MaxBytes {
		return Attachment{}, fmt.Errorf("file: %q exceeds %d bytes", path, s.opts.MaxBytes)
	}
	f, err := os.Open(abs)
	if err != nil {
		return Attachment{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return Attachment{}, err
	}
	name := filepath.Base(abs)
	att := Attachment{
		Path:       abs,
		Name:       name,
		Size:       info.Size(),
		SHA256:     hex.EncodeToString(h.Sum(nil)),
		MIME:       mime.TypeByExtension(filepath.Ext(name)),
		AccessedAt: time.Now().UTC(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[abs] = att
	if err := s.save(); err != nil {
		return Attachment{}, err
	}
	return att, nil
}

// Get returns an attachment by absolute path.
func (s *Store) Get(path string) (Attachment, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return Attachment{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	att, ok := s.items[abs]
	if !ok {
		return Attachment{}, fmt.Errorf("file: attachment %q not found", path)
	}
	return att, nil
}

// Read returns the file bytes for an attachment.
func (s *Store) Read(path string) ([]byte, error) {
	att, err := s.Get(path)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(att.Path)
}

// Open opens an attachment for reading.
func (s *Store) Open(path string) (io.ReadCloser, error) {
	att, err := s.Get(path)
	if err != nil {
		return nil, err
	}
	return os.Open(att.Path)
}

// List returns all attachments, sorted by name.
func (s *Store) List() []Attachment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Attachment, 0, len(s.items))
	for _, a := range s.items {
		out = append(out, a)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Name < out[i].Name {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// Remove forgets an attachment. The file itself is not deleted.
func (s *Store) Remove(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[abs]; !ok {
		return fmt.Errorf("file: attachment %q not found", path)
	}
	delete(s.items, abs)
	return s.save()
}

func (s *Store) save() error {
	if s.manifest == "" {
		return nil
	}
	b, err := json.MarshalIndent(s.items, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.manifest), 0o755); err != nil {
		return err
	}
	tmp := s.manifest + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.manifest)
}

func (s *Store) load() error {
	b, err := os.ReadFile(s.manifest)
	if err != nil {
		return err
	}
	var items map[string]Attachment
	if err := json.Unmarshal(b, &items); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = items
	return nil
}
