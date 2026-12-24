package intel

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// AssetProvider returns fingerprints for a task.
type AssetProvider func(taskID int64) ([]AssetFingerprint, error)

// Scheduler polls fetchers and runs matching against assets.
type Scheduler struct {
	Fetchers   []Fetcher
	Store      *Store
	Interval   time.Duration
	Provider   AssetProvider
	ActiveTasks func() []int64
}

// NewScheduler creates a scheduler with the given fetchers and interval.
func NewScheduler(fetchers []Fetcher, store *Store, interval time.Duration) *Scheduler {
	if interval <= 0 {
		interval = 1 * time.Hour
	}
	return &Scheduler{Fetchers: fetchers, Store: store, Interval: interval}
}

// SetAssetProvider wires the asset fingerprint provider.
func (s *Scheduler) SetAssetProvider(p AssetProvider) { s.Provider = p }

// SetActiveTasks wires a function returning currently active task ids.
func (s *Scheduler) SetActiveTasks(fn func() []int64) { s.ActiveTasks = fn }

// Run loops until ctx is cancelled, polling fetchers and running matching.
func (s *Scheduler) Run(ctx context.Context) {
	if s.Interval <= 0 {
		s.Interval = 1 * time.Hour
	}
	ticker := time.NewTicker(s.Interval)
	defer ticker.Stop()
	// initial run
	s.runOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runOnce(ctx)
		}
	}
}

// runOnce fetches all sources, upserts, and runs matching for active tasks.
func (s *Scheduler) runOnce(ctx context.Context) {
	var all []VulnRecord
	for _, f := range s.Fetchers {
		recs, err := f.Fetch(ctx)
		if err != nil {
			slog.Warn("intel fetcher failed", "source", f.Name(), "err", err)
			continue
		}
		all = append(all, recs...)
	}
	if s.Store != nil && len(all) > 0 {
		_, _, err := s.Store.UpsertFeed(all)
		if err != nil {
			slog.Warn("intel upsert failed", "err", err)
		}
	}
	// Run matching per active task.
	if s.Provider != nil && s.ActiveTasks != nil {
		for _, tid := range s.ActiveTasks() {
			fps, err := s.Provider(tid)
			if err != nil {
				continue
			}
			m := NewMatcher()
			matches := m.Match(all, fps)
			if s.Store != nil {
				_ = s.Store.StoreMatches(tid, matches)
			}
		}
	}
}

// ErrNoStore is returned when the store is nil.
var ErrNoStore = fmt.Errorf("intel: nil store")
