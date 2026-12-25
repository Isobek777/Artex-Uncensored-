package server

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Traffic retention deletes recorded exchanges older than the configured
// window. Bound finding evidence lives in the evidence store and is not
// touched. 0 (the default) keeps traffic forever.
const (
	settingTrafficRetentionDays = "traffic_retention_days"
	maxTrafficRetentionDays     = 36500 // 100 years; keeps day arithmetic sane
	trafficRetentionInterval    = time.Hour
)

// trafficRetentionDays reads the stored window. Missing, unparseable or
// out-of-range values disable retention rather than guess.
func trafficRetentionDays(pg *db.DB) int {
	v, ok, err := pg.GetSetting(settingTrafficRetentionDays)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 || n > maxTrafficRetentionDays {
		return 0
	}
	return n
}

func trafficRetentionCutoff(days int, now time.Time) int64 {
	return now.Add(-time.Duration(days) * 24 * time.Hour).Unix()
}

// retentionSweepResult is the observable outcome of one retention sweep, both
// for the hourly run and the on-demand prune endpoint. Everything here is
// observability only: no traffic-evidence semantics change.
type retentionSweepResult struct {
	StartedAt        time.Time `json:"started_at"`
	FinishedAt       time.Time `json:"finished_at"`
	Days             int       `json:"days"`
	CutoffUnix       int64     `json:"cutoff_unix"`
	ExchangesDeleted int64     `json:"exchanges_deleted"`
	BlobsScanned     int64     `json:"blobs_scanned"`
	BlobsRemoved     int64     `json:"blobs_removed"`
	BlobBytesRemoved int64     `json:"blob_bytes_removed"`
	DurationMS       int64     `json:"duration_ms"`
	Skipped          bool      `json:"skipped,omitempty"`
	Error            string    `json:"error,omitempty"`
}

// sweepTrafficRetention applies the stored window once; it is a no-op when
// retention is off or the traffic store is not running. It uses a try-lock so
// a long sweep never stacks: if another sweep is already in flight (an
// on-demand prune or an earlier hourly run), this tick is skipped and logged,
// keeping the hourly path out of the recording/API lock line.
//
// The sweep is "cancellable" only at server shutdown: the traffic store owns
// its own context, and ctx.Done() aborts the next tick rather than starting a
// new sweep. A sweep already in flight runs to completion so partial host-tree
// moves are never committed.
func (s *Server) sweepTrafficRetention(now time.Time) {
	if !s.retentionSweepMu.TryLock() {
		slog.Info("[traffic] retention sweep skipped: previous sweep still running", "at", now.Format(time.RFC3339))
		return
	}
	defer s.retentionSweepMu.Unlock()

	res := s.executeRetentionSweep(now)
	s.lastRetentionSweep.Store(&res)
}

// executeRetentionSweep performs one sweep assuming retentionSweepMu is held.
func (s *Server) executeRetentionSweep(now time.Time) retentionSweepResult {
	start := now
	res := retentionSweepResult{StartedAt: start, Days: trafficRetentionDays(s.m.pg)}
	if res.Days <= 0 {
		res.Skipped = true
		res.FinishedAt = time.Now()
		res.DurationMS = res.FinishedAt.Sub(start).Milliseconds()
		return res
	}
	cutoff := trafficRetentionCutoff(res.Days, start)
	res.CutoffUnix = cutoff
	res.FinishedAt = start
	res.DurationMS = 0

	tr := s.m.Traffic()
	if tr == nil {
		res.Error = "traffic disabled"
		res.Skipped = true
		res.FinishedAt = time.Now()
		res.DurationMS = res.FinishedAt.Sub(start).Milliseconds()
		return res
	}
	if cutoff <= 0 {
		// A window longer than the Unix epoch cannot select a recorded
		// exchange; treat it as a no-op, not a failed sweep.
		res.FinishedAt = time.Now()
		res.DurationMS = res.FinishedAt.Sub(start).Milliseconds()
		return res
	}
	blobsBefore, bytesBefore, err := tr.BlobStats()
	if err != nil {
		slog.Warn("[traffic] retention sweep blob scan failed", "days", res.Days, "err", err)
		blobsBefore, bytesBefore = 0, 0
	}

	n, err := tr.DeleteOlderThan(cutoff)

	blobsAfter, bytesAfter, err2 := tr.BlobStats()
	if err == nil && err2 == nil {
		res.BlobsScanned = blobsAfter
		res.BlobsRemoved = blobsBefore - blobsAfter
		if res.BlobsRemoved < 0 {
			res.BlobsRemoved = 0
		}
		res.BlobBytesRemoved = bytesBefore - bytesAfter
		if res.BlobBytesRemoved < 0 {
			res.BlobBytesRemoved = 0
		}
	}
	if err == nil {
		err = err2
	}

	finished := time.Now()
	res.FinishedAt = finished
	res.DurationMS = finished.Sub(start).Milliseconds()

	if err != nil {
		res.Error = err.Error()
		slog.Error("[traffic] retention sweep failed", "days", res.Days, "cutoff_unix", cutoff, "err", err)
		return res
	}

	res.ExchangesDeleted = n
	if n > 0 {
		slog.Info("[traffic] retention sweep finished",
			"days", res.Days, "cutoff_unix", cutoff,
			"exchanges_deleted", n,
			"blobs_scanned", res.BlobsScanned,
			"blobs_removed", res.BlobsRemoved,
			"blob_bytes_removed", res.BlobBytesRemoved,
			"duration_ms", res.DurationMS,
		)
	}
	return res
}

// runTrafficRetention applies retention at startup and then hourly, so a
// restart enforces a newly shortened window without waiting for the ticker.
func (s *Server) runTrafficRetention(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	s.sweepTrafficRetention(time.Now())
	ticker := time.NewTicker(trafficRetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.sweepTrafficRetention(now)
		}
	}
}

// pruneTrafficRetention runs the configured sweep now (the Settings page's
// "Prune now") and reports how many exchanges were removed. It serializes with
// the hourly sweep: if one is in flight, prune waits for it rather than
// launching a competing scan, then runs its own sweep after it finishes.
func (s *Server) pruneTrafficRetention(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	days := trafficRetentionDays(s.m.pg)
	if days <= 0 {
		writeErr(w, 400, "traffic retention is disabled (set traffic_retention_days)")
		return
	}

	s.retentionSweepMu.Lock()
	res := s.executeRetentionSweep(time.Now())
	s.retentionSweepMu.Unlock()
	s.lastRetentionSweep.Store(&res)

	if res.Error != "" {
		writeErr(w, 500, res.Error)
		return
	}
	writeJSON(w, 200, map[string]any{
		"deleted":            res.ExchangesDeleted,
		"days":               res.Days,
		"blobs_removed":      res.BlobsRemoved,
		"blob_bytes_removed": res.BlobBytesRemoved,
		"duration_ms":        res.DurationMS,
	})
}

// retentionStats exposes observability about the traffic store: current blob
// count and bytes, exchange timestamps, and the last sweep result. Bound
// finding evidence is counted nowhere here — it lives in the evidence store,
// not the traffic index.
func (s *Server) trafficRetentionStats(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, retentionStats{
			Enabled:   false,
			LastSweep: s.lastRetentionSweep.Load(),
		})
		return
	}

	days := trafficRetentionDays(s.m.pg)
	stats := retentionStats{
		RetentionDays: days,
		Enabled:       days > 0,
		LastSweep:     s.lastRetentionSweep.Load(),
	}

	var exchangeCount int64
	var oldestTS, newestTS int64
	// NULL-safe: COALESCE turns an empty table into zeros so the payload is
	// stable before the first exchange is ever recorded.
	err := tr.DB().QueryRow(`SELECT COUNT(*), COALESCE(MIN(ts), 0), COALESCE(MAX(ts), 0) FROM exchanges`).
		Scan(&exchangeCount, &oldestTS, &newestTS)
	if err != nil && err != sql.ErrNoRows {
		writeErr(w, 500, err.Error())
		return
	}
	stats.ExchangeCount = exchangeCount
	stats.OldestTS = oldestTS
	stats.NewestTS = newestTS

	blobs, blobBytes, err := tr.BlobStats()
	if err != nil {
		slog.Warn("[traffic] retention stats blob scan failed", "err", err)
	} else {
		stats.BlobCount = blobs
		stats.BlobBytes = blobBytes
	}

	writeJSON(w, 200, stats)
}

type retentionStats struct {
	RetentionDays int                   `json:"retention_days"`
	Enabled       bool                  `json:"enabled"`
	ExchangeCount int64                 `json:"exchange_count"`
	OldestTS      int64                 `json:"oldest_ts"`
	NewestTS      int64                 `json:"newest_ts"`
	BlobCount     int64                 `json:"blob_count"`
	BlobBytes     int64                 `json:"blob_bytes"`
	LastSweep     *retentionSweepResult `json:"last_sweep"`
}

// Ensure retention sweeps resume across restarts even if the scheduler is
// disabled: runTrafficRetention is started directly from server startup.
