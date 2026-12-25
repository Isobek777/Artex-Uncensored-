package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The retention setting round-trips, rejects negative and absurd windows, and
// the manual prune deletes only exchanges older than the stored window.
func TestTrafficRetentionSettingsAndPrune(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key='traffic_retention_days'`) })

	type settingsBody struct {
		RetentionDays int `json:"traffic_retention_days"`
	}
	readDays := func() int {
		t.Helper()
		w := request("GET", "/api/settings", "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/settings: HTTP %d %s", w.Code, w.Body.String())
		}
		var body settingsBody
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.RetentionDays
	}
	if got := readDays(); got != 0 {
		t.Fatalf("default traffic_retention_days = %d, want 0 (keep forever)", got)
	}
	for _, bad := range []int{-1, 36501} {
		if w := request("PUT", "/api/settings", fmt.Sprintf(`{"traffic_retention_days":%d}`, bad)); w.Code != 400 {
			t.Fatalf("PUT traffic_retention_days=%d: HTTP %d %s, want 400", bad, w.Code, w.Body.String())
		}
	}
	if w := request("PUT", "/api/settings", `{"traffic_retention_days":30}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=30: HTTP %d %s", w.Code, w.Body.String())
	}
	if got := readDays(); got != 30 {
		t.Fatalf("stored traffic_retention_days = %d, want 30", got)
	}

	// seedServerEvidenceFlow writes ts=1, far outside any retention window.
	seedServerEvidenceFlow(t, s, "retention-old", []byte("old"))
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"retention-new", time.Now().Unix(), "new.example.com", "GET", "/", "http://new.example.com/", 200, "text/plain", 0, 0, ""); err != nil {
		t.Fatal(err)
	}

	w := request("POST", "/api/traffic/retention/run", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST retention/run: HTTP %d %s", w.Code, w.Body.String())
	}
	var pruned struct {
		Deleted int `json:"deleted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pruned); err != nil {
		t.Fatal(err)
	}
	if pruned.Deleted != 1 {
		t.Fatalf("pruned %d exchanges, want 1", pruned.Deleted)
	}
	for id, want := range map[string]int{"retention-old": 0, "retention-new": 1} {
		var n int
		if err := s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("exchange %s count = %d, want %d", id, n, want)
		}
	}

	// A window longer than the Unix epoch is accepted and prunes nothing; it
	// must not turn into a 500.
	if w := request("PUT", "/api/settings", `{"traffic_retention_days":36500}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=36500: HTTP %d %s", w.Code, w.Body.String())
	}
	w = request("POST", "/api/traffic/retention/run", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST retention/run with a pre-epoch cutoff: HTTP %d %s", w.Code, w.Body.String())
	}
	var longWindow struct {
		Deleted int `json:"deleted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &longWindow); err != nil {
		t.Fatal(err)
	}
	if longWindow.Deleted != 0 {
		t.Fatalf("pre-epoch cutoff deleted %d exchanges, want 0", longWindow.Deleted)
	}

	// 0 disables retention; pruning then has no window to apply.
	if w := request("PUT", "/api/settings", `{"traffic_retention_days":0}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=0: HTTP %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", "/api/traffic/retention/run", ""); w.Code != 400 {
		t.Fatalf("POST retention/run with retention off: HTTP %d %s, want 400", w.Code, w.Body.String())
	}
}

func readRetentionStats(t *testing.T, s *Server, request func(string, string, string) *httptest.ResponseRecorder) retentionStats {
	t.Helper()
	w := request("GET", "/api/traffic/retention/stats", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/retention/stats: HTTP %d %s", w.Code, w.Body.String())
	}
	var st retentionStats
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// The stats payload is stable with no traffic and no sweep, then gains
// exchange counts, timestamps, blob figures and the last sweep result as
// traffic and sweeps accumulate. Bound finding evidence is never part of it.
func TestTrafficRetentionStats(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key='traffic_retention_days'`) })

	st := readRetentionStats(t, s, request)
	if st.Enabled || st.RetentionDays != 0 || st.ExchangeCount != 0 {
		t.Fatalf("default stats: %+v", st)
	}
	if st.LastSweep != nil {
		t.Fatalf("expected no sweep yet, got %+v", st.LastSweep)
	}

	if w := request("PUT", "/api/settings", `{"traffic_retention_days":30}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=30: HTTP %d %s", w.Code, w.Body.String())
	}

	seedServerEvidenceFlow(t, s, "stats-old", []byte("old"))
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"stats-new", time.Now().Unix(), "new.example.com", "GET", "/", "http://new.example.com/", 200, "text/plain", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
	// one content-addressed blob file, unrelated to any exchange row
	blobName := strings.Repeat("c", 64) + ".bin"
	if err := os.MkdirAll(filepath.Join(s.m.dir, "traffic", "_blobs", "sha256", "ab"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.m.dir, "traffic", "_blobs", "sha256", "ab", blobName),
		[]byte(strings.Repeat("spilled body payload", 500)), 0o600); err != nil {
		t.Fatal(err)
	}

	st = readRetentionStats(t, s, request)
	if st.ExchangeCount != 2 {
		t.Fatalf("exchange_count = %d, want 2", st.ExchangeCount)
	}
	if st.OldestTS == 0 || st.NewestTS == 0 || st.NewestTS < st.OldestTS {
		t.Fatalf("timestamps stale: oldest=%d newest=%d", st.OldestTS, st.NewestTS)
	}
	if st.BlobCount != 1 || st.BlobBytes == 0 {
		t.Fatalf("blob stats: count=%d bytes=%d", st.BlobCount, st.BlobBytes)
	}

	w := request("POST", "/api/traffic/retention/run", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST retention/run: HTTP %d %s", w.Code, w.Body.String())
	}
	st = readRetentionStats(t, s, request)
	if st.LastSweep == nil || st.LastSweep.ExchangesDeleted != 1 || st.LastSweep.Days != 30 {
		t.Fatalf("last sweep: %+v", st.LastSweep)
	}
}

// While one sweep is in flight the hourly try-lock coalesces: a second sweep is
// skipped and does not touch the recorded last sweep.
func TestTrafficRetentionSweepCoalescing(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key='traffic_retention_days'`) })

	if w := request("PUT", "/api/settings", `{"traffic_retention_days":30}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=30: HTTP %d %s", w.Code, w.Body.String())
	}
	seedServerEvidenceFlow(t, s, "coal-old", []byte("old"))

	// Hold the sweep lock exactly like a sweep already in flight.
	s.retentionSweepMu.Lock()
	defer s.retentionSweepMu.Unlock()

	s.sweepTrafficRetention(time.Now())
	if s.lastRetentionSweep.Load() != nil {
		t.Fatalf("skipped sweep must not replace the recorded last sweep")
	}

	// The skipped sweep must not have deleted anything.
	var n int
	if err := s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=?`, "coal-old").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("coalescing deleted the seeded exchange: count=%d", n)
	}
}
