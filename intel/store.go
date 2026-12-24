package intel

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// Store is the DB persistence layer for intel records, matches, and PoC pointers.
type Store struct {
	DB *sql.DB
}

// NewStore creates a Store backed by the given *sql.DB.
func NewStore(db *sql.DB) *Store { return &Store{DB: db} }

// UpsertFeed inserts or updates vuln_feed rows. Returns inserted, updated counts.
func (s *Store) UpsertFeed(recs []VulnRecord) (int, int, error) {
	if s.DB == nil {
		return 0, 0, fmt.Errorf("nil db")
	}
	inserted := 0
	updated := 0
	for _, r := range recs {
		var exists bool
		err := s.DB.QueryRowContext(context.Background(),
			`SELECT EXISTS(SELECT 1 FROM vuln_feed WHERE source=$1 AND source_id=$2)`, r.Source, r.SourceID).Scan(&exists)
		if err != nil {
			return inserted, updated, err
		}
		refs, _ := json.Marshal(r.References)
		cpes, _ := json.Marshal(r.CPEs)
		affected, _ := json.Marshal(r.Affected)
		ranges, _ := json.Marshal(r.VersionRanges)
		raw, _ := json.Marshal(r.Raw)
		if !exists {
			_, err := s.DB.ExecContext(context.Background(), `
				INSERT INTO vuln_feed (source, source_id, cve_id, cvss_v2, cvss_v3, cvss_v4, epss, kev, poc_available, severity, summary, description, published, modified, references, cpes, affected, version_ranges, confidence, raw)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
				r.Source, r.SourceID, r.CveID, r.CVSSv2, r.CVSSv3, r.CVSSv4, r.EPSS, r.KEV, r.PoC, r.Severity, r.Summary, r.Description, r.Published, r.Modified,
				string(refs), string(cpes), string(affected), string(ranges), r.Confidence, string(raw))
			if err != nil {
				return inserted, updated, err
			}
			inserted++
		} else {
			_, err := s.DB.ExecContext(context.Background(), `
				UPDATE vuln_feed SET cve_id=$3, cvss_v2=$4, cvss_v3=$5, cvss_v4=$6, epss=$7, kev=$8, poc_available=$9, severity=$10, summary=$11, description=$12, published=$13, modified=$14, references=$15, cpes=$16, affected=$17, version_ranges=$18, confidence=$19, raw=$20, fetched_at=now()
				WHERE source=$1 AND source_id=$2`,
				r.Source, r.SourceID, r.CveID, r.CVSSv2, r.CVSSv3, r.CVSSv4, r.EPSS, r.KEV, r.PoC, r.Severity, r.Summary, r.Description, r.Published, r.Modified,
				string(refs), string(cpes), string(affected), string(ranges), r.Confidence, string(raw))
			if err != nil {
				return inserted, updated, err
			}
			updated++
		}
	}
	return inserted, updated, nil
}

// StoreMatches replaces matches for a task (delete old, insert new).
func (s *Store) StoreMatches(taskID int64, matches []Match) error {
	if s.DB == nil {
		return fmt.Errorf("nil db")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM vuln_matches WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, m := range matches {
		_, err := tx.Exec(`
			INSERT INTO vuln_matches (task_id, vuln_feed_id, asset_id, match_on, score, reason)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (task_id, vuln_feed_id, asset_id) DO UPDATE SET match_on=EXCLUDED.match_on, score=EXCLUDED.score, reason=EXCLUDED.reason`,
			taskID, m.FeedID, m.AssetID, m.MatchOn, m.Score, m.Reason)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// StorePOC upserts PoC pointers for a CVE.
func (s *Store) StorePOC(cveID string, pocs []POCRef) error {
	if s.DB == nil {
		return fmt.Errorf("nil db")
	}
	for _, p := range pocs {
		_, err := s.DB.Exec(`
			INSERT INTO vuln_poc (cve_id, source, ref, poc_type)
			VALUES ($1,$2,$3,$4)
			ON CONFLICT (cve_id, source, ref) DO NOTHING`,
			cveID, p.Source, p.Ref, p.Type)
		if err != nil {
			return err
		}
	}
	return nil
}

// ListMatches returns matches for a task joined with the feed record.
func (s *Store) ListMatches(taskID int64, limit int) ([]MatchWithFeed, error) {
	if s.DB == nil {
		return nil, fmt.Errorf("nil db")
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.DB.Query(`
		SELECT m.feed_id, m.asset_id, m.match_on, m.score, m.reason,
		       f.id, f.source, f.source_id, f.cve_id, f.cvss_v2, f.cvss_v3, f.cvss_v4, f.epss, f.kev, f.poc_available, f.severity, f.summary, f.description, f.published, f.modified, f.confidence
		FROM vuln_matches m JOIN vuln_feed f ON f.id = m.feed_id
		WHERE m.task_id=$1 ORDER BY m.score DESC, m.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MatchWithFeed
	for rows.Next() {
		var m Match
		var f VulnRecord
		var published, modified sql.NullTime
		var cveID, severity, summary, desc, conf sql.NullString
		err := rows.Scan(&m.FeedID, &m.AssetID, &m.MatchOn, &m.Score, &m.Reason,
			&f.ID, &f.Source, &f.SourceID, &cveID, &f.CVSSv2, &f.CVSSv3, &f.CVSSv4, &f.EPSS, &f.KEV, &f.PoC, &severity, &summary, &desc, &published, &modified, &conf)
		if err != nil {
			return nil, err
		}
		f.CveID = cveID.String
		f.Severity = severity.String
		f.Summary = summary.String
		f.Description = desc.String
		f.Confidence = conf.String
		if published.Valid {
			f.Published = published.Time
		}
		if modified.Valid {
			f.Modified = modified.Time
		}
		out = append(out, MatchWithFeed{Match: m, Feed: f})
	}
	return out, rows.Err()
}

// GetFeed returns a VulnRecord by CVE id.
func (s *Store) GetFeed(cveID string) (*VulnRecord, error) {
	if s.DB == nil {
		return nil, fmt.Errorf("nil db")
	}
	row := s.DB.QueryRow(`
		SELECT id, source, source_id, cve_id, cvss_v2, cvss_v3, cvss_v4, epss, kev, poc_available, severity, summary, description, published, modified, confidence
		FROM vuln_feed WHERE cve_id=$1 ORDER BY modified DESC LIMIT 1`, cveID)
	var f VulnRecord
	var published, modified sql.NullTime
	var cveIDn, severity, summary, desc, conf sql.NullString
	err := row.Scan(&f.ID, &f.Source, &f.SourceID, &cveIDn, &f.CVSSv2, &f.CVSSv3, &f.CVSSv4, &f.EPSS, &f.KEV, &f.PoC, &severity, &summary, &desc, &published, &modified, &conf)
	if err != nil {
		return nil, err
	}
	f.CveID = cveIDn.String
	f.Severity = severity.String
	f.Summary = summary.String
	f.Description = desc.String
	f.Confidence = conf.String
	if published.Valid {
		f.Published = published.Time
	}
	if modified.Valid {
		f.Modified = modified.Time
	}
	return &f, nil
}

// StorePOC is defined in store.go (above). POCRef conversion helpers.
func POCRefFromRecord(r PoCRecord) POCRef {
	return POCRef{Source: r.Source, Ref: r.Ref, Type: r.Type, URL: r.URL}
}
