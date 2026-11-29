package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"tracefall/internal/model"
)

// RecordSourceFailure persists why a failed source failed, merged into its
// stored parse coverage so measured coverage (when a parser reported any) is
// kept. It touches only sources already marked failed: a source still
// importing, imported or discovered is left exactly as it is, so a reason can
// never be attached to a state it does not describe.
func (s *Store) RecordSourceFailure(id string, f model.SourceFailure) error {
	var raw string
	err := s.db.QueryRow(`SELECT parse_coverage_json FROM source_files WHERE id = ? AND import_status = ?`, id, model.SourceFileFailed).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var c model.ParseCoverage
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			// Unreadable stored coverage is replaced rather than guessed at;
			// the failure itself is what must be recorded.
			c = model.ParseCoverage{}
		}
	}
	if c.EmittedEvents == nil {
		zero := 0
		c.EmittedEvents = &zero
	}
	fc := f
	c.Failure = &fc
	b, err := json.Marshal(&c)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE source_files SET parse_coverage_json = ? WHERE id = ? AND import_status = ?`, string(b), id, model.SourceFileFailed)
	return err
}

// CountFailedSourceFilesByCategory counts a collection's failed sources by the
// persisted failure category. Failures recorded before categories were
// persisted are counted under "not_recorded".
func (s *Store) CountFailedSourceFilesByCategory(collectionID string) (map[string]int, error) {
	rows, err := s.db.Query(`SELECT parse_coverage_json FROM source_files WHERE collection_id = ? AND import_status = ? AND deleted_at = ''`, collectionID, model.SourceFileFailed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		cat := "not_recorded"
		var c model.ParseCoverage
		if raw != "" && json.Unmarshal([]byte(raw), &c) == nil && c.Failure != nil && c.Failure.Category != "" {
			cat = c.Failure.Category
		}
		out[cat]++
	}
	return out, rows.Err()
}
