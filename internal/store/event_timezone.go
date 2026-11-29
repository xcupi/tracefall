package store

import (
	"encoding/json"
	"time"

	"tracefall/internal/model"
)

// Events stored before host-zone enrichment existed can still carry a local
// wall-clock reading with a zero Timestamp. Rewriting them needs two things
// the ordinary write paths do not offer: a stable page over just those rows,
// and an update of the three columns their identity depends on. Both live
// here because the events table's invariants belong to this package.

// ListEventsWithZeroTimestamp returns one id-ordered page of a case's undated
// events. Paging by id, not by offset, keeps the walk stable while the same
// rows' timestamps are being rewritten: a converted row leaves the predicate,
// and every row still to visit has a larger id.
//
// The query walks idx_events_case_ts_id (case_id, timestamp, id), so the page
// is served by an index rather than a scan of the case.
func (s *Store) ListEventsWithZeroTimestamp(caseID, afterID string, limit int) ([]model.Event, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(
		`SELECT `+eventCols+` FROM events WHERE case_id = ? AND timestamp = ? AND id > ? AND `+
			srcVisible("source_file_id")+` ORDER BY id ASC LIMIT ?`,
		caseID, fmtTime(time.Time{}), afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.Event, 0, limit)
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpdateEventTimeZones rewrites the timestamp, metadata and dedup identity of
// events an enrichment converted. The WHERE clause keeps the zero-timestamp
// guard: a row that another writer already dated is left alone rather than
// silently overwritten. It returns how many rows it actually updated, so a
// caller can report what changed instead of what it attempted.
func (s *Store) UpdateEventTimeZones(events []model.Event) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`UPDATE events SET timestamp = ?, extra_json = ?, dedup_hash = ? WHERE id = ? AND timestamp = ?`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	zero := fmtTime(time.Time{})
	updated := 0
	for _, e := range events {
		extraJSON, err := json.Marshal(e.Extra)
		if err != nil {
			return updated, err
		}
		res, err := stmt.Exec(fmtTime(e.Timestamp), string(extraJSON), e.DedupHash, e.ID, zero)
		if err != nil {
			return updated, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return updated, err
		}
		updated += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return updated, nil
}
