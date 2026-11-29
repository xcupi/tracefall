package store

// Durable state for memory-image watches (internal/api/memory_watch.go).
//
// A watch must survive the almost-daily reboots of the host it runs on, so
// unlike import progress -- which is deliberately in memory only -- its whole
// state is a database row. The table is created lazily, on first use, because
// this change owns only files in this package and must not edit schema.go or
// store.go; the statement is CREATE TABLE IF NOT EXISTS, so running it again
// on every process start is harmless.

import (
	"database/sql"
	"fmt"
	"sync"
	"time"
)

// MemoryWatch is one watched memory-image path and everything measured about
// it so far. Every field is either an input the analyst gave or a value this
// process observed; nothing is estimated.
type MemoryWatch struct {
	ID     string `json:"id"`
	CaseID string `json:"case_id"`
	Path   string `json:"path"`

	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ExpectedMD5    string `json:"expected_md5,omitempty"`
	ExpectedSHA1   string `json:"expected_sha1,omitempty"`

	StableMinutes     int  `json:"stable_minutes"`
	AutoAnalyze       bool `json:"auto_analyze"`
	AnalyzeOnMismatch bool `json:"analyze_on_mismatch"`

	// Phase is one of the memoryWatchPhase* values in internal/api.
	Phase   string `json:"phase"`
	Message string `json:"message,omitempty"`

	// LastSize/LastMTimeUnixNano/LastBlocks are the observation the
	// stability decision is made against. All three must be unchanged for
	// StableMinutes before the file is considered finished; on a CIFS share
	// the logical size is often final immediately while allocation and mtime
	// keep moving, which is why all three are kept.
	LastSize          int64      `json:"last_size"`
	LastMTimeUnixNano int64      `json:"last_mtime_unix_nano"`
	LastBlocks        int64      `json:"last_blocks"`
	StableSince       *time.Time `json:"stable_since,omitempty"`

	BytesRead  int64 `json:"bytes_read"`
	BytesTotal int64 `json:"bytes_total"`

	ObservedSHA256 string `json:"observed_sha256,omitempty"`
	ObservedMD5    string `json:"observed_md5,omitempty"`
	ObservedSHA1   string `json:"observed_sha1,omitempty"`
	// HashStatus is verified, mismatch or unverified.
	HashStatus string `json:"hash_status,omitempty"`

	CollectionID string `json:"collection_id,omitempty"`
	SourceFileID string `json:"source_file_id,omitempty"`
	ImportJobID  string `json:"import_job_id,omitempty"`

	Error string `json:"error,omitempty"`

	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	CancelledAt *time.Time `json:"cancelled_at,omitempty"`
}

const memoryWatchColumns = `id, case_id, path, expected_sha256, expected_md5, expected_sha1,
	stable_minutes, auto_analyze, analyze_on_mismatch, phase, message,
	last_size, last_mtime_unix_nano, last_blocks, stable_since,
	bytes_read, bytes_total, observed_sha256, observed_md5, observed_sha1, hash_status,
	collection_id, source_file_id, import_job_id, error, created_at, updated_at, cancelled_at`

const memoryWatchDDL = `
-- case_id deliberately carries no REFERENCES clause. This package's
-- DeleteCase owns an explicit ordered statement list that this change is not
-- allowed to edit, so a foreign key here would make deleting a case that has
-- a watch fail with a constraint violation. A watch left behind by a case
-- deletion is marked failed by the resume pass (the case no longer exists).
CREATE TABLE IF NOT EXISTS memory_watches (
	id                     TEXT PRIMARY KEY,
	case_id                TEXT NOT NULL,
	path                   TEXT NOT NULL,
	expected_sha256        TEXT NOT NULL DEFAULT '',
	expected_md5           TEXT NOT NULL DEFAULT '',
	expected_sha1          TEXT NOT NULL DEFAULT '',
	stable_minutes         INTEGER NOT NULL DEFAULT 30,
	auto_analyze           INTEGER NOT NULL DEFAULT 1,
	analyze_on_mismatch    INTEGER NOT NULL DEFAULT 0,
	phase                  TEXT NOT NULL,
	message                TEXT NOT NULL DEFAULT '',
	last_size              INTEGER NOT NULL DEFAULT 0,
	last_mtime_unix_nano   INTEGER NOT NULL DEFAULT 0,
	last_blocks            INTEGER NOT NULL DEFAULT 0,
	stable_since           TEXT NOT NULL DEFAULT '',
	bytes_read             INTEGER NOT NULL DEFAULT 0,
	bytes_total            INTEGER NOT NULL DEFAULT 0,
	observed_sha256        TEXT NOT NULL DEFAULT '',
	observed_md5           TEXT NOT NULL DEFAULT '',
	observed_sha1          TEXT NOT NULL DEFAULT '',
	hash_status            TEXT NOT NULL DEFAULT '',
	collection_id          TEXT NOT NULL DEFAULT '',
	source_file_id         TEXT NOT NULL DEFAULT '',
	import_job_id          TEXT NOT NULL DEFAULT '',
	error                  TEXT NOT NULL DEFAULT '',
	created_at             TEXT NOT NULL,
	updated_at             TEXT NOT NULL,
	cancelled_at           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_memory_watches_case ON memory_watches(case_id);
CREATE INDEX IF NOT EXISTS idx_memory_watches_path ON memory_watches(case_id, path);
`

var memoryWatchSchemaOnce sync.Map // *Store -> *sync.Once

func (s *Store) ensureMemoryWatchSchema() error {
	onceAny, _ := memoryWatchSchemaOnce.LoadOrStore(s, &sync.Once{})
	once := onceAny.(*sync.Once)
	var err error
	once.Do(func() {
		_, err = s.db.Exec(memoryWatchDDL)
	})
	if err != nil {
		memoryWatchSchemaOnce.Delete(s) // let a later call retry a failed DDL
	}
	return err
}

func scanMemoryWatch(row interface{ Scan(...any) error }) (MemoryWatch, error) {
	var w MemoryWatch
	var auto, mismatch int
	var stableSince, created, updated, cancelled string
	err := row.Scan(&w.ID, &w.CaseID, &w.Path, &w.ExpectedSHA256, &w.ExpectedMD5, &w.ExpectedSHA1,
		&w.StableMinutes, &auto, &mismatch, &w.Phase, &w.Message,
		&w.LastSize, &w.LastMTimeUnixNano, &w.LastBlocks, &stableSince,
		&w.BytesRead, &w.BytesTotal, &w.ObservedSHA256, &w.ObservedMD5, &w.ObservedSHA1, &w.HashStatus,
		&w.CollectionID, &w.SourceFileID, &w.ImportJobID, &w.Error, &created, &updated, &cancelled)
	if err != nil {
		return MemoryWatch{}, err
	}
	w.AutoAnalyze = auto != 0
	w.AnalyzeOnMismatch = mismatch != 0
	if stableSince != "" {
		t := parseTime(stableSince)
		w.StableSince = &t
	}
	if cancelled != "" {
		t := parseTime(cancelled)
		w.CancelledAt = &t
	}
	w.CreatedAt, w.UpdatedAt = parseTime(created), parseTime(updated)
	return w, nil
}

func fmtOptionalWatchTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return fmtTime(*t)
}

// CreateMemoryWatch inserts one watch row.
func (s *Store) CreateMemoryWatch(w MemoryWatch) error {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return fmt.Errorf("store: creating memory watch table: %w", err)
	}
	_, err := s.db.Exec(`INSERT INTO memory_watches (`+memoryWatchColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		w.ID, w.CaseID, w.Path, w.ExpectedSHA256, w.ExpectedMD5, w.ExpectedSHA1,
		w.StableMinutes, boolToInt(w.AutoAnalyze), boolToInt(w.AnalyzeOnMismatch), w.Phase, w.Message,
		w.LastSize, w.LastMTimeUnixNano, w.LastBlocks, fmtOptionalWatchTime(w.StableSince),
		w.BytesRead, w.BytesTotal, w.ObservedSHA256, w.ObservedMD5, w.ObservedSHA1, w.HashStatus,
		w.CollectionID, w.SourceFileID, w.ImportJobID, w.Error, fmtTime(w.CreatedAt), fmtTime(w.UpdatedAt),
		fmtOptionalWatchTime(w.CancelledAt))
	return err
}

// GetMemoryWatch returns one watch. found=false (not an error) when absent.
func (s *Store) GetMemoryWatch(id string) (MemoryWatch, bool, error) {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return MemoryWatch{}, false, fmt.Errorf("store: creating memory watch table: %w", err)
	}
	row := s.db.QueryRow(`SELECT `+memoryWatchColumns+` FROM memory_watches WHERE id = ?`, id)
	w, err := scanMemoryWatch(row)
	if err == sql.ErrNoRows {
		return MemoryWatch{}, false, nil
	}
	if err != nil {
		return MemoryWatch{}, false, err
	}
	return w, true, nil
}

// ListMemoryWatches returns a case's watches, oldest first.
func (s *Store) ListMemoryWatches(caseID string) ([]MemoryWatch, error) {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return nil, fmt.Errorf("store: creating memory watch table: %w", err)
	}
	rows, err := s.db.Query(`SELECT `+memoryWatchColumns+` FROM memory_watches WHERE case_id = ? ORDER BY created_at ASC`, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MemoryWatch, 0)
	for rows.Next() {
		w, err := scanMemoryWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// ListResumableMemoryWatches returns every watch whose work is not finished.
// It is what makes a restart continue the watch instead of abandoning it.
//
// The three "hash decision" phases are terminal only when the flags the
// analyst gave say so: a verified image with auto_analyze=false is done
// hashing, a mismatched image without analyze_on_mismatch is done, and an
// unverified image with auto_analyze=false is done.
func (s *Store) ListResumableMemoryWatches() ([]MemoryWatch, error) {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return nil, fmt.Errorf("store: creating memory watch table: %w", err)
	}
	rows, err := s.db.Query(`SELECT ` + memoryWatchColumns + ` FROM memory_watches
		WHERE phase NOT IN ('done', 'failed', 'cancelled')
		  AND NOT (phase = 'hash_mismatch' AND analyze_on_mismatch = 0)
		  AND NOT (phase IN ('hash_verified', 'hash_unverified') AND auto_analyze = 0)
		ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MemoryWatch, 0)
	for rows.Next() {
		w, err := scanMemoryWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// UpdateMemoryWatch writes the mutable state of one watch. A cancelled watch
// is never resurrected by a late writer: the WHERE clause keeps a running
// step from overwriting the analyst's cancellation.
func (s *Store) UpdateMemoryWatch(w MemoryWatch) error {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return fmt.Errorf("store: creating memory watch table: %w", err)
	}
	_, err := s.db.Exec(`UPDATE memory_watches SET
			path = ?, expected_sha256 = ?, expected_md5 = ?, expected_sha1 = ?,
			stable_minutes = ?, auto_analyze = ?, analyze_on_mismatch = ?,
			phase = ?, message = ?, last_size = ?, last_mtime_unix_nano = ?, last_blocks = ?,
			stable_since = ?, bytes_read = ?, bytes_total = ?,
			observed_sha256 = ?, observed_md5 = ?, observed_sha1 = ?, hash_status = ?,
			collection_id = ?, source_file_id = ?, import_job_id = ?, error = ?,
			updated_at = ?, cancelled_at = ?
		WHERE id = ? AND (phase <> 'cancelled' OR ? = 'cancelled')`,
		w.Path, w.ExpectedSHA256, w.ExpectedMD5, w.ExpectedSHA1,
		w.StableMinutes, boolToInt(w.AutoAnalyze), boolToInt(w.AnalyzeOnMismatch),
		w.Phase, w.Message, w.LastSize, w.LastMTimeUnixNano, w.LastBlocks,
		fmtOptionalWatchTime(w.StableSince), w.BytesRead, w.BytesTotal,
		w.ObservedSHA256, w.ObservedMD5, w.ObservedSHA1, w.HashStatus,
		w.CollectionID, w.SourceFileID, w.ImportJobID, w.Error,
		fmtTime(w.UpdatedAt), fmtOptionalWatchTime(w.CancelledAt),
		w.ID, w.Phase)
	return err
}

// UpdateMemoryWatchProgress records how far a running hash has read, without
// touching the identity fields. Called on a throttled cadence so a 4.4 TB
// pass does not write a row per megabyte.
func (s *Store) UpdateMemoryWatchProgress(id string, read, total int64, at time.Time) error {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return fmt.Errorf("store: creating memory watch table: %w", err)
	}
	_, err := s.db.Exec(`UPDATE memory_watches SET bytes_read = ?, bytes_total = ?, updated_at = ?
		WHERE id = ? AND phase <> 'cancelled'`, read, total, fmtTime(at), id)
	return err
}

// CancelMemoryWatch stops a watch that has not already reached a terminal
// phase. It reports whether this call performed the cancellation.
func (s *Store) CancelMemoryWatch(id string, at time.Time) (bool, error) {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return false, fmt.Errorf("store: creating memory watch table: %w", err)
	}
	res, err := s.db.Exec(`UPDATE memory_watches
		SET phase = 'cancelled', message = 'the watch was cancelled by the analyst', cancelled_at = ?, updated_at = ?
		WHERE id = ? AND phase NOT IN ('done', 'failed', 'cancelled')
		  AND NOT (phase = 'hash_mismatch' AND analyze_on_mismatch = 0)
		  AND NOT (phase IN ('hash_verified', 'hash_unverified') AND auto_analyze = 0)`,
		fmtTime(at), fmtTime(at), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// FindUnfinishedMemoryWatchByPath returns an existing, non-terminal watch for
// the same case and path, so two watchers cannot race to ingest one file.
func (s *Store) FindUnfinishedMemoryWatchByPath(caseID, path string) (MemoryWatch, bool, error) {
	if err := s.ensureMemoryWatchSchema(); err != nil {
		return MemoryWatch{}, false, fmt.Errorf("store: creating memory watch table: %w", err)
	}
	row := s.db.QueryRow(`SELECT `+memoryWatchColumns+` FROM memory_watches
		WHERE case_id = ? AND path = ? AND phase NOT IN ('done', 'failed', 'cancelled', 'hash_mismatch', 'hash_verified', 'hash_unverified')
		LIMIT 1`, caseID, path)
	w, err := scanMemoryWatch(row)
	if err == sql.ErrNoRows {
		return MemoryWatch{}, false, nil
	}
	if err != nil {
		return MemoryWatch{}, false, err
	}
	return w, true, nil
}

// LabelCollectionEvents adds one provenance key to every event of a memory
// collection. It is used to state, on each result, that the image did not
// match (or was never checked against) an expected hash. The key goes into
// extra_json, which is not part of an event's dedup identity.
func (s *Store) LabelCollectionEvents(collectionID, key, value string) (int64, error) {
	res, err := s.db.Exec(`UPDATE events
		SET extra_json = json_set(CASE WHEN extra_json = '' OR extra_json IS NULL THEN '{}' ELSE extra_json END, '$.' || ?, ?)
		WHERE collection_id = ?`, key, value, collectionID)
	if err != nil {
		return 0, fmt.Errorf("store: labelling collection events: %w", err)
	}
	return res.RowsAffected()
}
