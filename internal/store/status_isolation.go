package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// OpenStatusIsolated is opt-in, startup-only. It accepts a plain absolute local
// path, never a memory/URI/custom DSN. Existing databases MUST already be WAL:
// this function refuses to convert an existing rollback-journal database.
// Start against a new file, or provision WAL offline with exclusive ownership.
// No migration, recovery, checkpoint or write is run through the reader.
func OpenStatusIsolated(path string) (*Store, error) {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "?:#") {
		return nil, errors.New("status isolation requires a plain absolute local database path (no DSN)")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	path = filepath.Join(parent, filepath.Base(path))
	if err := statusLocalFilesystem(parent); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(path)
	if err == nil {
		if !fi.Mode().IsRegular() {
			return nil, errors.New("status isolation requires a regular database file, not a symlink")
		}
		// Inspect read-only, before Open could migrate or recover anything.
		check, e := sql.Open("sqlite", statusURI(path, "mode=ro&_query_only=1&_busy_timeout=100"))
		if e != nil {
			return nil, e
		}
		var journal string
		e = check.QueryRow("PRAGMA journal_mode").Scan(&journal)
		closeErr := check.Close()
		if e != nil {
			return nil, e
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if journal != "wal" {
			return nil, errors.New("status isolation refuses to convert an existing database to WAL; provision offline or use a new database")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return nil, e
		}
		if e = f.Close(); e != nil {
			return nil, e
		}
	} else {
		return nil, err
	}
	s, err := openStore(statusURI(path, "_journal_mode=WAL&_synchronous=FULL&_foreign_keys=on"))
	if err != nil {
		return nil, err
	}
	reader, err := sql.Open("sqlite", statusURI(path, "mode=ro&_query_only=1&_foreign_keys=on&_busy_timeout=100"))
	if err != nil {
		s.Close()
		return nil, err
	}
	reader.SetMaxOpenConns(2)
	reader.SetMaxIdleConns(2)
	var journal string
	if err = reader.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
		reader.Close()
		s.Close()
		return nil, fmt.Errorf("status reader: WAL verification failed: %q: %v", journal, err)
	}
	s.statusReader = reader
	return s, nil
}

func statusURI(path, query string) string {
	return (&url.URL{Scheme: "file", Path: path, RawQuery: query}).String()
}

// StatusReadView shares only the bounded read-only pool, never the writer.
// It is request scoped; do not Close it. With isolation disabled it leaves the
// legacy store unchanged. Only designated read-only routes may use this view.
func (s *Store) StatusReadView(ctx context.Context) *Store {
	if s.statusReader == nil {
		return s
	}
	return &Store{db: s.statusReader, statusContext: ctx}
}
func (s *Store) StatusIsolationEnabled() bool { return s.statusReader != nil }
func (s *Store) readContext() context.Context {
	if s.statusContext != nil {
		return s.statusContext
	}
	return context.Background()
}
