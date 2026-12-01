package api

import (
	"fmt"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/mssql"
)

// timeZoneEnrichBatch bounds one page of undated events read and one
// transaction of converted rows written.
const timeZoneEnrichBatch = 500

// localTimestampExtraKeys lists the local wall-clock Extra keys checked (in
// priority order) when converting undated local-clock events via the
// collection's SYSTEM hive TimeZoneInformation bias.
var localTimestampExtraKeys = []string{
	"timestamp_local",
	"start_time_local",
	"backup_start_local",
	"last_run_local",
	"date_modified_local",
	"date_created_local",
	"next_run_local",
	"credential_date_created_local",
}

// localWallClockLayouts parses zone-less local wall-clock readings written by
// sqltrace, msdb, scheduledtasks, and other local-clock parsers. Strings that
// already carry an explicit zone offset are deliberately rejected here.
var localWallClockLayouts = []string{
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
}

func parseCollectionLocalTimestamp(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range localWallClockLayouts {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// applyCollectionTimeZone converts one undated local-clock event to UTC using
// the collection's recorded host TimeZoneInformation bias. SQL text logs keep
// mssql.ApplyHostTimeZone's existing basis format; other local-clock artifacts
// (sqltrace, msdb, scheduledtasks, etc.) record
// timestamp_basis = "local_converted_via_system_tz".
func applyCollectionTimeZone(e *model.Event, basis *parsers.TimeBasis) bool {
	if e == nil || basis == nil || !e.Timestamp.IsZero() {
		return false
	}
	if mssql.ApplyHostTimeZone(e, basis) {
		return true
	}
	for _, key := range localTimestampExtraKeys {
		local, ok := parseCollectionLocalTimestamp(e.Extra[key])
		if !ok {
			continue
		}
		e.Timestamp = local.Add(time.Duration(basis.ActiveBiasMinutes) * time.Minute).UTC()
		if e.Extra == nil {
			e.Extra = map[string]string{}
		}
		e.Extra["timestamp_basis"] = "local_converted_via_system_tz"
		if basis.Source != "" {
			e.Extra["timestamp_zone_source"] = basis.Source
		}
		return true
	}
	return false
}

// convertStoredSQLLocalTimes applies each collection's recorded host zone to
// undated local-clock events (SQL text logs, sqltrace, msdb, scheduledtasks,
// and other artifacts recording local wall-clock timestamps). It is idempotent
// and re-runnable: converted rows have a real timestamp and leave the undated
// page, so a second run changes nothing.
//
// It runs at analysis, before any rule sees an event, because an analysis on
// undated records would silently correlate nothing.
//
// A collection with no recorded zone is skipped: its local readings stay as
// recorded, and no zone is inferred from another collection or the server.
func (s *Service) convertStoredSQLLocalTimes(caseID string) (int, error) {
	collections, err := s.store.ListCollections(caseID)
	if err != nil {
		return 0, fmt.Errorf("listing collections: %w", err)
	}
	bases := make(map[string]*parsers.TimeBasis, len(collections))
	for _, c := range collections {
		tz, err := s.resolveCollectionTimeZone(caseID, c.ID, c)
		if err != nil {
			return 0, err
		}
		if basis := collectionTimeZoneForParse(tz); basis != nil {
			bases[c.ID] = basis
		}
	}
	if len(bases) == 0 {
		return 0, nil
	}

	converted := 0
	after := ""
	for {
		batch, err := s.store.ListEventsWithZeroTimestamp(caseID, after, timeZoneEnrichBatch)
		if err != nil {
			return converted, fmt.Errorf("listing undated events: %w", err)
		}
		if len(batch) == 0 {
			return converted, nil
		}
		after = batch[len(batch)-1].ID

		updates := make([]model.Event, 0, len(batch))
		for i := range batch {
			e := &batch[i]
			basis := bases[e.CollectionID]
			if basis == nil || !applyCollectionTimeZone(e, basis) {
				continue
			}
			// Timestamp is part of an event's identity; leaving the old hash
			// would make a later import fail to deduplicate against this row.
			e.DedupHash = e.ComputeDedupHash()
			updates = append(updates, *e)
		}
		if len(updates) == 0 {
			continue
		}
		n, err := s.store.UpdateEventTimeZones(updates)
		if err != nil {
			return converted, fmt.Errorf("updating converted events: %w", err)
		}
		converted += n
	}
}
