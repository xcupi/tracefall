package api

import (
	"fmt"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/mssql"
)

// timeZoneEnrichBatch bounds one page of undated events read and one
// transaction of converted rows written.
const timeZoneEnrichBatch = 500

// convertStoredSQLLocalTimes applies each collection's recorded host zone to
// SQL Server text-log events that were stored before the parsers did this at
// import time. It is idempotent and re-runnable: converted rows have a real
// timestamp and leave the undated page, so a second run changes nothing.
//
// It runs at analysis, before any rule sees an event, because an analysis on
// undated login records would silently correlate nothing. Parsers already
// convert new imports with the same rule (mssql.ApplyHostTimeZone), so this
// step exists only for evidence admitted by an earlier version -- including
// collections whose zone was read from their SYSTEM hive after import.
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
			if basis == nil || !mssql.ApplyHostTimeZone(e, basis) {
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
