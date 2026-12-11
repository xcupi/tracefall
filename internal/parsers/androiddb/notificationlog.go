package androiddb

import (
	"database/sql"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// EventAndroidNotificationSummary is emitted once per package from
	// system/notification_log.db: how many notifications the package posted,
	// how many of those were delivered unmuted versus suppressed, and the
	// unmute -> re-mute transition times.
	EventAndroidNotificationSummary = "android_notification_summary"

	notificationLogTable = "log"

	// notificationEventTypePosted is Android NotificationManagerService's
	// event_type value for a posted notification. Other event types (updates,
	// clicks, cancels) are not postings and are excluded from every count.
	notificationEventTypePosted = 1

	// maxNotificationLogScanRows bounds how many log rows are aggregated. It is
	// a scan guard, not an event cap: the summary count must stay exact for the
	// rows that are read, so this is set far above a normal notification log.
	maxNotificationLogScanRows = 2_000_000
)

// notificationPackageRollup accumulates one package's posting telemetry while
// the log rows stream in package/time order.
type notificationPackageRollup struct {
	name string

	totalPosted  int64
	unmutedCount int64
	mutedCount   int64

	firstPostedMs int64
	lastPostedMs  int64

	firstUnmutedMs int64
	lastUnmutedMs  int64

	// mutedTimesMs holds every muted posting timestamp, appended in ascending
	// order because the query is ordered by event_time_ms. It is searched (not
	// kept) when the package rollup is flushed, so at most one package's
	// timestamps are resident at a time.
	mutedTimesMs []int64
}

func (p *Parser) parseNotificationLog(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()

	if !tableExists(db, notificationLogTable) {
		return parsers.ParseResult{}, nil
	}
	cols := tableColumns(db, notificationLogTable)
	// Without pkg or event_time_ms there is no per-package posting telemetry to
	// summarize; report nothing rather than inventing attribution.
	if !cols["pkg"] || !cols["event_time_ms"] {
		return parsers.ParseResult{}, nil
	}

	eventTypeExpr := "1"
	if cols["event_type"] {
		eventTypeExpr = "COALESCE(event_type,1)"
	}
	mutedExpr := "0"
	if cols["muted"] {
		mutedExpr = "COALESCE(muted,0)"
	}

	query := fmt.Sprintf(`SELECT COALESCE(pkg,'') AS pkg, %s AS event_type, %s AS muted, COALESCE(event_time_ms,0) AS event_time_ms
		FROM %s
		WHERE COALESCE(event_time_ms,0) > 0
		ORDER BY pkg, event_time_ms
		LIMIT %d`, eventTypeExpr, mutedExpr, notificationLogTable, maxNotificationLogScanRows)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	var cur *notificationPackageRollup

	flush := func() {
		if cur == nil {
			return
		}
		if len(res.Events) < maxEventsPerRun {
			if ev, raw, ok := notificationSummaryEvent(cur, evPath); ok {
				res.Events = append(res.Events, ev)
				res.Raw = append(res.Raw, raw)
			}
		}
		cur = nil
	}

	for rows.Next() {
		var pkg string
		var eventType, muted int
		var tsMs int64
		if err := rows.Scan(&pkg, &eventType, &muted, &tsMs); err != nil {
			continue
		}
		pkg = strings.TrimSpace(pkg)
		if pkg == "" || tsMs <= 0 {
			continue
		}
		if cur == nil || cur.name != pkg {
			flush()
			cur = &notificationPackageRollup{name: pkg}
		}
		if eventType != notificationEventTypePosted {
			continue
		}

		cur.totalPosted++
		if cur.firstPostedMs == 0 || tsMs < cur.firstPostedMs {
			cur.firstPostedMs = tsMs
		}
		if tsMs > cur.lastPostedMs {
			cur.lastPostedMs = tsMs
		}
		if muted == 0 {
			cur.unmutedCount++
			if cur.firstUnmutedMs == 0 || tsMs < cur.firstUnmutedMs {
				cur.firstUnmutedMs = tsMs
			}
			if tsMs > cur.lastUnmutedMs {
				cur.lastUnmutedMs = tsMs
			}
			continue
		}
		cur.mutedCount++
		// Rows arrive in ascending time order, so this stays sorted.
		cur.mutedTimesMs = append(cur.mutedTimesMs, tsMs)
	}
	if err := rows.Err(); err != nil {
		flush()
		return res, err
	}
	flush()
	return res, nil
}

// notificationSummaryEvent renders one package rollup. reported=false means the
// package only had non-posting events and is not evidence worth an event.
func notificationSummaryEvent(r *notificationPackageRollup, evPath string) (model.Event, model.RawEvidence, bool) {
	if r.totalPosted == 0 {
		return model.Event{}, model.RawEvidence{}, false
	}

	// first_muted_utc: the first muted posting AFTER the package was first seen
	// unmuted (the unmute -> re-mute transition). If the package has no unmuted
	// posting, fall back to its overall first muted posting.
	firstMutedMs := int64(0)
	if r.firstUnmutedMs > 0 && len(r.mutedTimesMs) > 0 {
		idx := sort.Search(len(r.mutedTimesMs), func(i int) bool { return r.mutedTimesMs[i] >= r.firstUnmutedMs })
		if idx < len(r.mutedTimesMs) {
			firstMutedMs = r.mutedTimesMs[idx]
		}
	}
	if firstMutedMs == 0 && len(r.mutedTimesMs) > 0 {
		firstMutedMs = r.mutedTimesMs[0]
	}

	tsMs := r.lastUnmutedMs
	basis := "MAX(log.event_time_ms) WHERE event_type=1 AND muted=0 (last unmuted posting)"
	if tsMs == 0 {
		tsMs = r.lastPostedMs
		basis = "no unmuted posting for this package; MAX(log.event_time_ms) WHERE event_type=1 (last posting) used instead"
	}
	ts := time.UnixMilli(tsMs).UTC()

	extra := map[string]string{
		"platform":        "android",
		"app":             "android_notifications",
		"record_kind":     "notification_summary",
		"package_name":    r.name,
		"total_posted":    strconv.FormatInt(r.totalPosted, 10),
		"unmuted_count":   strconv.FormatInt(r.unmutedCount, 10),
		"muted_count":     strconv.FormatInt(r.mutedCount, 10),
		"last_posted_utc": time.UnixMilli(r.lastPostedMs).UTC().Format(time.RFC3339),
		"timestamp_basis": basis,
		"timestamp_meaning": "UTC time of the package's most recent unmuted notification posting (or its most recent " +
			"posting when no unmuted one exists). It is a posting time, not the time a notification was read or dismissed.",
		"evidence_meaning": "Android NotificationManagerService notification log rows for one package: each posting is " +
			"recorded with its event type and whether it was muted (suppressed by the user's notification policy). " +
			"Counts are postings, not unique notifications, and no notification content is read.",
	}
	if r.firstPostedMs > 0 {
		extra["first_posted_utc"] = time.UnixMilli(r.firstPostedMs).UTC().Format(time.RFC3339)
	}
	if r.firstUnmutedMs > 0 {
		extra["first_unmuted_utc"] = time.UnixMilli(r.firstUnmutedMs).UTC().Format(time.RFC3339)
	}
	if r.lastUnmutedMs > 0 {
		extra["last_unmuted_utc"] = time.UnixMilli(r.lastUnmutedMs).UTC().Format(time.RFC3339)
	}
	if firstMutedMs > 0 {
		extra["first_muted_utc"] = time.UnixMilli(firstMutedMs).UTC().Format(time.RFC3339)
	}

	ref := "notification_log:" + r.name
	summary := fmt.Sprintf("Android notification log pkg=%s posted=%d unmuted=%d muted=%d last_unmuted=%s",
		r.name, r.totalPosted, r.unmutedCount, r.mutedCount, ts.Format(time.RFC3339))
	if r.lastUnmutedMs == 0 {
		summary = fmt.Sprintf("Android notification log pkg=%s posted=%d unmuted=0 muted=%d last_posted=%s",
			r.name, r.totalPosted, r.mutedCount, ts.Format(time.RFC3339))
	}

	ev := model.Event{
		Timestamp:       ts,
		ArtifactType:    model.ArtifactAndroidDatabase,
		EventType:       EventAndroidNotificationSummary,
		ProcessName:     r.name,
		FilePath:        evPath,
		CommandLine:     summary,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.9,
		Extra:           extra,
	}
	raw := model.RawEvidence{
		SourceReference: ref,
		Raw: fmt.Sprintf("pkg=%q total_posted=%d unmuted=%d muted=%d first_posted_ms=%d last_unmuted_ms=%d first_muted_ms=%d last_posted_ms=%d",
			r.name, r.totalPosted, r.unmutedCount, r.mutedCount, r.firstPostedMs, r.lastUnmutedMs, firstMutedMs, r.lastPostedMs),
	}
	return ev, raw, true
}

// tableColumns returns the lowercase column names of a SQLite table. An
// unreadable table yields an empty set, which callers treat as "not this
// artifact" rather than an error.
func tableColumns(db *sql.DB, name string) map[string]bool {
	out := map[string]bool{}
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, name)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var col string
		if err := rows.Scan(&col); err != nil {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(col))] = true
	}
	return out
}
