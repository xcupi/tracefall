package browserhistory

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// CookieRecord is one cookie metadata row recovered from Firefox/Gecko/Tor
// Browser cookies.sqlite (moz_cookies). Cookie values are intentionally not
// extracted to avoid copying sensitive session material into timeline events.
type CookieRecord struct {
	Host         string
	Name         string
	Path         string
	LastAccessed time.Time
	CreationTime time.Time
}

// CalendarEvent is one calendar record recovered from Mozilla Thunderbird's
// calendar-data/local.sqlite (cal_events table).
type CalendarEvent struct {
	ID           string
	Title        string
	EventStart   time.Time
	EventEnd     time.Time
	EventStartTZ string
	TimeCreated  time.Time
	LastModified time.Time
}

func isTorBrowserPath(evPath string) bool {
	p := "/" + strings.ToLower(strings.Trim(strings.ReplaceAll(evPath, `\`, "/"), "/"))
	return strings.Contains(p, "/tor browser/") ||
		strings.Contains(p, "/torbrowser/") ||
		strings.Contains(p, "/tor-browser/")
}

func isThunderbirdCalendarPath(evPath string) bool {
	p := "/" + strings.ToLower(strings.Trim(strings.ReplaceAll(evPath, `\`, "/"), "/"))
	return (strings.Contains(p, "/thunderbird/") || strings.Contains(p, "/.thunderbird/")) &&
		strings.HasSuffix(p, "/calendar-data/local.sqlite")
}

// ParseThunderbirdCalendar reads a Thunderbird calendar-data/local.sqlite
// database and emits calendar_event records.
func ParseThunderbirdCalendar(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	return Parser{}.ParseWithContext(absPath, ctx)
}

func readFirefoxCookies(db *sql.DB) ([]CookieRecord, error) {
	if !hasTable(db, "moz_cookies") {
		return nil, ErrUnknownSchema
	}
	if !hasColumn(db, "moz_cookies", "host") || !hasColumn(db, "moz_cookies", "name") {
		return nil, ErrUnknownSchema
	}

	pathExpr := "''"
	if hasColumn(db, "moz_cookies", "path") {
		pathExpr = "IFNULL(path,'')"
	}
	lastAccExpr := "0"
	hasLastAcc := hasColumn(db, "moz_cookies", "lastAccessed")
	if hasLastAcc {
		lastAccExpr = "IFNULL(lastAccessed,0)"
	}
	createExpr := "0"
	if hasColumn(db, "moz_cookies", "creationTime") {
		createExpr = "IFNULL(creationTime,0)"
	}

	orderBy := ""
	switch {
	case hasLastAcc && hasColumn(db, "moz_cookies", "id"):
		orderBy = " ORDER BY lastAccessed ASC, id ASC"
	case hasLastAcc:
		orderBy = " ORDER BY lastAccessed ASC"
	case hasColumn(db, "moz_cookies", "id"):
		orderBy = " ORDER BY id ASC"
	}

	query := fmt.Sprintf("SELECT IFNULL(host,''), IFNULL(name,''), %s, %s, %s FROM moz_cookies%s",
		pathExpr, lastAccExpr, createExpr, orderBy)
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CookieRecord
	for rows.Next() {
		if len(out) >= maxVisitRows {
			break
		}
		var host, name, cpath string
		var lastAccRaw, createRaw sql.NullInt64
		if err := rows.Scan(&host, &name, &cpath, &lastAccRaw, &createRaw); err != nil {
			continue
		}
		rec := CookieRecord{
			Host: strings.TrimSpace(host),
			Name: strings.TrimSpace(name),
			Path: strings.TrimSpace(cpath),
		}
		if lastAccRaw.Valid {
			rec.LastAccessed = fromUnixMicroseconds(lastAccRaw.Int64)
		}
		if createRaw.Valid {
			rec.CreationTime = fromUnixMicroseconds(createRaw.Int64)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func parseFirefoxCookies(db *sql.DB, sourceName, profile, user, procName string, isTor bool) (parsers.ParseResult, error) {
	cookies, err := readFirefoxCookies(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browserhistory: reading firefox cookies: %w", err)
	}

	var out parsers.ParseResult
	for i, c := range cookies {
		ts := c.LastAccessed
		if ts.IsZero() {
			ts = c.CreationTime
		}
		if ts.IsZero() {
			continue
		}
		host := strings.TrimPrefix(c.Host, ".")
		extra := map[string]string{
			"browser":         string(FlavorFirefox),
			"browser_source":  sourceName,
			"cookie_host":     c.Host,
			"cookie_name":     truncate(c.Name, 256),
			"timestamp_epoch": epochNote(FlavorFirefox),
		}
		if c.Path != "" {
			extra["cookie_path"] = truncate(c.Path, 512)
		}
		if !c.LastAccessed.IsZero() {
			extra["last_accessed"] = c.LastAccessed.UTC().Format(time.RFC3339Nano)
		}
		if !c.CreationTime.IsZero() {
			extra["creation_time"] = c.CreationTime.UTC().Format(time.RFC3339Nano)
		}
		if profile != "" {
			extra["browser_profile"] = profile
		}
		if isTor {
			extra["browser_variant"] = "tor_browser"
		}

		ev := model.Event{
			Timestamp:       ts.UTC(),
			User:            user,
			EventType:       "browser_cookie",
			ProcessName:     procName,
			FilePath:        sourceName,
			NetworkDest:     host,
			ArtifactType:    model.ArtifactBrowserHistory,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: "cookie:" + strconv.Itoa(i),
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"browser":       string(FlavorFirefox),
			"source_file":   sourceName,
			"host":          c.Host,
			"name":          c.Name,
			"path":          c.Path,
			"last_accessed": c.LastAccessed.UTC(),
			"creation_time": c.CreationTime.UTC(),
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
	}
	return out, nil
}

func readThunderbirdCalendarEvents(db *sql.DB) ([]CalendarEvent, error) {
	if !hasTable(db, "cal_events") {
		return nil, ErrUnknownSchema
	}
	if !hasColumn(db, "cal_events", "title") && !hasColumn(db, "cal_events", "event_start") {
		return nil, ErrUnknownSchema
	}

	colExpr := func(col, def string) string {
		if hasColumn(db, "cal_events", col) {
			return fmt.Sprintf("IFNULL(%s,%s)", col, def)
		}
		return def
	}

	hasStart := hasColumn(db, "cal_events", "event_start")
	hasID := hasColumn(db, "cal_events", "id")
	orderBy := ""
	switch {
	case hasStart && hasID:
		orderBy = " ORDER BY event_start ASC, id ASC"
	case hasStart:
		orderBy = " ORDER BY event_start ASC"
	case hasID:
		orderBy = " ORDER BY id ASC"
	}

	query := fmt.Sprintf("SELECT %s, %s, %s, %s, %s, %s, %s FROM cal_events%s",
		colExpr("id", "''"),
		colExpr("title", "''"),
		colExpr("event_start", "0"),
		colExpr("event_end", "0"),
		colExpr("event_start_tz", "''"),
		colExpr("time_created", "0"),
		colExpr("last_modified", "0"),
		orderBy,
	)

	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CalendarEvent
	for rows.Next() {
		if len(out) >= maxVisitRows {
			break
		}
		var id, title, startTZ string
		var startRaw, endRaw, createdRaw, modRaw sql.NullInt64
		if err := rows.Scan(&id, &title, &startRaw, &endRaw, &startTZ, &createdRaw, &modRaw); err != nil {
			continue
		}
		ce := CalendarEvent{
			ID:           strings.TrimSpace(id),
			Title:        strings.TrimSpace(title),
			EventStartTZ: strings.TrimSpace(startTZ),
		}
		if startRaw.Valid {
			ce.EventStart = fromUnixMicroseconds(startRaw.Int64)
		}
		if endRaw.Valid {
			ce.EventEnd = fromUnixMicroseconds(endRaw.Int64)
		}
		if createdRaw.Valid {
			ce.TimeCreated = fromUnixMicroseconds(createdRaw.Int64)
		}
		if modRaw.Valid {
			ce.LastModified = fromUnixMicroseconds(modRaw.Int64)
		}
		out = append(out, ce)
	}
	return out, rows.Err()
}

func parseThunderbirdCalendar(db *sql.DB, sourceName, profile, user string) (parsers.ParseResult, error) {
	calEvents, err := readThunderbirdCalendarEvents(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browserhistory: reading thunderbird calendar: %w", err)
	}

	var out parsers.ParseResult
	for i, ce := range calEvents {
		ts := ce.EventStart
		if ts.IsZero() {
			ts = ce.TimeCreated
		}
		if ts.IsZero() {
			ts = ce.LastModified
		}
		if ts.IsZero() {
			continue
		}

		extra := map[string]string{
			"browser":         "thunderbird",
			"browser_source":  sourceName,
			"timestamp_epoch": epochNote(FlavorFirefox),
		}
		if ce.Title != "" {
			extra["title"] = truncate(ce.Title, 512)
		}
		if !ce.EventStart.IsZero() {
			extra["event_start"] = ce.EventStart.UTC().Format(time.RFC3339Nano)
		}
		if !ce.EventEnd.IsZero() {
			extra["event_end"] = ce.EventEnd.UTC().Format(time.RFC3339Nano)
		}
		if ce.EventStartTZ != "" {
			extra["event_start_tz"] = ce.EventStartTZ
		}
		if ce.ID != "" {
			extra["calendar_event_id"] = ce.ID
		}
		if profile != "" {
			extra["browser_profile"] = profile
		}

		ev := model.Event{
			Timestamp:       ts.UTC(),
			User:            user,
			EventType:       "calendar_event",
			ProcessName:     "thunderbird.exe",
			FilePath:        sourceName,
			ArtifactType:    model.ArtifactBrowserHistory,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: "calendar_event:" + strconv.Itoa(i),
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"browser":        "thunderbird",
			"source_file":    sourceName,
			"id":             ce.ID,
			"title":          ce.Title,
			"event_start":    ce.EventStart.UTC(),
			"event_end":      ce.EventEnd.UTC(),
			"event_start_tz": ce.EventStartTZ,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
	}
	return out, nil
}
