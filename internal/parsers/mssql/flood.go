package mssql

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

const (
	// loginFloodMaxPerMinute keeps the first 100 identical (user, client_ip)
	// login-failure / Error: 18456 lines within the same minute so burst rules
	// (e.g. sql-login-failure-burst) still trigger accurately while preventing
	// multi-GB brute-force ERRORLOGs from inserting millions of identical rows.
	loginFloodMaxPerMinute = 100
	// messageFloodMaxPerHour caps repetitive non-security operational
	// EventSQLMessage floods (e.g., logon-trigger Error 229/17892 storms,
	// AG Error 983 storms, routine log backups, Buffer Pool / FlushCache scans)
	// per hour so multi-month 400MB+ ERRORLOGs import in seconds instead of
	// inserting hundreds of thousands of diagnostic noise rows.
	messageFloodMaxPerHour = 2
	maxActiveFloodBuckets  = 10_000
)

type floodKey struct {
	window string // minute ("YYYY-MM-DD HH:MM") for login/18456, hour ("YYYY-MM-DD HH") for operational floods
	kind   string // "login_failed", "error_18456", or "sql_message:<tag>"
	user   string // lowercased user
	client string
}

type floodBucket struct {
	key           floodKey
	maxPerMinute  int
	total         int
	suppressed    int
	firstLine     int
	lastLine      int
	displayUser   string
	filePath      string
	artifactType  string
	parser        string
	lastTimestamp time.Time
	lastExtra     map[string]string
}

type floodSummary struct {
	Event model.Event
	Raw   model.RawEvidence
}

type loginFloodLimiter struct {
	currentMinute   string
	buckets         map[floodKey]*floodBucket
	totalSuppressed int
}

func newLoginFloodLimiter() *loginFloodLimiter {
	return &loginFloodLimiter{buckets: map[floodKey]*floodBucket{}}
}

func eventMinuteKey(e *model.Event) string {
	for _, k := range []string{"timestamp_local", "timestamp_original"} {
		if s := strings.TrimSpace(e.Extra[k]); len(s) >= 16 {
			return strings.Replace(s[:16], "T", " ", 1)
		}
	}
	if !e.Timestamp.IsZero() {
		return e.Timestamp.UTC().Format("2006-01-02 15:04")
	}
	return ""
}

func lineNumberFromRef(ref string) int {
	if !strings.HasPrefix(ref, "line:") {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(ref, "line:"))
	return n
}

// securityCriticalSQLSubstrings are messages that must NEVER be collapsed by
// the operational message flood limiter.
var securityCriticalSQLSubstrings = []string{
	"odsole70",
	"sp_oacreate",
	"xp_cmdshell",
	"error: 3634",
	"svlpathdoespathexist",
	"getnextstream",
	"error: 33206",
	"target_creation_failed",
	"sni error",
	"wsaeacces",
	"ole db provider",
	"configuration option",
	"error: 15281",
	"starting up",
	"sql server is starting",
	"login succeeded",
	"sql server audit",
	"audit session",
	"failed to write to audit",
	"error: 33205",
	"sp_configure",
	"openrowset",
	"bulk insert",
	"linked server",
	"assembly",
}

func isSecurityCriticalSQLMessage(e *model.Event) bool {
	if errNo := e.Extra["error_number"]; errNo == "3634" || errNo == "33206" || errNo == "15281" {
		return true
	}
	low := strings.ToLower(e.Extra["message"])
	for _, tok := range securityCriticalSQLSubstrings {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// operationalFloodTag returns a stable bucket tag for well-known high-volume
// SQL Server operational/diagnostic floods (logon-trigger permission storms,
// AlwaysOn AG secondary access errors, routine backup notices, Buffer Pool /
// FlushCache / checkpoint I/O telemetry) while leaving arbitrary messages and
// all security-critical events untouched.
func operationalFloodTag(e *model.Event) string {
	switch e.Extra["error_number"] {
	case "229", "17892", "983":
		return "err_" + e.Extra["error_number"]
	}
	low := strings.ToLower(strings.TrimSpace(e.Extra["message"]))
	switch {
	case strings.Contains(low, "permission was denied on the object"):
		return "perm_denied_object"
	case strings.HasPrefix(low, "logon failed for login ") && strings.Contains(low, "trigger execution"):
		return "logon_trigger_failed"
	case strings.HasPrefix(low, "unable to access availability database"):
		return "ag_unavailable"
	case strings.HasPrefix(low, "log was backed up.") || strings.HasPrefix(low, "database backed up.") || strings.HasPrefix(low, "database differential changes were backed up."):
		return "routine_backup"
	case strings.HasPrefix(low, "buffer pool scan took"):
		return "buffer_pool_scan"
	case strings.HasPrefix(low, "flushcache:") || strings.HasPrefix(low, "last target outstanding:"):
		return "flushcache_telemetry"
	case strings.HasPrefix(low, "skipping the default startup of database"):
		return "skip_default_startup"
	case strings.Contains(low, "i/o requests taking longer than"):
		return "io_latency"
	default:
		return ""
	}
}

func floodKeyFor(e *model.Event) (floodKey, int, bool) {
	minute := eventMinuteKey(e)
	if minute == "" {
		return floodKey{}, 0, false
	}
	if e.EventType == model.EventSQLLoginFailed {
		return floodKey{
			window: minute,
			kind:   "login_failed",
			user:   strings.ToLower(e.User),
			client: e.NetworkSource,
		}, loginFloodMaxPerMinute, true
	}
	if e.EventType == model.EventSQLMessage && e.Extra["error_number"] == "18456" {
		return floodKey{
			window: minute,
			kind:   "error_18456",
			user:   strings.ToLower(e.User),
			client: e.NetworkSource,
		}, loginFloodMaxPerMinute, true
	}
	if e.EventType == model.EventSQLMessage && !isSecurityCriticalSQLMessage(e) {
		if tag := operationalFloodTag(e); tag != "" {
			hour := minute
			if len(hour) >= 13 {
				hour = hour[:13]
			}
			return floodKey{
				window: hour,
				kind:   "sql_message:" + tag,
			}, messageFloodMaxPerHour, true
		}
	}
	return floodKey{}, 0, false
}

// Observe inspects one completed SQL log event. It returns whether the event
// itself should be emitted, plus any summary events flushed when advancing
// past a minute boundary (for login/18456 buckets) or hour boundary (for
// operational message buckets).
func (l *loginFloodLimiter) Observe(e *model.Event) (emit bool, flushed []floodSummary) {
	minute := eventMinuteKey(e)
	if minute != "" && l.currentMinute != "" && minute != l.currentMinute {
		hourChanged := len(minute) < 13 || len(l.currentMinute) < 13 || minute[:13] != l.currentMinute[:13]
		if hourChanged {
			flushed = l.Flush()
		} else {
			flushed = l.flushMinuteBuckets()
		}
		l.currentMinute = minute
	} else if minute != "" && l.currentMinute == "" {
		l.currentMinute = minute
	}

	key, limit, ok := floodKeyFor(e)
	if !ok {
		return true, flushed
	}
	b, exists := l.buckets[key]
	if !exists {
		if len(l.buckets) >= maxActiveFloodBuckets {
			flushed = append(flushed, l.Flush()...)
		}
		b = &floodBucket{key: key, maxPerMinute: limit}
		l.buckets[key] = b
	}
	b.total++
	if b.total <= b.maxPerMinute {
		return true, flushed
	}

	b.suppressed++
	l.totalSuppressed++
	ln := lineNumberFromRef(e.SourceReference)
	if b.firstLine == 0 || (ln > 0 && ln < b.firstLine) {
		b.firstLine = ln
	}
	if ln > b.lastLine {
		b.lastLine = ln
	}
	if b.displayUser == "" {
		b.displayUser = e.User
	}
	b.filePath = e.FilePath
	b.artifactType = e.ArtifactType
	b.parser = e.Parser
	b.lastTimestamp = e.Timestamp
	b.lastExtra = copySummaryExtra(e.Extra)
	return false, flushed
}

func copySummaryExtra(src map[string]string) map[string]string {
	dst := make(map[string]string, 10)
	for _, k := range []string{
		"timestamp_local", "timestamp_original", "timestamp_basis",
		"timestamp_zone_source", "server_name", "instance", "instance_basis",
		"sql_source", "error_number", "severity", "state",
	} {
		if v := src[k]; v != "" {
			dst[k] = v
		}
	}
	return dst
}

// flushMinuteBuckets flushes only per-minute buckets (login_failed / error_18456)
// while keeping per-hour operational buckets active until the hour advances.
func (l *loginFloodLimiter) flushMinuteBuckets() []floodSummary {
	if len(l.buckets) == 0 {
		return nil
	}
	keys := make([]floodKey, 0)
	for k := range l.buckets {
		if !strings.HasPrefix(k.kind, "sql_message:") {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return l.flushKeys(keys)
}

// Flush emits deterministic summary events for all active buckets that
// collapsed excess lines, and resets the active bucket map.
func (l *loginFloodLimiter) Flush() []floodSummary {
	if len(l.buckets) == 0 {
		return nil
	}
	keys := make([]floodKey, 0, len(l.buckets))
	for k := range l.buckets {
		keys = append(keys, k)
	}
	return l.flushKeys(keys)
}

func (l *loginFloodLimiter) flushKeys(allKeys []floodKey) []floodSummary {
	keys := make([]floodKey, 0, len(allKeys))
	for _, k := range allKeys {
		if b := l.buckets[k]; b != nil && b.suppressed > 0 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].window != keys[j].window {
			return keys[i].window < keys[j].window
		}
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		if keys[i].user != keys[j].user {
			return keys[i].user < keys[j].user
		}
		return keys[i].client < keys[j].client
	})
	out := make([]floodSummary, 0, len(keys))
	for _, k := range keys {
		b := l.buckets[k]
		extra := b.lastExtra
		if extra == nil {
			extra = map[string]string{}
		}
		extra["summary"] = "true"
		extra["flood_kind"] = b.key.kind
		extra["flood_minute"] = b.key.window
		extra["total_in_minute"] = strconv.Itoa(b.total)
		capLimit := b.maxPerMinute
		if capLimit <= 0 {
			capLimit = loginFloodMaxPerMinute
		}
		extra["emitted_in_minute"] = strconv.Itoa(capLimit)
		extra["suppressed_count"] = strconv.Itoa(b.suppressed)
		if b.firstLine > 0 {
			extra["first_suppressed_line"] = strconv.Itoa(b.firstLine)
		}
		if b.lastLine > 0 {
			extra["last_suppressed_line"] = strconv.Itoa(b.lastLine)
		}
		if b.displayUser != "" {
			extra["login"] = b.displayUser
		}
		if b.key.client != "" {
			extra["client"] = b.key.client
		}
		label := "Login failed"
		prefix := "Login-failure flood summary"
		unit := "minute"
		if b.key.kind == "error_18456" {
			label = "Error: 18456"
		} else if strings.HasPrefix(b.key.kind, "sql_message:") {
			label = strings.TrimPrefix(b.key.kind, "sql_message:")
			prefix = "SQL operational message flood summary"
			unit = "hour"
		}
		msg := fmt.Sprintf("%s: %d additional %s lines collapsed in %s %s (%d total; first %d emitted)",
			prefix, b.suppressed, label, unit, b.key.window, b.total, capLimit)
		if b.displayUser != "" {
			msg += fmt.Sprintf(" for user '%s'", b.displayUser)
		}
		if b.key.client != "" {
			msg += fmt.Sprintf(" [CLIENT: %s]", b.key.client)
		}
		extra["message"] = msg

		ref := fmt.Sprintf("summary:%s:%s:%s:%s", b.key.window, b.key.kind, b.key.user, b.key.client)
		if b.firstLine > 0 && b.lastLine > 0 {
			ref = fmt.Sprintf("line:%d-%d:summary:%s", b.firstLine, b.lastLine, b.key.kind)
		}
		ev := model.Event{
			FilePath:        b.filePath,
			Timestamp:       b.lastTimestamp,
			EventType:       model.EventSQLMessage,
			ArtifactType:    b.artifactType,
			Parser:          b.parser,
			User:            b.displayUser,
			NetworkSource:   b.key.client,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}
		out = append(out, floodSummary{
			Event: ev,
			Raw:   model.RawEvidence{SourceReference: ref, Raw: msg},
		})
	}
	for _, k := range allKeys {
		delete(l.buckets, k)
	}
	return out
}
