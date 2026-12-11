package androiddb

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// EventAndroidUsageStats is emitted per package per interval file from
	// system/usagestats/<uid>/{daily,weekly,monthly,yearly}/<epoch_ms>.
	EventAndroidUsageStats = "android_usage_stats"

	// Protobuf wire types used by IntervalStatsProto.
	protoWireVarint  = 0
	protoWireFixed64 = 1
	protoWireBytes   = 2
	protoWireStart   = 3
	protoWireEnd     = 4
	protoWireFixed32 = 5

	// IntervalStatsProto field numbers.
	protoFieldEndTimeOffset = 1
	protoFieldStringPool    = 2
	protoFieldUsageStats    = 20
	protoFieldEventLog      = 22

	// UsageStatsProto field numbers.
	protoFieldPackage        = 1
	protoFieldPackageIndex   = 2
	protoFieldLastActiveOff  = 3
	protoFieldTotalActive    = 4
	protoFieldLastServiceOff = 8
	protoFieldLastVisibleOff = 10

	// EventProto (IntervalStatsProto.event_log) field numbers.
	protoFieldEventTimeOffset = 5
	protoFieldEventType       = 7

	// maxUsageIntervalOffsetMs rejects corrupt offsets that would place an
	// event years outside its interval.
	maxUsageIntervalOffsetMs = int64(366 * 24 * 60 * 60 * 1000)

	// maxUsageStatsFileBytes caps one interval file (normally a few hundred KB).
	maxUsageStatsFileBytes = 64 << 20
)

var (
	errProtoTruncated = errors.New("androiddb: truncated protobuf")
	errProtoMalformed = errors.New("androiddb: malformed protobuf")
	errStopProtoWalk  = errors.New("androiddb: stop protobuf walk")

	// androidPackageNameRe matches dotted Android package names such as
	// com.android.chrome. Package segments are Java identifiers, so the first
	// segment starts lowercase and later segments are alphanumeric/underscore.
	androidPackageNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
)

// usageStatsPackage is one decoded UsageStatsProto record.
type usageStatsPackage struct {
	packageName             string
	packageIndex            uint64
	lastTimeActiveOffsetMs  int64
	totalTimeActiveMs       int64
	lastTimeServiceOffsetMs int64
	lastTimeVisibleOffsetMs int64
}

// usageStatsEvent is one decoded EventProto record from IntervalStatsProto.event_log.
type usageStatsEvent struct {
	packageName  string
	packageIndex uint64
	timeOffsetMs int64
	eventType    int64
}

// usageEventRollup summarizes EventProto records per package inside one interval.
type usageEventRollup struct {
	count         int
	firstOffsetMs int64
	lastOffsetMs  int64
	lastEventType int64
}

// usageStatsInterval is the decoded subset of IntervalStatsProto this parser
// needs: the interval end offset, its 1-indexed string pool, package rows, and
// fine-grained EventProto log entries.
type usageStatsInterval struct {
	endTimeOffsetMs int64
	pool            []string
	packages        []usageStatsPackage
	events          []usageStatsEvent
}

// parseAndroidUsageStatsPath recognizes
// .../usagestats/<uid>/{daily,weekly,monthly,yearly}/<epoch_ms> and returns the
// interval type plus the epoch-ms interval begin encoded in the file name.
func parseAndroidUsageStatsPath(relPath string) (intervalType string, beginMs int64, ok bool) {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	parts := strings.Split(norm, "/")
	if len(parts) < 4 {
		return "", 0, false
	}
	base := parts[len(parts)-1]
	if len(base) < 10 || !isAllDigits(base) {
		return "", 0, false
	}
	parent := parts[len(parts)-2]
	switch parent {
	case "daily", "weekly", "monthly", "yearly":
		intervalType = parent
	default:
		return "", 0, false
	}
	haveUsageStatsDir := false
	for _, seg := range parts[:len(parts)-2] {
		if seg == "usagestats" {
			haveUsageStatsDir = true
			break
		}
	}
	if !haveUsageStatsDir {
		return "", 0, false
	}
	v, err := strconv.ParseInt(base, 10, 64)
	if err != nil || v <= 0 {
		return "", 0, false
	}
	return intervalType, v, true
}

func isAndroidUsageStatsIntervalPath(relPath string) bool {
	_, _, ok := parseAndroidUsageStatsPath(relPath)
	return ok
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// sniffUsageStatsIntervalProto confirms a truncated (SniffLength) window is an
// IntervalStatsProto: a varint end-time offset in field 1 plus a StringPool in
// field 2 holding at least one package-like string. The walk is tolerant so a
// pool that continues past the sniff window still contributes its visible
// strings.
func sniffUsageStatsIntervalProto(header []byte) bool {
	if len(header) < 4 {
		return false
	}
	var sawEndTime, foundPackage bool
	_ = walkProto(header, true, func(num, wire int, v uint64, b []byte) error {
		switch {
		case num == protoFieldEndTimeOffset && wire == protoWireVarint:
			if v > 0 {
				sawEndTime = true
			}
		case num == protoFieldStringPool && wire == protoWireBytes:
			pool, _ := decodeUsageStringPool(b)
			if hasAndroidPackageName(pool) {
				foundPackage = true
				return errStopProtoWalk
			}
		case num == protoFieldUsageStats && wire == protoWireBytes:
			if up, err := decodeUsageStatsProto(b); err == nil && looksLikeAndroidPackage(up.packageName) {
				foundPackage = true
				return errStopProtoWalk
			}
		}
		return nil
	})
	return sawEndTime && foundPackage
}

func (p *Parser) parseUsageStatsProto(absPath, evPath string) (parsers.ParseResult, error) {
	intervalType, beginMs, ok := parseAndroidUsageStatsPath(evPath)
	if !ok {
		intervalType, beginMs, ok = parseAndroidUsageStatsPath(filepath.ToSlash(absPath))
	}
	if !ok {
		return parsers.ParseResult{}, nil
	}
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxUsageStatsFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("androiddb: usagestats interval %d bytes exceeds limit", st.Size())
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	interval, err := decodeIntervalStats(raw)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("androiddb: usagestats %s: %w", path.Base(evPath), err)
	}
	if beginMs < 1_000_000_000_000 {
		// Not an epoch-ms interval name we can anchor to.
		return parsers.ParseResult{}, nil
	}

	begin := time.UnixMilli(beginMs).UTC()
	beginUTC := begin.Format(time.RFC3339)

	// Aggregate fine-grained EventProto records (field 22) by resolved package
	// name so each package's usage summary also reflects its latest granular
	// event (e.g., NOTIFICATION_SEEN, STANDBY_BUCKET_CHANGED, FOREGROUND_SERVICE).
	rollups := make(map[string]*usageEventRollup)
	for _, ev := range interval.events {
		name := ev.packageName
		if name == "" && ev.packageIndex > 0 && ev.packageIndex <= uint64(len(interval.pool)) {
			name = interval.pool[ev.packageIndex-1]
		}
		if !looksLikeAndroidPackage(name) {
			continue
		}
		if ev.timeOffsetMs <= 0 || ev.timeOffsetMs > maxUsageIntervalOffsetMs {
			continue
		}
		ru := rollups[name]
		if ru == nil {
			ru = &usageEventRollup{
				firstOffsetMs: ev.timeOffsetMs,
				lastOffsetMs:  ev.timeOffsetMs,
				lastEventType: ev.eventType,
			}
			rollups[name] = ru
		}
		ru.count++
		if ev.timeOffsetMs < ru.firstOffsetMs {
			ru.firstOffsetMs = ev.timeOffsetMs
		}
		if ev.timeOffsetMs >= ru.lastOffsetMs {
			ru.lastOffsetMs = ev.timeOffsetMs
			ru.lastEventType = ev.eventType
		}
	}

	var res parsers.ParseResult
	emittedPkgs := make(map[string]bool, len(interval.packages))
	for _, up := range interval.packages {
		if len(res.Events) >= maxEventsPerRun {
			break
		}
		name := up.packageName
		resolvedByIndex := false
		if name == "" && up.packageIndex > 0 && up.packageIndex <= uint64(len(interval.pool)) {
			name = interval.pool[up.packageIndex-1]
			resolvedByIndex = true
		}
		if !looksLikeAndroidPackage(name) {
			continue
		}
		ru := rollups[name]
		// Skip rows with no recorded activity and no event_log entries: an
		// installed but unused package in the interval is not usage evidence.
		if up.lastTimeActiveOffsetMs == 0 && up.totalTimeActiveMs == 0 &&
			up.lastTimeServiceOffsetMs == 0 && up.lastTimeVisibleOffsetMs == 0 && ru == nil {
			continue
		}
		emittedPkgs[name] = true

		extra := map[string]string{
			"platform":             "android",
			"app":                  "android_usagestats",
			"record_kind":          "usage_stats_interval",
			"package_name":         name,
			"interval_type":        intervalType,
			"interval_begin_utc":   beginUTC,
			"total_time_active_ms": strconv.FormatInt(up.totalTimeActiveMs, 10),
			"timestamp_basis":      "UTC: interval begin epoch-ms from the file name + last_time_active_offset_ms (both encoded by UsageStatsService)",
			"timestamp_meaning":    "UTC time of the package's last foreground activity inside this interval. It is the last time the app was active, not a session start or end.",
			"evidence_meaning":     "Android UsageStatsService IntervalStatsProto summary for one package: last-time-active offset, cumulative active time, and EventProto activity bounds within a daily/weekly/monthly/yearly interval.",
		}
		if resolvedByIndex {
			extra["package_index"] = strconv.FormatUint(up.packageIndex, 10)
		}

		endOffset := interval.endTimeOffsetMs
		if endOffset > 0 && endOffset <= maxUsageIntervalOffsetMs {
			extra["interval_end_utc"] = time.UnixMilli(beginMs + endOffset).UTC().Format(time.RFC3339)
			extra["interval_end_offset_ms"] = strconv.FormatInt(endOffset, 10)
		}

		ts := time.Time{}
		if off := up.lastTimeActiveOffsetMs; off > 0 && off <= maxUsageIntervalOffsetMs {
			ts = time.UnixMilli(beginMs + off).UTC()
			extra["last_time_active_utc"] = ts.Format(time.RFC3339)
			extra["last_time_active_offset_ms"] = strconv.FormatInt(off, 10)
		} else {
			extra["timestamp_basis"] = "undated: last_time_active_offset_ms is absent or out of range; the interval begin is known but the last-activity time is not"
		}
		if off := up.lastTimeServiceOffsetMs; off > 0 && off <= maxUsageIntervalOffsetMs {
			extra["last_time_service_used_utc"] = time.UnixMilli(beginMs + off).UTC().Format(time.RFC3339)
		}
		if off := up.lastTimeVisibleOffsetMs; off > 0 && off <= maxUsageIntervalOffsetMs {
			extra["last_time_visible_utc"] = time.UnixMilli(beginMs + off).UTC().Format(time.RFC3339)
		}
		if ru != nil {
			firstEv := time.UnixMilli(beginMs + ru.firstOffsetMs).UTC()
			lastEv := time.UnixMilli(beginMs + ru.lastOffsetMs).UTC()
			extra["event_log_count"] = strconv.Itoa(ru.count)
			extra["first_event_time_utc"] = firstEv.Format(time.RFC3339)
			extra["last_event_time_utc"] = lastEv.Format(time.RFC3339)
			extra["last_event_type"] = usageEventTypeName(ru.lastEventType)
			extra["last_event_type_code"] = strconv.FormatInt(ru.lastEventType, 10)
			if ts.IsZero() {
				ts = lastEv
				extra["timestamp_basis"] = "UTC: interval begin epoch-ms + latest EventProto time_ms offset"
			}
		}

		ref := fmt.Sprintf("usagestats:%s:%d:%s", intervalType, beginMs, name)
		summary := fmt.Sprintf("Android UsageStats %s interval pkg=%s last_active=%s total_active_ms=%d",
			intervalType, name, ts.Format(time.RFC3339), up.totalTimeActiveMs)
		if ru != nil {
			summary += fmt.Sprintf(" last_event=%s(%s) events=%d", extra["last_event_time_utc"], extra["last_event_type"], ru.count)
		}

		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactAndroidSystem,
			EventType:       EventAndroidUsageStats,
			ProcessName:     name,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}

	// Also emit summary rows for packages that appeared only in event_log (field 22).
	if len(rollups) > len(emittedPkgs) && len(res.Events) < maxEventsPerRun {
		extraPkgs := make([]string, 0, len(rollups)-len(emittedPkgs))
		for name := range rollups {
			if !emittedPkgs[name] {
				extraPkgs = append(extraPkgs, name)
			}
		}
		sort.Strings(extraPkgs)
		for _, name := range extraPkgs {
			if len(res.Events) >= maxEventsPerRun {
				break
			}
			ru := rollups[name]
			firstEv := time.UnixMilli(beginMs + ru.firstOffsetMs).UTC()
			lastEv := time.UnixMilli(beginMs + ru.lastOffsetMs).UTC()
			extra := map[string]string{
				"platform":             "android",
				"app":                  "android_usagestats",
				"record_kind":          "usage_stats_event_rollup",
				"package_name":         name,
				"interval_type":        intervalType,
				"interval_begin_utc":   beginUTC,
				"event_log_count":      strconv.Itoa(ru.count),
				"first_event_time_utc": firstEv.Format(time.RFC3339),
				"last_event_time_utc":  lastEv.Format(time.RFC3339),
				"last_event_type":      usageEventTypeName(ru.lastEventType),
				"last_event_type_code": strconv.FormatInt(ru.lastEventType, 10),
				"timestamp_basis":      "UTC: interval begin epoch-ms + latest EventProto time_ms offset",
				"timestamp_meaning":    "UTC time of the package's latest UsageStats EventProto entry inside this interval.",
				"evidence_meaning":     "Android UsageStatsService EventProto per-package activity summary within a daily/weekly/monthly/yearly interval.",
			}
			if endOffset := interval.endTimeOffsetMs; endOffset > 0 && endOffset <= maxUsageIntervalOffsetMs {
				extra["interval_end_utc"] = time.UnixMilli(beginMs + endOffset).UTC().Format(time.RFC3339)
			}
			ref := fmt.Sprintf("usagestats:%s:%d:%s", intervalType, beginMs, name)
			summary := fmt.Sprintf("Android UsageStats %s event_log pkg=%s last_event=%s(%s) events=%d",
				intervalType, name, extra["last_event_time_utc"], extra["last_event_type"], ru.count)
			res.Events = append(res.Events, model.Event{
				Timestamp:       lastEv,
				ArtifactType:    model.ArtifactAndroidSystem,
				EventType:       EventAndroidUsageStats,
				ProcessName:     name,
				FilePath:        evPath,
				CommandLine:     summary,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.9,
				Extra:           extra,
			})
			res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
		}
	}
	return res, nil
}

// decodeIntervalStats strictly decodes the IntervalStatsProto subset this
// parser emits.
func decodeIntervalStats(data []byte) (usageStatsInterval, error) {
	var out usageStatsInterval
	err := walkProto(data, false, func(num, wire int, v uint64, b []byte) error {
		switch {
		case num == protoFieldEndTimeOffset && wire == protoWireVarint:
			iv, err := varintToInt64(v)
			if err != nil {
				return err
			}
			out.endTimeOffsetMs = iv
		case num == protoFieldStringPool && wire == protoWireBytes:
			pool, err := decodeUsageStringPool(b)
			if err != nil {
				return err
			}
			if len(pool) > 0 {
				out.pool = pool
			}
		case num == protoFieldUsageStats && wire == protoWireBytes:
			up, err := decodeUsageStatsProto(b)
			if err != nil {
				return err
			}
			out.packages = append(out.packages, up)
		case num == protoFieldEventLog && wire == protoWireBytes:
			if ev, err := decodeUsageEventProto(b); err == nil {
				out.events = append(out.events, ev)
			}
		}
		return nil
	})
	if err != nil {
		return usageStatsInterval{}, err
	}
	return out, nil
}

func decodeUsageEventProto(b []byte) (usageStatsEvent, error) {
	var out usageStatsEvent
	err := walkProto(b, false, func(num, wire int, v uint64, data []byte) error {
		switch {
		case num == protoFieldPackage && wire == protoWireBytes:
			out.packageName = decodeProtoString(data)
		case num == protoFieldPackageIndex && wire == protoWireVarint:
			out.packageIndex = v
		case num == protoFieldEventTimeOffset && wire == protoWireVarint:
			iv, err := varintToInt64(v)
			if err != nil {
				return err
			}
			out.timeOffsetMs = iv
		case num == protoFieldEventType && wire == protoWireVarint:
			iv, err := varintToInt64(v)
			if err != nil {
				return err
			}
			out.eventType = iv
		}
		return nil
	})
	return out, err
}

func usageEventTypeName(t int64) string {
	switch t {
	case 1:
		return "ACTIVITY_RESUMED"
	case 2:
		return "ACTIVITY_PAUSED"
	case 5:
		return "CONFIGURATION_CHANGE"
	case 7:
		return "USER_INTERACTION"
	case 8:
		return "SHORTCUT_INVOCATION"
	case 10:
		return "NOTIFICATION_INTERRUPTION"
	case 11:
		return "STANDBY_BUCKET_CHANGED"
	case 12:
		return "NOTIFICATION_SEEN"
	case 15:
		return "SCREEN_INTERACTIVE"
	case 16:
		return "SCREEN_NON_INTERACTIVE"
	case 17:
		return "KEYGUARD_SHOWN"
	case 18:
		return "KEYGUARD_HIDDEN"
	case 19:
		return "FOREGROUND_SERVICE_START"
	case 20:
		return "FOREGROUND_SERVICE_STOP"
	case 23:
		return "ACTIVITY_STOPPED"
	case 26:
		return "DEVICE_SHUTDOWN"
	case 27:
		return "DEVICE_STARTUP"
	default:
		return "EVENT_" + strconv.FormatInt(t, 10)
	}
}

// decodeUsageStringPool decodes StringPool as a repeated field-2 string list.
// Partial results are returned alongside a truncation error so callers holding
// only a sniff window can still inspect the visible prefix.
func decodeUsageStringPool(b []byte) ([]string, error) {
	var out []string
	err := walkProto(b, true, func(num, wire int, v uint64, data []byte) error {
		if num == 2 && wire == protoWireBytes {
			out = append(out, decodeProtoString(data))
		}
		return nil
	})
	if errors.Is(err, errProtoTruncated) || errors.Is(err, errStopProtoWalk) {
		return out, err
	}
	return out, err
}

func decodeUsageStatsProto(b []byte) (usageStatsPackage, error) {
	var out usageStatsPackage
	err := walkProto(b, false, func(num, wire int, v uint64, data []byte) error {
		switch {
		case num == protoFieldPackage && wire == protoWireBytes:
			out.packageName = decodeProtoString(data)
		case num == protoFieldPackageIndex && wire == protoWireVarint:
			out.packageIndex = v
		case num == protoFieldLastActiveOff && wire == protoWireVarint:
			iv, err := varintToInt64(v)
			if err != nil {
				return err
			}
			out.lastTimeActiveOffsetMs = iv
		case num == protoFieldTotalActive && wire == protoWireVarint:
			iv, err := varintToInt64(v)
			if err != nil {
				return err
			}
			out.totalTimeActiveMs = iv
		case num == protoFieldLastServiceOff && wire == protoWireVarint:
			iv, err := varintToInt64(v)
			if err != nil {
				return err
			}
			out.lastTimeServiceOffsetMs = iv
		case num == protoFieldLastVisibleOff && wire == protoWireVarint:
			iv, err := varintToInt64(v)
			if err != nil {
				return err
			}
			out.lastTimeVisibleOffsetMs = iv
		}
		return nil
	})
	return out, err
}

// walkProto is a minimal protobuf wire-format walker. tolerant=false rejects
// truncated input; tolerant=true reports a bytes field that runs past the end
// by handing fn the available prefix and then stopping with errProtoTruncated.
// fn may return errStopProtoWalk to end the walk early.
func walkProto(data []byte, tolerant bool, fn func(num, wire int, v uint64, b []byte) error) error {
	i := 0
	for i < len(data) {
		key, n, err := readUvarint(data[i:])
		if err != nil {
			return err
		}
		i += n
		num := int(key >> 3)
		wire := int(key & 7)
		if num <= 0 {
			return errProtoMalformed
		}
		switch wire {
		case protoWireVarint:
			v, n, err := readUvarint(data[i:])
			if err != nil {
				return err
			}
			i += n
			if err := fn(num, wire, v, nil); err != nil {
				return err
			}
		case protoWireFixed64:
			if i+8 > len(data) {
				return errProtoTruncated
			}
			i += 8
		case protoWireBytes:
			ln, n, err := readUvarint(data[i:])
			if err != nil {
				return err
			}
			i += n
			if ln > uint64(len(data)-i) {
				if tolerant {
					b := data[i:]
					if err := fn(num, wire, 0, b); err != nil {
						return err
					}
				}
				return errProtoTruncated
			}
			b := data[i : i+int(ln)]
			i += int(ln)
			if err := fn(num, wire, 0, b); err != nil {
				return err
			}
		case protoWireFixed32:
			if i+4 > len(data) {
				return errProtoTruncated
			}
			i += 4
		default:
			// Groups are not used by IntervalStatsProto.
			return errProtoMalformed
		}
	}
	return nil
}

func readUvarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0, errProtoMalformed
		}
		v |= uint64(c&0x7f) << (7 * uint(i))
		if c < 0x80 {
			return v, i + 1, nil
		}
	}
	if len(b) > 10 {
		return 0, 0, errProtoMalformed
	}
	return 0, 0, errProtoTruncated
}

// varintToInt64 decodes a protobuf int64 varint using standard two's-complement
// representation. Android UsageStatsProto stores timestamps as signed offsets
// relative to the interval begin time (e.g. lastTimeUsed - beginTime), so
// packages last used before the interval start legitimately encode negative
// int64 values as 10-byte two's-complement varints.
func varintToInt64(v uint64) (int64, error) {
	return int64(v), nil
}

func hasAndroidPackageName(pool []string) bool {
	for _, s := range pool {
		if looksLikeAndroidPackage(s) {
			return true
		}
	}
	return false
}

func looksLikeAndroidPackage(s string) bool {
	if len(s) < 3 || len(s) > 255 {
		return false
	}
	return androidPackageNameRe.MatchString(s)
}

// decodeProtoString converts a StringPool entry to text. Package names are
// ASCII, but AOSP may store pool strings as UTF-16; when the raw bytes are not
// package-like, the UTF-16BE/LE interpretations are tried as well.
func decodeProtoString(b []byte) string {
	s := strings.ToValidUTF8(string(b), "")
	if looksLikeAndroidPackage(s) {
		return s
	}
	if len(b) >= 2 && len(b)%2 == 0 {
		if be := decodeUTF16(b, true); looksLikeAndroidPackage(be) {
			return be
		}
		if le := decodeUTF16(b, false); looksLikeAndroidPackage(le) {
			return le
		}
	}
	return s
}

func decodeUTF16(b []byte, bigEndian bool) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if bigEndian {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			u = append(u, uint16(b[i+1])<<8|uint16(b[i]))
		}
	}
	return string(utf16.Decode(u))
}
