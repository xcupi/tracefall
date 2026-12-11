package androiddb

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// EventAndroidAppIdle is emitted per package from
	// system/users/<uid>/app_idle_stats.xml: cumulative idle durations held by
	// UsageStatsService, used for app-standby bucket (quarantine) decisions.
	EventAndroidAppIdle = "android_app_idle"

	appIdleStatsFileName = "app_idle_stats.xml"
	screenOnTimeFileName = "screen_on_time"

	// appIdleStatsMaxBytes caps the tiny XML file; a real one is a few KB.
	appIdleStatsMaxBytes = 8 << 20
	screenOnTimeMaxBytes = 4 << 10
)

func isAndroidAppIdleStatsPath(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	return strings.EqualFold(path.Base(norm), appIdleStatsFileName)
}

// appIdlePackage is one <package/> row from app_idle_stats.xml.
type appIdlePackage struct {
	name           string
	elapsedIdleMs  int64
	screenIdleMs   int64
	appLimitBucket string
	bucketReason   string
}

func (p *Parser) parseAppIdleStatsXML(absPath, evPath string) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > appIdleStatsMaxBytes {
		return parsers.ParseResult{}, fmt.Errorf("androiddb: app_idle_stats.xml %d bytes exceeds limit", st.Size())
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	// screen_on_time is a separate file two directories up, next to the users/
	// directory (system/screen_on_time). It is read only when the path itself
	// proves it is that layout, and its absence is not an error.
	screenOnMs, systemElapsedMs, haveScreenOn := readAndroidScreenOnTime(absPath)
	userID := extractAndroidUserIDFromPath(evPath)
	if userID == "" {
		userID = extractAndroidUserIDFromPath(absPath)
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	var res parsers.ParseResult
	idx := 0

	for {
		tok, err := dec.Token()
		if err != nil || len(res.Events) >= maxEventsPerRun {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "package") {
			continue
		}
		entry := appIdlePackage{}
		for _, a := range se.Attr {
			val := strings.TrimSpace(a.Value)
			switch strings.ToLower(a.Name.Local) {
			case "name":
				entry.name = val
			case "elapsedidletime":
				entry.elapsedIdleMs, _ = strconv.ParseInt(val, 10, 64)
			case "screenidletime":
				entry.screenIdleMs, _ = strconv.ParseInt(val, 10, 64)
			case "applimitbucket":
				entry.appLimitBucket = val
			case "bucketreason":
				entry.bucketReason = val
			}
		}
		if entry.name == "" || entry.elapsedIdleMs <= 0 {
			continue
		}

		idx++
		extra := map[string]string{
			"platform":             "android",
			"app":                  "android_usagestats",
			"record_kind":          "app_idle_stats",
			"package_name":         entry.name,
			"elapsed_idle_time_ms": strconv.FormatInt(entry.elapsedIdleMs, 10),
			"elapsed_idle_minutes": strconv.FormatInt(entry.elapsedIdleMs/60000, 10),
			"screen_idle_time_ms":  strconv.FormatInt(entry.screenIdleMs, 10),
			"screen_idle_minutes":  strconv.FormatInt(entry.screenIdleMs/60000, 10),
			"timestamp_basis":      "undated: app_idle_stats.xml stores cumulative idle durations only; it contains no wall-clock timestamp for the idle state",
			"timestamp_meaning":    "No timestamp is recorded. The event is deliberately undated; elapsed/screen idle values are cumulative milliseconds, not the time an idle transition happened.",
			"evidence_meaning":     "UsageStatsService app-standby idle statistics for one package: cumulative time the app has been idle and screen-idle, plus the app-limit bucket and the reason recorded for that bucket. Durations are aggregates, not individual usage events.",
		}
		if entry.appLimitBucket != "" {
			extra["app_limit_bucket"] = entry.appLimitBucket
		}
		if entry.bucketReason != "" {
			extra["bucket_reason"] = entry.bucketReason
		}
		if userID != "" {
			extra["android_user_id"] = userID
		}
		if haveScreenOn {
			extra["screen_on_ms"] = strconv.FormatInt(screenOnMs, 10)
			extra["system_elapsed_ms"] = strconv.FormatInt(systemElapsedMs, 10)
			if delta := systemElapsedMs - entry.elapsedIdleMs; delta > 0 {
				extra["elapsed_since_last_used_minutes"] = strconv.FormatInt(delta/60000, 10)
			}
		}

		ref := fmt.Sprintf("app_idle:%d:%s", idx, entry.name)
		summary := fmt.Sprintf("Android app idle pkg=%s elapsed_idle=%dm screen_idle=%dm bucket=%s reason=%s",
			entry.name, entry.elapsedIdleMs/60000, entry.screenIdleMs/60000, entry.appLimitBucket, entry.bucketReason)

		res.Events = append(res.Events, model.Event{
			Timestamp:       time.Time{}, // app_idle_stats.xml carries no clock
			ArtifactType:    model.ArtifactAndroidSystem,
			EventType:       EventAndroidAppIdle,
			ProcessName:     entry.name,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

// readAndroidScreenOnTime reads the two integer lines of ../../screen_on_time
// (screen-on ms, elapsed ms) for system/users/<uid>/app_idle_stats.xml. The
// lookup is skipped unless the absolute path has that users/<uid>/ layout, and
// any missing/malformed file simply yields ok=false.
func readAndroidScreenOnTime(absPath string) (screenOnMs, elapsedMs int64, ok bool) {
	norm := strings.ReplaceAll(absPath, `\`, "/")
	if extractAndroidUserIDFromPath(norm) == "" || !strings.Contains(norm, "/users/") {
		return 0, 0, false
	}
	sibling := filepath.Join(filepath.Dir(absPath), "..", "..", screenOnTimeFileName)
	st, err := os.Stat(sibling)
	if err != nil || st.IsDir() || st.Size() <= 0 || st.Size() > screenOnTimeMaxBytes {
		return 0, 0, false
	}
	raw, err := os.ReadFile(sibling)
	if err != nil {
		return 0, 0, false
	}

	var vals []int64
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		v, err := strconv.ParseInt(line, 10, 64)
		if err != nil || v < 0 {
			return 0, 0, false
		}
		vals = append(vals, v)
		if len(vals) == 2 {
			break
		}
	}
	if len(vals) < 2 || vals[1] <= 0 {
		return 0, 0, false
	}
	return vals[0], vals[1], true
}
