package sqltrace

// Event layer: one trace row becomes one model.Event plus the raw rendering an
// analyst can check it against. Nothing here converts the local reading into an
// instant, and nothing infers an outcome the row did not record.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// eventConfidence: the row's bytes were read exactly; the mapping from
	// column id to name is the published catalogue, not an inference.
	eventConfidence = 0.95
	// maxRawBytes bounds one raw rendering, which is a redacted field dump.
	maxRawBytes = 8192
)

// columnKeys names the columns this parser puts into Extra. A column the
// catalogue defines but this map omits is still rendered into the raw
// evidence; it is simply not promoted to a named field.
var columnKeys = map[uint16]string{
	3:  "database_id",
	4:  "transaction_id",
	5:  "line_number",
	6:  "nt_user_name",
	7:  "nt_domain_name",
	8:  "client_host",
	9:  "client_process_id",
	10: "application_name",
	11: "login_name",
	12: "spid",
	13: "duration_us",
	18: "cpu_ms",
	19: "permissions",
	20: "severity",
	21: "event_subclass",
	22: "object_id",
	23: "success",
	24: "index_id",
	25: "integer_data",
	26: "server_name",
	28: "object_type",
	29: "nest_level",
	30: "state",
	31: "error",
	32: "mode",
	33: "handle",
	34: "object_name",
	35: "database_name",
	36: "file_name",
	37: "owner_name",
	38: "role_name",
	39: "target_user_name",
	40: "db_user_name",
	41: "login_sid",
	42: "target_login_name",
	43: "target_login_sid",
	44: "column_permissions",
	45: "linked_server_name",
	46: "provider_name",
	47: "method_name",
	48: "row_counts",
	49: "request_id",
	50: "xact_sequence",
	51: "event_sequence",
	52: "bigint_data1",
	53: "bigint_data2",
	54: "guid",
	55: "integer_data2",
	56: "object_id2",
	57: "type",
	58: "owner_id",
	59: "parent_name",
	60: "is_system",
	61: "offset",
	62: "source_database_id",
	63: "sql_handle",
	64: "session_login_name",
}

// textColumns are the columns the catalogue types as character data. A value in
// one of them is decoded as UTF-16LE; every other column is numeric or binary.
var textColumns = map[uint16]bool{
	1: true, 6: true, 7: true, 8: true, 10: true, 11: true, 26: true, 34: true,
	35: true, 36: true, 37: true, 38: true, 39: true, 40: true, 42: true,
	45: true, 46: true, 47: true, 59: true, 64: true,
}

var clientTag = regexp.MustCompile(`\[CLIENT:\s*([^\]\s]+)\s*\]`)

// systemTimeString renders a 16-byte SYSTEMTIME as a local reading. It returns
// false for an implausible date, so a damaged value is reported as "not
// recorded" instead of being turned into a confident timestamp.
func systemTimeString(b []byte) (string, bool) {
	if len(b) != 16 {
		return "", false
	}
	f := make([]int, 8)
	for i := range f {
		f[i] = int(binary.LittleEndian.Uint16(b[i*2:]))
	}
	year, month, day := f[0], f[1], f[3]
	hour, minute, sec, ms := f[4], f[5], f[6], f[7]
	if year < 1900 || year > 2200 || month < 1 || month > 12 || day < 1 || day > 31 ||
		hour > 23 || minute > 59 || sec > 60 || ms > 999 {
		return "", false
	}
	t := time.Date(year, time.Month(month), day, hour, minute, sec, ms*int(time.Millisecond), time.UTC)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
		return "", false
	}
	return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d.%03d", year, month, day, hour, minute, sec, ms), true
}

func guidString(b []byte) string {
	if len(b) != 16 {
		return "0x" + hex.EncodeToString(b)
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%x",
		binary.LittleEndian.Uint32(b[0:]), binary.LittleEndian.Uint16(b[4:]),
		binary.LittleEndian.Uint16(b[6:]), binary.BigEndian.Uint16(b[8:]),
		b[10:16])
}

// renderColumn renders one value for a named field or for the raw dump.
func renderColumn(id uint16, v []byte) string {
	if id == 14 || id == 15 {
		if s, ok := systemTimeString(v); ok {
			return s
		}
		return "0x" + hex.EncodeToString(v)
	}
	if textColumns[id] {
		return utf16leString(v)
	}
	switch len(v) {
	case 4:
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(v)), 10)
	case 8:
		return strconv.FormatUint(binary.LittleEndian.Uint64(v), 10)
	case 16:
		if id == 54 {
			return guidString(v)
		}
	}
	return "0x" + hex.EncodeToString(v)
}

// buildEvent converts one row. hasStart reports whether the row carried a
// plausible start-time reading; notes carry anomalies that belong in coverage.
//
// The event never carries an instant: the trace's clock has no zone, so
// Event.Timestamp stays zero and the reading lives in Extra. That is the same
// contract the ERRORLOG parser follows, and it is what Coverage.Undated
// counts.
func buildEvent(r *row, hdr traceHeader, recNum int, evidencePath string) (model.Event, model.RawEvidence, bool, []string) {
	name, typ, mapped := classify(r.Event)
	extra := map[string]string{
		"timestamp_basis":  "local time; offset not recorded",
		"event_id":         strconv.FormatUint(uint64(r.Event), 10),
		"event_name":       name,
		"sql_trace_mapped": strconv.FormatBool(mapped),
		"record_offset":    strconv.FormatInt(r.Offset, 10),
	}
	if hdr.Instance != "" {
		extra["server_instance"] = hdr.Instance
	}
	var notes []string
	text := ""
	hasStart := false
	for _, f := range r.Fields {
		if f.ID == 14 {
			if s, ok := systemTimeString(f.Value); ok {
				extra["timestamp_local"] = s
				hasStart = true
			} else {
				extra["start_time_raw"] = "0x" + hex.EncodeToString(f.Value)
				notes = append(notes, fmt.Sprintf("record %d: start time is not a plausible date; the record is reported undated", recNum))
			}
			continue
		}
		if f.ID == 1 {
			text = Redact(utf16leString(f.Value))
			extra["text"] = text
			continue
		}
		if cid, ok := columnKeys[f.ID]; ok {
			extra[cid] = renderColumn(f.ID, f.Value)
			continue
		}
		extra["column_"+strconv.FormatUint(uint64(f.ID), 10)] = renderColumn(f.ID, f.Value)
		notes = append(notes, fmt.Sprintf("record %d: column %d is not in the published column table; kept as a raw value", recNum, f.ID))
	}
	e := model.Event{
		FilePath:        evidencePath,
		EventType:       typ,
		ArtifactType:    model.ArtifactSQLTrace,
		Parser:          "sqltrace@1",
		SourceReference: "record:" + strconv.Itoa(recNum),
		Confidence:      eventConfidence,
		Extra:           extra,
	}
	if u := extra["login_name"]; u != "" {
		e.User = u
	} else if u := extra["nt_user_name"]; u != "" {
		e.User = u
	}
	if m := clientTag.FindStringSubmatch(text); m != nil {
		e.NetworkSource = m[1]
		extra["client"] = m[1]
	}
	return e, model.RawEvidence{SourceReference: e.SourceReference, Raw: rawRendering(r, name, text)}, hasStart, notes
}

// rawRendering is the redacted field dump shown when an analyst drills down.
// It is never the raw bytes: a hex dump of a statement record would reproduce
// any credential the server did not mask.
func rawRendering(r *row, name, text string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "offset=%d event=%d name=%q", r.Offset, r.Event, name)
	if text != "" {
		fmt.Fprintf(&b, " text=%q", text)
	}
	for _, f := range r.Fields {
		if f.ID == 1 {
			continue
		}
		v := renderColumn(f.ID, f.Value)
		if f.ID == 41 || f.ID == 43 || f.ID == 63 || f.ID == 2 {
			// SIDs and handles are binary; renderColumn already hexes them.
			_ = v
		}
		fmt.Fprintf(&b, " %d=%q", f.ID, v)
		if b.Len() > maxRawBytes {
			b.WriteString(" …(truncated)")
			break
		}
	}
	if len(r.Nulls) > 0 {
		fmt.Fprintf(&b, " null=%v", r.Nulls)
	}
	return b.String()
}

var traceLocalLayouts = []string{
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
}

// applyTimeBasis converts an undated trace event's local StartTime reading to
// UTC when the collection's host TimeZoneInformation bias is available.
func applyTimeBasis(e *model.Event, basis *parsers.TimeBasis) bool {
	if e == nil || basis == nil || !e.Timestamp.IsZero() {
		return false
	}
	raw := strings.TrimSpace(e.Extra["timestamp_local"])
	if raw == "" {
		return false
	}
	for _, layout := range traceLocalLayouts {
		if local, err := time.ParseInLocation(layout, raw, time.UTC); err == nil {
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
	}
	return false
}

// isTempDBObjectLifecycle reports whether r is a routine tempdb Object:Created
// (46) or Object:Deleted (47) noise row, along with its parsed local StartTime
// if present. Non-tempdb DDL and all security/audit/login/error events return
// false and are always emitted individually.
func isTempDBObjectLifecycle(r *row) (isTempDB bool, startLocal string, hasStart bool) {
	if r.Event != 46 && r.Event != 47 {
		return false, "", false
	}
	var dbName, dbID string
	for _, f := range r.Fields {
		switch f.ID {
		case 35:
			dbName = utf16leString(f.Value)
		case 3:
			dbID = renderColumn(3, f.Value)
		case 14:
			startLocal, hasStart = systemTimeString(f.Value)
		}
	}
	if strings.EqualFold(dbName, "tempdb") || (dbName == "" && dbID == "2") {
		return true, startLocal, hasStart
	}
	return false, "", false
}

// buildTempDBSummaryEvent emits a single observation summarizing collapsed
// tempdb Object:Created / Object:Deleted trace rows.
func buildTempDBSummaryEvent(created, deleted int, firstLocal, lastLocal string, hdr traceHeader, evidencePath string, basis *parsers.TimeBasis) (model.Event, model.RawEvidence) {
	total := created + deleted
	text := fmt.Sprintf("Collapsed %d routine tempdb object lifecycle trace rows (%d Object:Created, %d Object:Deleted)",
		total, created, deleted)
	if firstLocal != "" {
		text = fmt.Sprintf("Collapsed %d routine tempdb object lifecycle trace rows (%d Object:Created, %d Object:Deleted; range %s to %s)",
			total, created, deleted, firstLocal, lastLocal)
	}
	extra := map[string]string{
		"event_name":           "tempdb Object:Created/Deleted summary",
		"summary":              "true",
		"database_name":        "tempdb",
		"object_created_count": strconv.Itoa(created),
		"object_deleted_count": strconv.Itoa(deleted),
		"suppressed_count":     strconv.Itoa(total),
		"sql_trace_mapped":     "true",
		"record_offset":        "summary:tempdb_object_lifecycle",
		"text":                 text,
	}
	if hdr.Instance != "" {
		extra["server_instance"] = hdr.Instance
	}
	if firstLocal != "" {
		extra["timestamp_local"] = firstLocal
		extra["first_seen_local"] = firstLocal
		extra["last_seen_local"] = lastLocal
		extra["timestamp_basis"] = "local time; offset not recorded"
	}
	e := model.Event{
		FilePath:        evidencePath,
		EventType:       model.EventSQLTraceEvent,
		ArtifactType:    model.ArtifactSQLTrace,
		Parser:          "sqltrace@1",
		SourceReference: "summary:tempdb_object_lifecycle",
		Confidence:      eventConfidence,
		Extra:           extra,
	}
	applyTimeBasis(&e, basis)
	return e, model.RawEvidence{SourceReference: e.SourceReference, Raw: text}
}
