package rmmlogs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/parsers"
)

var (
	reHTMLTag        = regexp.MustCompile(`<[^>]+>`)
	reHTMLRow        = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	reHTMLCell       = regexp.MustCompile(`(?is)<t[dh][^>]*>(.*?)</t[dh]>`)
	reRUTVersion     = regexp.MustCompile(`(?i)Remote Utilities(?:\s*-\s*(?:Host|Viewer))?\s*(?:v|version\s*:?\s*)([0-9]+(?:\.[0-9]+)+)`)
	reRUTTimestamp   = regexp.MustCompile(`\b(\d{2}-\d{2}-\d{4}__\d{2}:\d{2}:\d{2}(?:__\d{1,3})?|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|\d{2}[-./]\d{2}[-./]\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\b`)
	reRUTEventCode   = regexp.MustCompile(`^\s*(?:\[?(\d{2,6})\]?)\s+(.*)$`)
	reRUTReceiveFile = regexp.MustCompile(`(?i)Receive file\s*:\s*(.+)$`)
	reRUTSendFile    = regexp.MustCompile(`(?i)Send file\s*:\s*(.+)$`)
	reRUTInstallLine = regexp.MustCompile(`^\[?(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|\d{2}[-./]\d{2}[-./]\d{4}\s+\d{2}:\d{2}:\d{2})\]?\s*[-:]?\s*(.+)$`)

	// Quick Assist WebView2 LevelDB markers and extractors.
	reQASessionData = regexp.MustCompile(`QA_SESSIONDATA[^\{\[]*(\{[^}\r\n]{2,900}\})`)
	reQASessionIDs  = regexp.MustCompile(`QA_SESSIONIDS[^\{\["]*(\[[^\]\r\n]{1,900}\]|"[^"\r\n]{2,512}")`)
	reQASecCode     = regexp.MustCompile(`\\?"sk\\?"\s*:\s*\\?"([A-Za-z0-9]{4,16})\\?"`)
	reQATimestamp   = regexp.MustCompile(`\\?"(?:timestamp|ts|createdAt|startTime|sessionStartTime)\\?"\s*:\s*(?:\\?"([^"\\]+)\\?"|(\d{10,16}))`)
	reQAResourceID  = regexp.MustCompile(`\\?"resourceId\\?"\s*:\s*\\?"([^"\\]{4,256})\\?"`)
	reQAACSUser     = regexp.MustCompile(`(8:acs:[A-Za-z0-9_:-]{8,200})`)
)

func isRUTHTMLPath(norm, base string) bool {
	if (strings.HasPrefix(base, "rut_log") || strings.Contains(base, "rut_log_")) &&
		(strings.HasSuffix(base, ".html") || strings.HasSuffix(base, ".htm")) {
		return true
	}
	return (strings.Contains(norm, "remote utilities") || strings.Contains(norm, "rutserv")) &&
		(strings.HasSuffix(base, ".html") || strings.HasSuffix(base, ".htm"))
}

func isRUTInstallLogPath(norm, base string) bool {
	if base != "install.log" {
		return false
	}
	return strings.Contains(norm, "remote utilities") || strings.Contains(norm, "rutserv") || strings.Contains(norm, "usoris")
}

func isQuickAssistLevelDBPath(norm, base string) bool {
	if !strings.HasSuffix(base, ".log") && !strings.HasSuffix(base, ".ldb") {
		return false
	}
	return strings.Contains(norm, "remotehelp") && strings.Contains(norm, "leveldb")
}

func confirmQuickAssistLevelDB(header []byte) bool {
	if len(header) < 8 {
		return false
	}
	return bytes.Contains(header, []byte("QA_SESSIONDATA")) ||
		bytes.Contains(header, []byte("QA_SESSIONIDS")) ||
		bytes.Contains(header, []byte("resourceId")) ||
		bytes.Contains(header, []byte("8:acs:")) ||
		bytes.Contains(bytes.ToLower(header), []byte("quickassist")) ||
		bytes.Contains(bytes.ToLower(header), []byte("remotehelp"))
}

func confirmRUTContent(header []byte) bool {
	if len(header) < 8 || bytes.IndexByte(header, 0x00) >= 0 {
		return false
	}
	low := strings.ToLower(string(header))
	if strings.Contains(low, "remote utilities") || strings.Contains(low, "rutserv") || strings.Contains(low, "usoris") || strings.Contains(low, "internet-id") {
		return true
	}
	if strings.Contains(low, "<tr") && reRUTTimestamp.MatchString(string(header)) {
		return true
	}
	if reRUTTimestamp.MatchString(string(header)) && (strings.Contains(low, "receive file:") || strings.Contains(low, "send file:")) {
		return true
	}
	return false
}

// ---------------- Remote Utilities rut_log_*.html ----------------

func parseRUTHTMLFile(absPath, evPath string) (parsers.ParseResult, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	content := string(data)

	version := ""
	if vm := reRUTVersion.FindStringSubmatch(content); vm != nil {
		version = vm[1]
	}

	var res parsers.ParseResult
	entryIdx := 0

	emitEntry := func(tsRaw, eventCode, msg, rawLine string) {
		if len(res.Events) >= maxEvents {
			return
		}
		msg = strings.TrimSpace(html.UnescapeString(msg))
		if msg == "" {
			return
		}
		ts := parseRUTTimestampUTC(tsRaw)
		if ts.IsZero() && eventCode == "" && !strings.Contains(strings.ToLower(msg), "file:") {
			return
		}
		entryIdx++

		action := "session_activity"
		dir := "incoming"
		transferDir := ""
		transferPath := ""
		low := strings.ToLower(msg)

		if m := reRUTReceiveFile.FindStringSubmatch(msg); m != nil {
			action = "file_transfer"
			dir = "incoming"
			transferDir = "receive"
			transferPath = strings.TrimSpace(m[1])
		} else if m := reRUTSendFile.FindStringSubmatch(msg); m != nil {
			action = "file_transfer"
			dir = "outgoing"
			transferDir = "send"
			transferPath = strings.TrimSpace(m[1])
		} else if strings.Contains(low, "disconnect") || strings.Contains(low, "closed") || strings.Contains(low, "stopped") {
			action = "session_end"
		} else if strings.Contains(low, "connect") || strings.Contains(low, "authoriz") || strings.Contains(low, "logon") || strings.Contains(low, "full control") || strings.Contains(low, "terminal") {
			action = "session_start"
		}

		srcIP := ""
		if ipm := reIPv4.FindStringSubmatch(msg); ipm != nil {
			srcIP = cleanIP(ipm[1])
		}

		ev, raw, ok := buildRMMEvent(rmmRecord{
			LineNo:     entryIdx,
			RawLine:    truncate(rawLine, 1024),
			SourcePath: evPath,
			Tool:       "remote_utilities",
			LogKind:    "remote_utilities_html",
			Direction:  dir,
			Action:     action,
			SourceIP:   srcIP,
			User:       extractUserFromPath(evPath),
			Detail:     truncate(msg, 512),
			Timestamp:  ts,
		})
		if !ok {
			return
		}
		if version != "" {
			ev.Extra["rmm_version"] = version
		}
		if eventCode != "" {
			ev.Extra["event_code"] = eventCode
		}
		if transferDir != "" {
			ev.Extra["transfer_direction"] = transferDir
		}
		if transferPath != "" {
			ev.Extra["transfer_path"] = truncate(transferPath, 512)
			ev.FilePath = transferPath
		}
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, raw)
	}

	// Prefer structured HTML table rows (<tr><td>timestamp</td><td>code</td><td>message</td></tr>).
	rows := reHTMLRow.FindAllStringSubmatch(content, -1)
	if len(rows) > 0 {
		for _, row := range rows {
			cells := reHTMLCell.FindAllStringSubmatch(row[1], -1)
			if len(cells) < 2 {
				continue
			}
			var vals []string
			for _, c := range cells {
				v := strings.TrimSpace(html.UnescapeString(reHTMLTag.ReplaceAllString(c[1], " ")))
				vals = append(vals, collapseSpaces(v))
			}
			tsRaw := vals[0]
			if !reRUTTimestamp.MatchString(tsRaw) {
				continue
			}
			eventCode := ""
			msg := ""
			if len(vals) >= 3 {
				eventCode = strings.TrimSpace(vals[1])
				msg = strings.Join(vals[2:], " ")
			} else {
				msg = vals[1]
			}
			emitEntry(tsRaw, eventCode, msg, strings.Join(vals, " | "))
		}
	}

	// Fallback: line-oriented HTML (<p>/<br>) when no table rows matched.
	if len(res.Events) == 0 {
		plain := reHTMLTag.ReplaceAllString(strings.ReplaceAll(strings.ReplaceAll(content, "<br>", "\n"), "<br/>", "\n"), " ")
		for _, rawLine := range strings.Split(plain, "\n") {
			line := collapseSpaces(html.UnescapeString(rawLine))
			if line == "" {
				continue
			}
			loc := reRUTTimestamp.FindStringIndex(line)
			if loc == nil {
				continue
			}
			tsRaw := line[loc[0]:loc[1]]
			rest := strings.TrimSpace(line[loc[1]:])
			eventCode := ""
			if cm := reRUTEventCode.FindStringSubmatch(rest); cm != nil {
				eventCode = cm[1]
				rest = strings.TrimSpace(cm[2])
			}
			emitEntry(tsRaw, eventCode, rest, line)
		}
	}

	return res, nil
}

// ---------------- Remote Utilities install.log ----------------

func parseRUTInstallLogFile(absPath, evPath string, tb *parsers.TimeBasis) (parsers.ParseResult, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	content := string(data)
	version := ""
	if vm := reRUTVersion.FindStringSubmatch(content); vm != nil {
		version = vm[1]
	}

	var res parsers.ParseResult
	lineNo := 0
	for _, raw := range strings.Split(content, "\n") {
		if len(res.Events) >= maxEvents {
			break
		}
		lineNo++
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if !strings.Contains(low, "install") && !strings.Contains(low, "service") && !strings.Contains(low, "rutserv") && !strings.Contains(low, "host") && !strings.Contains(low, "version") && !strings.Contains(low, "started") && !strings.Contains(low, "complete") {
			continue
		}
		ts := time.Time{}
		localTS := ""
		msg := line
		if m := reRUTInstallLine.FindStringSubmatch(line); m != nil {
			ts = parseRUTTimestampUTC(m[1])
			if ts.IsZero() {
				ts, localTS = parseLocalTimestamp(m[1], []string{"2006-01-02 15:04:05", "02-01-2006 15:04:05"}, tb)
			}
			msg = strings.TrimSpace(m[2])
		}
		ev, rawEv, ok := buildRMMEvent(rmmRecord{
			LineNo:     lineNo,
			RawLine:    line,
			SourcePath: evPath,
			Tool:       "remote_utilities",
			LogKind:    "remote_utilities_install",
			Direction:  "local",
			Action:     "install_activity",
			User:       extractUserFromPath(evPath),
			Detail:     truncate(msg, 512),
			Timestamp:  ts,
			LocalTS:    localTS,
		})
		if !ok {
			continue
		}
		if version != "" {
			ev.Extra["rmm_version"] = version
		}
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, rawEv)
	}
	return res, nil
}

// ---------------- Quick Assist WebView2 LevelDB (*.log) ----------------

func parseQuickAssistLevelDBFile(absPath, evPath string) (parsers.ParseResult, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	text := extractPrintableASCII(data)

	var res parsers.ParseResult
	user := extractUserFromPath(evPath)
	if user == "" {
		user = extractUserFromPath(absPath)
	}
	seq := 0
	seenKey := map[string]struct{}{}

	// 1. Extract QA_SESSIONDATA records (security code sk, session timestamp, resourceId)
	for _, m := range reQASessionData.FindAllStringSubmatch(text, -1) {
		if len(res.Events) >= maxEvents {
			break
		}
		blob := m[1]
		sk := ""
		if sm := reQASecCode.FindStringSubmatch(blob); sm != nil {
			sk = sm[1]
		}
		ts := time.Time{}
		rawTS := ""
		if tm := reQATimestamp.FindStringSubmatch(blob); tm != nil {
			rawTS = tm[1]
			if rawTS == "" {
				rawTS = tm[2]
			}
			ts = parseQATimestamp(rawTS)
		}
		resID := ""
		if rm := reQAResourceID.FindStringSubmatch(blob); rm != nil {
			resID = rm[1]
		}
		if resID == "" {
			if am := reQAACSUser.FindStringSubmatch(blob); am != nil {
				resID = am[1]
			}
		}

		// Also attempt JSON unmarshal on unescaped object to pick up sessionId/role.
		cleanJSON := strings.ReplaceAll(blob, `\"`, `"`)
		var obj map[string]any
		sessionID := ""
		if err := json.Unmarshal([]byte(cleanJSON), &obj); err == nil {
			if sk == "" {
				if v, ok := obj["sk"].(string); ok {
					sk = strings.TrimSpace(v)
				}
			}
			if v, ok := obj["sessionId"].(string); ok {
				sessionID = strings.TrimSpace(v)
			}
			if resID == "" {
				if v, ok := obj["resourceId"].(string); ok {
					resID = strings.TrimSpace(v)
				}
			}
		}

		dedup := "sessiondata|" + sk + "|" + rawTS + "|" + resID
		if _, dup := seenKey[dedup]; dup {
			continue
		}
		seenKey[dedup] = struct{}{}
		seq++

		ev, rawEv, ok := buildRMMEvent(rmmRecord{
			LineNo:       seq,
			RawLine:      truncate(m[0], 1024),
			SourcePath:   evPath,
			Tool:         "quick_assist",
			LogKind:      "quick_assist_leveldb",
			Direction:    "incoming",
			Action:       "qa_session_data",
			ConnectionID: sessionID,
			User:         user,
			Detail:       truncate(cleanJSON, 512),
			Timestamp:    ts,
		})
		if !ok {
			continue
		}
		ev.SourceReference = fmt.Sprintf("leveldb:record:%d", seq)
		rawEv.SourceReference = ev.SourceReference
		if sk != "" {
			ev.Extra["security_code"] = sk
		}
		if rawTS != "" {
			ev.Extra["session_timestamp_raw"] = rawTS
		}
		if resID != "" {
			ev.Extra["acs_resource_id"] = resID
		}
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, rawEv)
	}

	// 2. Extract QA_SESSIONIDS records
	for _, m := range reQASessionIDs.FindAllStringSubmatch(text, -1) {
		if len(res.Events) >= maxEvents {
			break
		}
		val := strings.TrimSpace(m[1])
		dedup := "sessionids|" + val
		if _, dup := seenKey[dedup]; dup {
			continue
		}
		seenKey[dedup] = struct{}{}
		seq++

		ev, rawEv, ok := buildRMMEvent(rmmRecord{
			LineNo:     seq,
			RawLine:    truncate(m[0], 1024),
			SourcePath: evPath,
			Tool:       "quick_assist",
			LogKind:    "quick_assist_leveldb",
			Direction:  "incoming",
			Action:     "qa_session_ids",
			User:       user,
			Detail:     truncate(val, 512),
		})
		if !ok {
			continue
		}
		ev.SourceReference = fmt.Sprintf("leveldb:record:%d", seq)
		rawEv.SourceReference = ev.SourceReference
		ev.Extra["session_ids"] = truncate(val, 512)
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, rawEv)
	}

	// 3. Extract standalone ACS resourceId values not already captured in QA_SESSIONDATA
	for _, m := range reQAResourceID.FindAllStringSubmatch(text, -1) {
		if len(res.Events) >= maxEvents {
			break
		}
		resID := strings.TrimSpace(m[1])
		if resID == "" {
			continue
		}
		dedup := "resourceid|" + resID
		if _, dup := seenKey[dedup]; dup {
			continue
		}
		seenKey[dedup] = struct{}{}
		seq++

		ev, rawEv, ok := buildRMMEvent(rmmRecord{
			LineNo:     seq,
			RawLine:    truncate(m[0], 1024),
			SourcePath: evPath,
			Tool:       "quick_assist",
			LogKind:    "quick_assist_leveldb",
			Direction:  "incoming",
			Action:     "qa_acs_resource",
			User:       user,
			Detail:     resID,
		})
		if !ok {
			continue
		}
		ev.SourceReference = fmt.Sprintf("leveldb:record:%d", seq)
		rawEv.SourceReference = ev.SourceReference
		ev.Extra["acs_resource_id"] = resID
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, rawEv)
	}

	return res, nil
}

func extractPrintableASCII(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	lastSep := true
	for _, c := range b {
		if c >= 0x20 && c <= 0x7e {
			sb.WriteByte(c)
			lastSep = false
		} else if !lastSep {
			sb.WriteByte('\n')
			lastSep = true
		}
	}
	return sb.String()
}

func parseQATimestamp(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n >= 1e12 && n < 1e15 {
			return time.Unix(n/1000, (n%1000)*int64(time.Millisecond)).UTC()
		}
		if n >= 946684800 && n < 4102444800 {
			return time.Unix(n, 0).UTC()
		}
	}
	return time.Time{}
}

func parseRUTTimestampUTC(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	// Normalize DD-MM-YYYY__HH:MM:SS__mmm -> DD-MM-YYYY HH:MM:SS.mmm
	norm := raw
	if strings.Contains(norm, "__") {
		parts := strings.Split(norm, "__")
		switch len(parts) {
		case 2:
			norm = parts[0] + " " + parts[1]
		case 3:
			norm = parts[0] + " " + parts[1] + "." + parts[2]
		}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"02-01-2006 15:04:05.000",
		"02-01-2006 15:04:05",
		"2006-01-02 15:04:05.000",
		"2006-01-02 15:04:05",
		"02.01.2006 15:04:05.000",
		"02.01.2006 15:04:05",
		"01/02/2006 15:04:05",
		"02/01/2006 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, norm); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func detectRUTOrQuickAssist(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	return isRUTHTMLPath(norm, base) || isRUTInstallLogPath(norm, base) || isQuickAssistLevelDBPath(norm, base)
}
