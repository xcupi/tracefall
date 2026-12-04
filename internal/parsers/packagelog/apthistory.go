package packagelog

import (
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// EventPackageInstall is emitted for APT history.log Install stanzas.
	EventPackageInstall = "package_install"
	// EventPackageUpgrade is emitted for APT history.log Upgrade stanzas.
	EventPackageUpgrade = "package_upgrade"
	// EventPackageRemove is emitted for APT history.log Remove and Purge stanzas.
	EventPackageRemove = "package_remove"
)

var (
	aptHistoryRotationRe = regexp.MustCompile(`(?i)^history\.log(?:\.[0-9]+)?$`)
	requestedByRe        = regexp.MustCompile(`^([^\s(]+)(?:\s*\((\d+)\))?$`)
)

func isAPTHistoryPath(relPath string) bool {
	norm := "/" + strings.TrimLeft(strings.ToLower(strings.ReplaceAll(relPath, `\`, "/")), "/")
	base := path.Base(norm)
	if !aptHistoryRotationRe.MatchString(base) {
		return false
	}
	dir := path.Dir(norm)
	return dir == "/apt" || strings.HasSuffix(dir, "/apt")
}

func looksLikeAPTHistoryContent(text string) bool {
	linesChecked := 0
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if l == "" {
			continue
		}
		linesChecked++
		if strings.HasPrefix(l, "Start-Date:") {
			return true
		}
		if linesChecked >= 10 {
			break
		}
	}
	return false
}

type aptStanza struct {
	startLine   int
	endLine     int
	startDate   string
	endDate     string
	commandLine string
	requestedBy string
	errMsg      string
	actions     []aptAction
	rawLines    []string
}

type aptAction struct {
	kind   string // "install", "upgrade", "remove", "purge"
	rawVal string
	lineNo int
}

func parseAPTHistory(text, sourceName string) parsers.ParseResult {
	var out parsers.ParseResult
	cov := &model.ParseCoverage{}

	var stanzas []aptStanza
	var cur *aptStanza

	flushStanza := func() {
		if cur != nil && len(cur.rawLines) > 0 {
			stanzas = append(stanzas, *cur)
		}
		cur = nil
	}

	for i, rawLine := range strings.Split(text, "\n") {
		lineNo := i + 1
		line := strings.TrimRight(rawLine, "\r")
		if i == 0 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			flushStanza()
			continue
		}

		// Start a new stanza if Start-Date appears without a separating blank line.
		if strings.HasPrefix(trimmed, "Start-Date:") && cur != nil && cur.startDate != "" {
			flushStanza()
		}
		if cur == nil {
			cur = &aptStanza{startLine: lineNo}
		}
		cur.endLine = lineNo
		cur.rawLines = append(cur.rawLines, line)

		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:colon])
		val := strings.TrimSpace(trimmed[colon+1:])

		switch key {
		case "Start-Date":
			cur.startDate = val
		case "End-Date":
			cur.endDate = val
		case "Commandline":
			cur.commandLine = val
		case "Requested-By":
			cur.requestedBy = val
		case "Error":
			cur.errMsg = val
		case "Install":
			cur.actions = append(cur.actions, aptAction{kind: "install", rawVal: val, lineNo: lineNo})
		case "Upgrade":
			cur.actions = append(cur.actions, aptAction{kind: "upgrade", rawVal: val, lineNo: lineNo})
		case "Remove":
			cur.actions = append(cur.actions, aptAction{kind: "remove", rawVal: val, lineNo: lineNo})
		case "Purge":
			cur.actions = append(cur.actions, aptAction{kind: "purge", rawVal: val, lineNo: lineNo})
		}
	}
	flushStanza()

	for _, st := range stanzas {
		if len(st.actions) == 0 {
			if st.startDate != "" || st.commandLine != "" {
				cov.RecordsRead++
				cov.Unmapped++
			}
			continue
		}

		ts, hasTS := parseAPTHistoryTimestamp(st.startDate)
		user, reqUID := parseRequestedBy(st.requestedBy)
		procName := extractAPTProcessName(st.commandLine)
		rawStanza := strings.Join(st.rawLines, "\n")

		for _, act := range st.actions {
			cov.RecordsRead++
			pkgs := parseAPTPackageNames(act.rawVal)
			evType := EventPackageInstall
			switch act.kind {
			case "install":
				evType = EventPackageInstall
			case "upgrade":
				evType = EventPackageUpgrade
			case "remove", "purge":
				evType = EventPackageRemove
			}

			ref := "line:" + strconv.Itoa(act.lineNo)
			extra := map[string]string{
				"action":            act.kind,
				"packages":          strings.Join(pkgs, ","),
				"package_count":     strconv.Itoa(len(pkgs)),
				"package_details":   clipAPT(act.rawVal, 4096),
				"history_file":      sourceName,
				"line_number":       strconv.Itoa(act.lineNo),
				"stanza_line_start": strconv.Itoa(st.startLine),
				"stanza_line_end":   strconv.Itoa(st.endLine),
			}
			if len(pkgs) > 0 {
				extra["package"] = pkgs[0]
			}
			if st.startDate != "" {
				extra["start_date"] = normalizeSpaces(st.startDate)
			}
			if st.endDate != "" {
				extra["end_date"] = normalizeSpaces(st.endDate)
			}
			if hasTS {
				extra["timestamp_basis"] = "apt_history_start_date"
			} else {
				extra["timestamp_known"] = "false"
				extra["timestamp_basis"] = "apt history stanza lacked a parseable Start-Date"
				cov.Undated++
			}
			if st.requestedBy != "" {
				extra["requested_by"] = st.requestedBy
			}
			if reqUID != "" {
				extra["requested_by_uid"] = reqUID
			}
			if st.errMsg != "" {
				extra["error"] = clipAPT(st.errMsg, 1024)
			}

			out.Events = append(out.Events, model.Event{
				Timestamp:       ts,
				User:            user,
				EventType:       evType,
				ProcessName:     procName,
				CommandLine:     clipAPT(st.commandLine, 4096),
				ArtifactType:    model.ArtifactPackageLog,
				Parser:          parserName,
				FilePath:        sourceName + "#" + act.kind,
				SourceReference: ref,
				Confidence:      0.95,
				Extra:           extra,
			})
			out.Raw = append(out.Raw, model.RawEvidence{
				SourceReference: ref,
				Raw:             clipAPT(rawStanza, 8192),
			})
			cov.Mapped++
		}
	}

	out.Coverage = cov
	return out
}

func parseAPTHistoryTimestamp(raw string) (time.Time, bool) {
	norm := normalizeSpaces(raw)
	if norm == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, norm); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseRequestedBy(raw string) (user, uid string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if m := requestedByRe.FindStringSubmatch(raw); len(m) == 3 {
		return m[1], m[2]
	}
	return raw, ""
}

func extractAPTProcessName(cmdline string) string {
	fields := strings.Fields(strings.TrimSpace(cmdline))
	if len(fields) == 0 {
		return "apt"
	}
	first := path.Base(strings.ReplaceAll(fields[0], `\`, "/"))
	if first == "" || first == "." || first == "/" {
		return "apt"
	}
	return first
}

// parseAPTPackageNames extracts package names (stripping :arch and parenthesized
// version/automatic annotations) from APT history lists such as:
//
//	nmap-common:amd64 (7.94-1, automatic), nmap:amd64 (7.94-1)
func parseAPTPackageNames(raw string) []string {
	var entries []string
	depth := 0
	start := 0
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				entries = append(entries, strings.TrimSpace(raw[start:i]))
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(raw[start:]); tail != "" {
		entries = append(entries, tail)
	}

	var pkgs []string
	for _, entry := range entries {
		if entry == "" {
			continue
		}
		if idx := strings.IndexByte(entry, '('); idx > 0 {
			entry = strings.TrimSpace(entry[:idx])
		}
		if entry == "" {
			continue
		}
		// Strip architecture suffix (e.g. "openssl:amd64" -> "openssl").
		if colon := strings.LastIndexByte(entry, ':'); colon > 0 {
			entry = entry[:colon]
		}
		if entry != "" {
			pkgs = append(pkgs, entry)
		}
	}
	return pkgs
}

func normalizeSpaces(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func clipAPT(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
