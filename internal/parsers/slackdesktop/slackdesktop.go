// Package slackdesktop parses Slack Desktop client forensic artifacts:
//   - storage/root-state.json (workspaces/teams, domains, active sessions,
//     and embedded download maps)
//   - storage/slack-downloads (downloaded file URLs, local target paths,
//     start/end timestamps, team IDs)
//   - IndexedDB / Local Storage LevelDB (.ldb / .log) records (messages,
//     shared files, external Slack Connect indicators)
//
// Authentication tokens and session cookies are never emitted.
package slackdesktop

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "slackdesktop@1"
	maxFileBytes    = 64 << 20
	maxEventsPerRun = 4000
)

var (
	urlRe      = regexp.MustCompile(`https?://[^\s"'<>\\]+`)
	fileNameRe = regexp.MustCompile(`(?i)\b([a-z0-9._-]+\.(?:exe|msi|zip|7z|rar|iso|img|lnk|ps1|bat|cmd|vbs|js|hta|docx?|xlsx?|pptx?|pdf|csv|sql|kdbx|pst))\b`)
	secretRe   = regexp.MustCompile(`(?i)\b(xox[baprs]-[a-z0-9-]+|bearer\s+[a-z0-9._-]+|token\s*[:=]\s*[^\s"'&,;}{]{6,})`)
)

// Parser implements parsers.ArtifactParser and parsers.ContextualParser.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactSlackDesktop }

func (p *Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)

	inSlackDir := strings.Contains(norm, "/slack/") || strings.HasPrefix(norm, "slack/")
	if !inSlackDir {
		return false
	}

	if base == "root-state.json" || base == "slack-downloads" {
		return true
	}
	if (strings.HasSuffix(base, ".ldb") || strings.HasSuffix(base, ".log")) &&
		(strings.Contains(norm, "indexeddb") || strings.Contains(norm, "leveldb")) {
		return true
	}
	return false
}

func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("slackdesktop: file %d bytes exceeds limit", st.Size())
	}

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(evPath, "\\", "/")))
	user := inferUser(evPath)

	switch base {
	case "root-state.json":
		return p.parseRootState(absPath, evPath, user)
	case "slack-downloads":
		return p.parseDownloads(absPath, evPath, user)
	default:
		return p.parseLevelDB(absPath, evPath, user)
	}
}

func (p *Parser) parseRootState(absPath, evPath, user string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("slack root-state.json: %w", err)
	}

	var res parsers.ParseResult
	idx := 0
	if teams, ok := root["teams"].(map[string]any); ok {
		for teamID, v := range teams {
			tm, ok := v.(map[string]any)
			if !ok {
				continue
			}
			idx++
			name := strField(tm, "name")
			domain := strField(tm, "domain")
			teamURL := strField(tm, "url")
			ref := fmt.Sprintf("team:%s:%d", teamID, idx)
			extra := map[string]string{
				"app":         "slack",
				"record_kind": "workspace_session",
				"workspace":   name,
				"team_id":     teamID,
				"domain":      domain,
				"url":         teamURL,
			}
			res.Events = append(res.Events, model.Event{
				ArtifactType:    model.ArtifactSlackDesktop,
				EventType:       model.EventCollabSession,
				User:            user,
				FilePath:        evPath,
				CommandLine:     fmt.Sprintf("Slack workspace %s (%s)", name, teamURL),
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.9,
				Extra:           extra,
			})
			res.Raw = append(res.Raw, model.RawEvidence{
				SourceReference: ref,
				Raw:             fmt.Sprintf("slack team id=%q name=%q domain=%q url=%q", teamID, name, domain, teamURL),
			})
		}
	}

	// Some Slack versions embed downloads inside root-state.json.
	if dlMap, ok := root["downloads"].(map[string]any); ok {
		dlRes := extractDownloadsMap(dlMap, evPath, user)
		res.Events = append(res.Events, dlRes.Events...)
		res.Raw = append(res.Raw, dlRes.Raw...)
	}
	return res, nil
}

func (p *Parser) parseDownloads(absPath, evPath, user string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("slack-downloads json: %w", err)
	}
	return extractDownloadsMap(top, evPath, user), nil
}

func extractDownloadsMap(top map[string]any, evPath, user string) parsers.ParseResult {
	var res parsers.ParseResult
	idx := 0
	for teamID, teamVal := range top {
		entries, ok := teamVal.(map[string]any)
		if !ok {
			continue
		}
		for dlID, itemVal := range entries {
			item, ok := itemVal.(map[string]any)
			if !ok {
				continue
			}
			idx++
			if len(res.Events) >= maxEventsPerRun {
				return res
			}
			dlURL := redact(strField(item, "url"))
			dlPath := strField(item, "downloadPath")
			state := strField(item, "downloadState")
			userID := strField(item, "userId")
			fname := strField(item, "fileName")
			if fname == "" && dlPath != "" {
				fname = path.Base(strings.ReplaceAll(dlPath, "\\", "/"))
			}
			if fname == "" && dlURL != "" {
				fname = path.Base(strings.SplitN(dlURL, "?", 2)[0])
			}
			ts := parseEpochAny(item["startTime"])
			if ts.IsZero() {
				ts = parseEpochAny(item["endTime"])
			}

			ref := fmt.Sprintf("download:%s:%s:%d", teamID, dlID, idx)
			extra := map[string]string{
				"app":            "slack",
				"record_kind":    "file_download",
				"workspace":      teamID,
				"sender":         userID,
				"url":            dlURL,
				"filename":       fname,
				"local_path":     dlPath,
				"download_state": state,
			}
			res.Events = append(res.Events, model.Event{
				Timestamp:       ts,
				ArtifactType:    model.ArtifactSlackDesktop,
				EventType:       model.EventCollabFileTransfer,
				User:            user,
				FilePath:        dlPath,
				CommandLine:     fmt.Sprintf("Slack download %s from %s (%s)", fname, dlURL, state),
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.95,
				Extra:           extra,
			})
			res.Raw = append(res.Raw, model.RawEvidence{
				SourceReference: ref,
				Raw:             fmt.Sprintf("team=%s id=%s file=%q path=%q url=%q state=%q", teamID, dlID, fname, dlPath, dlURL, state),
			})
		}
	}
	return res
}

func (p *Parser) parseLevelDB(absPath, evPath, user string) (parsers.ParseResult, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var res parsers.ParseResult
	seen := map[string]bool{}
	objs := extractEmbeddedJSON(data, maxEventsPerRun)
	for i, rawObj := range objs {
		if len(res.Events) >= maxEventsPerRun {
			break
		}
		var m map[string]any
		if err := json.Unmarshal(rawObj, &m); err != nil {
			continue
		}
		text := redact(strField(m, "text"))
		sender := strField(m, "user")
		if sender == "" {
			sender = strField(m, "username")
		}
		fileURL := redact(strField(m, "url_private_download"))
		if fileURL == "" {
			fileURL = redact(strField(m, "url_private"))
		}
		fname := strField(m, "name")
		if fname == "" {
			fname = strField(m, "title")
		}
		ts := parseSlackTS(strField(m, "ts"))
		if ts.IsZero() {
			ts = parseEpochAny(m["timestamp"])
		}
		if text == "" && fileURL == "" {
			continue
		}
		if fileURL == "" {
			fileURL = urlRe.FindString(text)
		}
		if fname == "" {
			if fm := fileNameRe.FindStringSubmatch(text + " " + fileURL); len(fm) == 2 {
				fname = fm[1]
			}
		}

		extType := strField(m, "external_type")
		isExternal := extType != "" || boolVal(m, "is_external") || boolVal(m, "is_ext_shared") ||
			strings.Contains(strings.ToLower(text), "slack connect") || strings.Contains(strings.ToLower(sender), "external")

		evType := model.EventCollabMessage
		kind := "message"
		if fname != "" || strings.Contains(fileURL, "files.slack.com") || strField(m, "url_private_download") != "" {
			evType = model.EventCollabFileTransfer
			kind = "file_attachment"
		}

		key := fmt.Sprintf("%s|%s|%s|%s|%s", evType, ts.Format(time.RFC3339), sender, fname, fileURL)
		if seen[key] {
			continue
		}
		seen[key] = true

		if len(text) > 400 {
			text = text[:400]
		}
		ref := fmt.Sprintf("leveldb:obj:%d", i)
		extra := map[string]string{
			"app":           "slack",
			"record_kind":   kind,
			"sender":        sender,
			"filename":      fname,
			"url":           fileURL,
			"external_user": fmt.Sprintf("%t", isExternal),
			"message":       text,
		}
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactSlackDesktop,
			EventType:       evType,
			User:            user,
			FilePath:        evPath,
			CommandLine:     text,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.85,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             redact(string(rawObj)),
		})
	}
	return res, nil
}

func extractEmbeddedJSON(data []byte, limit int) [][]byte {
	var out [][]byte
	n := len(data)
	for i := 0; i < n && len(out) < limit; i++ {
		if data[i] != '{' {
			continue
		}
		depth, inStr, esc, end := 0, false, false, -1
		maxEnd := i + 16384
		if maxEnd > n {
			maxEnd = n
		}
		for j := i; j < maxEnd; j++ {
			c := data[j]
			if inStr {
				if esc {
					esc = false
				} else if c == '\\' {
					esc = true
				} else if c == '"' {
					inStr = false
				}
				continue
			}
			switch c {
			case '"':
				inStr = true
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = j + 1
				}
			}
			if end != -1 {
				break
			}
		}
		if end > i+10 && json.Valid(data[i:end]) {
			out = append(out, data[i:end])
			i = end - 1
		}
	}
	return out
}

func strField(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func boolVal(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func parseSlackTS(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	parts := strings.SplitN(s, ".", 2)
	sec, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || sec < 1e9 || sec > 4e9 {
		return time.Time{}
	}
	return time.Unix(sec, 0).UTC()
}

func parseEpochAny(v any) time.Time {
	switch t := v.(type) {
	case float64:
		if t > 1e12 {
			return time.UnixMilli(int64(t)).UTC()
		}
		if t > 1e9 {
			return time.Unix(int64(t), 0).UTC()
		}
	case string:
		if ts, err := time.Parse(time.RFC3339, t); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

func redact(s string) string {
	return secretRe.ReplaceAllString(s, "[REDACTED]")
}

func inferUser(evPath string) string {
	parts := strings.Split(strings.ReplaceAll(evPath, "\\", "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "users") || strings.EqualFold(parts[i], "home") {
			u := parts[i+1]
			if u != "" && !strings.EqualFold(u, "public") && !strings.EqualFold(u, "default") {
				return u
			}
		}
	}
	return ""
}
