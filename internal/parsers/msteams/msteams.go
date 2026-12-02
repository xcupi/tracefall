// Package msteams parses Microsoft Teams Classic and New Teams (Windows Store /
// WebView2) desktop forensic artifacts:
//   - storage.json / desktop-config.json (account UPN, tenant ID, client state)
//   - logs.txt / MSTeams_*.log (authentication, federation/external chat, file
//     downloads/uploads, meeting joins)
//   - IndexedDB / LevelDB (.ldb / .log) records (messages, external/federated
//     senders, attachment & download URLs)
//
// Authentication tokens, refresh tokens, and cookie material are never emitted.
package msteams

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "msteams@1"
	maxFileBytes    = 64 << 20 // 64 MiB safety ceiling
	maxEventsPerRun = 4000
)

var (
	// ISO-8601 UTC / offset timestamp inside Teams logs or JSON.
	isoTSRe = regexp.MustCompile(`\b(20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b`)
	// Standard Teams Classic log line prefix: "Tue Jan 15 2026 10:12:03 GMT+0000"
	jsDateRe = regexp.MustCompile(`\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2}\s+\d{1,2}\s+20\d{2}\s+\d{2}:\d{2}:\d{2})\s+GMT([+-]\d{4})`)
	urlRe    = regexp.MustCompile(`https?://[^\s"'<>\\]+`)
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	// Redact sensitive tokens/secrets in log lines or extracted payloads.
	secretRe = regexp.MustCompile(`(?i)\b(bearer|token|skypetoken|refresh_token|access_token|password|secret|authorization|cookie)\s*[:=]\s*["']?[^\s"'&,;}{]{6,}["']?`)
)

// Parser implements parsers.ArtifactParser and parsers.ContextualParser.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactMSTeams }

// Detect strictly matches Microsoft Teams Classic and New Teams artifact paths.
func (p *Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)

	// New Teams standalone log files anywhere in a triage folder.
	if strings.HasPrefix(base, "msteams_") && strings.HasSuffix(base, ".log") {
		return true
	}

	inTeamsDir := strings.Contains(norm, "/microsoft/teams/") ||
		strings.HasPrefix(norm, "microsoft/teams/") ||
		strings.Contains(norm, "msteams_8wekyb3d8bbwe/") ||
		strings.Contains(norm, "/teams/indexeddb/") ||
		strings.Contains(norm, "/teams/local storage/")

	if !inTeamsDir {
		return false
	}

	switch base {
	case "logs.txt", "storage.json", "desktop-config.json", "settings.json":
		return true
	}
	if strings.HasSuffix(base, ".log") && !strings.Contains(norm, "/cache/") {
		return true
	}
	if strings.HasSuffix(base, ".ldb") && (strings.Contains(norm, "indexeddb") || strings.Contains(norm, "leveldb")) {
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
		return parsers.ParseResult{}, fmt.Errorf("msteams: file %d bytes exceeds limit %d", st.Size(), maxFileBytes)
	}

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	norm := strings.ToLower(strings.ReplaceAll(evPath, "\\", "/"))
	base := path.Base(norm)
	user := inferUser(evPath)

	switch {
	case strings.HasSuffix(base, ".json"):
		return p.parseConfigJSON(absPath, evPath, user)
	case strings.HasSuffix(base, ".ldb") || (strings.HasSuffix(base, ".log") && (strings.Contains(norm, "indexeddb") || strings.Contains(norm, "leveldb"))):
		return p.parseLevelDBFile(absPath, evPath, user)
	default:
		return p.parseLogText(absPath, evPath, user)
	}
}

func (p *Parser) parseConfigJSON(absPath, evPath, user string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("msteams config json: %w", err)
	}

	upn := firstString(obj, "upn", "userEmail", "userPrincipalName", "email")
	tenantID := firstString(obj, "tenantId", "tid", "homeTenantId")
	appVer := firstString(obj, "appVersion", "version", "currentWebLanguage")
	// Check nested authUser / userDetails / upnWindowUserUpn.
	if upn == "" {
		if m, ok := obj["upnWindowUserUpn"].(string); ok {
			upn = m
		}
	}
	if sub, ok := obj["authUser"].(map[string]any); ok {
		if upn == "" {
			upn = firstString(sub, "upn", "email", "username")
		}
		if tenantID == "" {
			tenantID = firstString(sub, "tenantId", "tid")
		}
	}
	if sub, ok := obj["userDetails"].(map[string]any); ok {
		if upn == "" {
			upn = firstString(sub, "upn", "email")
		}
		if tenantID == "" {
			tenantID = firstString(sub, "tenantId")
		}
	}

	if upn == "" && tenantID == "" && appVer == "" {
		return parsers.ParseResult{}, nil
	}

	var ts time.Time
	for _, k := range []string{"lastActiveTimestamp", "timestamp", "lastUpdated", "updatedAt"} {
		if v, ok := obj[k]; ok {
			if parsed := parseAnyTimestamp(v); !parsed.IsZero() {
				ts = parsed
				break
			}
		}
	}

	extra := map[string]string{
		"app":         "msteams",
		"record_kind": "desktop_config",
		"upn":         upn,
		"tenant_id":   tenantID,
		"app_version": appVer,
	}
	if user == "" && upn != "" {
		user = upn
	}
	ev := model.Event{
		Timestamp:       ts,
		ArtifactType:    model.ArtifactMSTeams,
		EventType:       model.EventCollabSession,
		User:            user,
		FilePath:        evPath,
		CommandLine:     fmt.Sprintf("Teams config upn=%s tenant=%s", upn, tenantID),
		SourceReference: "config:0",
		Parser:          parserName,
		Confidence:      0.9,
		Extra:           extra,
	}
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: "config:0",
			Raw:             fmt.Sprintf("msteams config upn=%q tenant=%q version=%q", upn, tenantID, appVer),
		}},
	}, nil
}

func (p *Parser) parseLogText(absPath, evPath, user string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if len(res.Events) >= maxEventsPerRun {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		isDownload := strings.Contains(low, "download") || strings.Contains(low, "savefile") || strings.Contains(low, "attachment")
		isUpload := strings.Contains(low, "upload") || strings.Contains(low, "sharepoint") || strings.Contains(low, "fileshare")
		isAuth := strings.Contains(low, "signin") || strings.Contains(low, "sign-in") || strings.Contains(low, "login") || strings.Contains(low, "federat") || strings.Contains(low, "external")
		if !isDownload && !isUpload && !isAuth {
			continue
		}

		ts := extractLineTimestamp(line)
		sanitized := redactLine(line)
		if len(sanitized) > 500 {
			sanitized = sanitized[:500]
		}
		foundURL := urlRe.FindString(sanitized)
		foundEmail := emailRe.FindString(sanitized)
		filename := extractFilenameFromText(sanitized, foundURL)
		external := strings.Contains(low, "external") || strings.Contains(low, "federat") || strings.Contains(low, "#ext#") || strings.Contains(low, "guest")

		evType := model.EventCollabSession
		recordKind := "session_log"
		if isDownload || isUpload {
			evType = model.EventCollabFileTransfer
			if isDownload {
				recordKind = "file_download"
			} else {
				recordKind = "file_upload"
			}
		}

		ref := fmt.Sprintf("line:%d", lineNo)
		extra := map[string]string{
			"app":           "msteams",
			"record_kind":   recordKind,
			"url":           foundURL,
			"filename":      filename,
			"sender":        foundEmail,
			"external_user": fmt.Sprintf("%t", external),
			"message":       sanitized,
		}
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactMSTeams,
			EventType:       evType,
			User:            user,
			FilePath:        evPath,
			CommandLine:     sanitized,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.85,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             sanitized,
		})
	}
	return res, sc.Err()
}

// parseLevelDBFile scans uncompressed JSON objects embedded in Teams LevelDB
// (.ldb / .log) records for messages and file attachments.
func (p *Parser) parseLevelDBFile(absPath, evPath, user string) (parsers.ParseResult, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	var res parsers.ParseResult
	seen := map[string]bool{}
	objs := extractEmbeddedJSONObjects(data, maxEventsPerRun)
	for i, rawObj := range objs {
		if len(res.Events) >= maxEventsPerRun {
			break
		}
		var m map[string]any
		if err := json.Unmarshal(rawObj, &m); err != nil {
			continue
		}
		sender := firstString(m, "imdisplayname", "fromDisplayName", "sender", "creator", "from", "userPrincipalName")
		content := firstString(m, "content", "body", "message", "text")
		fileName := firstString(m, "fileName", "title", "name")
		fileURL := firstString(m, "objectUrl", "downloadUrl", "fileUrl", "shareUrl", "url")
		composeTS := parseAnyTimestamp(m["composetime"])
		if composeTS.IsZero() {
			composeTS = parseAnyTimestamp(m["originalarrivaltime"])
		}
		if composeTS.IsZero() {
			composeTS = parseAnyTimestamp(m["timestamp"])
		}

		// Filter out unrelated LevelDB internal schema objects.
		if content == "" && fileURL == "" && (sender == "" || composeTS.IsZero()) {
			continue
		}

		cleanContent := stripHTML(redactLine(content))
		if len(cleanContent) > 400 {
			cleanContent = cleanContent[:400]
		}
		if fileURL == "" {
			fileURL = urlRe.FindString(cleanContent)
		}
		if fileName == "" {
			fileName = extractFilenameFromText(cleanContent, fileURL)
		}

		lowAll := strings.ToLower(sender + " " + firstString(m, "from", "threadtype", "conversationid") + " " + cleanContent)
		external := strings.Contains(lowAll, "external") || strings.Contains(lowAll, "federated") ||
			strings.Contains(lowAll, "#ext#") || strings.Contains(lowAll, "guest") ||
			strings.Contains(lowAll, "8:live:") || boolField(m, "isExternal") || boolField(m, "isFromExternal")

		evType := model.EventCollabMessage
		recordKind := "message"
		if fileName != "" || strings.Contains(strings.ToLower(fileURL), "download") || strings.Contains(strings.ToLower(fileURL), "sharepoint") {
			if fileName != "" || fileURL != "" {
				evType = model.EventCollabFileTransfer
				recordKind = "file_attachment"
			}
		}

		dedupKey := fmt.Sprintf("%s|%s|%s|%s|%s", evType, composeTS.Format(time.RFC3339), sender, fileName, fileURL)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		ref := fmt.Sprintf("leveldb:obj:%d", i)
		extra := map[string]string{
			"app":           "msteams",
			"record_kind":   recordKind,
			"sender":        sender,
			"filename":      fileName,
			"url":           fileURL,
			"external_user": fmt.Sprintf("%t", external),
			"message":       cleanContent,
		}
		cmdSummary := cleanContent
		if cmdSummary == "" {
			cmdSummary = fmt.Sprintf("file=%s url=%s", fileName, fileURL)
		}
		res.Events = append(res.Events, model.Event{
			Timestamp:       composeTS,
			ArtifactType:    model.ArtifactMSTeams,
			EventType:       evType,
			User:            user,
			FilePath:        evPath,
			CommandLine:     cmdSummary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.85,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             redactLine(string(rawObj)),
		})
	}
	return res, nil
}

// extractEmbeddedJSONObjects finds balanced top-level JSON objects inside
// binary LevelDB .ldb/.log streams without external dependencies.
func extractEmbeddedJSONObjects(data []byte, limit int) [][]byte {
	var out [][]byte
	n := len(data)
	for i := 0; i < n && len(out) < limit; i++ {
		if data[i] != '{' {
			continue
		}
		depth := 0
		inStr := false
		esc := false
		end := -1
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
		if end > i+10 {
			cand := data[i:end]
			if json.Valid(cand) {
				out = append(out, cand)
				i = end - 1
			}
		}
	}
	return out
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func boolField(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func parseAnyTimestamp(v any) time.Time {
	switch t := v.(type) {
	case string:
		return extractLineTimestamp(t)
	case float64:
		if t > 1e12 {
			return time.UnixMilli(int64(t)).UTC()
		}
		if t > 1e9 {
			return time.Unix(int64(t), 0).UTC()
		}
	}
	return time.Time{}
}

func extractLineTimestamp(s string) time.Time {
	if m := isoTSRe.FindStringSubmatch(s); len(m) == 2 {
		cand := strings.Replace(m[1], " ", "T", 1)
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
			if ts, err := time.Parse(layout, cand); err == nil {
				return ts.UTC()
			}
		}
	}
	if m := jsDateRe.FindStringSubmatch(s); len(m) == 3 {
		if ts, err := time.Parse("Jan 2 2006 15:04:05 -0700", m[1]+" "+m[2]); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

var htmlTagRe = regexp.MustCompile(`<[^>]+>`)

func stripHTML(s string) string {
	return strings.TrimSpace(htmlTagRe.ReplaceAllString(s, " "))
}

func redactLine(s string) string {
	return secretRe.ReplaceAllString(s, "$1=[REDACTED]")
}

var fileNameRe = regexp.MustCompile(`(?i)\b([a-z0-9._-]+\.(?:exe|msi|zip|7z|rar|iso|img|lnk|ps1|bat|cmd|vbs|js|hta|docx?|xlsx?|pptx?|pdf|csv|sql|kdbx|pst))\b`)

func extractFilenameFromText(text, u string) string {
	if u != "" {
		cleanU := strings.SplitN(u, "?", 2)[0]
		base := path.Base(cleanU)
		if strings.Contains(base, ".") && len(base) <= 180 {
			if fileNameRe.MatchString(base) {
				return base
			}
		}
	}
	if m := fileNameRe.FindStringSubmatch(text); len(m) == 2 {
		return m[1]
	}
	return ""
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
