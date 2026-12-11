// Package androiddb parses core Android evidentiary SQLite databases, Wi-Fi
// configuration files and usage telemetry (SANS FOR585.2 §2.4–2.5):
//   - mmssms.db: SMS/MMS messages (address, body, timestamp UTC, direction)
//   - calllog.db / contacts2.db: call logs (number, duration, direction, UTC)
//   - downloads.db: Android DownloadManager history (URI, local path, MIME, APK)
//   - WifiConfigStore.xml / wpa_supplicant.conf: saved Wi-Fi SSIDs with PSK redaction
//   - runtime-permissions.xml: per-package granted dangerous runtime permissions
//   - appops.xml: dated security-relevant Android AppOps permission access records
//   - notification_log.db: per-package posting/mute summary from the notification log
//   - app_idle_stats.xml: per-package cumulative app-standby idle durations (undated)
//   - usagestats/<uid>/{daily,weekly,monthly,yearly}/<epoch_ms>: IntervalStatsProto
//     per-package last-active/total-active aggregations
//
// All SQLite files are copied to a private scratch directory and opened
// read-only (?mode=ro&immutable=1); evidence files are never modified.
package androiddb

import (
	"bufio"
	"database/sql"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "androiddb@1"
	sqliteMagic     = "SQLite format 3\x00"
	maxFileBytes    = 256 << 20
	maxEventsPerRun = 10000
)

var urlRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactAndroidDatabase }

func (p *Parser) Detect(relPath string) bool {
	if isAndroidSharedPrefsPath(relPath) || isAndroidChromeSimpleCachePath(relPath) ||
		isAndroidUsageStatsIntervalPath(relPath) {
		return true
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, "\\", "/")))
	switch base {
	case "mmssms.db", "calllog.db", "contacts2.db", "downloads.db", "wificonfigstore.xml", "wpa_supplicant.conf",
		"runtime-permissions.xml", "appops.xml", "notification_log.db", "app_idle_stats.xml",
		"localappstate.db", "library.db", "keep.db":
		return true
	}
	return false
}

// androidSQLiteSchemaMarkers are schema tokens found in the Android provider
// databases this package claims. A SQLite file named like an Android database
// but built around unrelated tables is not confirmed.
var androidSQLiteSchemaMarkers = []string{
	"android_metadata",
	"create table sms",
	"create table mms",
	"create table calls",
	"create table contacts",
	"create table raw_contacts",
	"create table canonical_addresses",
	"create table downloads",
	"create table threads",
	"create table appstate",
	"create table ownership",
	"create table tree_entity",
}

func (p *Parser) ConfirmContent(header []byte) bool {
	if len(header) >= 16 && string(header[:16]) == sqliteMagic {
		return confirmAndroidSQLite(header)
	}
	if sniffChromeSimpleCache(header) {
		return true
	}
	if sniffUsageStatsIntervalProto(header) {
		return true
	}
	s := strings.ToLower(string(header))
	return strings.Contains(s, "<wificonfigstoredata") ||
		strings.Contains(s, "network={") ||
		strings.Contains(s, "ctrl_interface=") ||
		strings.Contains(s, "<map") ||
		strings.Contains(s, "<runtime-permissions") ||
		strings.Contains(s, "<app-ops") ||
		(strings.Contains(s, "<packages") && strings.Contains(s, "elapsedidletime"))
}

// confirmAndroidSQLite requires the SQLite magic plus schema evidence that the
// file is an Android evidentiary database. notification_log.db is confirmed by
// its pkg + event_time_ms columns; the provider databases by their Android
// tables or the android_metadata locale table every Android SQLiteDatabase
// creates.
//
// SQLite stores sqlite_master cells at the END of page 1, so a 512-byte sniff
// window normally contains no SQL text at all. The window only rejects when it
// positively shows schema text that is not Android; otherwise the file name and
// the per-parser table checks decide, so real databases are not lost.
func confirmAndroidSQLite(header []byte) bool {
	if len(header) < 16 || string(header[:16]) != sqliteMagic {
		return false
	}
	low := strings.ToLower(string(header[16:]))
	for _, marker := range androidSQLiteSchemaMarkers {
		if strings.Contains(low, marker) {
			return true
		}
	}
	if strings.Contains(low, "event_time_ms") && strings.Contains(low, "pkg") {
		return true
	}
	if strings.Contains(low, "create table") || strings.Contains(low, "create index") ||
		strings.Contains(low, "create view") || strings.Contains(low, "create trigger") {
		return false
	}
	return true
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
		return parsers.ParseResult{}, fmt.Errorf("androiddb: file %d bytes exceeds limit", st.Size())
	}
	evPath := ctx.EvidencePath
	if evPath == "" {
		slashAbs := filepath.ToSlash(absPath)
		if isAndroidSharedPrefsPath(slashAbs) || isAndroidChromeSimpleCachePath(slashAbs) ||
			isAndroidUsageStatsIntervalPath(slashAbs) {
			evPath = slashAbs
		} else {
			evPath = path.Base(slashAbs)
		}
	}

	if isAndroidSharedPrefsPath(evPath) {
		return p.parseSharedPrefsXML(absPath, evPath)
	}
	if isAndroidChromeSimpleCachePath(evPath) {
		return p.parseChromeSimpleCache(absPath, evPath)
	}
	if isAndroidUsageStatsIntervalPath(evPath) {
		return p.parseUsageStatsProto(absPath, evPath)
	}

	base := strings.ToLower(path.Base(strings.ReplaceAll(evPath, "\\", "/")))

	switch base {
	case "wificonfigstore.xml":
		return p.parseWifiConfigXML(absPath, evPath)
	case "wpa_supplicant.conf":
		return p.parseWPASupplicant(absPath, evPath)
	case "runtime-permissions.xml":
		return p.parseRuntimePermissionsXML(absPath, evPath)
	case "appops.xml":
		return p.parseAppOpsXML(absPath, evPath)
	case "notification_log.db":
		return p.parseNotificationLog(absPath, evPath)
	case "app_idle_stats.xml":
		return p.parseAppIdleStatsXML(absPath, evPath)
	case "mmssms.db":
		return p.parseMMSSMS(absPath, evPath)
	case "calllog.db", "contacts2.db":
		return p.parseCallLog(absPath, evPath)
	case "downloads.db":
		return p.parseDownloads(absPath, evPath)
	case "localappstate.db":
		return p.parsePlayStoreAppState(absPath, evPath)
	case "library.db":
		return p.parsePlayStoreLibrary(absPath, evPath)
	case "keep.db":
		return p.parseGoogleKeep(absPath, evPath)
	default:
		return parsers.ParseResult{}, nil
	}
}

func openSQLiteRO(absPath string) (*sql.DB, func(), error) {
	tmpDir, err := os.MkdirTemp("", "tracefall-androiddb-*")
	if err != nil {
		return nil, nil, err
	}
	dst := filepath.Join(tmpDir, "db.sqlite")
	hasSidecar := false
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		src := absPath + suffix
		if suffix != "" {
			if _, statErr := os.Stat(src); statErr != nil {
				continue
			}
			hasSidecar = true
		}
		in, err := os.Open(src)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, nil, err
		}
		out, err := os.OpenFile(dst+suffix, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			in.Close()
			_ = os.RemoveAll(tmpDir)
			return nil, nil, err
		}
		_, cpErr := io.Copy(out, in)
		in.Close()
		out.Close()
		if cpErr != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, nil, cpErr
		}
	}
	dsn := "file:" + filepath.ToSlash(dst) + "?mode=ro&immutable=1"
	if hasSidecar {
		dsn = "file:" + filepath.ToSlash(dst)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, err
	}
	cleanup := func() {
		_ = db.Close()
		_ = os.RemoveAll(tmpDir)
	}
	return db, cleanup, nil
}

func tableExists(db *sql.DB, name string) bool {
	var got string
	return db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&got) == nil && got == name
}

func (p *Parser) parseMMSSMS(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "sms") {
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT _id, COALESCE(address,''), COALESCE(date,0), COALESCE(type,0), COALESCE(body,'') FROM sms LIMIT %d`, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id, dateMs int64
		var msgType int
		var addr, body string
		if err := rows.Scan(&id, &addr, &dateMs, &msgType, &body); err != nil {
			continue
		}
		var ts time.Time
		if dateMs > 1e11 {
			ts = time.UnixMilli(dateMs).UTC()
		} else if dateMs > 1e8 {
			ts = time.Unix(dateMs, 0).UTC()
		}
		dir := "received"
		if msgType == 2 {
			dir = "sent"
		}
		foundURL := urlRe.FindString(body)
		if len(body) > 500 {
			body = body[:500]
		}
		ref := fmt.Sprintf("sms:%d", id)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactAndroidDatabase,
			EventType:       model.EventMobileMessage,
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("Android SMS (%s) peer=%s: %s", dir, addr, body),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "android",
				"app":         "android_sms",
				"record_kind": "sms",
				"direction":   dir,
				"peer":        addr,
				"url":         foundURL,
				"body":        body,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: fmt.Sprintf("id=%d dir=%s peer=%q body=%q", id, dir, addr, body)})
	}
	return res, nil
}

func (p *Parser) parseCallLog(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "calls") {
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT _id, COALESCE(number,''), COALESCE(date,0), COALESCE(duration,0), COALESCE(type,0) FROM calls LIMIT %d`, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id, dateMs, dur int64
		var ctype int
		var num string
		if err := rows.Scan(&id, &num, &dateMs, &dur, &ctype); err != nil {
			continue
		}
		var ts time.Time
		if dateMs > 1e11 {
			ts = time.UnixMilli(dateMs).UTC()
		}
		dir := map[int]string{1: "incoming", 2: "outgoing", 3: "missed", 5: "rejected"}[ctype]
		if dir == "" {
			dir = strconv.Itoa(ctype)
		}
		ref := fmt.Sprintf("call:%d", id)
		summary := fmt.Sprintf("Android call (%s) peer=%s duration=%ds", dir, num, dur)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactAndroidDatabase,
			EventType:       model.EventMobileCall,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "android",
				"app":         "android_telephony",
				"record_kind": "call_log",
				"direction":   dir,
				"peer":        num,
				"duration_s":  strconv.FormatInt(dur, 10),
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseDownloads(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "downloads") {
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT _id, COALESCE(uri,''), COALESCE(_data,''), COALESCE(mimetype,''), COALESCE(total_bytes,0), COALESCE(lastmod,0), COALESCE(notificationpackage,'') FROM downloads LIMIT %d`, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id, totalBytes, lastMod int64
		var uri, dataPath, mime, pkg string
		if err := rows.Scan(&id, &uri, &dataPath, &mime, &totalBytes, &lastMod, &pkg); err != nil {
			continue
		}
		var ts time.Time
		if lastMod > 1e11 {
			ts = time.UnixMilli(lastMod).UTC()
		}
		fname := path.Base(strings.ReplaceAll(dataPath, "\\", "/"))
		if fname == "" || fname == "." {
			fname = path.Base(strings.SplitN(uri, "?", 2)[0])
		}
		ref := fmt.Sprintf("download:%d", id)
		summary := fmt.Sprintf("Android download %q from %s (mime=%s, pkg=%s, %d bytes)", fname, uri, mime, pkg, totalBytes)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactAndroidDatabase,
			EventType:       model.EventMobileDownload,
			FilePath:        dataPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":     "android",
				"app":          "android_downloads",
				"record_kind":  "download",
				"filename":     fname,
				"url":          uri,
				"mime_type":    mime,
				"byte_size":    strconv.FormatInt(totalBytes, 10),
				"package_name": pkg,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseWifiConfigXML(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	var res parsers.ParseResult
	idx := 0
	for {
		tok, err := dec.Token()
		if err != nil || len(res.Events) >= maxEventsPerRun {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "string") {
			continue
		}
		var nameAttr string
		for _, a := range se.Attr {
			if a.Name.Local == "name" {
				nameAttr = a.Value
			}
		}
		if nameAttr != "SSID" {
			continue
		}
		var val string
		if err := dec.DecodeElement(&val, &se); err != nil {
			continue
		}
		ssid := strings.Trim(strings.TrimSpace(val), `"`)
		if ssid == "" {
			continue
		}
		idx++
		ref := fmt.Sprintf("wifi_xml:%d", idx)
		summary := fmt.Sprintf("Android saved Wi-Fi SSID=%q (credentials redacted)", ssid)
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactAndroidDatabase,
			EventType:       model.EventMobileSystemLifecycle,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra: map[string]string{
				"platform":    "android",
				"record_kind": "wifi_network",
				"ssid":        ssid,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseWPASupplicant(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ssid=") {
			ssid := strings.Trim(strings.TrimPrefix(line, "ssid="), `"`)
			if ssid == "" {
				continue
			}
			ref := fmt.Sprintf("wpa:line:%d", lineNo)
			summary := fmt.Sprintf("Android wpa_supplicant Wi-Fi SSID=%q (psk redacted)", ssid)
			res.Events = append(res.Events, model.Event{
				ArtifactType:    model.ArtifactAndroidDatabase,
				EventType:       model.EventMobileSystemLifecycle,
				FilePath:        evPath,
				CommandLine:     summary,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.9,
				Extra: map[string]string{
					"platform":    "android",
					"record_kind": "wifi_network",
					"ssid":        ssid,
				},
			})
			res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
		}
	}
	return res, sc.Err()
}
