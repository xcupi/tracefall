// Package ioscore parses core iOS evidentiary databases and spyware triage
// artifacts (SANS FOR585.3 & FOR585.4):
//   - sms.db (or iTunes backup hash 3d0d7e5fb2ce288813306e4d4636395e047a3d28):
//     SMS & iMessage records with Mac Absolute Time (ns/s) converted to UTC
//   - CallHistory.storedata (or 5a4935c78a5255723f707230a451d79c540d2741):
//     Cellular, FaceTime, and CallKit third-party call logs
//   - interactionC.db: ZINTERACTIONS pattern-of-life communication records
//   - DataUsage.sqlite / netusage.sqlite: per-process Wi-Fi & cellular byte
//     counters (spyware exfiltration triage)
//   - CurrentPowerlog.PLSQL: process & app runtime telemetry
//   - shutdown.log: reboot timestamps & lingering pre-shutdown process paths
//     (Amnesty MVT / FOR585.4 Pegasus/spyware anomaly triage)
package ioscore

import (
	"bufio"
	"database/sql"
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
	parserName      = "ioscore@1"
	sqliteMagic     = "SQLite format 3\x00"
	macEpochUnix    = 978307200 // 2001-01-01T00:00:00Z
	maxFileBytes    = 512 << 20
	maxEventsPerRun = 10000

	iosBackupHashSMS  = "3d0d7e5fb2ce288813306e4d4636395e047a3d28"
	iosBackupHashCall = "5a4935c78a5255723f707230a451d79c540d2741"
)

var (
	urlRe           = regexp.MustCompile(`https?://[^\s"'<>]+`)
	shutdownClientR = regexp.MustCompile(`remaining client pid:\s*(\d+)\s+\(([^)]+)\)`)
	shutdownTSRe    = regexp.MustCompile(`sigterm_time:\s*(\d+)`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactIOSCore }

func (p *Parser) Detect(relPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, "\\", "/")))
	switch base {
	case "sms.db", iosBackupHashSMS,
		"callhistory.storedata", iosBackupHashCall,
		"interactionc.db",
		"datausage.sqlite", "netusage.sqlite",
		"currentpowerlog.plsql",
		"shutdown.log":
		return true
	}
	return false
}

func (p *Parser) ConfirmContent(header []byte) bool {
	if len(header) >= 16 && string(header[:16]) == sqliteMagic {
		return true
	}
	s := strings.ToLower(string(header))
	return strings.Contains(s, "remaining client pid:") || strings.Contains(s, "sigterm_time:") || strings.Contains(s, "reboot_time:")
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
		return parsers.ParseResult{}, fmt.Errorf("ioscore: file %d bytes exceeds limit", st.Size())
	}
	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(evPath, "\\", "/")))

	switch base {
	case "shutdown.log":
		return p.parseShutdownLog(absPath, evPath)
	case "sms.db", iosBackupHashSMS:
		return p.parseSMSDB(absPath, evPath)
	case "callhistory.storedata", iosBackupHashCall:
		return p.parseCallHistory(absPath, evPath)
	case "interactionc.db":
		return p.parseInteractionC(absPath, evPath)
	case "datausage.sqlite", "netusage.sqlite":
		return p.parseDataUsage(absPath, evPath)
	case "currentpowerlog.plsql":
		return p.parsePowerlog(absPath, evPath)
	default:
		return parsers.ParseResult{}, nil
	}
}

func openSQLiteRO(absPath string) (*sql.DB, func(), error) {
	tmpDir, err := os.MkdirTemp("", "tracefall-ioscore-*")
	if err != nil {
		return nil, nil, err
	}
	dst := filepath.Join(tmpDir, "ios.sqlite")
	in, err := os.Open(absPath)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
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
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dst)+"?mode=ro&immutable=1")
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, err
	}
	return db, func() {
		_ = db.Close()
		_ = os.RemoveAll(tmpDir)
	}, nil
}

func tableExists(db *sql.DB, name string) bool {
	var got string
	return db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&got) == nil && got == name
}

// macTimeToUTC converts Apple Mac Absolute Time (seconds or nanoseconds since
// 2001-01-01T00:00:00Z) to UTC.
func macTimeToUTC(v float64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	sec := v
	if v > 1e14 { // nanoseconds since 2001 (iOS 11+ sms.db)
		sec = v / 1e9
	} else if v > 1e11 { // microseconds
		sec = v / 1e6
	}
	unixSec := int64(sec) + macEpochUnix
	if unixSec < 978307200 || unixSec > 4102444800 {
		return time.Time{}
	}
	return time.Unix(unixSec, 0).UTC()
}

func (p *Parser) parseSMSDB(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "message") {
		return parsers.ParseResult{}, nil
	}

	q := fmt.Sprintf(`SELECT m.ROWID, COALESCE(h.id,''), COALESCE(m.text,''), COALESCE(m.date,0), COALESCE(m.is_from_me,0), COALESCE(m.service,'SMS')
		FROM message m LEFT JOIN handle h ON m.handle_id = h.ROWID LIMIT %d`, maxEventsPerRun)
	rows, err := db.Query(q)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id int64
		var dateVal float64
		var fromMe int
		var peer, text, svc string
		if err := rows.Scan(&id, &peer, &text, &dateVal, &fromMe, &svc); err != nil {
			continue
		}
		ts := macTimeToUTC(dateVal)
		dir := "received"
		if fromMe != 0 {
			dir = "sent"
		}
		foundURL := urlRe.FindString(text)
		if len(text) > 500 {
			text = text[:500]
		}
		ref := fmt.Sprintf("ios_sms:%d", id)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactIOSCore,
			EventType:       model.EventMobileMessage,
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("iOS %s (%s) peer=%s: %s", svc, dir, peer, text),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "ios",
				"app":         strings.ToLower(svc),
				"record_kind": "ios_message",
				"direction":   dir,
				"peer":        peer,
				"url":         foundURL,
				"body":        text,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: fmt.Sprintf("rowid=%d svc=%s dir=%s peer=%q text=%q", id, svc, dir, peer, text)})
	}
	return res, nil
}

func (p *Parser) parseCallHistory(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "ZCALLRECORD") {
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT Z_PK, COALESCE(ZADDRESS,''), COALESCE(ZDATE,0), COALESCE(ZDURATION,0), COALESCE(ZORIGINATED,0), COALESCE(ZSERVICE_PROVIDER,'cellular') FROM ZCALLRECORD LIMIT %d`, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var pk int64
		var zdate, dur float64
		var orig int
		var addr, svc string
		if err := rows.Scan(&pk, &addr, &zdate, &dur, &orig, &svc); err != nil {
			continue
		}
		dir := "incoming"
		if orig != 0 {
			dir = "outgoing"
		}
		ref := fmt.Sprintf("ios_call:%d", pk)
		summary := fmt.Sprintf("iOS call (%s, %s) peer=%s duration=%.0fs", svc, dir, addr, dur)
		res.Events = append(res.Events, model.Event{
			Timestamp:       macTimeToUTC(zdate),
			ArtifactType:    model.ArtifactIOSCore,
			EventType:       model.EventMobileCall,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "ios",
				"app":         svc,
				"record_kind": "ios_call",
				"direction":   dir,
				"peer":        addr,
				"duration_s":  fmt.Sprintf("%.0f", dur),
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseInteractionC(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "ZINTERACTIONS") {
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT Z_PK, COALESCE(ZSTARTDATE,0), COALESCE(ZBUNDLEID,''), COALESCE(ZDIRECTION,0), COALESCE(ZDOMAINIDENTIFIER,'') FROM ZINTERACTIONS LIMIT %d`, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var pk int64
		var startDate float64
		var dirInt int
		var bundle, dom string
		if err := rows.Scan(&pk, &startDate, &bundle, &dirInt, &dom); err != nil {
			continue
		}
		dir := "incoming"
		if dirInt == 1 {
			dir = "outgoing"
		}
		ref := fmt.Sprintf("interactionc:%d", pk)
		summary := fmt.Sprintf("iOS interactionC bundle=%s dir=%s target=%s", bundle, dir, dom)
		res.Events = append(res.Events, model.Event{
			Timestamp:       macTimeToUTC(startDate),
			ArtifactType:    model.ArtifactIOSCore,
			EventType:       model.EventMobileMessage,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra: map[string]string{
				"platform":     "ios",
				"app":          bundle,
				"record_kind":  "ios_interaction",
				"direction":    dir,
				"peer":         dom,
				"package_name": bundle,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseDataUsage(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "ZPROCESS") || !tableExists(db, "ZLIVEUSAGE") {
		return parsers.ParseResult{}, nil
	}
	q := fmt.Sprintf(`SELECT u.Z_PK, COALESCE(p.ZPROCNAME,''), COALESCE(p.ZBUNDLENAME,''), COALESCE(u.ZTIMESTAMP,0),
		COALESCE(u.ZWIFIIN,0), COALESCE(u.ZWIFIOUT,0), COALESCE(u.ZWWANIN,0), COALESCE(u.ZWWANOUT,0)
		FROM ZLIVEUSAGE u JOIN ZPROCESS p ON u.ZHASPROCESS = p.Z_PK LIMIT %d`, maxEventsPerRun)
	rows, err := db.Query(q)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var pk int64
		var zts float64
		var wifiIn, wifiOut, wwanIn, wwanOut int64
		var procName, bundle string
		if err := rows.Scan(&pk, &procName, &bundle, &zts, &wifiIn, &wifiOut, &wwanIn, &wwanOut); err != nil {
			continue
		}
		totalOut := wifiOut + wwanOut
		ref := fmt.Sprintf("datausage:%d", pk)
		summary := fmt.Sprintf("iOS DataUsage proc=%q bundle=%q wifi_out=%d wwan_out=%d total_out=%d", procName, bundle, wifiOut, wwanOut, totalOut)
		res.Events = append(res.Events, model.Event{
			Timestamp:       macTimeToUTC(zts),
			ArtifactType:    model.ArtifactIOSCore,
			EventType:       model.EventMobileNetworkUsage,
			ProcessName:     procName,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":     "ios",
				"app":          bundle,
				"record_kind":  "ios_datausage",
				"package_name": bundle,
				"proc_name":    procName,
				"wifi_in":      strconv.FormatInt(wifiIn, 10),
				"wifi_out":     strconv.FormatInt(wifiOut, 10),
				"wwan_in":      strconv.FormatInt(wwanIn, 10),
				"wwan_out":     strconv.FormatInt(wwanOut, 10),
				"total_out":    strconv.FormatInt(totalOut, 10),
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parsePowerlog(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "PLProcessMonitorAgent_EventForward_ProcessID") {
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT ID, COALESCE(timestamp,0), COALESCE(PID,0), COALESCE(ProcessName,''), COALESCE(BundleID,'') FROM PLProcessMonitorAgent_EventForward_ProcessID LIMIT %d`, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id, pid int64
		var tsSec float64
		var procName, bundle string
		if err := rows.Scan(&id, &tsSec, &pid, &procName, &bundle); err != nil {
			continue
		}
		var ts time.Time
		if tsSec > 1e8 && tsSec < 4e9 {
			ts = time.Unix(int64(tsSec), 0).UTC()
		}
		ref := fmt.Sprintf("powerlog:%d", id)
		summary := fmt.Sprintf("iOS Powerlog process=%s pid=%d bundle=%s", procName, pid, bundle)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactIOSCore,
			EventType:       model.EventMobileSystemLifecycle,
			ProcessName:     procName,
			PID:             pid,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra: map[string]string{
				"platform":     "ios",
				"record_kind":  "ios_powerlog_process",
				"package_name": bundle,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

// parseShutdownLog parses iOS private/var/db/diagnostics/shutdown.log to
// extract reboot timestamps and processes still running past SIGTERM (a key
// Amnesty MVT & FOR585.4 indicator for Pegasus/Reign spyware).
func (p *Parser) parseShutdownLog(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	var curTS time.Time
	type pendingClient struct {
		pid    int64
		path   string
		lineNo int
		raw    string
	}
	var pending []pendingClient

	flushBlock := func() {
		for _, c := range pending {
			if len(res.Events) >= maxEventsPerRun {
				break
			}
			ref := fmt.Sprintf("shutdown:line:%d:pid:%d", c.lineNo, c.pid)
			summary := fmt.Sprintf("iOS shutdown.log lingering client pid=%d path=%s", c.pid, c.path)
			res.Events = append(res.Events, model.Event{
				Timestamp:       curTS,
				ArtifactType:    model.ArtifactIOSCore,
				EventType:       model.EventMobileSystemLifecycle,
				ProcessName:     path.Base(c.path),
				ProcessPath:     c.path,
				PID:             c.pid,
				FilePath:        c.path,
				CommandLine:     summary,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.95,
				Extra: map[string]string{
					"platform":    "ios",
					"record_kind": "ios_shutdown_client",
					"client_path": c.path,
				},
			})
			res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: c.raw})
		}
		pending = nil
		curTS = time.Time{}
	}

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if m := shutdownClientR.FindStringSubmatch(line); len(m) == 3 {
			pid, _ := strconv.ParseInt(m[1], 10, 64)
			pending = append(pending, pendingClient{pid: pid, path: strings.TrimSpace(m[2]), lineNo: lineNo, raw: line})
		}
		if m := shutdownTSRe.FindStringSubmatch(line); len(m) == 2 {
			if sec, err := strconv.ParseInt(m[1], 10, 64); err == nil && sec > 1e8 && sec < 4e9 {
				curTS = time.Unix(sec, 0).UTC()
			}
			flushBlock()
		}
	}
	flushBlock()
	return res, sc.Err()
}
