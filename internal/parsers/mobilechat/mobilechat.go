// Package mobilechat parses third-party mobile messaging & secure chat
// forensic artifacts (SANS FOR585.5 §5.1–5.5 & FOR585.4 §4.5):
//   - WhatsApp Android (msgstore.db) & iOS (ChatStorage.sqlite): messages,
//     sender/peer JIDs, URLs, revoked/deleted message placeholders, and
//     ephemeral/disappearing timer indicators
//   - Telegram JSON export (result.json strictly confirmed on Telegram schema)
//   - Signal / secure chat SQLite exports (signal_messages.db / signal.db)
//     including disappearing-message expires_in timers
package mobilechat

import (
	"database/sql"
	"encoding/json"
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
	parserName      = "mobilechat@1"
	sqliteMagic     = "SQLite format 3\x00"
	macEpochUnix    = 978307200
	maxFileBytes    = 512 << 20
	maxEventsPerRun = 10000
)

var urlRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactMobileMessaging }

func (p *Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)
	if matched, _ := isWhatsAppCryptBase(base); matched {
		return true
	}
	switch base {
	case "msgstore.db", "chatstorage.sqlite", "signal_messages.db", "signal.db":
		return true
	case "result.json":
		return strings.Contains(norm, "telegram") || strings.Contains(norm, "chat_export")
	}
	if strings.HasPrefix(base, "karere-") && strings.HasSuffix(base, ".db") {
		return true
	}
	return false
}

func (p *Parser) ConfirmContent(header []byte) bool {
	if len(header) >= 16 && string(header[:16]) == sqliteMagic {
		return true
	}
	if looksLikeWhatsAppCryptHeader(header) {
		return true
	}
	s := strings.ToLower(string(header))
	return strings.Contains(s, `"messages"`) && (strings.Contains(s, `"personal_chat"`) || strings.Contains(s, `"private_group"`) || strings.Contains(s, `"private_supergroup"`) || strings.Contains(s, `"saved_messages"`))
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
		return parsers.ParseResult{}, fmt.Errorf("mobilechat: file %d bytes exceeds limit", st.Size())
	}
	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(evPath, "\\", "/")))

	if matched, isCrypt15 := isWhatsAppCryptBase(base); matched {
		return p.parseWhatsAppCrypt(absPath, evPath, ctx, isCrypt15)
	}

	switch base {
	case "msgstore.db":
		return p.parseWhatsAppAndroid(absPath, evPath)
	case "chatstorage.sqlite":
		return p.parseWhatsAppIOS(absPath, evPath)
	case "signal_messages.db", "signal.db":
		return p.parseSignalSQLite(absPath, evPath)
	case "result.json":
		return p.parseTelegramJSON(absPath, evPath)
	default:
		if strings.HasPrefix(base, "karere-") && strings.HasSuffix(base, ".db") {
			return p.parseMegaKarereSQLite(absPath, evPath)
		}
		return parsers.ParseResult{}, nil
	}
}

func openSQLiteRO(absPath string) (*sql.DB, func(), error) {
	tmpDir, err := os.MkdirTemp("", "tracefall-mobilechat-*")
	if err != nil {
		return nil, nil, err
	}
	dst := filepath.Join(tmpDir, "chat.sqlite")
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

func openSQLiteBytesRO(data []byte) (*sql.DB, func(), error) {
	tmpDir, err := os.MkdirTemp("", "tracefall-mobilechat-dec-*")
	if err != nil {
		return nil, nil, err
	}
	dst := filepath.Join(tmpDir, "chat.sqlite")
	if err := os.WriteFile(dst, data, 0600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, err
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

func columnExists(db *sql.DB, table, col string) bool {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil && strings.EqualFold(name, col) {
			return true
		}
	}
	return false
}

type waAndroidOpts struct {
	eventType    string
	backupFormat string
	keySource    string
}

func (p *Parser) parseWhatsAppCrypt(absPath, evPath string, ctx parsers.ParseContext, isCrypt15 bool) (parsers.ParseResult, error) {
	format := "crypt14"
	if isCrypt15 {
		format = "crypt15"
	}

	keyPath, keyBytes, kerr := FindWhatsAppKey(absPath, ctx, isCrypt15)
	if kerr != nil {
		ref := fmt.Sprintf("wa_%s:missing_key", format)
		summary := fmt.Sprintf("WhatsApp encrypted backup (%s) detected; sibling key file not found", format)
		ev := model.Event{
			ArtifactType:    model.ArtifactMobileMessaging,
			EventType:       EventMobileChatMessage,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.70,
			Extra: map[string]string{
				"platform":          "android",
				"app":               "whatsapp",
				"record_kind":       "encrypted_backup",
				"backup_format":     format,
				"decrypted":         "false",
				"decryption_status": "key_not_found",
				"claim_note":        "Encrypted WhatsApp database backup observed; collect com.whatsapp/files/key to decrypt.",
			},
		}
		return parsers.ParseResult{
			Events: []model.Event{ev},
			Raw:    []model.RawEvidence{{SourceReference: ref, Raw: summary}},
		}, nil
	}

	cryptData, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	sqliteBytes, err := DecryptWhatsAppCrypt(cryptData, keyBytes, isCrypt15)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	db, cleanup, err := openSQLiteBytesRO(sqliteBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()

	return p.parseWhatsAppAndroidDB(db, evPath, waAndroidOpts{
		eventType:    EventMobileChatMessage,
		backupFormat: format,
		keySource:    keyPath,
	})
}

func (p *Parser) parseWhatsAppAndroid(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()

	return p.parseWhatsAppAndroidDB(db, evPath, waAndroidOpts{
		eventType: model.EventMobileMessage,
	})
}

func loadWhatsAppJIDMaps(db *sql.DB) (jids map[int64]string, lidToJID map[int64]int64, chatToJID map[int64]int64) {
	jids = map[int64]string{}
	lidToJID = map[int64]int64{}
	chatToJID = map[int64]int64{}

	if tableExists(db, "jid") {
		hasRaw := columnExists(db, "jid", "raw_string")
		hasUser := columnExists(db, "jid", "user")
		hasServer := columnExists(db, "jid", "server")
		var q string
		switch {
		case hasRaw && hasUser && hasServer:
			q = `SELECT _id, COALESCE(raw_string,''), COALESCE(user,''), COALESCE(server,'') FROM jid`
		case hasRaw:
			q = `SELECT _id, COALESCE(raw_string,''), '', '' FROM jid`
		case hasUser && hasServer:
			q = `SELECT _id, '', COALESCE(user,''), COALESCE(server,'') FROM jid`
		}
		if q != "" {
			if rows, err := db.Query(q); err == nil {
				for rows.Next() {
					var id int64
					var rawStr, user, server string
					if rows.Scan(&id, &rawStr, &user, &server) == nil {
						val := strings.TrimSpace(rawStr)
						if val == "" && user != "" {
							if server != "" {
								val = user + "@" + server
							} else {
								val = user
							}
						}
						if val != "" {
							jids[id] = val
						}
					}
				}
				rows.Close()
			}
		}
	}

	if tableExists(db, "jid_map") && columnExists(db, "jid_map", "lid_row_id") && columnExists(db, "jid_map", "jid_row_id") {
		if rows, err := db.Query(`SELECT lid_row_id, jid_row_id FROM jid_map`); err == nil {
			for rows.Next() {
				var lid, jidID int64
				if rows.Scan(&lid, &jidID) == nil && lid > 0 && jidID > 0 {
					lidToJID[lid] = jidID
				}
			}
			rows.Close()
		}
	}

	if tableExists(db, "chat") && columnExists(db, "chat", "jid_row_id") {
		if rows, err := db.Query(`SELECT _id, COALESCE(jid_row_id,0) FROM chat`); err == nil {
			for rows.Next() {
				var chatID, jidID int64
				if rows.Scan(&chatID, &jidID) == nil && chatID > 0 && jidID > 0 {
					chatToJID[chatID] = jidID
				}
			}
			rows.Close()
		}
	}
	return jids, lidToJID, chatToJID
}

func resolveWhatsAppPeer(senderRowID, chatRowID int64, jids map[int64]string, lidToJID, chatToJID map[int64]int64) string {
	lookup := func(rowID int64) string {
		if rowID <= 0 {
			return ""
		}
		if mapped, ok := lidToJID[rowID]; ok {
			if s, ok2 := jids[mapped]; ok2 {
				return s
			}
		}
		if s, ok := jids[rowID]; ok {
			return s
		}
		return ""
	}
	if s := lookup(senderRowID); s != "" {
		return s
	}
	if chatRowID > 0 {
		if jidID, ok := chatToJID[chatRowID]; ok {
			if s := lookup(jidID); s != "" {
				return s
			}
		}
	}
	if senderRowID > 0 {
		return strconv.FormatInt(senderRowID, 10)
	}
	return ""
}

func (p *Parser) parseWhatsAppAndroidDB(db *sql.DB, evPath string, opts waAndroidOpts) (parsers.ParseResult, error) {
	jids, lidToJID, chatToJID := loadWhatsAppJIDMaps(db)

	isModern := false
	hasChatRowID := false
	var rows *sql.Rows
	var err error

	if tableExists(db, "message") {
		isModern = true
		hasChatRowID = columnExists(db, "message", "chat_row_id")
		if hasChatRowID {
			rows, err = db.Query(fmt.Sprintf(`SELECT _id, COALESCE(from_me,0), COALESCE(timestamp,0), COALESCE(text_data,''), COALESCE(message_type,0), COALESCE(sender_jid_row_id,0), COALESCE(chat_row_id,0) FROM message LIMIT %d`, maxEventsPerRun))
		} else {
			rows, err = db.Query(fmt.Sprintf(`SELECT _id, COALESCE(from_me,0), COALESCE(timestamp,0), COALESCE(text_data,''), COALESCE(message_type,0), COALESCE(sender_jid_row_id,0), 0 FROM message LIMIT %d`, maxEventsPerRun))
		}
	} else if tableExists(db, "messages") {
		rows, err = db.Query(fmt.Sprintf(`SELECT _id, COALESCE(key_from_me,0), COALESCE(timestamp,0), COALESCE(data,''), COALESCE(media_wa_type,0), COALESCE(key_remote_jid,'') FROM messages LIMIT %d`, maxEventsPerRun))
	} else {
		return parsers.ParseResult{}, nil
	}
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id, tsMs int64
		var fromMe, msgType int
		var body, peer string

		if isModern {
			var senderRowID, chatRowID int64
			if err := rows.Scan(&id, &fromMe, &tsMs, &body, &msgType, &senderRowID, &chatRowID); err != nil {
				continue
			}
			if !hasChatRowID {
				chatRowID = 0
			}
			peer = resolveWhatsAppPeer(senderRowID, chatRowID, jids, lidToJID, chatToJID)
		} else {
			if err := rows.Scan(&id, &fromMe, &tsMs, &body, &msgType, &peer); err != nil {
				continue
			}
		}

		var ts time.Time
		if tsMs > 1e11 {
			ts = time.UnixMilli(tsMs).UTC()
		}
		dir := "received"
		if fromMe != 0 {
			dir = "sent"
		}
		revoked := msgType == 15
		foundURL := urlRe.FindString(body)
		if len(body) > 500 {
			body = body[:500]
		}
		refPrefix := "wa_android"
		if opts.backupFormat != "" {
			refPrefix = "wa_" + opts.backupFormat
		}
		ref := fmt.Sprintf("%s:%d", refPrefix, id)
		summary := fmt.Sprintf("WhatsApp (%s) peer=%s revoked=%t: %s", dir, peer, revoked, body)
		extra := map[string]string{
			"platform":    "android",
			"app":         "whatsapp",
			"record_kind": "chat_message",
			"direction":   dir,
			"peer":        peer,
			"revoked":     fmt.Sprintf("%t", revoked),
			"url":         foundURL,
			"body":        body,
		}
		if opts.backupFormat != "" {
			extra["backup_format"] = opts.backupFormat
			extra["decrypted"] = "true"
			extra["source_backup"] = "true"
			if opts.keySource != "" {
				extra["key_source"] = opts.keySource
			}
		}
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactMobileMessaging,
			EventType:       opts.eventType,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseWhatsAppIOS(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "ZWAMESSAGE") {
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT Z_PK, COALESCE(ZISFROMME,0), COALESCE(ZMESSAGEDATE,0), COALESCE(ZTEXT,''), COALESCE(ZMESSAGETYPE,0), COALESCE(ZFROMJID, COALESCE(ZTOJID,'')) FROM ZWAMESSAGE LIMIT %d`, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var pk int64
		var fromMe, msgType int
		var zdate float64
		var text, peer string
		if err := rows.Scan(&pk, &fromMe, &zdate, &text, &msgType, &peer); err != nil {
			continue
		}
		var ts time.Time
		if zdate > 0 {
			ts = time.Unix(int64(zdate)+macEpochUnix, 0).UTC()
		}
		dir := "received"
		if fromMe != 0 {
			dir = "sent"
		}
		revoked := msgType == 14
		foundURL := urlRe.FindString(text)
		if len(text) > 500 {
			text = text[:500]
		}
		ref := fmt.Sprintf("wa_ios:%d", pk)
		summary := fmt.Sprintf("WhatsApp iOS (%s) peer=%s revoked=%t: %s", dir, peer, revoked, text)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactMobileMessaging,
			EventType:       model.EventMobileMessage,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "ios",
				"app":         "whatsapp",
				"record_kind": "chat_message",
				"direction":   dir,
				"peer":        peer,
				"revoked":     fmt.Sprintf("%t", revoked),
				"url":         foundURL,
				"body":        text,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseSignalSQLite(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	tbl := ""
	switch {
	case tableExists(db, "message"):
		tbl = "message"
	case tableExists(db, "sms"):
		tbl = "sms"
	default:
		return parsers.ParseResult{}, nil
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT _id, COALESCE(date_sent,0), COALESCE(body,''), COALESCE(expires_in,0) FROM %s LIMIT %d`, tbl, maxEventsPerRun))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id, dateSent, expiresIn int64
		var body string
		if err := rows.Scan(&id, &dateSent, &body, &expiresIn); err != nil {
			continue
		}
		var ts time.Time
		if dateSent > 1e11 {
			ts = time.UnixMilli(dateSent).UTC()
		}
		foundURL := urlRe.FindString(body)
		if len(body) > 500 {
			body = body[:500]
		}
		ref := fmt.Sprintf("signal:%d", id)
		summary := fmt.Sprintf("Signal message expires_in=%dms: %s", expiresIn, body)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactMobileMessaging,
			EventType:       model.EventMobileMessage,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "mobile",
				"app":         "signal",
				"record_kind": "secure_chat",
				"expires_in":  strconv.FormatInt(expiresIn, 10),
				"ephemeral":   fmt.Sprintf("%t", expiresIn > 0),
				"url":         foundURL,
				"body":        body,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseTelegramJSON(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var doc struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Messages []struct {
			ID     int64  `json:"id"`
			Type   string `json:"type"`
			Date   string `json:"date"`
			From   string `json:"from"`
			File   string `json:"file"`
			Text   any    `json:"text"`
			Action string `json:"action"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return parsers.ParseResult{}, err
	}

	var res parsers.ParseResult
	for _, m := range doc.Messages {
		if len(res.Events) >= maxEventsPerRun {
			break
		}
		var ts time.Time
		for _, layout := range []string{"2006-01-02T15:04:05", time.RFC3339} {
			if parsed, err := time.Parse(layout, m.Date); err == nil {
				ts = parsed.UTC()
				break
			}
		}
		body := flattenTelegramText(m.Text)
		foundURL := urlRe.FindString(body)
		if len(body) > 500 {
			body = body[:500]
		}
		ref := fmt.Sprintf("telegram:%d", m.ID)
		summary := fmt.Sprintf("Telegram [%s] from=%q file=%q: %s", doc.Name, m.From, m.File, body)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactMobileMessaging,
			EventType:       model.EventMobileMessage,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "mobile",
				"app":         "telegram",
				"record_kind": "chat_message",
				"peer":        m.From,
				"filename":    m.File,
				"url":         foundURL,
				"body":        body,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func flattenTelegramText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, item := range t {
			switch it := item.(type) {
			case string:
				b.WriteString(it)
			case map[string]any:
				if s, ok := it["text"].(string); ok {
					b.WriteString(s)
				}
			}
		}
		return b.String()
	}
	return ""
}
