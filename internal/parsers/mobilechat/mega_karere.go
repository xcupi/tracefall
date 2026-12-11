package mobilechat

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

type megaNodeMeta struct {
	Handle string `json:"h"`
	Name   string `json:"name"`
	Size   int64  `json:"s"`
	Hash   string `json:"hash"`
	TS     int64  `json:"ts"`
}

// parseMegaKarereSQLite parses MEGA Android / Karere messaging databases
// (karere-*.db), extracting local account identity, contacts, plaintext chat
// messages (history), and shared file node attachments (node_history).
func (p *Parser) parseMegaKarereSQLite(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()

	if !tableExists(db, "history") && !tableExists(db, "contacts") {
		return parsers.ParseResult{}, nil
	}

	var myHandle int64
	var myEmail string
	if tableExists(db, "vars") {
		if rows, err := db.Query(`SELECT name, COALESCE(CAST(value AS TEXT),'') FROM vars WHERE name IN ('my_handle','my_email')`); err == nil {
			for rows.Next() {
				var k, v string
				if rows.Scan(&k, &v) == nil {
					switch k {
					case "my_handle":
						myHandle, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
					case "my_email":
						myEmail = strings.TrimSpace(v)
					}
				}
			}
			rows.Close()
		}
	}

	users := map[int64]string{}
	if myHandle != 0 && myEmail != "" {
		users[myHandle] = myEmail
	}

	var res parsers.ParseResult
	if tableExists(db, "contacts") {
		if rows, err := db.Query(`SELECT userid, COALESCE(email,''), COALESCE(since,0) FROM contacts LIMIT 5000`); err == nil {
			for rows.Next() {
				var uid, since int64
				var email string
				if rows.Scan(&uid, &email, &since) != nil {
					continue
				}
				email = strings.TrimSpace(email)
				if email != "" {
					users[uid] = email
				}
				var ts time.Time
				if since > 1e8 {
					ts = time.Unix(since, 0).UTC()
				}
				ref := fmt.Sprintf("mega_contact:%d", uid)
				res.Events = append(res.Events, model.Event{
					Timestamp:       ts,
					User:            email,
					EventType:       model.EventMobileMessage,
					ProcessName:     "mega.privacy.android.app",
					FilePath:        evPath,
					CommandLine:     fmt.Sprintf("MEGA contact: %s (userid=%d)", email, uid),
					ArtifactType:    model.ArtifactMobileMessaging,
					SourceReference: ref,
					Parser:          parserName,
					Confidence:      0.95,
					Extra: map[string]string{
						"platform":         "android",
						"app":              "mega_chat",
						"record_kind":      "contact",
						"peer":             email,
						"local_account":    myEmail,
						"peer_userid":      strconv.FormatInt(uid, 10),
						"evidence_meaning": "MEGA Karere messaging database recorded a chat contact identity.",
					},
				})
				rawJSON, _ := json.Marshal(map[string]any{"userid": uid, "email": email, "since": since})
				res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
			}
			rows.Close()
		}
	}

	if tableExists(db, "history") {
		q := fmt.Sprintf(`SELECT idx, COALESCE(chatid,0), COALESCE(userid,0), COALESCE(type,0), COALESCE(ts,0), COALESCE(is_encrypted,0), data FROM history ORDER BY ts ASC, idx ASC LIMIT %d`, maxEventsPerRun)
		if rows, err := db.Query(q); err == nil {
			for rows.Next() {
				var idx, chatID, uid, msgType, tsSec, isEnc int64
				var rawData []byte
				if rows.Scan(&idx, &chatID, &uid, &msgType, &tsSec, &isEnc, &rawData) != nil {
					continue
				}
				var ts time.Time
				if tsSec > 1e8 {
					ts = time.Unix(tsSec, 0).UTC()
				}
				sender := users[uid]
				if sender == "" {
					sender = strconv.FormatInt(uid, 10)
				}
				dir := "received"
				if myHandle != 0 && uid == myHandle {
					dir = "sent"
				}

				body := ""
				attachmentName := ""
				var attachmentSize int64
				if isEnc == 0 && len(rawData) > 0 {
					text := strings.TrimSpace(string(rawData))
					if msgType == 101 {
						// MEGA file/node share JSON array (often preceded by 2 length/header bytes)
						if lb := strings.IndexByte(text, '['); lb >= 0 {
							var nodes []megaNodeMeta
							if json.Unmarshal([]byte(text[lb:]), &nodes) == nil && len(nodes) > 0 {
								attachmentName = nodes[0].Name
								attachmentSize = nodes[0].Size
								body = fmt.Sprintf("[shared file: %s (%d bytes)]", attachmentName, attachmentSize)
							}
						}
					}
					if body == "" && utf8.ValidString(text) {
						body = text
					}
				} else if isEnc != 0 {
					body = "[encrypted message]"
				}
				if len(body) > 512 {
					body = body[:512]
				}
				foundURL := urlRe.FindString(body)
				ref := fmt.Sprintf("mega_msg:%d:%d", chatID, idx)
				extra := map[string]string{
					"platform":         "android",
					"app":              "mega_chat",
					"record_kind":      "message",
					"direction":        dir,
					"sender":           sender,
					"local_account":    myEmail,
					"chat_id":          strconv.FormatInt(chatID, 10),
					"msg_type":         strconv.FormatInt(msgType, 10),
					"body":             body,
					"evidence_meaning": "MEGA Karere messaging database recorded a chat message or file transfer event.",
				}
				if foundURL != "" {
					extra["url"] = foundURL
				}
				if attachmentName != "" {
					extra["attachment_name"] = attachmentName
					extra["attachment_size"] = strconv.FormatInt(attachmentSize, 10)
				}
				res.Events = append(res.Events, model.Event{
					Timestamp:       ts,
					User:            sender,
					EventType:       model.EventMobileMessage,
					ProcessName:     "mega.privacy.android.app",
					FilePath:        evPath,
					CommandLine:     fmt.Sprintf("MEGA chat (%s) sender=%s: %s", dir, sender, body),
					ArtifactType:    model.ArtifactMobileMessaging,
					SourceReference: ref,
					Parser:          parserName,
					Confidence:      0.95,
					Extra:           extra,
				})
				rawJSON, _ := json.Marshal(map[string]any{
					"idx":             idx,
					"chat_id":         chatID,
					"sender":          sender,
					"direction":       dir,
					"type":            msgType,
					"ts":              tsSec,
					"attachment_name": attachmentName,
					"body":            body,
				})
				res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
			}
			rows.Close()
		}
	}

	return res, nil
}
