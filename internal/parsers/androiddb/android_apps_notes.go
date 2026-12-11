package androiddb

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func androidEpochToUTC(v int64) time.Time {
	switch {
	case v >= 100_000_000_000_000: // microseconds
		return time.UnixMicro(v).UTC()
	case v >= 100_000_000_000: // milliseconds
		return time.UnixMilli(v).UTC()
	case v >= 1_000_000_000: // seconds
		return time.Unix(v, 0).UTC()
	default:
		return time.Time{}
	}
}

func columnExists(db *sql.DB, table, col string) bool {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err == nil {
			if strings.EqualFold(name, col) {
				return true
			}
		}
	}
	return false
}

// parsePlayStoreAppState parses Google Play Store's localappstate.db (appstate
// table), emitting package installation and update observations with UTC
// timestamps and associated Google account.
func (p *Parser) parsePlayStoreAppState(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "appstate") {
		return parsers.ParseResult{}, nil
	}

	hasAccount := columnExists(db, "appstate", "account")
	hasDelivery := columnExists(db, "appstate", "delivery_data_timestamp_ms")
	hasFirstDL := columnExists(db, "appstate", "first_download_ms")
	hasLastUpd := columnExists(db, "appstate", "last_update_timestamp_ms")

	accExpr := "''"
	if hasAccount {
		accExpr = "COALESCE(account,'')"
	}
	delExpr := "0"
	if hasDelivery {
		delExpr = "COALESCE(delivery_data_timestamp_ms,0)"
	}
	fdlExpr := "0"
	if hasFirstDL {
		fdlExpr = "COALESCE(first_download_ms,0)"
	}
	updExpr := "0"
	if hasLastUpd {
		updExpr = "COALESCE(last_update_timestamp_ms,0)"
	}

	q := fmt.Sprintf(`SELECT COALESCE(package_name,''), %s, %s, %s, %s FROM appstate LIMIT %d`,
		accExpr, fdlExpr, delExpr, updExpr, maxEventsPerRun)
	rows, err := db.Query(q)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	idx := 0
	for rows.Next() {
		var pkg, account string
		var firstDL, deliveryMs, lastUpd int64
		if err := rows.Scan(&pkg, &account, &firstDL, &deliveryMs, &lastUpd); err != nil {
			continue
		}
		pkg = strings.TrimSpace(pkg)
		if pkg == "" {
			continue
		}
		ts := androidEpochToUTC(firstDL)
		tsField := "first_download_ms"
		if ts.IsZero() {
			ts = androidEpochToUTC(deliveryMs)
			tsField = "delivery_data_timestamp_ms"
		}
		if ts.IsZero() {
			ts = androidEpochToUTC(lastUpd)
			tsField = "last_update_timestamp_ms"
		}
		ref := fmt.Sprintf("playstore_appstate:%d:%s", idx, pkg)
		idx++
		extra := map[string]string{
			"platform":          "android",
			"app":               "google_play_store",
			"record_kind":       "playstore_appstate",
			"package_name":      pkg,
			"timestamp_field":   tsField,
			"evidence_meaning":  "Google Play Store localappstate.db recorded package download/installation metadata on this Android device.",
		}
		if account != "" {
			extra["account"] = account
		}
		if t := androidEpochToUTC(firstDL); !t.IsZero() {
			extra["first_download_utc"] = t.Format(time.RFC3339)
		}
		if t := androidEpochToUTC(deliveryMs); !t.IsZero() {
			extra["delivery_timestamp_utc"] = t.Format(time.RFC3339)
		}
		if t := androidEpochToUTC(lastUpd); !t.IsZero() {
			extra["last_update_utc"] = t.Format(time.RFC3339)
		}
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			User:            account,
			EventType:       model.EventPackageChange,
			ProcessName:     pkg,
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("Android Play Store appstate: %s (account=%s)", pkg, account),
			ArtifactType:    model.ArtifactAndroidDatabase,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		})
		rawJSON, _ := json.Marshal(map[string]any{
			"package_name":      pkg,
			"account":           account,
			"first_download_ms": firstDL,
			"delivery_ms":       deliveryMs,
			"last_update_ms":    lastUpd,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}
	return res, rows.Err()
}

// parsePlayStoreLibrary parses Google Play Store's library.db (ownership table),
// recording app acquisition/purchase timestamps and accounts.
func (p *Parser) parsePlayStoreLibrary(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "ownership") {
		return parsers.ParseResult{}, nil
	}

	q := fmt.Sprintf(`SELECT COALESCE(doc_id,''), COALESCE(account,''), COALESCE(purchase_time,0) FROM ownership LIMIT %d`, maxEventsPerRun)
	rows, err := db.Query(q)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	idx := 0
	for rows.Next() {
		var docID, account string
		var purchaseMs int64
		if err := rows.Scan(&docID, &account, &purchaseMs); err != nil {
			continue
		}
		docID = strings.TrimSpace(docID)
		if docID == "" {
			continue
		}
		ts := androidEpochToUTC(purchaseMs)
		ref := fmt.Sprintf("playstore_library:%d:%s", idx, docID)
		idx++
		extra := map[string]string{
			"platform":         "android",
			"app":              "google_play_store",
			"record_kind":      "playstore_ownership",
			"package_name":     docID,
			"account":          account,
			"evidence_meaning": "Google Play Store library.db recorded app ownership/acquisition metadata.",
		}
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			User:            account,
			EventType:       model.EventPackageChange,
			ProcessName:     docID,
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("Android Play Store library ownership: %s (account=%s)", docID, account),
			ArtifactType:    model.ArtifactAndroidDatabase,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		})
		rawJSON, _ := json.Marshal(map[string]any{
			"doc_id":        docID,
			"account":       account,
			"purchase_time": purchaseMs,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}
	return res, rows.Err()
}

// parseGoogleKeep parses Google Keep's Android keep.db (tree_entity and
// text_search_note_content_content / list_item tables), recovering note titles,
// body text, modifier email, and creation/modification UTC timestamps.
func (p *Parser) parseGoogleKeep(absPath, evPath string) (parsers.ParseResult, error) {
	db, cleanup, err := openSQLiteRO(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer cleanup()
	if !tableExists(db, "tree_entity") {
		return parsers.ParseResult{}, nil
	}

	// Collect note body text from FTS backing table or list_item if present.
	noteTexts := map[int64]string{}
	if tableExists(db, "text_search_note_content_content") && columnExists(db, "text_search_note_content_content", "c0text") {
		if trows, err := db.Query(`SELECT docid, COALESCE(c0text,'') FROM text_search_note_content_content LIMIT 5000`); err == nil {
			for trows.Next() {
				var docID int64
				var txt string
				if trows.Scan(&docID, &txt) == nil && strings.TrimSpace(txt) != "" {
					noteTexts[docID] = strings.TrimSpace(txt)
				}
			}
			trows.Close()
		}
	}
	if tableExists(db, "list_item") && columnExists(db, "list_item", "list_parent_id") && columnExists(db, "list_item", "text") {
		if lrows, err := db.Query(`SELECT list_parent_id, COALESCE(text,'') FROM list_item ORDER BY _id ASC LIMIT 10000`); err == nil {
			for lrows.Next() {
				var pid int64
				var txt string
				if lrows.Scan(&pid, &txt) == nil && strings.TrimSpace(txt) != "" {
					if noteTexts[pid] == "" {
						noteTexts[pid] = strings.TrimSpace(txt)
					} else if !strings.Contains(noteTexts[pid], strings.TrimSpace(txt)) && len(noteTexts[pid]) < 1500 {
						noteTexts[pid] += "\n" + strings.TrimSpace(txt)
					}
				}
			}
			lrows.Close()
		}
	}

	hasEmail := columnExists(db, "tree_entity", "last_modifier_email")
	emailExpr := "''"
	if hasEmail {
		emailExpr = "COALESCE(last_modifier_email,'')"
	}
	q := fmt.Sprintf(`SELECT _id, COALESCE(title,''), COALESCE(time_created,0), COALESCE(time_last_updated,0), %s, COALESCE(is_trashed,0), COALESCE(is_archived,0) FROM tree_entity LIMIT %d`,
		emailExpr, maxEventsPerRun)
	rows, err := db.Query(q)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer rows.Close()

	var res parsers.ParseResult
	for rows.Next() {
		var id, createdMs, updatedMs int64
		var title, email string
		var trashed, archived int
		if err := rows.Scan(&id, &title, &createdMs, &updatedMs, &email, &trashed, &archived); err != nil {
			continue
		}
		body := noteTexts[id]
		if title == "" && body == "" {
			continue
		}
		ts := androidEpochToUTC(createdMs)
		if ts.IsZero() {
			ts = androidEpochToUTC(updatedMs)
		}
		if len(body) > 1024 {
			body = body[:1024]
		}
		ref := fmt.Sprintf("google_keep:%d", id)
		extra := map[string]string{
			"platform":         "android",
			"app":              "com.google.android.keep",
			"record_kind":      "android_note",
			"note_title":       title,
			"note_body":        body,
			"is_trashed":       fmt.Sprintf("%t", trashed != 0),
			"is_archived":      fmt.Sprintf("%t", archived != 0),
			"evidence_meaning": "Google Keep keep.db recorded a user note with creation and update timestamps.",
		}
		if email != "" {
			extra["account"] = email
		}
		if t := androidEpochToUTC(createdMs); !t.IsZero() {
			extra["created_utc"] = t.Format(time.RFC3339)
		}
		if t := androidEpochToUTC(updatedMs); !t.IsZero() {
			extra["updated_utc"] = t.Format(time.RFC3339)
		}
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			User:            email,
			EventType:       model.EventMobileMessage,
			ProcessName:     "com.google.android.keep",
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("Google Keep note %q: %s", title, body),
			ArtifactType:    model.ArtifactAndroidDatabase,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		})
		rawJSON, _ := json.Marshal(map[string]any{
			"id":           id,
			"title":        title,
			"body":         body,
			"email":        email,
			"time_created": createdMs,
			"time_updated": updatedMs,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}
	return res, rows.Err()
}
