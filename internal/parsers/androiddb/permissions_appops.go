package androiddb

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// EventAndroidRuntimePermission is emitted for Android packages holding one
	// or more sensitive/dangerous runtime permissions in runtime-permissions.xml.
	EventAndroidRuntimePermission = "android_runtime_permission"

	// EventAndroidAppOpsAccess is emitted for dated security-relevant Android
	// AppOps permission access records in appops.xml.
	EventAndroidAppOpsAccess = "android_appops_access"

	// minAppOpsEpochMs is the minimum valid Unix millisecond timestamp accepted
	// for AppOps access times (> 2001-09-09 UTC), filtering out unset/zero entries.
	minAppOpsEpochMs = int64(1_000_000_000_000)
)

// sensitiveRuntimePermissions lists security-relevant Android runtime
// permissions tracked in runtime-permissions.xml (SANS FOR585).
var sensitiveRuntimePermissions = []string{
	"READ_SMS",
	"RECEIVE_SMS",
	"SEND_SMS",
	"READ_CALL_LOG",
	"READ_CONTACTS",
	"RECORD_AUDIO",
	"CAMERA",
	"ACCESS_FINE_LOCATION",
	"READ_EXTERNAL_STORAGE",
	"WRITE_EXTERNAL_STORAGE",
	"SYSTEM_ALERT_WINDOW",
	"REQUEST_INSTALL_PACKAGES",
	"BIND_ACCESSIBILITY_SERVICE",
}

// securityAppOps maps security-relevant Android AppOps numeric op codes to
// human-readable permission operation names.
var securityAppOps = map[int]string{
	0:  "COARSE_LOCATION",
	1:  "FINE_LOCATION",
	4:  "READ_CONTACTS",
	6:  "READ_CALL_LOG",
	14: "READ_SMS",
	15: "WRITE_SMS",
	16: "RECEIVE_SMS",
	20: "SEND_SMS",
	24: "SYSTEM_ALERT_WINDOW",
	26: "CAMERA",
	27: "RECORD_AUDIO",
	29: "READ_CLIPBOARD",
	43: "GET_USAGE_STATS",
	66: "REQUEST_INSTALL_PACKAGES",
	79: "ACCESS_NOTIFICATIONS",
}

func matchSensitiveRuntimePermission(raw string) (string, bool) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return "", false
	}
	for _, perm := range sensitiveRuntimePermissions {
		if upper == perm || strings.HasSuffix(upper, "."+perm) {
			return perm, true
		}
	}
	return "", false
}

func extractAndroidUserIDFromPath(evPath string) string {
	norm := strings.ReplaceAll(evPath, `\`, "/")
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "users") {
			if _, err := strconv.Atoi(parts[i+1]); err == nil {
				return parts[i+1]
			}
		}
	}
	return ""
}

func (p *Parser) parseRuntimePermissionsXML(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	userID := extractAndroidUserIDFromPath(evPath)
	dec := xml.NewDecoder(bytes.NewReader(raw))

	type pkgPerms struct {
		name      string
		granted   map[string]bool
		dangerous map[string]bool
	}

	var cur *pkgPerms
	var res parsers.ParseResult
	idx := 0

	flush := func() {
		if cur == nil || cur.name == "" || len(cur.dangerous) == 0 || len(res.Events) >= maxEventsPerRun {
			cur = nil
			return
		}
		ordered := make([]string, 0, len(cur.dangerous))
		for _, perm := range sensitiveRuntimePermissions {
			if cur.dangerous[perm] {
				ordered = append(ordered, perm)
			}
		}
		if len(ordered) == 0 {
			cur = nil
			return
		}
		idx++
		permsStr := strings.Join(ordered, ",")
		ref := fmt.Sprintf("runtime_perm:%d:%s", idx, cur.name)
		summary := fmt.Sprintf("Android runtime-permissions pkg=%s dangerous=[%s] (%d/%d granted)",
			cur.name, permsStr, len(ordered), len(cur.granted))

		extra := map[string]string{
			"platform":            "android",
			"record_kind":         "runtime_permission",
			"package_name":        cur.name,
			"granted_permissions": permsStr,
			"granted_count":       strconv.Itoa(len(ordered)),
			"total_granted":       strconv.Itoa(len(cur.granted)),
		}
		if userID != "" {
			extra["android_user_id"] = userID
		}

		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactAndroidDatabase,
			EventType:       EventAndroidRuntimePermission,
			ProcessName:     cur.name,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
		cur = nil
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "pkg":
				flush()
				var name string
				for _, a := range t.Attr {
					if strings.EqualFold(a.Name.Local, "name") {
						name = strings.TrimSpace(a.Value)
					}
				}
				if name != "" {
					cur = &pkgPerms{
						name:      name,
						granted:   make(map[string]bool),
						dangerous: make(map[string]bool),
					}
				}
			case "item":
				if cur == nil {
					continue
				}
				var permName, granted string
				for _, a := range t.Attr {
					switch strings.ToLower(a.Name.Local) {
					case "name":
						permName = strings.TrimSpace(a.Value)
					case "granted":
						granted = strings.TrimSpace(a.Value)
					}
				}
				if permName == "" || !strings.EqualFold(granted, "true") {
					continue
				}
				cur.granted[strings.ToUpper(permName)] = true
				if short, ok := matchSensitiveRuntimePermission(permName); ok {
					cur.dangerous[short] = true
				}
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "pkg") {
				flush()
			}
		}
		if len(res.Events) >= maxEventsPerRun {
			break
		}
	}
	flush()
	return res, nil
}

func (p *Parser) parseAppOpsXML(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	var res parsers.ParseResult

	var (
		curPkg      string
		curUID      string
		inOp        bool
		curOpCode   int
		curOpName   string
		curOpValid  bool
		curOpSeenTS map[int64]bool
		idx         int
	)

	emit := func(tMs int64) {
		if tMs <= minAppOpsEpochMs || !curOpValid || len(res.Events) >= maxEventsPerRun {
			return
		}
		if curPkg == "" && curUID == "" {
			return
		}
		if curOpSeenTS != nil && curOpSeenTS[tMs] {
			return
		}
		if curOpSeenTS != nil {
			curOpSeenTS[tMs] = true
		}

		idx++
		ts := time.UnixMilli(tMs).UTC()
		refPkg := curPkg
		if refPkg == "" {
			refPkg = "uid:" + curUID
		}
		ref := fmt.Sprintf("appops:%d:%s:op%d", idx, refPkg, curOpCode)
		summary := fmt.Sprintf("Android AppOps access pkg=%s uid=%s op=%s(%d) at %s",
			curPkg, curUID, curOpName, curOpCode, ts.Format(time.RFC3339))

		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactAndroidDatabase,
			EventType:       EventAndroidAppOpsAccess,
			ProcessName:     curPkg,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":       "android",
				"record_kind":    "appops_access",
				"package_name":   curPkg,
				"uid":            curUID,
				"op_code":        strconv.Itoa(curOpCode),
				"op_name":        curOpName,
				"access_time_ms": strconv.FormatInt(tMs, 10),
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}

	for {
		tok, err := dec.Token()
		if err != nil || len(res.Events) >= maxEventsPerRun {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "pkg":
				for _, a := range t.Attr {
					if strings.EqualFold(a.Name.Local, "n") || strings.EqualFold(a.Name.Local, "name") {
						curPkg = strings.TrimSpace(a.Value)
					}
				}
			case "uid":
				for _, a := range t.Attr {
					if strings.EqualFold(a.Name.Local, "n") || strings.EqualFold(a.Name.Local, "name") {
						curUID = strings.TrimSpace(a.Value)
					}
				}
			case "op":
				inOp = true
				curOpValid = false
				curOpName = ""
				curOpCode = -1
				curOpSeenTS = make(map[int64]bool)

				var opAttr string
				var opTimes []int64
				for _, a := range t.Attr {
					switch strings.ToLower(a.Name.Local) {
					case "n":
						opAttr = strings.TrimSpace(a.Value)
					case "t", "tp", "tt", "tf", "tb", "tc":
						if tMs, err := strconv.ParseInt(strings.TrimSpace(a.Value), 10, 64); err == nil && tMs > minAppOpsEpochMs {
							opTimes = append(opTimes, tMs)
						}
					}
				}
				if code, err := strconv.Atoi(opAttr); err == nil {
					if name, ok := securityAppOps[code]; ok {
						curOpCode = code
						curOpName = name
						curOpValid = true
					}
				}
				// Legacy Android (< 10) stores access time directly on <op t="..." / tp / tt / tf / tb / tc="...">.
				if curOpValid {
					for _, tMs := range opTimes {
						emit(tMs)
					}
				}
			case "st":
				if !inOp || !curOpValid {
					continue
				}
				// Android 10+ stores access time on child <st ... t="..."/> elements.
				for _, a := range t.Attr {
					if strings.EqualFold(a.Name.Local, "t") {
						if tMs, err := strconv.ParseInt(strings.TrimSpace(a.Value), 10, 64); err == nil && tMs > minAppOpsEpochMs {
							emit(tMs)
						}
					}
				}
			}
		case xml.EndElement:
			switch strings.ToLower(t.Name.Local) {
			case "op":
				inOp = false
				curOpValid = false
				curOpSeenTS = nil
			case "uid":
				curUID = ""
			case "pkg":
				curPkg = ""
			}
		}
	}
	return res, nil
}
