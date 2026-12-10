package regpersist

import (
	"encoding/json"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/regf"
)

const desktopParserName = "regpersist@1"

// ExtractDesktopEvents inspects Control Panel\Desktop inside an NTUSER.DAT /
// user registry hive and emits:
//   - model.EventRegistryPersistence for a non-empty SCRNSAVE.EXE value,
//     carrying sibling ScreenSaveActive and ScreenSaveTimeOut metadata when
//     present and anchored to the key's LastWriteTime.
//   - model.EventRegistryKeyLastWrite (a non-persistence registry observation)
//     for a non-empty Wallpaper value, anchored to the key's LastWriteTime.
//
// Hives without a Control Panel\Desktop key (such as SYSTEM or SOFTWARE) are
// clean no-ops returning nil slices.
func ExtractDesktopEvents(h *regf.Hive, host, user string) ([]model.Event, []model.RawEvidence) {
	if h == nil {
		return nil, nil
	}
	k, err := h.OpenKey(`Control Panel\Desktop`)
	if err != nil {
		return nil, nil
	}
	return ExtractDesktopKeyEvents(k, "HKCU", host, user)
}

// ExtractDesktopKeyEvents extracts screensaver persistence and wallpaper
// observation events from a parsed Control Panel\Desktop registry key.
func ExtractDesktopKeyEvents(k regf.Key, rootPrefix, host, user string) ([]model.Event, []model.RawEvidence) {
	prefix := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(rootPrefix), "/", `\`), `\`)
	if prefix == "" {
		prefix = "HKCU"
	}
	keyPath := prefix + `\Control Panel\Desktop`

	var (
		scrnsaveVal, activeVal, timeoutVal, wallpaperVal regf.Value
		hasScrnsave, hasActive, hasTimeout, hasWallpaper bool
	)
	for _, v := range k.Values {
		switch strings.ToLower(strings.TrimSpace(v.Name)) {
		case "scrnsave.exe":
			scrnsaveVal, hasScrnsave = v, true
		case "screensaveactive":
			activeVal, hasActive = v, true
		case "screensavetimeout":
			timeoutVal, hasTimeout = v, true
		case "wallpaper":
			wallpaperVal, hasWallpaper = v, true
		}
	}

	var events []model.Event
	var raws []model.RawEvidence

	ts := k.LastWrite.UTC()
	lastWriteStr := ""
	if !k.LastWrite.IsZero() {
		lastWriteStr = ts.Format("2006-01-02T15:04:05Z")
	}

	if hasScrnsave {
		data := strings.TrimSpace(scrnsaveVal.String())
		if data != "" {
			fullPath := keyPath + `\SCRNSAVE.EXE`
			bounded := truncateDesktopValue(data, 1024)
			extra := map[string]string{
				"persistence_category":      "screensaver",
				"registry_persistence_type": string(KindScreensaver),
				"value_name":                "SCRNSAVE.EXE",
				"value_data":                bounded,
				"registry_key":              keyPath,
				"registry_value_name":       "SCRNSAVE.EXE",
				"registry_value_data":       bounded,
				"registry_value_type":       scrnsaveVal.TypeName(),
			}
			if lastWriteStr != "" {
				extra["registry_last_write"] = lastWriteStr
			}
			var activeStr, timeoutStr string
			if hasActive {
				if s := strings.TrimSpace(activeVal.String()); s != "" {
					activeStr = truncateDesktopValue(s, 64)
					extra["screensave_active"] = activeStr
				}
			}
			if hasTimeout {
				if s := strings.TrimSpace(timeoutVal.String()); s != "" {
					timeoutStr = truncateDesktopValue(s, 64)
					extra["screensave_timeout"] = timeoutStr
				}
			}

			ev := model.Event{
				Timestamp:       ts,
				Host:            host,
				User:            user,
				EventType:       model.EventRegistryPersistence,
				RegistryPath:    fullPath,
				FilePath:        data,
				ProcessName:     normalize.ExecutableFromCommandLine(data),
				ArtifactType:    model.ArtifactRegistryHive,
				Parser:          desktopParserName,
				Confidence:      1.0,
				SourceReference: "key:" + fullPath,
				Extra:           extra,
			}
			rawPayload := map[string]any{
				"key_path":   keyPath,
				"last_write": ts,
				"value_name": "SCRNSAVE.EXE",
				"value_type": scrnsaveVal.TypeName(),
				"value_data": truncateDesktopValue(data, 4096),
			}
			if activeStr != "" {
				rawPayload["screensave_active"] = activeStr
			}
			if timeoutStr != "" {
				rawPayload["screensave_timeout"] = timeoutStr
			}
			rawJSON, _ := json.Marshal(rawPayload)
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
		}
	}

	if hasWallpaper {
		data := strings.TrimSpace(wallpaperVal.String())
		if data != "" {
			fullPath := keyPath + `\Wallpaper`
			bounded := truncateDesktopValue(data, 1024)
			extra := map[string]string{
				"value_name":          "Wallpaper",
				"value_data":          bounded,
				"registry_key":        keyPath,
				"registry_value_name": "Wallpaper",
				"registry_value_data": bounded,
				"registry_value_type": wallpaperVal.TypeName(),
				"desktop_setting":     "wallpaper",
			}
			if lastWriteStr != "" {
				extra["registry_last_write"] = lastWriteStr
			}

			ev := model.Event{
				Timestamp:       ts,
				Host:            host,
				User:            user,
				EventType:       model.EventRegistryKeyLastWrite,
				RegistryPath:    fullPath,
				FilePath:        data,
				ArtifactType:    model.ArtifactRegistryHive,
				Parser:          desktopParserName,
				Confidence:      1.0,
				SourceReference: "key:" + fullPath,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"key_path":   keyPath,
				"last_write": ts,
				"value_name": "Wallpaper",
				"value_type": wallpaperVal.TypeName(),
				"value_data": truncateDesktopValue(data, 4096),
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
		}
	}

	return events, raws
}

func truncateDesktopValue(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}
