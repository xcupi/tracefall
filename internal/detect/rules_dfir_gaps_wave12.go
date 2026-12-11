package detect

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func dfirGapWave12Rules() []Rule {
	return []Rule{
		removableMediaDocumentAccessRule{},
	}
}

// removableMediaDocumentAccessRule correlates Windows removable USB storage
// drive-letter mappings (SYSTEM\MountedDevices / USBSTOR) with user document,
// archive, or database access on that same removable drive letter recorded in
// Jump Lists, LNK files, or Shellbags (MITRE ATT&CK T1052.001).
type removableMediaDocumentAccessRule struct{}

func (removableMediaDocumentAccessRule) ID() string { return "removable-media-document-access" }

func (removableMediaDocumentAccessRule) Inputs() model.EventFilter {
	return model.EventFilter{
		Types: []string{
			model.EventDeviceActivity,
			model.EventJumpListTargetMetadata,
			model.EventJumpListEntryAccess,
			model.EventLnkTargetAccessed,
			model.EventLnkTargetModified,
			model.EventLnkTargetCreated,
			model.EventShellBagNavigation,
		},
	}
}

var removableMediaDocExts = map[string]bool{
	".doc": true, ".docx": true, ".docm": true,
	".xls": true, ".xlsx": true, ".xlsm": true, ".xlsb": true, ".csv": true,
	".ppt": true, ".pptx": true, ".pdf": true, ".rtf": true, ".odt": true, ".ods": true,
	".zip": true, ".7z": true, ".rar": true, ".tar": true, ".gz": true, ".tgz": true,
	".pst": true, ".ost": true, ".mbox": true, ".eml": true, ".msg": true,
	".kdbx": true, ".sql": true, ".db": true, ".sqlite": true, ".sqlite3": true, ".bak": true,
}

func removableDriveLetterFromDeviceEvent(e model.Event) (drive string, ok bool) {
	if e.EventType != model.EventDeviceActivity {
		return "", false
	}
	if e.Extra["device_source"] != "mounted_devices" {
		return "", false
	}
	dataLow := strings.ToLower(e.Extra["mounted_device_data"])
	if !strings.Contains(dataLow, "usbstor#") {
		return "", false
	}
	dl := strings.ToUpper(strings.TrimSpace(e.Extra["drive_letter"]))
	if len(dl) == 2 && dl[0] >= 'D' && dl[0] <= 'Z' && dl[1] == ':' {
		return dl, true
	}
	return "", false
}

func extractRemovableDriveAndDocPath(e model.Event) (drive, docPath string, ok bool) {
	candidates := []string{
		strings.TrimSpace(e.FilePath),
		strings.TrimSpace(e.Extra["target_path"]),
		strings.TrimSpace(e.Extra["resolved_path"]),
		strings.TrimSpace(e.Extra["local_base_path"]),
	}
	for _, p := range candidates {
		if len(p) < 4 {
			continue
		}
		if p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
			continue
		}
		dl := strings.ToUpper(p[:2])
		if dl[0] < 'D' || dl[0] > 'Z' {
			continue
		}
		norm := strings.ReplaceAll(p, `\`, "/")
		ext := strings.ToLower(path.Ext(norm))
		if removableMediaDocExts[ext] {
			return dl, p, true
		}
	}
	return "", "", false
}

func (r removableMediaDocumentAccessRule) Evaluate(events []model.Event) []model.Finding {
	type usbMount struct {
		caseID string
		drive  string
		events []model.Event
	}
	mountsByCaseDrive := map[string]*usbMount{}
	for _, e := range byType(events, model.EventDeviceActivity) {
		dl, ok := removableDriveLetterFromDeviceEvent(e)
		if !ok {
			continue
		}
		k := e.CaseID + "|" + dl
		m := mountsByCaseDrive[k]
		if m == nil {
			m = &usbMount{caseID: e.CaseID, drive: dl}
			mountsByCaseDrive[k] = m
		}
		m.events = append(m.events, e)
	}
	if len(mountsByCaseDrive) == 0 {
		return nil
	}

	type accessGroup struct {
		caseID string
		drive  string
		docs   map[string]bool
		events []model.Event
	}
	groups := map[string]*accessGroup{}
	for _, e := range events {
		switch e.EventType {
		case model.EventJumpListTargetMetadata, model.EventJumpListEntryAccess,
			model.EventLnkTargetAccessed, model.EventLnkTargetModified, model.EventLnkTargetCreated,
			model.EventShellBagNavigation:
		default:
			continue
		}
		dl, docPath, ok := extractRemovableDriveAndDocPath(e)
		if !ok {
			continue
		}
		k := e.CaseID + "|" + dl
		if mountsByCaseDrive[k] == nil {
			continue
		}
		g := groups[k]
		if g == nil {
			g = &accessGroup{caseID: e.CaseID, drive: dl, docs: map[string]bool{}}
			groups[k] = g
		}
		g.docs[strings.ToLower(strings.ReplaceAll(docPath, `\`, "/"))] = true
		g.events = append(g.events, e)
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		mount := mountsByCaseDrive[k]
		docNames := make([]string, 0, len(g.docs))
		for dp := range g.docs {
			docNames = append(docNames, path.Base(dp))
		}
		sort.Strings(docNames)
		shown := docNames
		if len(shown) > 5 {
			shown = append(shown[:5], fmt.Sprintf("(+%d more)", len(docNames)-5))
		}

		sev := model.SeverityMedium
		if len(docNames) >= 2 {
			sev = model.SeverityHigh
		}

		supporting := make([]model.Event, 0, len(mount.events)+len(g.events))
		supporting = append(supporting, mount.events...)
		supporting = append(supporting, g.events...)
		if len(supporting) > 20 {
			supporting = supporting[:20]
		}

		title := fmt.Sprintf("Removable USB drive %s document/archive access (%d distinct file(s))", g.drive, len(docNames))
		desc := fmt.Sprintf(
			"Windows MountedDevices mapped removable USB mass-storage device(s) to drive letter %s, and shell/Jump List artifacts record user access to %d distinct document/archive file(s) on %s (%s). Accessing corporate documents directly from removable USB media is a primary indicator of data staging or physical exfiltration (T1052.001); corroborate with USBSTOR arrival/removal timestamps and file-copy telemetry.",
			g.drive, len(docNames), g.drive, strings.Join(shown, ", "),
		)
		out = append(out, newFinding(
			g.caseID, r.ID(), title, sev, model.ConfidenceMedium,
			desc, []string{"T1052.001"}, supporting,
		))
	}
	return out
}
