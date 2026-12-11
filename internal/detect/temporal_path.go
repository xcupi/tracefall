package detect

import (
	"regexp"
	"strings"
	"tracefall/internal/model"
	"unicode"
)

const temporalLowPerTargetCap = 3

var controlSetSegmentRe = regexp.MustCompile(`\\controlset\d+\\`)

// temporalTargetPath compares only literal full Windows target paths. It does
// not parse command lines, expand environment variables, resolve short names,
// clean dot segments, or infer filesystem/content identity.
func temporalTargetPath(e model.Event) (string, bool) {
	target := strings.ToLower(e.ProcessName)
	path := temporalFullPath(e.ProcessPath)
	if path != "" && model.LastElement(path) != target {
		return "", true
	}
	// Scheduled-task FilePath is the source XML, not its configured action.
	// Other FilePath values are usable only when they explicitly name the target.
	file := ""
	if e.EventType != model.EventScheduledTaskCreate && model.LastElement(e.FilePath) == target {
		file = temporalFullPath(e.FilePath)
	}
	if path != "" && file != "" && path != file {
		return "", true
	}
	if path != "" {
		return path, false
	}
	return file, false
}

func temporalFullPath(raw string) string {
	p := strings.ReplaceAll(raw, "/", `\`)
	if strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return ""
	}
	if strings.TrimSpace(p) != p || strings.ContainsAny(p, "\"%*?\x00\r\n\t") {
		return ""
	}
	drive := len(p) > 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && p[2] == '\\'
	unc := strings.HasPrefix(p, `\\`) && len(strings.Split(p[2:], `\`)) >= 3
	if !drive && !unc {
		return ""
	}
	rest := p
	if drive {
		rest = p[3:]
	} else {
		rest = p[2:]
	}
	if strings.Contains(rest, ":") {
		return ""
	}
	for _, segment := range strings.Split(rest, `\`) {
		if segment == "" || segment == "." || segment == ".." || strings.HasSuffix(segment, " ") || strings.HasSuffix(segment, ".") {
			return ""
		}
	}
	return strings.ToLower(p)
}

// isRoutineWindowsSvchostService reports whether a service persistence event
// matches a stock Windows service host entry ("%SystemRoot%\System32\svchost.exe
// -k <group>" and standard System32/SysWOW64 variants with only standard -k/-p/-s
// flags). Routine Windows service snapshots frequently share key timestamps near
// svchost.exe Prefetch/process starts and would otherwise generate dozens of
// duplicate low-confidence temporal findings.
func isRoutineWindowsSvchostService(p model.Event) bool {
	if strings.ToLower(strings.TrimSpace(p.ProcessName)) != "svchost.exe" {
		return false
	}
	isService := p.EventType == model.EventServiceInstall ||
		(p.EventType == model.EventRegistryPersistence && strings.EqualFold(p.Extra["registry_persistence_type"], "service_image_path"))
	if !isService {
		return false
	}
	if pp := strings.TrimSpace(p.ProcessPath); pp != "" {
		if !isStandardWindowsSvchostPath(pp) {
			return false
		}
	}

	candidates := []string{p.FilePath, p.CommandLine, p.Extra["registry_value_data"]}
	sawValidArgs := false
	for _, raw := range candidates {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		exe, args := splitWindowsImagePath(raw)
		if !isStandardWindowsSvchostPath(exe) {
			return false
		}
		if args != "" {
			if !isRoutineSvchostArgs(args) {
				return false
			}
			sawValidArgs = true
		}
	}
	return sawValidArgs
}

func splitWindowsImagePath(raw string) (exe, args string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end]), strings.TrimSpace(s[2+end:])
		}
		return strings.Trim(s, `"`), ""
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
	}
	return s, ""
}

func isStandardWindowsSvchostPath(raw string) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(strings.Trim(raw, `"`)), "/", `\`))
	p = strings.TrimPrefix(p, `\??\`)
	switch p {
	case `%systemroot%\system32\svchost.exe`,
		`%windir%\system32\svchost.exe`,
		`\systemroot\system32\svchost.exe`,
		`c:\windows\system32\svchost.exe`,
		`%systemroot%\syswow64\svchost.exe`,
		`%windir%\syswow64\svchost.exe`,
		`\systemroot\syswow64\svchost.exe`,
		`c:\windows\syswow64\svchost.exe`:
		return true
	default:
		return false
	}
}

func isRoutineSvchostArgs(args string) bool {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return false
	}
	hasGroup := false
	for i := 0; i < len(fields); i++ {
		flag := strings.ToLower(fields[i])
		switch flag {
		case "-k", "/k":
			if i+1 >= len(fields) || !isSafeSvchostIdent(fields[i+1]) {
				return false
			}
			hasGroup = true
			i++
		case "-s", "/s":
			if i+1 >= len(fields) || !isSafeSvchostIdent(fields[i+1]) {
				return false
			}
			i++
		case "-p", "/p":
			continue
		default:
			return false
		}
	}
	return hasGroup
}

func isSafeSvchostIdent(tok string) bool {
	if tok == "" || tok[0] == '-' || tok[0] == '/' {
		return false
	}
	for _, r := range tok {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// temporalPersistenceDedupKey identifies one persistence slot on a host so
// repeated control-set copies or identical writes do not emit duplicate
// temporal findings for the same (host, process, mechanism, service/key).
func temporalPersistenceDedupKey(caseID, resolvedHost, target, mechanism string, p model.Event) string {
	slot := temporalPersistenceSlot(p)
	return strings.Join([]string{caseID, resolvedHost, target, mechanism, slot}, "\x00")
}

func temporalPersistenceSlot(p model.Event) string {
	switch p.EventType {
	case model.EventServiceInstall:
		for _, v := range []string{p.Extra["service_name"], normalizeControlSetPath(p.RegistryPath), p.FilePath} {
			if s := strings.ToLower(strings.TrimSpace(v)); s != "" {
				return s
			}
		}
		return ""
	case model.EventScheduledTaskCreate:
		for _, v := range []string{p.Extra["task_name"], p.FilePath} {
			if s := strings.ToLower(strings.TrimSpace(v)); s != "" {
				return s
			}
		}
		return ""
	default:
		if reg := normalizeControlSetPath(p.RegistryPath); reg != "" {
			val := strings.ToLower(strings.TrimSpace(p.Extra["value_name"]))
			if val == "" {
				val = strings.ToLower(strings.TrimSpace(p.Extra["registry_value_name"]))
			}
			if val != "" && !strings.HasSuffix(reg, `\`+val) {
				reg += `\` + val
			}
			return reg
		}
		for _, v := range []string{p.Extra["value_name"], p.Extra["registry_value_name"], p.Extra["service_name"], p.FilePath} {
			if s := strings.ToLower(strings.TrimSpace(v)); s != "" {
				return s
			}
		}
		return ""
	}
}

func normalizeControlSetPath(raw string) string {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "/", `\`))
	if p == "" {
		return ""
	}
	return controlSetSegmentRe.ReplaceAllString(p, `\currentcontrolset\`)
}

// isRoutineBaselinePersistence suppresses low-value execution-persistence
// temporal pairings for stock OS / hypervisor / official vendor updater entries
// located strictly in protected OS or Program Files paths with benign arguments.
func isRoutineBaselinePersistence(p model.Event) bool {
	if p.EventType == model.EventRegistryRunKey {
		valData := strings.TrimSpace(firstNonEmptyStr(p.Extra["value_data"], p.Extra["registry_value_data"], p.FilePath, p.CommandLine))
		if isBenignOneDriveCleanupRunKey(valData) ||
			isBenignOneDriveAutoStartRunKey(valData) ||
			isBenignTeamsAutoStartRunKey(valData) ||
			isBenignEdgeUpdateAutoStartRunKey(valData) ||
			isBenignEnterpriseTrayRunKey(valData) {
			return true
		}
		return false
	}

	isService := p.EventType == model.EventServiceInstall ||
		(p.EventType == model.EventRegistryPersistence && strings.EqualFold(p.Extra["registry_persistence_type"], "service_image_path"))
	if !isService {
		return false
	}

	raw := strings.TrimSpace(firstNonEmptyStr(p.Extra["registry_value_data"], p.Extra["value_data"], p.CommandLine, p.FilePath))
	if raw == "" || strings.ContainsAny(raw, ";&|`<>^\r\n") || strings.Contains(raw, "..") {
		return false
	}
	exe, args := splitWindowsImagePath(raw)
	if !isBenignSimpleSwitchArgs(args) {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(strings.Trim(strings.TrimSpace(exe), `"`), `\`, "/"))
	if norm == "" || strings.Contains(norm, "..") || strongUserWritablePath(exe) {
		return false
	}
	inProgramFiles := func(s string) bool {
		if strings.HasPrefix(s, "%programfiles%/") || strings.HasPrefix(s, "%programfiles(x86)%/") {
			return true
		}
		if len(s) >= 3 && s[0] >= 'a' && s[0] <= 'z' && s[1] == ':' {
			rest := s[2:]
			return strings.HasPrefix(rest, "/program files/") || strings.HasPrefix(rest, "/program files (x86)/")
		}
		return false
	}
	inWindowsServicing := func(s string) bool {
		if strings.HasPrefix(s, "%windir%/servicing/") || strings.HasPrefix(s, "%systemroot%/servicing/") {
			return true
		}
		if len(s) >= 3 && s[0] >= 'a' && s[0] <= 'z' && s[1] == ':' {
			return strings.HasPrefix(s[2:], "/windows/servicing/")
		}
		return false
	}
	inWindowsSystem32 := func(s string) bool {
		if strings.HasPrefix(s, "%windir%/system32/") || strings.HasPrefix(s, "%systemroot%/system32/") || strings.HasPrefix(s, "system32/") {
			return true
		}
		if len(s) >= 3 && s[0] >= 'a' && s[0] <= 'z' && s[1] == ':' {
			return strings.HasPrefix(s[2:], "/windows/system32/")
		}
		return false
	}
	inDefenderPlatform := func(s string) bool {
		if strings.Contains(s, "/programdata/microsoft/windows defender/platform/") ||
			strings.Contains(s, "/program files/windows defender/") ||
			strings.HasPrefix(s, "%programfiles%/windows defender/") {
			return true
		}
		return false
	}
	base := norm
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		base = norm[idx+1:]
	}
	switch base {
	case "trustedinstaller.exe":
		return inWindowsServicing(norm)
	case "vmtoolsd.exe":
		return inProgramFiles(norm) && strings.Contains(norm, "/vmware/vmware tools/vmtoolsd.exe")
	case "vm3dservice.exe":
		return inWindowsSystem32(norm) || (inProgramFiles(norm) && strings.Contains(norm, "/vmware/"))
	case "updater.exe":
		return inProgramFiles(norm) && (strings.Contains(norm, "/google/googleupdater/") || strings.Contains(norm, "/microsoft/edgeupdate/"))
	case "microsoftedgeupdate.exe":
		return inProgramFiles(norm) && strings.Contains(norm, "/microsoft/edgeupdate/")
	case "msmpeng.exe", "mpdefendercoreservice.exe":
		return inDefenderPlatform(norm)
	case "securityhealthservice.exe":
		return inWindowsSystem32(norm)
	case "dllhost.exe":
		return inWindowsSystem32(norm) && strings.HasPrefix(strings.ToLower(strings.TrimSpace(args)), "/processid:{")
	default:
		return false
	}
}
