package detect

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"tracefall/internal/model"
)

// Wave 10 Track 10D enterprise DFIR detection rules & FP-exclusion helpers:
//  1. Windows Screensaver Persistence (T1546.002) via Control Panel\Desktop\SCRNSAVE.EXE.
//  2. Enterprise FP suppression for standard Microsoft Office / OneDrive
//     shell\open\command protocol handlers in registry-persistence-extended.

func dfirGapWave10Rules() []Rule {
	return []Rule{
		windowsScreensaverPersistenceRule{},
	}
}

// ---------- 1. Windows Screensaver Persistence (T1546.002) ----------

type windowsScreensaverPersistenceRule struct{}

func (windowsScreensaverPersistenceRule) ID() string {
	return "windows-screensaver-persistence"
}

func (windowsScreensaverPersistenceRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventRegistryPersistence,
		"registry_value_observed",
	}}
}

var screensaverSuspiciousExts = []string{
	".exe", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".com", ".pif", ".dll",
}

var screensaverStagingFragments = []string{
	`\users\`,
	`\temp\`,
	`\programdata\`,
	`\public\`,
	`\appdata\`,
}

func isScreensaverRegistryPath(regPath string) bool {
	norm := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(regPath, "/", `\`)))
	norm = strings.TrimRight(norm, `\`)
	return strings.HasSuffix(norm, `\control panel\desktop\scrnsave.exe`) ||
		norm == `control panel\desktop\scrnsave.exe`
}

func stripSystemScreensaverDir(normLower string) (string, bool) {
	switch {
	case len(normLower) > len(`c:\windows\system32\`) &&
		normLower[0] >= 'a' && normLower[0] <= 'z' &&
		normLower[1:20] == `:\windows\system32\`:
		return normLower[20:], true
	case len(normLower) > len(`c:\windows\syswow64\`) &&
		normLower[0] >= 'a' && normLower[0] <= 'z' &&
		normLower[1:20] == `:\windows\syswow64\`:
		return normLower[20:], true
	case strings.HasPrefix(normLower, `%systemroot%\system32\`):
		return normLower[len(`%systemroot%\system32\`):], true
	case strings.HasPrefix(normLower, `%systemroot%\syswow64\`):
		return normLower[len(`%systemroot%\syswow64\`):], true
	case strings.HasPrefix(normLower, `%windir%\system32\`):
		return normLower[len(`%windir%\system32\`):], true
	case strings.HasPrefix(normLower, `%windir%\syswow64\`):
		return normLower[len(`%windir%\syswow64\`):], true
	case strings.HasPrefix(normLower, `\windows\system32\`):
		return normLower[len(`\windows\system32\`):], true
	case strings.HasPrefix(normLower, `\windows\syswow64\`):
		return normLower[len(`\windows\syswow64\`):], true
	default:
		return "", false
	}
}

func hasNonScrExecutableOrScript(raw string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "/", `\`))
	unquoted := strings.TrimSpace(strings.Trim(norm, `"`))
	prog, args := splitRunTarget(raw)
	progLower := strings.ToLower(strings.TrimSpace(prog))
	argsLower := strings.ToLower(strings.TrimSpace(args))

	for _, ext := range screensaverSuspiciousExts {
		if strings.HasSuffix(unquoted, ext) || strings.HasSuffix(progLower, ext) {
			return true
		}
		// Catch inline invocations such as "cmd.exe /c evil.bat" or "powershell.exe -f run.ps1".
		for _, tok := range strings.Fields(norm) {
			tok = strings.Trim(tok, `"'()`)
			if strings.HasSuffix(tok, ext) {
				return true
			}
		}
		if argsLower != "" && strings.HasSuffix(strings.Trim(argsLower, `"'`), ext) {
			return true
		}
	}
	return false
}

var stockWindowsScreensavers = map[string]bool{
	"scrnsave.scr":         true,
	"bubbles.scr":          true,
	"mystify.scr":          true,
	"photoscreensaver.scr": true,
	"ribbons.scr":          true,
	"sstext3d.scr":         true,
	"ssbezier.scr":         true,
	"ssflwbox.scr":         true,
	"ssmarque.scr":         true,
	"ssmypics.scr":         true,
	"sspipes.scr":          true,
	"ssstars.scr":          true,
	"logon.scr":            true,
}

func isBenignSystemScreensaver(val string) bool {
	raw := strings.TrimSpace(val)
	if raw == "" {
		return false
	}
	if strings.ContainsAny(raw, ";&|`<>^\r\n") || strings.Contains(raw, "..") {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(raw, "/", `\`))
	if len(norm) >= 2 && norm[0] == '"' && norm[len(norm)-1] == '"' {
		norm = strings.TrimSpace(norm[1 : len(norm)-1])
	}
	if strings.Contains(norm, `"`) {
		return false
	}
	for _, frag := range screensaverStagingFragments {
		if strings.Contains(norm, frag) {
			return false
		}
	}
	if hasNonScrExecutableOrScript(raw) {
		return false
	}
	rest, ok := stripSystemScreensaverDir(norm)
	if !ok || rest == "" || strings.Contains(rest, `\`) {
		return false
	}
	return stockWindowsScreensavers[rest]
}

func classifyScreensaverPersistence(val string) (bool, []string) {
	if isBenignSystemScreensaver(val) {
		return false, nil
	}
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(val), "/", `\`))
	var reasons []string
	for _, frag := range screensaverStagingFragments {
		if strings.Contains(norm, frag) {
			reasons = append(reasons, "resides in a user-writable or staging path")
			break
		}
	}
	if hasNonScrExecutableOrScript(val) {
		reasons = append(reasons, "points to a non-.scr executable or script")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "does not point to a standard .scr screensaver under Windows\\System32 or Windows\\SysWOW64")
	}
	return true, reasons
}

func (r windowsScreensaverPersistenceRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range events {
		if e.EventType != model.EventRegistryPersistence && e.EventType != "registry_value_observed" {
			continue
		}
		if !isScreensaverRegistryPath(e.RegistryPath) {
			continue
		}
		val := firstNonEmptyStr(e.Extra["value_data"], e.Extra["registry_value_data"], e.FilePath, e.CommandLine)
		if val == "" {
			continue
		}
		suspicious, reasons := classifyScreensaverPersistence(val)
		if !suspicious {
			continue
		}

		dedupKey := e.CaseID + "|" + strings.ToLower(strings.TrimSpace(e.Host)) + "|" +
			strings.ToLower(strings.TrimSpace(e.RegistryPath)) + "|" + strings.ToLower(strings.TrimSpace(val))
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		title := fmt.Sprintf("Windows screensaver persistence via SCRNSAVE.EXE on %s", orDash(e.Host))
		desc := fmt.Sprintf(
			"Registry screensaver value %s on host %s (user %s) is configured to %q (%s). "+
				"Abusing Control Panel\\Desktop\\SCRNSAVE.EXE establishes event-triggered persistence when the user session goes idle (T1546.002).",
			e.RegistryPath, orDash(e.Host), orDash(e.User), val, strings.Join(reasons, "; "))
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1546.002"}, []model.Event{e},
		))
	}

	sortExtFindings(out)
	return out
}

// ---------- 2. Enterprise FP Exclusion for Office/OneDrive Protocol Handlers ----------

var benignOfficeOneDriveProgIDs = map[string]bool{
	"grvopen":            true,
	"odopen":             true,
	"mssharepointclient": true,
	".loop":              true,
	".whiteboard":        true,
	".note":              true,
	".fluid":             true,
}

var protocolHandlerHijackInterpRe = regexp.MustCompile(`(?i)(?:^|[\s"'\\/])(?:powershell|pwsh|cmd|mshta|wscript|cscript|regsvr32|certutil|bitsadmin|msiexec|python\d*|curl|wget)(?:\.exe)?(?:\s|$|["'])`)

var protocolHandlerSuspiciousPaths = []string{
	`\temp\`,
	`\public\`,
	`\downloads\`,
	`\programdata\`,
	`\appdata\roaming\`,
	`/temp/`,
	`/public/`,
	`/downloads/`,
	`/programdata/`,
}

func extractShellOpenCommandProgID(regPath string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(regPath, "/", `\`)))
	norm = strings.TrimRight(norm, `\`)
	for _, tail := range []string{`\(default)`, `\default`} {
		if strings.HasSuffix(norm, tail) {
			norm = strings.TrimSuffix(norm, tail)
			break
		}
	}
	const openCmdSuffix = `\shell\open\command`
	if !strings.HasSuffix(norm, openCmdSuffix) {
		return "", false
	}
	prefix := strings.TrimSuffix(norm, openCmdSuffix)
	if idx := strings.LastIndex(prefix, `\`); idx >= 0 {
		prefix = prefix[idx+1:]
	}
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return "", false
	}
	return prefix, true
}

func isBenignOfficeOneDriveHandlerTarget(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return true
	}
	if strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") || len(indicatorsIn(s)) > 0 {
		return false
	}
	if protocolHandlerHijackInterpRe.MatchString(s) {
		return false
	}
	lower := strings.ToLower(s)
	for _, frag := range protocolHandlerSuspiciousPaths {
		if strings.Contains(lower, frag) {
			return false
		}
	}

	prog, args := splitRunTarget(s)
	argsLower := strings.ToLower(strings.TrimSpace(args))
	if argsLower != "" {
		if strings.Contains(argsLower, `\users\`) || strings.Contains(argsLower, `/users/`) ||
			strings.Contains(argsLower, "http://") || strings.Contains(argsLower, "https://") ||
			strings.Contains(argsLower, "ftp://") {
			return false
		}
	}

	progTrim := strings.TrimSpace(strings.Trim(prog, `"`))
	if progTrim == "" || progTrim == "%1" {
		return true
	}

	// 1. Verified Microsoft Office executable under Program Files / Program Files (x86).
	progSlash := strings.ToLower(strings.ReplaceAll(progTrim, `\`, "/"))
	if pf, isPF := stripProgramFilesPrefix(progSlash); isPF {
		if (strings.HasPrefix(pf, "microsoft office/") || strings.HasPrefix(pf, "common files/microsoft shared/")) &&
			strings.HasSuffix(progSlash, ".exe") {
			return true
		}
	}

	// 2. Verified Microsoft OneDrive binary (per-user LocalAppData or Program Files).
	if isVerifiedOneDriveBinaryPath(progTrim, "onedrive.exe") {
		return true
	}

	// 3. Benign stock Windows system shell handlers.
	if isBenignSystemShellHandler(progSlash, argsLower) {
		return true
	}

	return false
}

func isBenignSystemShellHandler(progSlash, argsLower string) bool {
	base := path.Base(progSlash)
	rest := progSlash
	switch {
	case strings.HasPrefix(rest, "/??/"):
		rest = rest[4:]
	case strings.HasPrefix(rest, "//?/"):
		rest = rest[4:]
	}
	switch {
	case strings.HasPrefix(rest, "%systemroot%/"):
		rest = "windows/" + rest[len("%systemroot%/"):]
	case strings.HasPrefix(rest, "%windir%/"):
		rest = "windows/" + rest[len("%windir%/"):]
	case len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/':
		rest = rest[3:]
	default:
		rest = strings.TrimPrefix(rest, "/")
	}

	switch base {
	case "explorer.exe":
		return rest == "explorer.exe" || rest == "windows/explorer.exe"
	case "openwith.exe", "launchwinapp.exe", "shell32.dll":
		return rest == "windows/system32/"+base || rest == "windows/syswow64/"+base
	case "rundll32.exe":
		if rest != "windows/system32/rundll32.exe" && rest != "windows/syswow64/rundll32.exe" {
			return false
		}
		return strings.HasPrefix(argsLower, "url.dll,fileprotocolhandler") ||
			strings.HasPrefix(argsLower, "shell32.dll,openas_rundll")
	default:
		return false
	}
}

// isBenignOfficeOneDriveProtocolHandler suppresses enterprise false positives in
// registry-persistence-extended for standard Microsoft Office / OneDrive protocol
// and file handlers (grvopen, odopen, mssharepointclient, .loop, .whiteboard,
// .note, .fluid) when their command target points to verified Microsoft Office,
// OneDrive.exe, a benign stock Windows shell handler, or is empty. Any hijack
// targeting script interpreters or staging paths is NOT suppressed.
func isBenignOfficeOneDriveProtocolHandler(e model.Event) bool {
	progID, ok := extractShellOpenCommandProgID(e.RegistryPath)
	if !ok || !benignOfficeOneDriveProgIDs[progID] {
		return false
	}

	candidates := []string{
		strings.TrimSpace(e.FilePath),
		strings.TrimSpace(e.CommandLine),
		strings.TrimSpace(e.Extra["value_data"]),
		strings.TrimSpace(e.Extra["registry_value_data"]),
	}
	hasAny := false
	for _, c := range candidates {
		if c == "" {
			continue
		}
		hasAny = true
		if !isBenignOfficeOneDriveHandlerTarget(c) {
			return false
		}
	}
	if !hasAny {
		return true
	}
	return true
}
