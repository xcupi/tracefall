// Package regpersist classifies a registry key/value path against the
// fixed set of well-known persistence locations Tracefall recognizes --
// Run/RunOnce keys, Winlogon Shell/Userinit, Image File Execution Options
// (IFEO) debugger hijacking, AppInit_DLLs, and a Windows service's
// ImagePath. It exists so the exact same evidence-backed classification
// applies regardless of which artifact told Tracefall about the key: a
// point-in-time RECmd hive snapshot (internal/parsers/recmd) and a
// real-time Sysmon registry event (internal/parsers/evtxcsv) both call
// Classify rather than each guessing independently, matching
// internal/procclass's precedent of one shared, fixed classification
// table used by more than one caller.
package regpersist

import (
	"strconv"
	"strings"

	"tracefall/internal/procclass"
)

// Kind identifies which known persistence location a registry path
// matched, or KindNone if it isn't one Tracefall recognizes as
// persistence-relevant.
type Kind string

const (
	KindNone             Kind = ""
	KindRunKey           Kind = "run_key"
	KindWinlogon         Kind = "winlogon"
	KindIFEO             Kind = "ifeo"
	KindAppInitDLLs      Kind = "appinit_dlls"
	KindServiceImagePath Kind = "service_image_path"
	KindUACBypass        Kind = "uac_bypass"
	KindLSAPackage       Kind = "lsa_package"
	KindWDigest          Kind = "wdigest"
	KindActiveSetup      Kind = "active_setup"
	KindNetshHelper      Kind = "netsh_helper"
	KindAppCertDLLs      Kind = "appcert_dlls"
	KindPrintMonitor     Kind = "print_monitor"
	KindScreensaver      Kind = "screensaver"
)

// Classify inspects a registry key path (and, for the service ImagePath
// case, the value name) and reports which persistence location it is, if
// any. keyPath is matched case-insensitively, as Windows registry paths
// are.
// winlogonLaunchValues are the Winlogon values Windows uses to start a
// program for the logon session.
var winlogonLaunchValues = map[string]bool{
	"shell": true, "userinit": true, "taskman": true, "appsetup": true,
	"vmapplet": true, "uihost": true, "ginadll": true,
}

func Classify(keyPath, valueName string) Kind {
	lower := strings.ToLower(keyPath)

	switch {
	case strings.Contains(lower, `\microsoft\windows\currentversion\run`):
		// Covers both ...\Run and ...\RunOnce (RunOnce is a prefix match
		// of Run, so no separate case is needed).
		return KindRunKey

	case strings.Contains(lower, `\microsoft\windows nt\currentversion\winlogon`):
		// Only the Winlogon key itself, and only the values that start a
		// program at logon. Its subkeys (GPExtensions, Notify, ...) hold
		// ordinary configuration, and so do its other values.
		if strings.HasSuffix(strings.TrimRight(lower, `\`), `\winlogon`) && winlogonLaunchValues[strings.ToLower(valueName)] {
			return KindWinlogon
		}
		return KindNone

	case strings.Contains(lower, `\microsoft\windows nt\currentversion\image file execution options`):
		// Only a Debugger value directly under a per-executable subkey
		// redirects execution. Mitigation flags such as GlobalFlag or
		// DisableExceptionChainValidation, and the DllNXOptions list, do not.
		rest := lower[strings.Index(lower, `image file execution options`)+len(`image file execution options`):]
		rest = strings.Trim(rest, `\`)
		if rest != "" && !strings.Contains(rest, `\`) && rest != "dllnxoptions" && strings.EqualFold(valueName, "Debugger") {
			return KindIFEO
		}
		return KindNone

	case strings.Contains(lower, `\microsoft\windows nt\currentversion\silentprocessexit\`) && strings.EqualFold(valueName, "MonitorProcess"):
		// A program started when the named process exits: the same
		// redirection as an IFEO debugger.
		return KindIFEO

	case strings.Contains(lower, `\microsoft\windows nt\currentversion\windows`) && strings.EqualFold(valueName, "AppInit_DLLs"):
		return KindAppInitDLLs

	case strings.EqualFold(valueName, "ImagePath") && isServiceKey(lower):
		return KindServiceImagePath

	case isUACBypassLocation(lower, valueName):
		return KindUACBypass

	case isLSAPackageLocation(lower, valueName):
		return KindLSAPackage

	case isWDigestLocation(lower, valueName):
		return KindWDigest

	case isActiveSetupLocation(lower, valueName):
		return KindActiveSetup

	case isNetshHelperLocation(lower, valueName):
		return KindNetshHelper

	case isAppCertDLLsLocation(lower, valueName):
		return KindAppCertDLLs

	case isPrintMonitorLocation(lower, valueName):
		return KindPrintMonitor

	case isScreensaverLocation(lower, valueName):
		return KindScreensaver

	default:
		return KindNone
	}
}

var uacBypassCommandSuffixes = []string{
	`ms-settings\shell\open\command`,
	`mscfile\shell\open\command`,
	`exefile\shell\open\command`,
	`folder\shell\open\command`,
	`appx82a6gwre4fdg3bt635tn5ctqjf8msdd2\shell\open\command`,
}

var uacBypassValues = map[string]bool{
	"":                true,
	"(default)":       true,
	"default":         true,
	"delegateexecute": true,
	"isolatedcommand": true,
}

// isUACBypassLocation reports whether keyPath/valueName targets one of the
// per-user Software\Classes auto-elevation hijack keys (fodhelper/
// ComputerDefaults, eventvwr, sdclt, wsreset). Machine-wide HKLM\SOFTWARE\Classes
// entries are excluded because stock Windows populates exefile, Folder, and
// mscfile handlers there by default.
func isUACBypassLocation(lowerKey, valueName string) bool {
	normKey := strings.TrimRight(strings.ReplaceAll(lowerKey, "/", `\`), `\`)
	if normKey == "" {
		return false
	}
	if strings.HasPrefix(normKey, `hklm\`) ||
		strings.HasPrefix(normKey, `hkey_local_machine\`) ||
		strings.HasPrefix(normKey, `\registry\machine\`) {
		return false
	}
	lowerVal := strings.ToLower(strings.TrimSpace(valueName))
	if matchesUACBypassKey(normKey) && uacBypassValues[lowerVal] {
		return true
	}
	// Sysmon Event 12 (CreateKey) splits "...\Shell\Open\command" into
	// keyPath="...\Shell\Open" and valueName="command".
	if lowerVal == "command" && matchesUACBypassKey(normKey+`\`+lowerVal) {
		return true
	}
	return false
}

func matchesUACBypassKey(normKey string) bool {
	for _, suffix := range uacBypassCommandSuffixes {
		if normKey == suffix ||
			strings.HasSuffix(normKey, `\software\classes\`+suffix) ||
			normKey == `software\classes\`+suffix ||
			strings.HasSuffix(normKey, `_classes\`+suffix) {
			return true
		}
	}
	return false
}

// isServiceKey reports whether lower is a service's own key,
// ...\Services\<name>, not one of its subkeys (Parameters, Enum, ...),
// which can also carry an ImagePath-named value.
func isServiceKey(lower string) bool {
	i := strings.LastIndex(lower, `\services\`)
	if i < 0 {
		return false
	}
	name := strings.Trim(lower[i+len(`\services\`):], `\`)
	return name != "" && !strings.Contains(name, `\`)
}

func normalizeKey(lower string) string {
	return strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(lower), "/", `\`), `\`)
}

var lsaPackageValues = map[string]bool{
	"security packages":       true,
	"authentication packages": true,
	"notification packages":   true,
}

func isLSAPackageLocation(lowerKey, valueName string) bool {
	norm := normalizeKey(lowerKey)
	if !strings.HasSuffix(norm, `\control\lsa`) {
		return false
	}
	return lsaPackageValues[strings.ToLower(strings.TrimSpace(valueName))]
}

func isWDigestLocation(lowerKey, valueName string) bool {
	norm := normalizeKey(lowerKey)
	return strings.HasSuffix(norm, `\control\securityproviders\wdigest`) &&
		strings.EqualFold(strings.TrimSpace(valueName), "UseLogonCredential")
}

func isActiveSetupLocation(lowerKey, valueName string) bool {
	if !strings.EqualFold(strings.TrimSpace(valueName), "StubPath") {
		return false
	}
	norm := normalizeKey(lowerKey)
	const marker = `\microsoft\active setup\installed components\`
	i := strings.Index(norm, marker)
	if i < 0 {
		return false
	}
	sub := strings.Trim(norm[i+len(marker):], `\`)
	return sub != "" && !strings.Contains(sub, `\`)
}

func isNetshHelperLocation(lowerKey, valueName string) bool {
	norm := normalizeKey(lowerKey)
	if !strings.HasSuffix(norm, `\microsoft\netsh`) {
		return false
	}
	val := strings.ToLower(strings.TrimSpace(valueName))
	return val != "" && val != "(default)" && val != "default"
}

func isAppCertDLLsLocation(lowerKey, valueName string) bool {
	norm := normalizeKey(lowerKey)
	if !strings.HasSuffix(norm, `\control\session manager\appcertdlls`) {
		return false
	}
	val := strings.ToLower(strings.TrimSpace(valueName))
	return val != "" && val != "(default)" && val != "default"
}

func isPrintMonitorLocation(lowerKey, valueName string) bool {
	if !strings.EqualFold(strings.TrimSpace(valueName), "Driver") {
		return false
	}
	norm := normalizeKey(lowerKey)
	const marker = `\control\print\monitors\`
	i := strings.Index(norm, marker)
	if i < 0 {
		return false
	}
	sub := strings.Trim(norm[i+len(marker):], `\`)
	return sub != "" && !strings.Contains(sub, `\`)
}

// isScreensaverLocation reports whether keyPath/valueName targets the per-user
// Control Panel\Desktop\SCRNSAVE.EXE screensaver persistence location
// (MITRE ATT&CK T1546.002). Wallpaper and sibling screensaver settings
// (ScreenSaveActive, ScreenSaveTimeOut) are deliberately excluded here.
func isScreensaverLocation(lowerKey, valueName string) bool {
	if !strings.EqualFold(strings.TrimSpace(valueName), "SCRNSAVE.EXE") {
		return false
	}
	norm := normalizeKey(lowerKey)
	if norm == "" {
		return false
	}
	if strings.HasPrefix(norm, `hklm\`) ||
		strings.HasPrefix(norm, `hkey_local_machine\`) ||
		strings.HasPrefix(norm, `\registry\machine\`) {
		return false
	}
	return norm == `control panel\desktop` || strings.HasSuffix(norm, `\control panel\desktop`)
}

// Stock Windows LSA SSP/authentication/notification package names.
var stockLSAPackages = map[string]bool{
	"kerberos":  true,
	"msv1_0":    true,
	"schannel":  true,
	"wdigest":   true,
	"tspkg":     true,
	"pku2u":     true,
	"cloudap":   true,
	"livessp":   true,
	"negoexts":  true,
	"credssp":   true,
	"negotiate": true,
	"sfapm":     true,
	"sampsrv":   true,
	"scecli":    true,
	"rassfm":    true,
	"kdcsvc":    true,
}

// Stock Windows NetSh helper DLLs registered under HKLM\SOFTWARE\Microsoft\NetSh.
var stockNetshHelperDLLs = map[string]bool{
	"authfwcfg.dll":    true,
	"dhcpcmonitor.dll": true,
	"dot3cfg.dll":      true,
	"fwcfg.dll":        true,
	"hnetmon.dll":      true,
	"hvsocket.dll":     true,
	"ifmon.dll":        true,
	"napmontr.dll":     true,
	"netiohlp.dll":     true,
	"netprofm.dll":     true,
	"netsh.exe":        true,
	"nettrace.dll":     true,
	"nshdns.dll":       true,
	"nshhttp.dll":      true,
	"nshipsec.dll":     true,
	"nshwfp.dll":       true,
	"p2pnetsh.dll":     true,
	"peerdistsh.dll":   true,
	"rasmontr.dll":     true,
	"rpcnsh.dll":       true,
	"wcnnetsh.dll":     true,
	"whhelper.dll":     true,
	"wlancfg.dll":      true,
	"wshelper.dll":     true,
	"wwancfg.dll":      true,
}

// Stock Windows Print Monitor driver DLLs.
var stockPrintMonitorDLLs = map[string]bool{
	"localspl.dll": true,
	"tcpmon.dll":   true,
	"usbmon.dll":   true,
	"wsdmon.dll":   true,
	"apmon.dll":    true,
	"appmon.dll":   true,
	"fxsmon.dll":   true,
	"fxst30.dll":   true,
	"pjlmon.dll":   true,
	"win32spl.dll": true,
}

// Stock Windows built-in screensaver binaries under System32/SysWOW64.
var stockScreensaverBins = map[string]bool{
	"scrnsave.scr":         true,
	"bubbles.scr":          true,
	"mystify.scr":          true,
	"ribbons.scr":          true,
	"sstext3d.scr":         true,
	"photoscreensaver.scr": true,
	"logon.scr":            true,
}

// IsBaselinePersistenceValue reports whether valueData represents a stock/default
// Windows configuration for one of the extended persistence locations rather
// than a tampering or persistence lead. Events marked baseline still remain in
// the timeline as forensic evidence, with persistence_lead="false".
func IsBaselinePersistenceValue(kind Kind, valueName, valueData string) bool {
	trimmed := strings.TrimSpace(valueData)
	lower := strings.ToLower(trimmed)

	switch kind {
	case KindWDigest:
		// WDigest UseLogonCredential == 0 disables cleartext credential caching
		// (the Windows 8.1+ / Server 2012 R2+ secure default). Only non-zero
		// values (e.g. 1) enable cleartext credential storage in LSASS.
		if trimmed == "" || lower == `""` {
			return true
		}
		if n, err := parseUintValue(trimmed); err == nil {
			return n == 0
		}
		return false

	case KindLSAPackage:
		// Tokenize multi-string values (REG_MULTI_SZ joined with "; " or CSV
		// space/comma/newline separated) and verify every entry is a stock
		// Windows package.
		tokens := splitLSAPackages(trimmed)
		if len(tokens) == 0 {
			return true
		}
		for _, tok := range tokens {
			norm := strings.TrimSuffix(strings.ToLower(tok), ".dll")
			if norm == "" || norm == `""` {
				continue
			}
			if strings.ContainsAny(norm, `\/`) || !stockLSAPackages[norm] {
				return false
			}
		}
		return true

	case KindAppCertDLLs:
		// Windows ships with no AppCertDlls entries by default; any non-empty
		// value is a strong persistence / DLL-injection lead.
		return trimmed == ""

	case KindNetshHelper:
		if trimmed == "" {
			return true
		}
		if strings.ContainsAny(lower, `\/`) {
			return false
		}
		return stockNetshHelperDLLs[lower]

	case KindPrintMonitor:
		if trimmed == "" {
			return true
		}
		if strings.ContainsAny(lower, `\/`) {
			return false
		}
		return stockPrintMonitorDLLs[lower]

	case KindActiveSetup:
		if trimmed == "" {
			return true
		}
		if procclass.HasSuspiciousPath(trimmed) {
			return false
		}
		for _, bad := range []string{
			"powershell", "pwsh", "mshta", "wscript", "cscript",
			"cmd.exe", "cmd /c", "bitsadmin", "certutil", "curl ", "wget ",
			"http://", "https://", "scrobj", "javascript:", "vbscript:",
		} {
			if strings.Contains(lower, bad) {
				return false
			}
		}
		return true

	case KindScreensaver:
		if trimmed == "" {
			return true
		}
		return isStockScreensaverPath(trimmed)
	}

	return false
}

func isStockScreensaverPath(val string) bool {
	s := strings.TrimSpace(strings.Trim(val, `"`))
	if s == "" || strings.ContainsAny(s, " \t") {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	if !strings.HasSuffix(norm, ".scr") {
		return false
	}
	for _, prefix := range []string{
		`c:\windows\system32\`,
		`c:\windows\syswow64\`,
		`%systemroot%\system32\`,
		`%systemroot%\syswow64\`,
		`%windir%\system32\`,
		`%windir%\syswow64\`,
	} {
		if strings.HasPrefix(norm, prefix) {
			base := norm[len(prefix):]
			return !strings.Contains(base, `\`) && stockScreensaverBins[base]
		}
	}
	if !strings.Contains(norm, `\`) {
		return stockScreensaverBins[norm]
	}
	return false
}

func parseUintValue(s string) (uint64, error) {
	s = strings.TrimSpace(strings.Trim(s, `"`))
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

func splitLSAPackages(s string) []string {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ';' || r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.Trim(strings.TrimSpace(p), `"'`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
