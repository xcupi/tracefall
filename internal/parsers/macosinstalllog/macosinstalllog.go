// Package macosinstalllog parses two complementary macOS host-configuration and
// software-installation artifacts:
//
//  1. Application Layer Firewall (ALF) preferences:
//     /Library/Preferences/com.apple.alf.plist (both binary bplist00 and XML).
//  2. macOS Installer log:
//     /private/var/log/install.log (and rotated / gzip-compressed variants).
//
// # Forensic and security invariants
//
//   - ALF plist events carry a zero Timestamp (counted in ParseCoverage.Undated)
//     because preference plists are static configuration snapshots; filesystem
//     mtimes are never fabricated as modification times.
//   - Binary reqdata / alias code-signing requirement blobs from com.apple.alf.plist
//     are NEVER emitted in Event.Extra or RawEvidence.
//   - install.log timestamps with explicit numeric timezone offsets (-07, -0700,
//     +0530, etc.) are converted accurately to UTC.
//   - install.log messages are redacted via cmdsem.Redact plus secret-flag
//     scrubbing before storage in Event.Extra or RawEvidence.
package macosinstalllog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/appleplist"
	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName                = "macosinstalllog@1"
	artifactMacOSInstallALF   = "macos_install_alf"
	eventMacOSInstallALFEntry = "macos_install_alf_entry"

	providerALF        = "macOS Application Firewall"
	providerInstallLog = "macOS Installer"

	maxInstallLogBytes  int64 = 64 << 20 // 64 MiB decompressed
	maxInstallLogLines        = 200_000
	maxInstallLogEvents       = 100_000
	maxALFEntries             = 50_000
	sniffDecompressLen        = 8 << 10 // 8 KiB
	maxMessageLen             = 4096

	claimNoteALFState     = "Static com.apple.alf.plist snapshot; records configured macOS Application Firewall global policy without a modification timestamp."
	claimNoteALFException = "Static com.apple.alf.plist snapshot; records configured macOS Application Firewall application/service rule without a creation or last-used timestamp."
	claimNoteInstallLog   = "macOS install.log installer lifecycle entry with timestamp converted from recorded numeric timezone offset to UTC."
)

var (
	// ErrTooLarge indicates the file exceeded safety byte bounds.
	ErrTooLarge = errors.New("macosinstalllog: input exceeds maximum supported size")

	// ErrInvalidALFPlist indicates a valid plist lacking Application Firewall keys.
	ErrInvalidALFPlist = errors.New("macosinstalllog: plist does not contain recognized com.apple.alf keys")

	// ErrInvalidInstallLog indicates a file with no valid macOS install.log records.
	ErrInvalidInstallLog = errors.New("macosinstalllog: input does not match macOS install.log format")
)

var (
	installLogNameRe = regexp.MustCompile(`^(?:macos_)?install\.log(?:\.\d+)?(?:\.gz)?$`)

	// Matches macOS install.log lines:
	// 2026-05-10 14:22:01-07 MacBook-Pro Installer[1234]: Opening package /tmp/a.pkg
	// 2026-05-10 14:22:01-0700 host.example.com installd[512]: PackageKit: ...
	installLogLineRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[+-]\d{2}(?::?\d{2})?|Z))\s+(\S+)\s+([^\[\]:]+?)\[(\d+)\]:\s*(.*)$`)

	installedQuotedRe = regexp.MustCompile(`(?i)\bInstalled\s+"([^"]+)"`)
	pkgPathRe         = regexp.MustCompile(`(?:file://)?((?:/[^\s"'<>#;,\)]+)+\.(?:pkg|mpkg))\b`)
	scriptInDirRe     = regexp.MustCompile(`(?i)(?:Executing|Running)\s+script\s+"?(\.?/?[A-Za-z0-9._-]+)"?\s+in\s+(/[^\s"'<>]+)`)
	scriptAbsPathRe   = regexp.MustCompile(`(/(?:[^\s"'<>]+/)?(?:post|pre)(?:install|flight|upgrade)(?:\.[A-Za-z0-9_-]+)?)`)
	runScriptForRe    = regexp.MustCompile(`(?i)\brun\s+(?:post|pre)(?:install|flight|upgrade)\s+script\s+for\s+([^\s;,]+)`)

	extraRedactions = []struct {
		re   *regexp.Regexp
		repl string
	}{
		{regexp.MustCompile(`(?i)(\bBearer\s+)\S+`), `${1}<redacted>`},
		{regexp.MustCompile(`(?i)((?:--?)(?:api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret|secret[-_]?key|token|secret)[ =])\s*("[^"]*"|'[^']*'|\S+)`), `${1}<redacted>`},
		{regexp.MustCompile(`(?i)(\b[A-Z0-9_]*(?:API_KEY|API_TOKEN|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|PASSWORD|PASSWD|TOKEN|SECRET)=)("[^"]*"|'[^']*'|\S+)`), `${1}<redacted>`},
	}
)

// macOS installer process names accepted by ConfirmContent to guarantee zero
// collision with non-macOS install.log files.
var macOSInstallerProcs = map[string]struct{}{
	"installer":              {},
	"installd":               {},
	"softwareupdated":        {},
	"softwareupdate":         {},
	"package_script_service": {},
	"system_installd":        {},
	"pkgutil":                {},
	"osinstallersetupd":      {},
	"osinstaller":            {},
	"install_monitor":        {},
	"installer progress":     {},
	"installassistant":       {},
	"suhelperd":              {},
}

var alfXMLTokens = [][]byte{
	[]byte("globalstate"),
	[]byte("stealthenabled"),
	[]byte("com.apple.alf"),
	[]byte("exceptions"),
	[]byte("applications"),
}

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser for macOS install.log and com.apple.alf.plist.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new macosinstalllog@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactMacOSInstallALF }

// Detect matches com.apple.alf.plist (case-insensitive basename) and macOS
// install.log (and rotated/.gz variants) under var/log/ or private/var/log/,
// or standalone install.log / macos_install.log. Rejects AppleDouble "._*" files.
func (Parser) Detect(relPath string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if s == "" || strings.HasSuffix(s, "/") {
		return false
	}
	norm := strings.ToLower(strings.TrimLeft(s, "/"))
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if strings.HasPrefix(base, "._") {
		return false
	}

	if base == "com.apple.alf.plist" {
		return true
	}

	if !installLogNameRe.MatchString(base) {
		return false
	}

	// Explicitly named macos_install.log* matches anywhere.
	if strings.HasPrefix(base, "macos_install.log") {
		return true
	}

	// Standalone install.log* at root (no directory prefix).
	if !strings.Contains(norm, "/") {
		return true
	}

	// Scoped to var/log/ or private/var/log/ (including volume prefixes).
	dir := "/" + path.Dir(norm)
	return strings.HasSuffix(dir, "/var/log")
}

// ConfirmContent verifies gzip-transparently (up to 8 KiB) that header matches
// either a com.apple.alf.plist (bplist00 or XML containing ALF keys) or a macOS
// install.log header with known macOS installer processes.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}

	sample := header
	if isGzipMagic(header) {
		decompressed, ok := decompressPrefix(header, sniffDecompressLen)
		if !ok || len(decompressed) == 0 {
			return false
		}
		sample = decompressed
	}

	if appleplist.Sniff(sample) {
		// Binary bplist00 is accepted since Detect already locked the filename
		// to com.apple.alf.plist; XML plists must carry at least one ALF marker.
		if bytes.HasPrefix(sample, []byte("bplist00")) {
			return true
		}
		lower := bytes.ToLower(sample)
		for _, tok := range alfXMLTokens {
			if bytes.Contains(lower, tok) {
				return true
			}
		}
		return false
	}

	return looksLikeMacOSInstallLog(sample)
}

// Parse parses a com.apple.alf.plist or macOS install.log without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses com.apple.alf.plist or macOS install.log (plain or .gz).
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	header, err := readHeaderBytes(absPath, 512)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	normPath := resolveEvidencePath(absPath, ctx.EvidencePath)
	if appleplist.Sniff(header) {
		return parseALFPlist(absPath, normPath)
	}
	return parseInstallLog(absPath, normPath)
}

// ---------- Part A: com.apple.alf.plist ----------

func parseALFPlist(absPath, normPath string) (parsers.ParseResult, error) {
	data, err := readBoundedFile(absPath, appleplist.MaxPlistBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	dict, format, err := appleplist.ParseDict(data)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosinstalllog: parse ALF plist: %w", err)
	}

	if !hasAnyALFKey(dict) {
		return parsers.ParseResult{}, ErrInvalidALFPlist
	}

	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	// 1. Global ALF state event.
	cov.RecordsRead++
	globalStateStr := ""
	globalStateLabel := "unset"
	if _, ok := dict["globalstate"]; ok {
		gs := appleplist.IntVal(dict, "globalstate")
		globalStateStr = strconv.FormatInt(gs, 10)
		globalStateLabel = alfGlobalStateLabel(gs)
	}

	stealthEnabled := appleplist.BoolVal(dict, "stealthenabled")
	loggingEnabled := appleplist.BoolVal(dict, "loggingenabled")
	allowSigned := appleplist.BoolVal(dict, "allowsignedenabled")
	allowDownloadsSigned := false
	if _, ok := dict["allowdownloadsignedenabled"]; ok {
		allowDownloadsSigned = appleplist.BoolVal(dict, "allowdownloadsignedenabled")
	} else if _, ok := dict["allowdownloadssignedenabled"]; ok {
		allowDownloadsSigned = appleplist.BoolVal(dict, "allowdownloadssignedenabled")
	}

	stateExtra := map[string]string{
		"record_kind":                    "alf_state",
		"global_state":                   globalStateStr,
		"global_state_label":             globalStateLabel,
		"stealth_enabled":                strconv.FormatBool(stealthEnabled),
		"logging_enabled":                strconv.FormatBool(loggingEnabled),
		"allow_signed_enabled":           strconv.FormatBool(allowSigned),
		"allow_downloads_signed_enabled": strconv.FormatBool(allowDownloadsSigned),
		"plist_format":                   string(format),
		"claim_note":                     claimNoteALFState,
	}

	stateRef := "alf:state"
	stateEv := model.Event{
		Timestamp:       time.Time{},
		EventType:       eventMacOSInstallALFEntry,
		Provider:        providerALF,
		FilePath:        normPath,
		ArtifactType:    artifactMacOSInstallALF,
		Parser:          parserName,
		SourceReference: stateRef,
		Confidence:      0.95,
		Extra:           stateExtra,
	}
	stateRawObj := map[string]any{
		"source_file":                    normPath,
		"plist_format":                   string(format),
		"record_kind":                    "alf_state",
		"global_state":                   globalStateStr,
		"global_state_label":             globalStateLabel,
		"stealth_enabled":                stealthEnabled,
		"logging_enabled":                loggingEnabled,
		"allow_signed_enabled":           allowSigned,
		"allow_downloads_signed_enabled": allowDownloadsSigned,
	}
	stateRawBytes, _ := json.Marshal(stateRawObj)

	out.Events = append(out.Events, stateEv)
	out.Raw = append(out.Raw, model.RawEvidence{SourceReference: stateRef, Raw: string(stateRawBytes)})
	cov.Mapped++
	cov.Undated++

	emitException := func(section, ref, serviceName, bundleID, appPath string, stateVal int64, hasState bool) bool {
		if len(out.Events) >= maxALFEntries {
			cov.LimitReached = true
			return false
		}
		alfStateStr := ""
		alfStateLbl := "unknown"
		if hasState {
			alfStateStr = strconv.FormatInt(stateVal, 10)
			alfStateLbl = alfRuleStateLabel(stateVal)
		}
		isApple := isAppleALFEntry(bundleID, appPath)

		extra := map[string]string{
			"record_kind":     "alf_exception",
			"alf_section":     section,
			"bundle_id":       bundleID,
			"app_path":        appPath,
			"alf_state":       alfStateStr,
			"alf_state_label": alfStateLbl,
			"is_apple_vendor": strconv.FormatBool(isApple),
			"plist_format":    string(format),
			"claim_note":      claimNoteALFException,
		}
		if serviceName != "" {
			extra["service_name"] = serviceName
		}

		ev := model.Event{
			Timestamp:       time.Time{},
			EventType:       eventMacOSInstallALFEntry,
			Provider:        providerALF,
			ProcessPath:     appPath,
			ProcessName:     normalize.ProcessName(appPath),
			FilePath:        normPath,
			ArtifactType:    artifactMacOSInstallALF,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}

		// Allowlist-only raw summary: reqdata / alias binary blobs are NEVER serialized.
		rawObj := map[string]any{
			"source_file":     normPath,
			"plist_format":    string(format),
			"record_kind":     "alf_exception",
			"alf_section":     section,
			"bundle_id":       bundleID,
			"app_path":        appPath,
			"alf_state":       alfStateStr,
			"alf_state_label": alfStateLbl,
			"is_apple_vendor": isApple,
		}
		if serviceName != "" {
			rawObj["service_name"] = serviceName
		}
		rawBytes, _ := json.Marshal(rawObj)

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
		cov.Mapped++
		cov.Undated++
		return true
	}

	// 2. applications array: [{bundleid, state, reqdata}, ...]
	if apps := appleplist.SliceVal(dict, "applications"); apps != nil {
		for idx, item := range apps {
			if cov.LimitReached {
				break
			}
			cov.RecordsRead++
			entry, ok := item.(map[string]any)
			if !ok {
				cov.Unmapped++
				continue
			}
			bundleID := strings.TrimSpace(firstNonEmpty(
				appleplist.StringVal(entry, "bundleid"),
				appleplist.StringVal(entry, "bundleID"),
			))
			appPath := strings.TrimSpace(appleplist.StringVal(entry, "path"))
			_, hasState := entry["state"]
			stateVal := appleplist.IntVal(entry, "state")
			ref := fmt.Sprintf("alf:application:%d", idx+1)
			if !emitException("applications", ref, "", bundleID, appPath, stateVal, hasState) {
				cov.Unmapped++
				break
			}
		}
	}

	// 3. exceptions array: [{path, state}, ...]
	if excs := appleplist.SliceVal(dict, "exceptions"); excs != nil && !cov.LimitReached {
		for idx, item := range excs {
			if cov.LimitReached {
				break
			}
			cov.RecordsRead++
			entry, ok := item.(map[string]any)
			if !ok {
				cov.Unmapped++
				continue
			}
			appPath := strings.TrimSpace(appleplist.StringVal(entry, "path"))
			bundleID := strings.TrimSpace(appleplist.StringVal(entry, "bundleid"))
			_, hasState := entry["state"]
			stateVal := appleplist.IntVal(entry, "state")
			ref := fmt.Sprintf("alf:exception:%d", idx+1)
			if !emitException("exceptions", ref, "", bundleID, appPath, stateVal, hasState) {
				cov.Unmapped++
				break
			}
		}
	}

	// 4. firewall dictionary: {service_name: {state, proc, servicebundleid}, ...}
	if fw := appleplist.DictVal(dict, "firewall"); fw != nil && !cov.LimitReached {
		keys := make([]string, 0, len(fw))
		for k := range fw {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if cov.LimitReached {
				break
			}
			cov.RecordsRead++
			entry, ok := fw[k].(map[string]any)
			if !ok {
				cov.Unmapped++
				continue
			}
			bundleID := strings.TrimSpace(firstNonEmpty(
				appleplist.StringVal(entry, "servicebundleid"),
				appleplist.StringVal(entry, "bundleid"),
			))
			appPath := strings.TrimSpace(firstNonEmpty(
				appleplist.StringVal(entry, "path"),
				appleplist.StringVal(entry, "proc"),
			))
			_, hasState := entry["state"]
			stateVal := appleplist.IntVal(entry, "state")
			ref := fmt.Sprintf("alf:firewall:%s", k)
			if !emitException("firewall", ref, k, bundleID, appPath, stateVal, hasState) {
				cov.Unmapped++
				break
			}
		}
	}

	out.Coverage = cov
	return out, nil
}

func hasAnyALFKey(dict map[string]any) bool {
	for _, k := range []string{"globalstate", "stealthenabled", "loggingenabled", "applications", "exceptions", "firewall"} {
		if _, ok := dict[k]; ok {
			return true
		}
	}
	return false
}

func alfGlobalStateLabel(state int64) string {
	switch state {
	case 0:
		return "off"
	case 1:
		return "on"
	case 2:
		return "block_all"
	default:
		return "unknown"
	}
}

func alfRuleStateLabel(state int64) string {
	switch state {
	case 0:
		return "allow"
	case 1:
		return "block"
	default:
		return "unknown"
	}
}

func isAppleALFEntry(bundleID, appPath string) bool {
	lowerBundle := strings.ToLower(strings.TrimSpace(bundleID))
	cleanPath := strings.TrimSpace(appPath)

	// Explicitly reject suspicious/untrusted writable paths even if bundleID claims com.apple.*.
	if cleanPath != "" {
		lowerPath := strings.ToLower(cleanPath)
		if strings.HasPrefix(lowerPath, "/tmp/") ||
			strings.HasPrefix(lowerPath, "/private/tmp/") ||
			strings.HasPrefix(lowerPath, "/var/tmp/") ||
			strings.HasPrefix(lowerPath, "/private/var/tmp/") ||
			strings.HasPrefix(lowerPath, "/users/") {
			return false
		}
		if isAppleBinaryPath(cleanPath) {
			return lowerBundle == "" || strings.HasPrefix(lowerBundle, "com.apple.")
		}
		return false
	}
	return strings.HasPrefix(lowerBundle, "com.apple.")
}

func isAppleBinaryPath(p string) bool {
	return strings.HasPrefix(p, "/System/") ||
		strings.HasPrefix(p, "/usr/") ||
		strings.HasPrefix(p, "/Library/Apple/") ||
		strings.HasPrefix(p, "/sbin/") ||
		strings.HasPrefix(p, "/bin/")
}

// ---------- Part B: macOS install.log ----------

type limitReader struct {
	r        io.Reader
	read     int64
	limit    int64
	exceeded bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, ErrTooLarge
	}
	rem := l.limit - l.read + 1
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.exceeded = true
		return 0, ErrTooLarge
	}
	return n, err
}

func parseInstallLog(absPath, normPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	fileReader := bufio.NewReaderSize(f, 64<<10)
	magic, peekErr := fileReader.Peek(2)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		return parsers.ParseResult{}, peekErr
	}

	var src io.Reader = fileReader
	if isGzipMagic(magic) {
		gz, gzErr := gzip.NewReader(fileReader)
		if gzErr != nil {
			return parsers.ParseResult{}, fmt.Errorf("macosinstalllog: gzip open: %w", gzErr)
		}
		gz.Multistream(true)
		defer gz.Close()
		src = gz
	}

	lr := &limitReader{r: src, limit: maxInstallLogBytes}
	br := bufio.NewReaderSize(lr, 64<<10)

	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	lineNo := 0
	nonEmptyLines := 0
	matchedMacOSLines := 0
	filteredNoise := 0

	for {
		rawLine, rerr := br.ReadString('\n')
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			if lr.exceeded || errors.Is(rerr, ErrTooLarge) {
				cov.LimitReached = true
				cov.Notes = append(cov.Notes, fmt.Sprintf("install.log decompressed byte limit (%d bytes) reached", maxInstallLogBytes))
				break
			}
			return parsers.ParseResult{Coverage: cov}, fmt.Errorf("macosinstalllog: read install.log: %w", rerr)
		}
		if rawLine == "" && errors.Is(rerr, io.EOF) {
			break
		}

		lineNo++
		if lineNo > maxInstallLogLines {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("install.log line limit (%d) reached; remaining lines omitted", maxInstallLogLines))
			break
		}

		line := strings.TrimRight(rawLine, "\r\n")
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		if strings.TrimSpace(line) == "" {
			if errors.Is(rerr, io.EOF) {
				break
			}
			continue
		}
		nonEmptyLines++

		m := installLogLineRe.FindStringSubmatch(line)
		if m == nil {
			// Continuation or unstructured line.
			cov.RecordsRead++
			cov.Unmapped++
			if errors.Is(rerr, io.EOF) {
				break
			}
			continue
		}

		ts, ok := parseInstallLogTimestamp(m[1])
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			if errors.Is(rerr, io.EOF) {
				break
			}
			continue
		}

		host := strings.TrimSpace(m[2])
		procName := strings.TrimSpace(m[3])
		pid, _ := strconv.ParseInt(m[4], 10, 64)
		rawMsg := strings.TrimSpace(m[5])

		matchedMacOSLines++
		cov.RecordsRead++

		action, relevant := classifyInstallLogLine(procName, rawMsg)
		if !relevant {
			filteredNoise++
			cov.Unmapped++
			if errors.Is(rerr, io.EOF) {
				break
			}
			continue
		}

		if len(out.Events) >= maxInstallLogEvents {
			cov.LimitReached = true
			cov.Unmapped++
			cov.UnlistedRecords++
			if errors.Is(rerr, io.EOF) {
				break
			}
			continue
		}

		pkgPath, pkgName := extractPackageMetadata(rawMsg)
		redactedMsg := clipUTF8(redactMessage(rawMsg), maxMessageLen)
		redactedLine := clipUTF8(redactMessage(line), maxMessageLen)

		evFilePath := pkgPath
		if evFilePath == "" {
			evFilePath = normPath
		}

		extra := map[string]string{
			"record_kind":    "install_log",
			"install_action": action,
			"process_name":   procName,
			"pid":            strconv.FormatInt(pid, 10),
			"message":        redactedMsg,
			"claim_note":     claimNoteInstallLog,
		}
		if pkgName != "" {
			extra["package_name"] = pkgName
		}
		if pkgPath != "" {
			extra["package_path"] = pkgPath
		}

		ref := fmt.Sprintf("line:%d", lineNo)
		ev := model.Event{
			Timestamp:       ts,
			Host:            host,
			EventType:       eventMacOSInstallALFEntry,
			Provider:        providerInstallLog,
			ProcessName:     procName,
			PID:             pid,
			FilePath:        evFilePath,
			ArtifactType:    artifactMacOSInstallALF,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             redactedLine,
		})
		cov.Mapped++

		if errors.Is(rerr, io.EOF) {
			break
		}
	}

	if nonEmptyLines > 0 && matchedMacOSLines == 0 {
		return parsers.ParseResult{Coverage: cov}, ErrInvalidInstallLog
	}
	if filteredNoise > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("filtered %d routine non-lifecycle install.log lines", filteredNoise))
	}

	out.Coverage = cov
	return out, nil
}

func looksLikeMacOSInstallLog(sample []byte) bool {
	if len(sample) == 0 || bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(sample), "\uFEFF")
	lines := strings.Split(text, "\n")
	checked := 0
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		checked++
		if checked > 32 {
			break
		}
		m := installLogLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if _, ok := parseInstallLogTimestamp(m[1]); !ok {
			continue
		}
		procLower := strings.ToLower(strings.TrimSpace(m[3]))
		if _, ok := macOSInstallerProcs[procLower]; ok {
			return true
		}
	}
	return false
}

func parseInstallLogTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	layouts := []string{
		"2006-01-02 15:04:05-0700",
		"2006-01-02 15:04:05-07",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05Z",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func classifyInstallLogLine(procName, msg string) (string, bool) {
	lower := strings.ToLower(msg)
	procLower := strings.ToLower(procName)

	switch {
	case strings.Contains(lower, "postinstall") ||
		strings.Contains(lower, "preinstall") ||
		strings.Contains(lower, "postflight") ||
		strings.Contains(lower, "preflight") ||
		strings.Contains(lower, "postupgrade") ||
		strings.Contains(lower, "preupgrade") ||
		strings.Contains(lower, "executing script") ||
		strings.Contains(lower, "preparing to execute"):
		return "script_exec", true
	case procLower == "package_script_service" && (strings.Contains(lower, "script") || strings.Contains(lower, "execute") || strings.Contains(lower, "/")):
		return "script_exec", true
	case strings.Contains(lower, "installation failed") ||
		strings.Contains(lower, "install failed") ||
		strings.Contains(lower, "failed to install") ||
		strings.Contains(lower, "pkinstallerrordomain"):
		return "install_failed", true
	case strings.Contains(lower, "install succeeded") ||
		strings.Contains(lower, "installation succeeded") ||
		strings.Contains(lower, "the installer was successful"):
		return "install_succeeded", true
	case installedQuotedRe.MatchString(msg):
		return "package_installed", true
	case strings.Contains(lower, "opening package") ||
		strings.Contains(lower, "opened package") ||
		strings.Contains(lower, "package authoring"):
		return "package_open", true
	case strings.Contains(lower, "configuring"):
		return "configure", true
	case strings.Contains(lower, "extracting") ||
		strings.Contains(lower, "shoving") ||
		strings.Contains(lower, "registered bundle"):
		return "package_extract", true
	case strings.Contains(lower, "installing") ||
		strings.Contains(lower, "pkinstallpackagespecifier") ||
		strings.Contains(lower, "install request"):
		return "package_install", true
	case pkgPathRe.MatchString(msg):
		return "package_reference", true
	default:
		return "", false
	}
}

func extractPackageMetadata(msg string) (pkgPath, pkgName string) {
	if m := installedQuotedRe.FindStringSubmatch(msg); len(m) == 2 {
		pkgName = strings.TrimSpace(m[1])
	}

	if m := pkgPathRe.FindStringSubmatch(msg); len(m) == 2 {
		pkgPath = strings.TrimSpace(m[1])
	} else if m := scriptInDirRe.FindStringSubmatch(msg); len(m) == 3 {
		scriptName := strings.TrimPrefix(strings.TrimSpace(m[1]), "./")
		scriptDir := strings.TrimRight(strings.TrimSpace(m[2]), "/")
		pkgPath = scriptDir + "/" + scriptName
	} else if m := scriptAbsPathRe.FindStringSubmatch(msg); len(m) == 2 {
		pkgPath = strings.TrimSpace(m[1])
	}

	if pkgName == "" {
		if m := runScriptForRe.FindStringSubmatch(msg); len(m) == 2 {
			pkgName = strings.TrimSpace(m[1])
		} else if pkgPath != "" {
			pkgName = path.Base(pkgPath)
		}
	}
	return pkgPath, pkgName
}

// ---------- Helpers ----------

func readHeaderBytes(absPath string, n int) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	readN, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:readN], nil
}

func readBoundedFile(absPath string, limit int64) ([]byte, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%w: %d bytes (limit %d)", ErrTooLarge, st.Size(), limit)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: exceeded %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

func decompressPrefix(header []byte, maxBytes int) ([]byte, bool) {
	gz, err := gzip.NewReader(bytes.NewReader(header))
	if err != nil {
		return nil, false
	}
	defer gz.Close()

	buf := make([]byte, maxBytes)
	n, rerr := io.ReadFull(gz, buf)
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) && n == 0 {
		return nil, false
	}
	return buf[:n], n > 0
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func resolveEvidencePath(absPath, evidencePath string) string {
	if ep := strings.TrimSpace(evidencePath); ep != "" {
		return strings.ReplaceAll(ep, `\`, "/")
	}
	return filepath.ToSlash(absPath)
}

func redactMessage(s string) string {
	if s == "" {
		return ""
	}
	out := cmdsem.Redact(s)
	for _, r := range extraRedactions {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	return out
}

func clipUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
