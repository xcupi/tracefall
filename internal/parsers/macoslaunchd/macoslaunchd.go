// Package macoslaunchd parses macOS persistence property lists:
//
//  1. LaunchAgents and LaunchDaemons (/Library/LaunchAgents, /Library/LaunchDaemons,
//     /System/Library/LaunchAgents, /System/Library/LaunchDaemons,
//     /Users/<user>/Library/LaunchAgents)
//  2. SystemExtensions database (/Library/SystemExtensions/db.plist and
//     com.apple.system_extension*.plist)
//  3. LoginItems (com.apple.loginitems*.plist and LoginItems/*.plist)
//
// # Forensic and security invariants
//
//   - All emitted events carry a zero Timestamp (static configuration snapshots;
//     filesystem mtimes are never fabricated as installation or execution times).
//   - EnvironmentVariables values are NEVER copied into Event.Extra or RawEvidence,
//     except for DYLD_INSERT_LIBRARIES (a high-signal dylib injection indicator).
//     All other environment variables are represented strictly by their sorted key
//     names in env_var_keys to prevent accidental secret or API token leakage.
//   - ProgramArguments and constructed command lines are redacted via cmdsem.Redact
//     plus secret-flag scrubbing before populating Event.CommandLine, Event.Extra,
//     or RawEvidence.
package macoslaunchd

import (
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

	"tracefall/internal/appleplist"
	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "macoslaunchd@1"
	provider   = "macOS Launchd"

	claimNoteLaunchd = "Static launchd plist snapshot; records configured persistence properties without installation or execution timestamps."
	claimNoteSysExt  = "Static macOS SystemExtensions db.plist snapshot; records registered/staged extension state without activation or execution timestamps."
	claimNoteLogin   = "Static macOS LoginItems plist snapshot; records configured user login items without creation or launch timestamps."
)

// maxEvents bounds expansion from multi-entry plists (SystemExtensions / LoginItems).
var maxEvents = 50000

var (
	// ErrTooLarge indicates the plist exceeds appleplist.MaxPlistBytes.
	ErrTooLarge = errors.New("macoslaunchd: plist exceeds maximum supported size")

	// ErrInvalidPlist indicates a valid plist that does not match launchd,
	// SystemExtensions, or LoginItems structure.
	ErrInvalidPlist = errors.New("macoslaunchd: plist is not a recognized launchd, SystemExtensions, or LoginItems structure")
)

var extraCommandRedactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	// Bearer / Authorization tokens in CLI arguments.
	{regexp.MustCompile(`(?i)(\bBearer\s+)\S+`), `${1}<redacted>`},
	// Secret-bearing CLI flags (--token, --api-key, --secret, --auth-token, --access-token, --client-secret).
	{regexp.MustCompile(`(?i)((?:--?)(?:api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret|secret[-_]?key|token|secret)[ =])\s*("[^"]*"|'[^']*'|\S+)`), `${1}<redacted>`},
	// Inline KEY=VALUE secret assignments passed inside command arguments.
	{regexp.MustCompile(`(?i)(\b[A-Z0-9_]*(?:API_KEY|API_TOKEN|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|PASSWORD|PASSWD|TOKEN|SECRET)=)("[^"]*"|'[^']*'|\S+)`), `${1}<redacted>`},
}

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser for macOS launchd, SystemExtensions, and LoginItems plists.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new macoslaunchd@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMacOSLaunchd }

// Detect matches macOS LaunchAgents, LaunchDaemons, SystemExtensions db.plist,
// and LoginItems plists strictly by path/filename conventions so unrelated
// plists (dslocal users, Safari, Info.plist, etc.) are never claimed.
func (Parser) Detect(relPath string) bool {
	norm := normalizeLowerPath(relPath)
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if !strings.HasSuffix(base, ".plist") || strings.HasPrefix(base, "._") {
		return false
	}
	p := "/" + norm
	switch {
	case strings.Contains(p, "/launchagents/") || strings.Contains(p, "/launchdaemons/"):
		return true
	case strings.HasSuffix(p, "/systemextensions/db.plist"):
		return true
	case strings.HasPrefix(base, "com.apple.system_extension"):
		return true
	case strings.HasPrefix(base, "com.apple.loginitems"):
		return true
	case strings.Contains(p, "/loginitems/"):
		return true
	default:
		return false
	}
}

// ConfirmContent verifies that the file begins with a binary (bplist00) or XML
// Apple Property List header.
func (Parser) ConfirmContent(header []byte) bool {
	return appleplist.Sniff(header)
}

// Parse parses a macOS persistence plist without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a macOS LaunchAgent, LaunchDaemon, SystemExtensions
// db.plist, or LoginItems plist using ctx.EvidencePath for scope and user attribution.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	data, err := readBoundedFile(absPath, appleplist.MaxPlistBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	dict, format, err := appleplist.ParseDict(data)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macoslaunchd: parse plist: %w", err)
	}

	normPath := resolveEvidencePath(absPath, ctx.EvidencePath)
	lowerPath := "/" + normalizeLowerPath(normPath)
	base := path.Base(lowerPath)

	isSysExtPath := strings.HasSuffix(lowerPath, "/systemextensions/db.plist") ||
		strings.HasPrefix(base, "com.apple.system_extension")
	isLoginItemsPath := strings.HasPrefix(base, "com.apple.loginitems") ||
		strings.Contains(lowerPath, "/loginitems/")

	// Branch A: SystemExtensions (db.plist or dict containing "extensions" slice).
	if isSysExtPath || appleplist.SliceVal(dict, "extensions") != nil {
		return parseSystemExtensions(dict, format, normPath)
	}

	// Branch B: LoginItems (path match or SessionItems / CustomListItems / AutoLaunchedApplicationDictionary).
	if isLoginItemsPath || hasLoginItemsKey(dict) {
		return parseLoginItems(dict, format, normPath, ctx.EvidencePath)
	}

	// Branch C: LaunchAgent / LaunchDaemon.
	return parseLaunchdAgentDaemon(dict, format, normPath, lowerPath, ctx.EvidencePath)
}

// ---------- Branch A: SystemExtensions ----------

func parseSystemExtensions(dict map[string]any, format appleplist.Format, normPath string) (parsers.ParseResult, error) {
	exts := appleplist.SliceVal(dict, "extensions")
	if exts == nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: system extensions plist missing extensions slice", ErrInvalidPlist)
	}

	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rawItem := range exts {
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}
		cov.RecordsRead++
		ext, ok := rawItem.(map[string]any)
		if !ok {
			cov.Unmapped++
			continue
		}

		label := strings.TrimSpace(firstNonEmpty(
			appleplist.StringVal(ext, "identifier"),
			appleplist.StringVal(ext, "bundleIdentifier"),
			appleplist.StringVal(ext, "bundleID"),
		))
		teamID := strings.TrimSpace(firstNonEmpty(
			appleplist.StringVal(ext, "teamID"),
			appleplist.StringVal(ext, "team_id"),
		))
		bundleVersion := extractBundleVersion(ext["bundleVersion"])
		state := strings.TrimSpace(appleplist.StringVal(ext, "state"))
		originPath := extractOriginPath(ext)
		categories := joinNonEmpty(appleplist.StringSlice(ext, "categories"), ",")

		isApple := strings.EqualFold(teamID, "apple") ||
			strings.HasPrefix(strings.ToLower(label), "com.apple.")

		extra := map[string]string{
			"kind":            "system_extension",
			"label":           label,
			"team_id":         teamID,
			"bundle_version":  bundleVersion,
			"state":           state,
			"origin_path":     originPath,
			"categories":      categories,
			"is_apple_vendor": strconv.FormatBool(isApple),
			"plist_format":    string(format),
			"claim_note":      claimNoteSysExt,
		}

		ref := fmt.Sprintf("extension:%d", idx+1)
		ev := model.Event{
			Timestamp:       time.Time{},
			EventType:       model.EventMacOSLaunchdEntry,
			Provider:        provider,
			ProcessPath:     originPath,
			ProcessName:     normalize.ProcessName(originPath),
			FilePath:        normPath,
			ArtifactType:    model.ArtifactMacOSLaunchd,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"source_file":     normPath,
			"plist_format":    string(format),
			"kind":            "system_extension",
			"label":           label,
			"team_id":         teamID,
			"bundle_version":  bundleVersion,
			"state":           state,
			"origin_path":     originPath,
			"categories":      categories,
			"is_apple_vendor": isApple,
		}
		rawBytes, _ := json.Marshal(rawObj)

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func extractBundleVersion(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		short := strings.TrimSpace(appleplist.StringVal(x, "CFBundleShortVersionString"))
		build := strings.TrimSpace(appleplist.StringVal(x, "CFBundleVersion"))
		switch {
		case short != "" && build != "" && short != build:
			return short + " (" + build + ")"
		case short != "":
			return short
		default:
			return build
		}
	default:
		return ""
	}
}

func extractOriginPath(ext map[string]any) string {
	if p := strings.TrimSpace(appleplist.StringVal(ext, "originPath")); p != "" {
		return p
	}
	if u := ext["stagedBundleURL"]; u != nil {
		switch x := u.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				return s
			}
		case map[string]any:
			if rel := strings.TrimSpace(appleplist.StringVal(x, "relative")); rel != "" {
				return rel
			}
		}
	}
	if p := strings.TrimSpace(appleplist.StringVal(ext, "bundlePath")); p != "" {
		return p
	}
	if cd := strings.TrimSpace(appleplist.StringVal(ext, "stagedCdhash")); cd != "" {
		return cd
	}
	return ""
}

// ---------- Branch B: LoginItems ----------

func hasLoginItemsKey(dict map[string]any) bool {
	if appleplist.DictVal(dict, "SessionItems") != nil {
		return true
	}
	if appleplist.SliceVal(dict, "CustomListItems") != nil {
		return true
	}
	if appleplist.SliceVal(dict, "AutoLaunchedApplicationDictionary") != nil {
		return true
	}
	return false
}

func parseLoginItems(dict map[string]any, format appleplist.Format, normPath, evidencePath string) (parsers.ParseResult, error) {
	var items []any
	if si := appleplist.DictVal(dict, "SessionItems"); si != nil {
		items = appleplist.SliceVal(si, "CustomListItems")
	}
	if items == nil {
		items = appleplist.SliceVal(dict, "CustomListItems")
	}
	if items == nil {
		items = appleplist.SliceVal(dict, "AutoLaunchedApplicationDictionary")
	}
	if items == nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: login items plist missing CustomListItems or AutoLaunchedApplicationDictionary", ErrInvalidPlist)
	}

	userName := resolveUserFromPaths(evidencePath, normPath)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rawItem := range items {
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}
		cov.RecordsRead++
		item, ok := rawItem.(map[string]any)
		if !ok {
			cov.Unmapped++
			continue
		}

		label := strings.TrimSpace(firstNonEmpty(
			appleplist.StringVal(item, "Name"),
			appleplist.StringVal(item, "Label"),
		))
		rawProg := strings.TrimSpace(firstNonEmpty(
			appleplist.StringVal(item, "Path"),
			appleplist.StringVal(item, "URL"),
		))
		program := redactCommand(rawProg)
		processPath := program
		if program == "" {
			if alias := appleplist.BytesVal(item, "Alias"); len(alias) > 0 {
				program = fmt.Sprintf("alias(%d bytes)", len(alias))
			} else if bm := appleplist.BytesVal(item, "Bookmark"); len(bm) > 0 {
				program = fmt.Sprintf("bookmark(%d bytes)", len(bm))
			}
		}
		if label == "" && processPath != "" {
			label = path.Base(strings.ReplaceAll(processPath, `\`, "/"))
		}

		isApple := isAppleLoginItem(label, processPath)

		extra := map[string]string{
			"kind":            "login_item",
			"label":           label,
			"program":         program,
			"run_at_load":     "true",
			"is_apple_vendor": strconv.FormatBool(isApple),
			"plist_format":    string(format),
			"scope":           "user",
			"claim_note":      claimNoteLogin,
		}
		if userName != "" {
			extra["user_name"] = userName
		}

		ref := fmt.Sprintf("login_item:%d", idx+1)
		ev := model.Event{
			Timestamp:       time.Time{},
			User:            userName,
			EventType:       model.EventMacOSLaunchdEntry,
			Provider:        provider,
			ProcessPath:     processPath,
			ProcessName:     normalize.ProcessName(processPath),
			FilePath:        normPath,
			ArtifactType:    model.ArtifactMacOSLaunchd,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"source_file":     normPath,
			"plist_format":    string(format),
			"kind":            "login_item",
			"scope":           "user",
			"label":           label,
			"program":         program,
			"run_at_load":     true,
			"is_apple_vendor": isApple,
		}
		if userName != "" {
			rawObj["user_name"] = userName
		}
		rawBytes, _ := json.Marshal(rawObj)

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func isAppleLoginItem(label, programPath string) bool {
	if programPath != "" {
		return isAppleBinaryPath(programPath) &&
			(strings.HasPrefix(strings.ToLower(label), "com.apple.") ||
				strings.HasPrefix(programPath, "/System/") ||
				strings.HasPrefix(programPath, "/Library/Apple/"))
	}
	return strings.HasPrefix(strings.ToLower(label), "com.apple.")
}

// ---------- Branch C: LaunchAgent / LaunchDaemon ----------

func parseLaunchdAgentDaemon(dict map[string]any, format appleplist.Format, normPath, lowerPath, evidencePath string) (parsers.ParseResult, error) {
	label := strings.TrimSpace(appleplist.StringVal(dict, "Label"))
	program := strings.TrimSpace(appleplist.StringVal(dict, "Program"))
	progArgs := appleplist.StringSlice(dict, "ProgramArguments")

	if label == "" && program == "" && len(progArgs) == 0 {
		return parsers.ParseResult{}, fmt.Errorf("%w: launchd plist missing Label, Program, and ProgramArguments", ErrInvalidPlist)
	}

	kind := "launch_agent"
	if strings.Contains(lowerPath, "/launchdaemons/") {
		kind = "launch_daemon"
	}

	pathUser := resolveUserFromPaths(evidencePath, normPath)
	scope := "global"
	if strings.Contains(lowerPath, "/system/library/") {
		scope = "system"
	} else if pathUser != "" {
		scope = "user"
	}

	userName := strings.TrimSpace(appleplist.StringVal(dict, "UserName"))
	if userName == "" {
		userName = pathUser
	}

	programOrArg0 := program
	if programOrArg0 == "" && len(progArgs) > 0 {
		programOrArg0 = strings.TrimSpace(progArgs[0])
	}

	var redactedProgArgs string
	if len(progArgs) > 0 {
		redactedProgArgs = redactCommand(strings.Join(progArgs, " "))
	}

	redactedCmd := redactedProgArgs
	if redactedCmd == "" && program != "" {
		redactedCmd = redactCommand(program)
	}

	runAtLoad := appleplist.BoolVal(dict, "RunAtLoad")
	keepAlive := parseKeepAlive(dict["KeepAlive"])

	_, hasStartInterval := dict["StartInterval"]
	startInterval := ""
	if hasStartInterval {
		startInterval = strconv.FormatInt(appleplist.IntVal(dict, "StartInterval"), 10)
	}

	watchPaths := joinNonEmpty(appleplist.StringSlice(dict, "WatchPaths"), ",")
	workingDir := strings.TrimSpace(appleplist.StringVal(dict, "WorkingDirectory"))
	stdoutPath := strings.TrimSpace(appleplist.StringVal(dict, "StandardOutPath"))
	stderrPath := strings.TrimSpace(appleplist.StringVal(dict, "StandardErrorPath"))

	// Secret-safe EnvironmentVariables handling:
	// NEVER copy arbitrary env var values into Extra or RawEvidence.
	// Extract ONLY DYLD_INSERT_LIBRARIES value and sorted env var key names.
	var dyldInsert string
	var envVarKeys []string
	if envDict := appleplist.DictVal(dict, "EnvironmentVariables"); envDict != nil {
		envVarKeys = make([]string, 0, len(envDict))
		for k := range envDict {
			envVarKeys = append(envVarKeys, k)
		}
		sort.Strings(envVarKeys)
		dyldInsert = strings.TrimSpace(appleplist.StringVal(envDict, "DYLD_INSERT_LIBRARIES"))
	}

	isApple := strings.HasPrefix(strings.ToLower(label), "com.apple.") &&
		isAppleBinaryPath(programOrArg0) &&
		dyldInsert == ""

	extra := map[string]string{
		"kind":            kind,
		"scope":           scope,
		"label":           label,
		"program":         programOrArg0,
		"run_at_load":     strconv.FormatBool(runAtLoad),
		"keep_alive":      strconv.FormatBool(keepAlive),
		"is_apple_vendor": strconv.FormatBool(isApple),
		"plist_format":    string(format),
		"claim_note":      claimNoteLaunchd,
	}
	if redactedProgArgs != "" {
		extra["program_arguments"] = redactedProgArgs
	}
	if redactedCmd != "" {
		extra["command_line"] = redactedCmd
	}
	if hasStartInterval {
		extra["start_interval"] = startInterval
	}
	if watchPaths != "" {
		extra["watch_paths"] = watchPaths
	}
	if userName != "" {
		extra["user_name"] = userName
	}
	if workingDir != "" {
		extra["working_directory"] = workingDir
	}
	if stdoutPath != "" {
		extra["standard_out_path"] = stdoutPath
	}
	if stderrPath != "" {
		extra["standard_error_path"] = stderrPath
	}
	if dyldInsert != "" {
		extra["dyld_insert_libraries"] = dyldInsert
	}
	if len(envVarKeys) > 0 {
		extra["env_var_keys"] = strings.Join(envVarKeys, ",")
	}

	ref := "plist:root"
	ev := model.Event{
		Timestamp:       time.Time{},
		User:            userName,
		EventType:       model.EventMacOSLaunchdEntry,
		Provider:        provider,
		ProcessPath:     programOrArg0,
		ProcessName:     normalize.ProcessName(programOrArg0),
		CommandLine:     redactedCmd,
		FilePath:        normPath,
		ArtifactType:    model.ArtifactMacOSLaunchd,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}

	// Sanitized JSON summary: allowlist-only, redacted arguments, zero raw env var values.
	rawObj := map[string]any{
		"source_file":     normPath,
		"plist_format":    string(format),
		"kind":            kind,
		"scope":           scope,
		"label":           label,
		"program":         programOrArg0,
		"run_at_load":     runAtLoad,
		"keep_alive":      keepAlive,
		"is_apple_vendor": isApple,
	}
	if redactedProgArgs != "" {
		rawObj["program_arguments"] = redactedProgArgs
	}
	if redactedCmd != "" {
		rawObj["command_line"] = redactedCmd
	}
	if hasStartInterval {
		rawObj["start_interval"] = startInterval
	}
	if watchPaths != "" {
		rawObj["watch_paths"] = watchPaths
	}
	if userName != "" {
		rawObj["user_name"] = userName
	}
	if workingDir != "" {
		rawObj["working_directory"] = workingDir
	}
	if stdoutPath != "" {
		rawObj["standard_out_path"] = stdoutPath
	}
	if stderrPath != "" {
		rawObj["standard_error_path"] = stderrPath
	}
	if dyldInsert != "" {
		rawObj["dyld_insert_libraries"] = dyldInsert
	}
	if len(envVarKeys) > 0 {
		rawObj["env_var_keys"] = envVarKeys
	}
	rawBytes, _ := json.Marshal(rawObj)

	cov := &model.ParseCoverage{
		RecordsRead: 1,
		Mapped:      1,
		Undated:     1,
	}

	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw:      []model.RawEvidence{{SourceReference: ref, Raw: string(rawBytes)}},
	}, nil
}

// ---------- Helpers ----------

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

func normalizeLowerPath(p string) string {
	return strings.ToLower(strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"), "/"))
}

func resolveEvidencePath(absPath, evidencePath string) string {
	if ep := strings.TrimSpace(evidencePath); ep != "" {
		return strings.ReplaceAll(ep, `\`, "/")
	}
	return filepath.ToSlash(absPath)
}

func resolveUserFromPaths(evidencePath, normPath string) string {
	if ep := strings.TrimSpace(evidencePath); ep != "" {
		rel := strings.TrimLeft(strings.ReplaceAll(ep, `\`, "/"), "/")
		if u := normalize.UserFromEvidencePath(rel); u != "" && !isNonUserMacOSDir(u) {
			return u
		}
	}
	// Fallback: only match explicit macOS /Users/<user>/Library/ layout so server
	// host directories (e.g. /home/...) are never misattributed as evidence users.
	return extractMacOSUsersLibraryUser(normPath)
}

func extractMacOSUsersLibraryUser(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	parts := strings.Split(s, "/")
	for i := 0; i+2 < len(parts); i++ {
		if strings.EqualFold(parts[i], "Users") && strings.EqualFold(parts[i+2], "Library") {
			u := strings.TrimSpace(parts[i+1])
			if u != "" && !isNonUserMacOSDir(u) {
				return u
			}
		}
	}
	return ""
}

func isNonUserMacOSDir(name string) bool {
	return strings.EqualFold(name, "Shared") ||
		strings.EqualFold(name, "Public") ||
		strings.EqualFold(name, "Default") ||
		strings.EqualFold(name, "Guest")
}

func isAppleBinaryPath(p string) bool {
	return strings.HasPrefix(p, "/System/") ||
		strings.HasPrefix(p, "/usr/") ||
		strings.HasPrefix(p, "/Library/Apple/") ||
		strings.HasPrefix(p, "/sbin/")
}

func parseKeepAlive(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case map[string]any:
		return len(x) > 0
	case int64:
		return x != 0
	case int:
		return x != 0
	case uint64:
		return x != 0
	case string:
		s := strings.TrimSpace(x)
		return strings.EqualFold(s, "true") || s == "1" || strings.EqualFold(s, "yes")
	default:
		return false
	}
}

func redactCommand(cmd string) string {
	if cmd == "" {
		return ""
	}
	out := cmdsem.Redact(cmd)
	for _, r := range extraCommandRedactions {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func joinNonEmpty(items []string, sep string) string {
	if len(items) == 0 {
		return ""
	}
	cleaned := make([]string, 0, len(items))
	for _, item := range items {
		if s := strings.TrimSpace(item); s != "" {
			cleaned = append(cleaned, s)
		}
	}
	return strings.Join(cleaned, sep)
}
