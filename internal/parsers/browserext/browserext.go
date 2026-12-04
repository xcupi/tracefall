// Package browserext parses browser extension inventories and manifests:
//   - Chromium Preferences / Secure Preferences (extensions.settings)
//   - Browser extension manifest.json (Manifest V2 & V3)
//   - Browser Native Messaging Host JSON manifests (Chromium & Firefox)
//
// Parsing is strictly single-file and bounded; sibling files are never opened.
package browserext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "browserext@1"

	maxSniffBytes       = 4096
	maxPreferencesBytes = 16 << 20 // 16 MiB
	maxManifestBytes    = 2 << 20  // 2 MiB
	maxNativeHostBytes  = 1 << 20  // 1 MiB
	maxExtensions       = 512
	maxRawBytes         = 16 << 10
	maxFieldLen         = 1024
)

var (
	// ErrInvalidJSON indicates the file could not be decoded as a JSON object.
	ErrInvalidJSON = errors.New("browserext: invalid JSON object")
	// ErrTooLarge indicates the file exceeds the format's bounded read ceiling.
	ErrTooLarge = errors.New("browserext: file exceeds maximum allowed size")
)

// builtinComponentIDs lists well-known Chromium/Edge built-in component
// extension IDs so they are not misclassified as sideloaded extensions.
var builtinComponentIDs = map[string]bool{
	"ahfgeienlihckogmohjhadlkjgocpleb": true, // Chrome Web Store
	"mhjfbmdgcfjbbpaeojofohoefgiehjai": true, // Chrome PDF Viewer
	"nkeimhogjdpnpccoofpliimaahmaaome": true, // Google Hangouts / Cast
	"fignfifoniblkonapihmkfakmlgkbkcf": true, // Google Network Speech
	"nmmhkkegccagdldgiimedpiccmgmieda": true, // Chrome Web Store Payments
	"pkedcjkdefgpdelpbcmbmeomcjbeemfm": true, // Chrome Media Router
	"ghbmnnjooekpmoecnnnilnnbdlolhkhi": true, // Google Docs Offline
	"neajdppkdcdipfabeoofebfddakdcjhd": true, // Google Network Speech
}

// extensionManifestKeys are JSON keys specific to browser extension manifests
// (MV2/MV3), used to distinguish real extensions from component updater
// manifests (e.g. WidevineCdm, PKIMetadata) and generic application manifests.
var extensionManifestKeys = []string{
	"permissions",
	"host_permissions",
	"optional_permissions",
	"optional_host_permissions",
	"background",
	"content_scripts",
	"action",
	"browser_action",
	"page_action",
	"web_accessible_resources",
	"chrome_url_overrides",
	"devtools_page",
	"externally_connectable",
	"side_panel",
}

// extensionManifestKeyCompanions are standard extension manifest metadata keys
// that commonly precede or accompany Chrome Web Store's 392+ byte RSA public
// "key" field within the 512-byte discovery sniff window when "manifest_version"
// is pushed past byte 512.
var extensionManifestKeyCompanions = []string{
	"name",
	"author",
	"description",
	"icons",
	"update_url",
	"default_locale",
	"commands",
	"short_name",
	"minimum_chrome_version",
	"manifest_version",
}

// chromiumPrefsHeaderKeys are top-level keys characteristic of Chromium
// Preferences and Secure Preferences files that frequently appear within the
// leading discovery sniff window even when "extensions" sorts later in the file.
var chromiumPrefsHeaderKeys = []string{
	"extensions",
	"profile",
	"browser",
	"account_info",
	"account_tracker_service_last_update",
	"alternate_error_pages",
	"autofill",
	"bookmark_bar",
	"countryid_at_install",
	"default_apps_install_state",
	"default_search_provider",
	"default_search_provider_data",
	"dns_prefetching",
	"domain_diversity",
	"omnibox",
	"safebrowsing",
	"search_provider_overrides",
	"spellcheck",
	"super_mac",
	"updateclientdata",
}

// sensitivePermissionCanonical maps lowercased permission names to their
// canonical browser API casing.
var sensitivePermissionCanonical = map[string]string{
	"nativemessaging":       "nativeMessaging",
	"cookies":               "cookies",
	"webrequest":            "webRequest",
	"webrequestblocking":    "webRequestBlocking",
	"declarativenetrequest": "declarativeNetRequest",
	"scripting":             "scripting",
	"debugger":              "debugger",
	"proxy":                 "proxy",
	"clipboardread":         "clipboardRead",
	"tabs":                  "tabs",
	"history":               "history",
	"downloads":             "downloads",
	"management":            "management",
}

// vendorMasqueradePrefixes are well-known vendor reverse-DNS prefixes commonly
// abused when masquerading Native Messaging Hosts in user-writable paths.
var vendorMasqueradePrefixes = []string{
	"com.adobe.",
	"com.google.",
	"com.microsoft.",
	"org.mozilla.",
	"com.apple.",
	"com.citrix.",
	"com.cisco.",
	"com.zoom.",
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentConfirmer, and parsers.ContentDetector.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new browserext@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactBrowserExtension }

// Detect matches Chromium Preferences / Secure Preferences, extension
// manifest.json files, and JSON files under Native Messaging Host paths.
// All filename matches are verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	if base == "preferences" || base == "secure preferences" {
		return true
	}
	if base == "manifest.json" {
		return true
	}
	if strings.HasSuffix(base, ".json") {
		if strings.Contains(norm, "nativemessaginghosts") ||
			strings.Contains(norm, "native-messaging-hosts") ||
			strings.Contains(norm, "native_host") {
			return true
		}
	}
	return false
}

// ConfirmContent validates leading JSON bytes (up to 4096 bytes) so non-JSON
// files, Chrome component updater manifests, and unrelated manifests are rejected.
func (Parser) ConfirmContent(header []byte) bool {
	text, ok := sanitizeHeader(header)
	if !ok {
		return false
	}

	// 1. Native Messaging Host JSON manifest.
	if isNativeHostConfirmHeader(text) {
		return true
	}

	// 2. Extension manifest.json.
	// Discovery supplies at most parsers.SniffLength (512) bytes, and Chrome Web
	// Store manifests routinely place a 392+ byte RSA public "key", "author",
	// "description", or "content_scripts" alphabetically ahead of
	// "manifest_version", pushing "manifest_version" past byte 512. Full-file
	// manifest_version validation still runs in parseExtensionManifest.
	if isExtensionManifestConfirmHeader(text) {
		return true
	}

	// 3. Chromium Preferences / Secure Preferences.
	if isPreferencesHeader(text) {
		return true
	}

	return false
}

func isExtensionManifestConfirmHeader(text string) bool {
	if hasAnyJSONKey(text, extensionManifestKeys) {
		return true
	}
	if hasJSONKey(text, "key") && hasAnyJSONKey(text, extensionManifestKeyCompanions) {
		return true
	}
	return false
}

// DetectContent recognizes standalone Native Messaging Host JSON manifests by
// content regardless of file path or name.
func (Parser) DetectContent(header []byte) bool {
	text, ok := sanitizeHeader(header)
	if !ok {
		return false
	}
	return hasJSONKey(text, "name") && isNativeHostConfirmHeader(text)
}

func sanitizeHeader(header []byte) (string, bool) {
	if len(header) < 2 {
		return "", false
	}
	if len(header) > maxSniffBytes {
		header = header[:maxSniffBytes]
	}
	if bytes.IndexByte(header, 0x00) >= 0 {
		return "", false
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(header), "\xef\xbb\xbf"))
	if !strings.HasPrefix(text, "{") {
		return "", false
	}
	return text, true
}

func isNativeHostConfirmHeader(text string) bool {
	if !hasJSONStringValue(text, "type", "stdio") {
		return false
	}
	if !hasJSONKey(text, "path") {
		return false
	}
	return hasJSONKey(text, "allowed_origins") || hasJSONKey(text, "allowed_extensions")
}

func isPreferencesHeader(text string) bool {
	if hasAnyJSONKey(text, chromiumPrefsHeaderKeys) {
		return true
	}
	if hasJSONKey(text, "protection") && (hasJSONKey(text, "macs") || hasJSONKey(text, "super_mac")) {
		return true
	}
	return false
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a single browser extension or Native Messaging Host
// file in bounded read-only mode and returns normalized events.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrInvalidJSON)
	}

	limit := sizeLimitForPath(logicalPath)
	if st.Size() > limit {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes exceeds %d byte cap", ErrTooLarge, st.Size(), limit)
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	return parseReader(logicalPath, ctx.EvidencePath, f, limit)
}

func sizeLimitForPath(relPath string) int64 {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, `\`, "/")))
	switch base {
	case "preferences", "secure preferences":
		return maxPreferencesBytes
	case "manifest.json":
		return maxManifestBytes
	default:
		return maxNativeHostBytes
	}
}

func parseReader(logicalPath, evidencePath string, r io.Reader, limit int64) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}

	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, err
	}
	if int64(len(raw)) > limit {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, fmt.Errorf("%w: exceeds %d bytes", ErrTooLarge, limit)
	}

	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) == 0 {
		return parsers.ParseResult{Coverage: cov}, nil
	}
	if trimmed[0] != '{' {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, ErrInvalidJSON
	}

	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	if root == nil {
		return parsers.ParseResult{Coverage: cov}, nil
	}

	user := normalize.UserFromEvidencePath(evidencePath)

	// Dispatch C: Native Messaging Host manifest JSON.
	if isNativeHostRoot(root) {
		return parseNativeHost(root, logicalPath, user, trimmed, cov), nil
	}

	// Dispatch A: Chromium Preferences / Secure Preferences.
	if extMap := asMap(root["extensions"]); extMap != nil {
		if settings := asMap(extMap["settings"]); settings != nil {
			return parsePreferencesSettings(settings, logicalPath, user, cov), nil
		}
	}

	// Dispatch B: Browser extension manifest.json (MV2 / MV3).
	if isExtensionManifestRoot(root) {
		return parseExtensionManifest(root, logicalPath, user, trimmed, cov), nil
	}

	// Valid JSON object that does not match an extension inventory, extension
	// manifest, or Native Messaging Host (e.g. Chrome component updater
	// manifest, Tracefall report manifest, or fresh Preferences with no
	// extensions.settings). Return 0 events without failing import.
	cov.RecordsRead++
	cov.Unmapped++
	return parsers.ParseResult{Coverage: cov}, nil
}

// ---------------- A. Chromium Preferences / Secure Preferences ----------------

func parsePreferencesSettings(settings map[string]any, logicalPath, user string, cov *model.ParseCoverage) parsers.ParseResult {
	var res parsers.ParseResult
	res.Coverage = cov

	ids := make([]string, 0, len(settings))
	for id := range settings {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	browser, procName := inferBrowserFromPath(logicalPath, "")
	profile := profileFromPath(logicalPath)

	for _, extID := range ids {
		if len(res.Events) >= maxExtensions {
			cov.LimitReached = true
			break
		}
		cov.RecordsRead++
		entry := asMap(settings[extID])
		if entry == nil {
			cov.Unmapped++
			continue
		}

		manifest := asMap(entry["manifest"])
		activePerms := asMap(entry["active_permissions"])

		name := strVal(manifest["name"])
		version := strVal(manifest["version"])
		description := strVal(manifest["description"])
		mv, hasMV := intVal(manifest["manifest_version"])
		extPath := strVal(entry["path"])
		updateURL := strVal(manifest["update_url"])

		loc, hasLoc := intVal(entry["location"])
		locLabel := locationLabel(loc)
		fromWebstore, _ := boolVal(entry["from_webstore"])
		stateVal, hasState := intVal(entry["state"])

		// Timestamps: prefer install_time, fall back to first_install_time.
		installRaw := strVal(entry["install_time"])
		firstInstallRaw := strVal(entry["first_install_time"])
		ts := parseChromiumTimestamp(installRaw)
		usedRawTS := installRaw
		if ts.IsZero() && firstInstallRaw != "" {
			ts = parseChromiumTimestamp(firstInstallRaw)
			usedRawTS = firstInstallRaw
		}
		firstInstallTS := parseChromiumTimestamp(firstInstallRaw)

		// Collect permissions across active_permissions and embedded manifest.
		permSet := map[string]bool{}
		hostSet := map[string]bool{}
		optSet := map[string]bool{}

		collectPermissionList(activePerms["api"], permSet, hostSet)
		collectHostList(activePerms["explicit_host"], hostSet)
		collectHostList(activePerms["scriptable_host"], hostSet)
		collectPermissionList(manifest["permissions"], permSet, hostSet)
		collectHostList(manifest["host_permissions"], hostSet)
		collectPermissionList(manifest["optional_permissions"], optSet, hostSet)
		collectHostList(manifest["optional_host_permissions"], hostSet)

		bgScript := extractBackgroundScript(manifest["background"])
		csMatches, csFiles := extractContentScripts(manifest["content_scripts"])

		isBuiltin := isBuiltinComponent(extID, loc, hasLoc)
		isSideloaded := !isBuiltin && (loc == 4 || loc == 8 || !fromWebstore)
		hasNative := hasPermissionCI(permSet, "nativeMessaging") || hasPermissionCI(optSet, "nativeMessaging")
		hasBroad := hasBroadHostAccess(permSet, hostSet, optSet, csMatches)
		sensitive := extractSensitivePermissions(permSet, optSet)
		pathWritable := isUserWritablePath(extPath, false)

		extra := map[string]string{
			"source_kind":           "preferences",
			"extension_id":          extID,
			"preferences_path":      logicalPath,
			"from_webstore":         strconv.FormatBool(fromWebstore),
			"is_builtin_component":  strconv.FormatBool(isBuiltin),
			"is_sideloaded":         strconv.FormatBool(isSideloaded),
			"has_native_messaging":  strconv.FormatBool(hasNative),
			"has_broad_host_access": strconv.FormatBool(hasBroad),
			"path_is_user_writable": strconv.FormatBool(pathWritable),
		}
		setExtra(extra, "name", clip(name, maxFieldLen))
		setExtra(extra, "version", clip(version, 128))
		setExtra(extra, "description", clip(description, maxFieldLen))
		if hasMV && mv > 0 {
			extra["manifest_version"] = strconv.Itoa(mv)
		}
		setExtra(extra, "path", clip(extPath, maxFieldLen))
		if hasLoc {
			extra["location"] = strconv.Itoa(loc)
			extra["location_label"] = locLabel
		}
		if hasState {
			extra["state"] = stateLabel(stateVal)
			extra["state_code"] = strconv.Itoa(stateVal)
		}
		setExtra(extra, "install_time_raw", usedRawTS)
		if !firstInstallTS.IsZero() && !firstInstallTS.Equal(ts) {
			extra["first_install_time"] = firstInstallTS.UTC().Format(time.RFC3339)
		}
		if perms := sortedKeys(permSet); len(perms) > 0 {
			extra["permissions"] = clip(strings.Join(perms, ","), maxFieldLen)
		}
		if hosts := sortedKeys(hostSet); len(hosts) > 0 {
			extra["host_permissions"] = clip(strings.Join(hosts, ","), maxFieldLen)
		}
		if opts := sortedKeys(optSet); len(opts) > 0 {
			extra["optional_permissions"] = clip(strings.Join(opts, ","), maxFieldLen)
		}
		setExtra(extra, "background_script", clip(bgScript, maxFieldLen))
		if len(csMatches) > 0 {
			extra["content_script_matches"] = clip(strings.Join(csMatches, ","), maxFieldLen)
		}
		if len(csFiles) > 0 {
			extra["content_script_files"] = clip(strings.Join(csFiles, ","), maxFieldLen)
		}
		setExtra(extra, "update_url", clip(updateURL, maxFieldLen))
		if len(sensitive) > 0 {
			extra["sensitive_permissions"] = strings.Join(sensitive, ",")
		}
		setExtra(extra, "browser", browser)
		setExtra(extra, "browser_profile", profile)

		filePath := extPath
		if filePath == "" {
			filePath = logicalPath + "#" + extID
		}

		ref := "extension:" + extID
		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       model.EventBrowserExtension,
			ProcessName:     procName,
			FilePath:        filePath,
			ArtifactType:    model.ArtifactBrowserExtension,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      1.0,
			Extra:           extra,
		}

		rawJSON, _ := json.Marshal(map[string]any{
			"extension_id": extID,
			"entry":        entry,
		})
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(string(rawJSON), maxRawBytes),
		})
		cov.Mapped++
		if ts.IsZero() {
			cov.Undated++
		}
	}

	return res
}

// ---------------- B. Extension manifest.json (MV2 & MV3) ----------------

func isExtensionManifestRoot(root map[string]any) bool {
	mv, ok := intVal(root["manifest_version"])
	if !ok || (mv != 2 && mv != 3) {
		return false
	}
	for _, k := range extensionManifestKeys {
		if _, exists := root[k]; exists {
			return true
		}
	}
	return false
}

func parseExtensionManifest(root map[string]any, logicalPath, user string, rawBytes []byte, cov *model.ParseCoverage) parsers.ParseResult {
	cov.RecordsRead++

	mv, _ := intVal(root["manifest_version"])
	name := strVal(root["name"])
	version := strVal(root["version"])
	description := strVal(root["description"])
	updateURL := strVal(root["update_url"])

	extID := extractExtensionIDFromPath(logicalPath)
	geckoID := extractGeckoID(root)
	if extID == "" && geckoID != "" {
		extID = geckoID
	}

	permSet := map[string]bool{}
	hostSet := map[string]bool{}
	optSet := map[string]bool{}

	collectPermissionList(root["permissions"], permSet, hostSet)
	collectHostList(root["host_permissions"], hostSet)
	collectPermissionList(root["optional_permissions"], optSet, hostSet)
	collectHostList(root["optional_host_permissions"], hostSet)

	bgScript := extractBackgroundScript(root["background"])
	csMatches, csFiles := extractContentScripts(root["content_scripts"])

	isBuiltin := isBuiltinComponent(extID, 0, false)
	pathWritable := isUserWritablePath(logicalPath, false)
	isSideloaded := !isBuiltin && (updateURL == "" || isNonWebstoreStagingPath(logicalPath))
	hasNative := hasPermissionCI(permSet, "nativeMessaging") || hasPermissionCI(optSet, "nativeMessaging")
	hasBroad := hasBroadHostAccess(permSet, hostSet, optSet, csMatches)
	sensitive := extractSensitivePermissions(permSet, optSet)

	browser, procName := inferBrowserFromPath(logicalPath, geckoID)
	profile := profileFromPath(logicalPath)

	extra := map[string]string{
		"source_kind":           "manifest_json",
		"manifest_version":      strconv.Itoa(mv),
		"is_builtin_component":  strconv.FormatBool(isBuiltin),
		"is_sideloaded":         strconv.FormatBool(isSideloaded),
		"has_native_messaging":  strconv.FormatBool(hasNative),
		"has_broad_host_access": strconv.FormatBool(hasBroad),
		"path_is_user_writable": strconv.FormatBool(pathWritable),
	}
	setExtra(extra, "extension_id", extID)
	setExtra(extra, "name", clip(name, maxFieldLen))
	setExtra(extra, "version", clip(version, 128))
	setExtra(extra, "description", clip(description, maxFieldLen))
	if perms := sortedKeys(permSet); len(perms) > 0 {
		extra["permissions"] = clip(strings.Join(perms, ","), maxFieldLen)
	}
	if hosts := sortedKeys(hostSet); len(hosts) > 0 {
		extra["host_permissions"] = clip(strings.Join(hosts, ","), maxFieldLen)
	}
	if opts := sortedKeys(optSet); len(opts) > 0 {
		extra["optional_permissions"] = clip(strings.Join(opts, ","), maxFieldLen)
	}
	setExtra(extra, "background_script", clip(bgScript, maxFieldLen))
	if len(csMatches) > 0 {
		extra["content_script_matches"] = clip(strings.Join(csMatches, ","), maxFieldLen)
	}
	if len(csFiles) > 0 {
		extra["content_script_files"] = clip(strings.Join(csFiles, ","), maxFieldLen)
	}
	setExtra(extra, "update_url", clip(updateURL, maxFieldLen))
	if len(sensitive) > 0 {
		extra["sensitive_permissions"] = strings.Join(sensitive, ",")
	}
	setExtra(extra, "browser", browser)
	setExtra(extra, "browser_profile", profile)

	ref := "manifest"
	if extID != "" {
		ref = "manifest:" + extID
	}

	ev := model.Event{
		User:            user,
		EventType:       model.EventBrowserExtension,
		ProcessName:     procName,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactBrowserExtension,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	cov.Mapped++
	cov.Undated++
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             clip(string(rawBytes), maxRawBytes),
		}},
	}
}

// ---------------- C. Native Messaging Host Manifest JSON ----------------

func isNativeHostRoot(root map[string]any) bool {
	if strings.TrimSpace(strVal(root["type"])) != "stdio" {
		return false
	}
	if strings.TrimSpace(strVal(root["name"])) == "" {
		return false
	}
	if strings.TrimSpace(strVal(root["path"])) == "" {
		return false
	}
	origins := extractStringSlice(root["allowed_origins"])
	exts := extractStringSlice(root["allowed_extensions"])
	return len(origins) > 0 || len(exts) > 0
}

func parseNativeHost(root map[string]any, logicalPath, user string, rawBytes []byte, cov *model.ParseCoverage) parsers.ParseResult {
	cov.RecordsRead++

	hostName := strings.TrimSpace(strVal(root["name"]))
	hostPath := strings.TrimSpace(strVal(root["path"]))
	hostType := strings.TrimSpace(strVal(root["type"]))
	description := strings.TrimSpace(strVal(root["description"]))
	origins := extractStringSlice(root["allowed_origins"])
	allowedExts := extractStringSlice(root["allowed_extensions"])

	extIDs := extractNativeHostExtensionIDs(origins, allowedExts)
	pathWritable := isUserWritablePath(hostPath, true)
	vendorMasq := pathWritable && hasVendorMasqueradePrefix(hostName)
	pathExt := fileExtensionLower(hostPath)

	extra := map[string]string{
		"source_kind":           "native_messaging_host",
		"host_name":             clip(hostName, maxFieldLen),
		"host_path":             clip(hostPath, maxFieldLen),
		"host_type":             hostType,
		"manifest_path":         logicalPath,
		"path_is_user_writable": strconv.FormatBool(pathWritable),
		"vendor_masquerade":     strconv.FormatBool(vendorMasq),
	}
	setExtra(extra, "description", clip(description, maxFieldLen))
	if len(origins) > 0 {
		extra["allowed_origins"] = clip(strings.Join(origins, ","), maxFieldLen)
	}
	if len(allowedExts) > 0 {
		extra["allowed_extensions"] = clip(strings.Join(allowedExts, ","), maxFieldLen)
	}
	if len(extIDs) > 0 {
		extra["allowed_extension_ids"] = clip(strings.Join(extIDs, ","), maxFieldLen)
	}
	setExtra(extra, "path_extension", pathExt)

	ref := "native_host:" + hostName
	ev := model.Event{
		User:            user,
		EventType:       model.EventBrowserNativeHost,
		ProcessName:     normalize.ProcessName(hostPath),
		ProcessPath:     hostPath,
		FilePath:        hostPath,
		ArtifactType:    model.ArtifactBrowserExtension,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	cov.Mapped++
	cov.Undated++
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             clip(string(rawBytes), maxRawBytes),
		}},
	}
}

// ---------------- Helpers ----------------

func locationLabel(loc int) string {
	switch loc {
	case 1:
		return "internal"
	case 2:
		return "external_pref"
	case 3:
		return "external_registry"
	case 4:
		return "unpacked"
	case 5:
		return "component"
	case 6:
		return "external_pref_download"
	case 7:
		return "external_policy_download"
	case 8:
		return "command_line"
	case 9:
		return "external_policy"
	case 10:
		return "external_component"
	default:
		return "unknown"
	}
}

func stateLabel(state int) string {
	switch state {
	case 0:
		return "disabled"
	case 1:
		return "enabled"
	default:
		return strconv.Itoa(state)
	}
}

func isBuiltinComponent(extID string, loc int, hasLoc bool) bool {
	if hasLoc && (loc == 5 || loc == 10) {
		return true
	}
	return builtinComponentIDs[strings.ToLower(strings.TrimSpace(extID))]
}

func parseChromiumTimestamp(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n <= 0 {
			return time.Time{}
		}
		const webkitEpochDeltaSec = 11644473600
		switch {
		// Windows FILETIME: 100-nanosecond intervals since 1601-01-01 (~1.24e17..1.89e17).
		case n >= 120_000_000_000_000_000 && n <= 200_000_000_000_000_000:
			sec := n/10_000_000 - webkitEpochDeltaSec
			nsec := (n % 10_000_000) * 100
			return plausibleTime(time.Unix(sec, nsec).UTC())
		// Chromium WebKit microseconds since 1601-01-01 (~1.24e16..1.89e16).
		case n >= 12_000_000_000_000_000 && n <= 20_000_000_000_000_000:
			sec := n/1_000_000 - webkitEpochDeltaSec
			nsec := (n % 1_000_000) * 1000
			return plausibleTime(time.Unix(sec, nsec).UTC())
		// Unix microseconds since 1970-01-01 (~7.89e14..7.26e15).
		case n >= 780_000_000_000_000 && n <= 7_500_000_000_000_000:
			sec := n / 1_000_000
			nsec := (n % 1_000_000) * 1000
			return plausibleTime(time.Unix(sec, nsec).UTC())
		// Unix milliseconds since 1970-01-01 (~7.89e11..7.26e12).
		case n >= 780_000_000_000 && n <= 7_500_000_000_000:
			sec := n / 1000
			nsec := (n % 1000) * 1_000_000
			return plausibleTime(time.Unix(sec, nsec).UTC())
		// Unix seconds since 1970-01-01 (~7.89e8..7.26e9).
		case n >= 780_000_000 && n <= 7_500_000_000:
			return plausibleTime(time.Unix(n, 0).UTC())
		}
		return time.Time{}
	}
	if t, ok := normalize.Timestamp(s); ok {
		return plausibleTime(t)
	}
	return time.Time{}
}

func plausibleTime(t time.Time) time.Time {
	if t.Year() < 1995 || t.Year() > 2200 {
		return time.Time{}
	}
	return t.UTC()
}

func collectPermissionList(v any, permSet, hostSet map[string]bool) {
	items, ok := v.([]any)
	if !ok {
		return
	}
	for _, item := range items {
		switch tv := item.(type) {
		case string:
			s := strings.TrimSpace(tv)
			if s == "" {
				continue
			}
			permSet[s] = true
			if isHostPattern(s) {
				hostSet[s] = true
			}
		case map[string]any:
			// Chromium active_permissions.api occasionally embeds structured
			// permissions like {"fileSystem": ["write"]}.
			for k := range tv {
				if ks := strings.TrimSpace(k); ks != "" {
					permSet[ks] = true
				}
			}
		}
	}
}

func collectHostList(v any, hostSet map[string]bool) {
	for _, s := range extractStringSlice(v) {
		hostSet[s] = true
	}
}

func isHostPattern(s string) bool {
	low := strings.ToLower(s)
	return low == "<all_urls>" || strings.Contains(low, "://")
}

func extractBackgroundScript(v any) string {
	bg := asMap(v)
	if bg == nil {
		return ""
	}
	if sw := strings.TrimSpace(strVal(bg["service_worker"])); sw != "" {
		return sw
	}
	if scripts := extractStringSlice(bg["scripts"]); len(scripts) > 0 {
		return strings.Join(scripts, ",")
	}
	if page := strings.TrimSpace(strVal(bg["page"])); page != "" {
		return page
	}
	return ""
}

func extractContentScripts(v any) (matches []string, files []string) {
	items, ok := v.([]any)
	if !ok {
		return nil, nil
	}
	matchSet := map[string]bool{}
	fileSeen := map[string]bool{}
	for _, item := range items {
		cs := asMap(item)
		if cs == nil {
			continue
		}
		for _, m := range extractStringSlice(cs["matches"]) {
			matchSet[m] = true
		}
		for _, js := range extractStringSlice(cs["js"]) {
			if !fileSeen[js] {
				fileSeen[js] = true
				files = append(files, js)
			}
		}
	}
	matches = sortedKeys(matchSet)
	return matches, files
}

func hasPermissionCI(set map[string]bool, target string) bool {
	for k := range set {
		if strings.EqualFold(k, target) {
			return true
		}
	}
	return false
}

func hasBroadHostAccess(permSet, hostSet, optSet map[string]bool, csMatches []string) bool {
	for k := range permSet {
		if isBroadHostPattern(k) {
			return true
		}
	}
	for k := range hostSet {
		if isBroadHostPattern(k) {
			return true
		}
	}
	for k := range optSet {
		if isBroadHostPattern(k) {
			return true
		}
	}
	for _, m := range csMatches {
		if isBroadHostPattern(m) {
			return true
		}
	}
	return false
}

func isBroadHostPattern(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*", "http://*", "https://*", "file:///*":
		return true
	}
	return false
}

func extractSensitivePermissions(permSets ...map[string]bool) []string {
	found := map[string]bool{}
	for _, set := range permSets {
		for k := range set {
			if canon, ok := sensitivePermissionCanonical[strings.ToLower(k)]; ok {
				found[canon] = true
			}
		}
	}
	return sortedKeys(found)
}

func isUserWritablePath(p string, treatRelativeAsWritable bool) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if norm == "" {
		return false
	}
	markers := []string{
		"/downloads/",
		"/desktop/",
		"/appdata/",
		"/temp/",
		"/tmp/",
		"/users/public/",
		"/programdata/",
		"/var/tmp/",
		"/dev/shm/",
		"/home/",
	}
	for _, m := range markers {
		if strings.Contains(norm, m) || strings.HasPrefix(norm, strings.TrimPrefix(m, "/")) {
			return true
		}
	}
	if treatRelativeAsWritable && !isAbsolutePath(norm) {
		return true
	}
	return false
}

func isAbsolutePath(normLower string) bool {
	if strings.HasPrefix(normLower, "/") {
		return true
	}
	// Windows drive letter path (e.g. c:/...) or UNC path (//server/share).
	if len(normLower) >= 3 && normLower[0] >= 'a' && normLower[0] <= 'z' && normLower[1] == ':' && normLower[2] == '/' {
		return true
	}
	return false
}

func isNonWebstoreStagingPath(logicalPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(logicalPath), `\`, "/"))
	if norm == "" {
		return false
	}
	// If inside a browser profile's Extensions/<32-char-id>/ tree, it is a
	// standard installed extension directory rather than an external staging dir.
	if strings.Contains(norm, "/extensions/") && extractExtensionIDFromPath(norm) != "" {
		return false
	}
	stagingMarkers := []string{
		"/downloads/",
		"/desktop/",
		"/temp/",
		"/tmp/",
		"/users/public/",
		"/programdata/",
		"/var/tmp/",
		"/dev/shm/",
	}
	for _, m := range stagingMarkers {
		if strings.Contains(norm, m) || strings.HasPrefix(norm, strings.TrimPrefix(m, "/")) {
			return true
		}
	}
	return false
}

func hasVendorMasqueradePrefix(hostName string) bool {
	low := strings.ToLower(strings.TrimSpace(hostName))
	for _, p := range vendorMasqueradePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func fileExtensionLower(p string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	return strings.ToLower(path.Ext(base))
}

func extractExtensionIDFromPath(p string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	parts := strings.Split(norm, "/")
	// Exclude the final filename segment (e.g. manifest.json).
	for i := len(parts) - 2; i >= 0; i-- {
		seg := strings.ToLower(strings.TrimSpace(parts[i]))
		if isChromiumExtensionID(seg) {
			return seg
		}
	}
	return ""
}

func isChromiumExtensionID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'p' {
			return false
		}
	}
	return true
}

func extractGeckoID(root map[string]any) string {
	if bss := asMap(root["browser_specific_settings"]); bss != nil {
		if gecko := asMap(bss["gecko"]); gecko != nil {
			if id := strings.TrimSpace(strVal(gecko["id"])); id != "" {
				return id
			}
		}
	}
	if apps := asMap(root["applications"]); apps != nil {
		if gecko := asMap(apps["gecko"]); gecko != nil {
			if id := strings.TrimSpace(strVal(gecko["id"])); id != "" {
				return id
			}
		}
	}
	return ""
}

func extractNativeHostExtensionIDs(origins, allowedExts []string) []string {
	seen := map[string]bool{}
	for _, orig := range origins {
		low := strings.TrimSpace(orig)
		rest := low
		for _, scheme := range []string{"chrome-extension://", "ms-browser-extension://", "moz-extension://"} {
			if len(rest) >= len(scheme) && strings.EqualFold(rest[:len(scheme)], scheme) {
				rest = rest[len(scheme):]
				break
			}
		}
		if rest == low {
			// Did not carry a recognized extension origin scheme; skip.
			continue
		}
		if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
			rest = rest[:idx]
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			continue
		}
		if isChromiumExtensionID(strings.ToLower(rest)) {
			rest = strings.ToLower(rest)
		}
		seen[rest] = true
	}
	for _, ext := range allowedExts {
		if s := strings.TrimSpace(ext); s != "" {
			seen[s] = true
		}
	}
	return sortedKeys(seen)
}

func inferBrowserFromPath(p, geckoID string) (browser, procName string) {
	low := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	switch {
	case strings.Contains(low, "microsoft/edge") || strings.Contains(low, "msedge"):
		return "edge", "msedge.exe"
	case strings.Contains(low, "bravesoftware") || strings.Contains(low, "brave-browser"):
		return "brave", "brave.exe"
	case strings.Contains(low, "opera"):
		return "opera", "opera.exe"
	case strings.Contains(low, "vivaldi"):
		return "vivaldi", "vivaldi.exe"
	case strings.Contains(low, "mozilla") || strings.Contains(low, "firefox") || geckoID != "":
		return "firefox", "firefox.exe"
	case strings.Contains(low, "chromium"):
		return "chromium", "chromium"
	case strings.Contains(low, "chrome"):
		return "chrome", "chrome.exe"
	default:
		return "chromium", "chrome.exe"
	}
}

func profileFromPath(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	for i := len(parts) - 2; i >= 0; i-- {
		seg := parts[i]
		low := strings.ToLower(seg)
		if low == "default" || strings.HasPrefix(low, "profile ") ||
			strings.HasSuffix(low, ".default-release") || strings.HasSuffix(low, ".default") {
			return seg
		}
	}
	return ""
}

// ---------------- Lightweight JSON Header Sniffers ----------------

func hasAnyJSONKey(text string, keys []string) bool {
	for _, k := range keys {
		if hasJSONKey(text, k) {
			return true
		}
	}
	return false
}

// hasJSONKey checks whether text contains `"key"` followed by optional JSON
// whitespace and `:`.
func hasJSONKey(text, key string) bool {
	needle := `"` + key + `"`
	start := 0
	for {
		idx := strings.Index(text[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		// Ignore escaped quotes inside string literals.
		if pos > 0 && text[pos-1] == '\\' {
			start = pos + len(needle)
			continue
		}
		i := skipWS(text, pos+len(needle))
		if i < len(text) && text[i] == ':' {
			return true
		}
		start = pos + len(needle)
	}
}

// hasJSONStringValue checks whether text contains `"key" : "val"` (allowing
// arbitrary JSON whitespace around the colon).
func hasJSONStringValue(text, key, val string) bool {
	needle := `"` + key + `"`
	wantVal := `"` + val + `"`
	start := 0
	for {
		idx := strings.Index(text[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		if pos > 0 && text[pos-1] == '\\' {
			start = pos + len(needle)
			continue
		}
		i := skipWS(text, pos+len(needle))
		if i < len(text) && text[i] == ':' {
			j := skipWS(text, i+1)
			if strings.HasPrefix(text[j:], wantVal) {
				return true
			}
		}
		start = pos + len(needle)
	}
}

func skipWS(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

// ---------------- Generic Value Helpers ----------------

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func strVal(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case json.Number:
		return tv.String()
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int:
		return strconv.Itoa(tv)
	case int64:
		return strconv.FormatInt(tv, 10)
	case bool:
		return strconv.FormatBool(tv)
	default:
		return ""
	}
}

func intVal(v any) (int, bool) {
	switch tv := v.(type) {
	case json.Number:
		if n, err := tv.Int64(); err == nil {
			return int(n), true
		}
		if f, err := tv.Float64(); err == nil {
			return int(f), true
		}
	case float64:
		return int(tv), true
	case int:
		return tv, true
	case int64:
		return int(tv), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil {
			return n, true
		}
	}
	return 0, false
}

func boolVal(v any) (bool, bool) {
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(tv))
		return b, err == nil
	}
	return false, false
}

func extractStringSlice(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func setExtra(m map[string]string, k, v string) {
	if strings.TrimSpace(v) != "" {
		m[k] = v
	}
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
