// Package androidapk implements the androidapk@1 pure-Go static triage parser
// for Android Application Package (.apk) ZIP archives.
//
// It inspects AndroidManifest.xml (binary AXML) without external tools to
// extract package identity, version metadata, dangerous permissions, declared
// services/activities/receivers, AccessibilityService/overlay/update-spoofing
// indicators, and typo-squatted Android system package names. It also performs
// a bounded string scan of classes*.dex files for embedded HTTP/HTTPS URLs,
// raw-IP endpoints, and Base64-encoded HTTP/HTTPS URLs.
package androidapk

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName = "androidapk@1"

	// ArtifactAndroidAPK is the artifact type produced by androidapk@1.
	ArtifactAndroidAPK = "android_apk"

	// EventAndroidAPKTriage is the normalized event type emitted per APK.
	EventAndroidAPKTriage = "android_apk_triage"

	maxAPKFileBytes      = 512 << 20 // 512 MiB file ceiling
	maxDEXScanBytes      = 8 << 20   // 8 MiB per classes*.dex scan cap
	maxTotalDEXScanBytes = 16 << 20  // 16 MiB total DEX scan cap across archive
	maxIOCEntries        = 50
)

// ErrNotAPK indicates the input file is not a valid ZIP-based APK container.
var ErrNotAPK = errors.New("androidapk: file is not a valid APK ZIP archive")

var (
	zipMagicLocal = []byte{0x50, 0x4B, 0x03, 0x04}

	dexFileRe = regexp.MustCompile(`^classes[0-9]*\.dex$`)
	urlRe     = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}`)
	rawIPRe   = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{2,5})\b`)
	b64URLRe  = regexp.MustCompile(`(?:aHR0cDov|aHR0cHM6)[A-Za-z0-9+/=_-]{4,512}`)
)

// dangerousPermissions lists high-risk Android permissions tracked during static triage.
var dangerousPermissions = []string{
	"BIND_ACCESSIBILITY_SERVICE",
	"SYSTEM_ALERT_WINDOW",
	"REQUEST_INSTALL_PACKAGES",
	"RECEIVE_SMS",
	"READ_SMS",
	"READ_CALL_LOG",
	"RECORD_AUDIO",
	"CAMERA",
	"READ_CONTACTS",
}

// canonicalSystemPackages lists core Android system package names monitored for
// edit-distance 1–2 typo-squatting masquerading.
var canonicalSystemPackages = []string{
	"com.android.systemui",
	"com.android.settings",
	"com.google.android.gms",
	"com.android.vending",
	"com.android.phone",
	"com.android.providers.downloads",
	"com.android.gsf",
	"com.android.packageinstaller",
	"com.android.chrome",
}

// benignURLPrefixes filters standard XML schema/namespace boilerplate commonly
// embedded in Android SDK libraries so DEX IOC extraction stays high-signal.
var benignURLPrefixes = []string{
	"http://schemas.android.com/",
	"https://schemas.android.com/",
	"http://www.w3.org/",
	"https://www.w3.org/",
	"http://xml.org/",
	"http://xmlpull.org/",
	"http://ns.adobe.com/",
	"http://www.apache.org/",
	"https://www.apache.org/",
	"http://schemas.xmlsoap.org/",
	"http://java.sun.com/",
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = (*Parser)(nil)
	_ parsers.ContextualParser = (*Parser)(nil)
	_ parsers.ContentConfirmer = (*Parser)(nil)
)

// New returns a new androidapk@1 parser instance.
func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return ArtifactAndroidAPK }

// Detect matches .apk files case-insensitively while skipping AppleDouble
// sidecar files and directory paths.
func (p *Parser) Detect(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := strings.ToLower(path.Base(norm))
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	return path.Ext(base) == ".apk"
}

// ConfirmContent checks for a ZIP local file header magic signature.
func (p *Parser) ConfirmContent(header []byte) bool {
	return len(header) >= 4 && bytes.Equal(header[:4], zipMagicLocal)
}

// Parse statically triages absPath without collection context.
func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type dexScanReport struct {
	DEXFilesScanned []string `json:"dex_files_scanned,omitempty"`
	URLs            []string `json:"dex_urls,omitempty"`
	RawIPEndpoints  []string `json:"dex_raw_ip_endpoints,omitempty"`
	Base64URLs      []string `json:"dex_base64_urls,omitempty"`
	ScanTruncated   bool     `json:"dex_scan_truncated,omitempty"`
}

type triagePayload struct {
	APKPath              string        `json:"apk_path"`
	APKSHA256            string        `json:"apk_sha256,omitempty"`
	FileSize             int64         `json:"file_size"`
	PackageName          string        `json:"package_name,omitempty"`
	VersionName          string        `json:"version_name,omitempty"`
	VersionCode          string        `json:"version_code,omitempty"`
	ManifestParsed       bool          `json:"manifest_parsed"`
	ManifestWarning      string        `json:"manifest_warning,omitempty"`
	Permissions          []string      `json:"permissions,omitempty"`
	DangerousPermissions []string      `json:"dangerous_permissions,omitempty"`
	Services             []string      `json:"services,omitempty"`
	Activities           []string      `json:"activities,omitempty"`
	Receivers            []string      `json:"receivers,omitempty"`
	AccessibilityService bool          `json:"has_accessibility_service"`
	OverlayCapability    bool          `json:"has_overlay_capability"`
	UpdateSpoofing       bool          `json:"has_update_spoofing"`
	SMSInterception      bool          `json:"has_sms_interception"`
	TyposquattedPackage  bool          `json:"typosquatted_system_package"`
	TyposquattedTarget   string        `json:"typosquatted_target,omitempty"`
	TyposquattedDistance int           `json:"typosquatted_distance,omitempty"`
	SuspiciousIndicators []string      `json:"suspicious_indicators,omitempty"`
	DEX                  dexScanReport `json:"dex"`
}

// ParseWithContext performs read-only static triage of an Android APK archive.
func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrNotAPK)
	}
	if st.Size() > maxAPKFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("androidapk: file %d bytes exceeds limit", st.Size())
	}

	zr, err := zip.OpenReader(absPath)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrNotAPK, err)
	}
	defer zr.Close()

	report := triagePayload{
		APKPath:  logicalPath,
		FileSize: st.Size(),
	}
	if f, ferr := os.Open(absPath); ferr == nil {
		h := sha256.New()
		if _, cerr := io.Copy(h, io.LimitReader(f, maxAPKFileBytes)); cerr == nil {
			report.APKSHA256 = hex.EncodeToString(h.Sum(nil))
		}
		_ = f.Close()
	}

	var manifestModTime time.Time
	var manifestBytes []byte
	var dexFiles []*zip.File

	for _, f := range zr.File {
		name := strings.TrimPrefix(strings.ReplaceAll(f.Name, `\`, "/"), "/")
		switch {
		case name == "AndroidManifest.xml":
			if !f.Modified.IsZero() && f.Modified.Year() >= 1995 && f.Modified.Year() <= 2200 {
				manifestModTime = f.Modified.UTC()
			}
			rc, oerr := f.Open()
			if oerr == nil {
				manifestBytes, _ = io.ReadAll(io.LimitReader(rc, maxAXMLBytes))
				_ = rc.Close()
			}
		case !strings.Contains(name, "/") && dexFileRe.MatchString(strings.ToLower(name)):
			dexFiles = append(dexFiles, f)
		}
	}

	var minfo *manifestInfo
	if len(manifestBytes) > 0 {
		parsed, perr := parseAXML(manifestBytes)
		if perr != nil {
			report.ManifestWarning = perr.Error()
		} else {
			minfo = parsed
			report.ManifestParsed = true
			report.PackageName = parsed.PackageName
			report.VersionName = parsed.VersionName
			report.VersionCode = parsed.VersionCode
			report.Permissions = parsed.Permissions
			report.Services = parsed.Services
			report.Activities = parsed.Activities
			report.Receivers = parsed.Receivers
		}
	} else {
		report.ManifestWarning = "AndroidManifest.xml not present in APK"
	}

	// Evaluate dangerous permissions across <uses-permission> and <service android:permission>.
	report.DangerousPermissions = extractDangerousPermissions(minfo)

	// Evaluate component & behavioral indicators.
	evalIndicators(&report, minfo)

	// Evaluate system package typo-squatting (edit distance 1–2, excluding exact match).
	if target, dist, ok := detectTyposquattedPackage(report.PackageName); ok {
		report.TyposquattedPackage = true
		report.TyposquattedTarget = target
		report.TyposquattedDistance = dist
	}

	// Bounded string scan across classes*.dex.
	report.DEX = scanDEXFiles(dexFiles)

	// Collect consolidated suspicious indicator flags.
	report.SuspiciousIndicators = buildSuspiciousIndicators(&report)

	extraJSONBytes, _ := json.Marshal(report)

	extra := map[string]string{
		"platform":                    "android",
		"file_size":                   strconv.FormatInt(st.Size(), 10),
		"manifest_parsed":             strconv.FormatBool(report.ManifestParsed),
		"permissions_count":           strconv.Itoa(len(report.Permissions)),
		"dangerous_permissions_count": strconv.Itoa(len(report.DangerousPermissions)),
		"services_count":              strconv.Itoa(len(report.Services)),
		"activities_count":            strconv.Itoa(len(report.Activities)),
		"receivers_count":             strconv.Itoa(len(report.Receivers)),
		"has_accessibility_service":   strconv.FormatBool(report.AccessibilityService),
		"has_overlay_capability":      strconv.FormatBool(report.OverlayCapability),
		"has_update_spoofing":         strconv.FormatBool(report.UpdateSpoofing),
		"has_sms_interception":        strconv.FormatBool(report.SMSInterception),
		"typosquatted_system_package": strconv.FormatBool(report.TyposquattedPackage),
		"dex_files_scanned":           strconv.Itoa(len(report.DEX.DEXFilesScanned)),
		"dex_urls_count":              strconv.Itoa(len(report.DEX.URLs)),
		"dex_raw_ips_count":           strconv.Itoa(len(report.DEX.RawIPEndpoints)),
		"dex_base64_urls_count":       strconv.Itoa(len(report.DEX.Base64URLs)),
		"suspicious":                  strconv.FormatBool(len(report.SuspiciousIndicators) > 0),
		"extra_json":                  string(extraJSONBytes),
		"claim_note":                  "Static APK archive triage of AndroidManifest.xml and classes*.dex; indicates declared capabilities and embedded strings, not runtime execution.",
	}
	if report.PackageName != "" {
		extra["package_name"] = report.PackageName
	}
	if report.APKSHA256 != "" {
		extra["apk_sha256"] = report.APKSHA256
		extra["sha256"] = report.APKSHA256
	}
	if report.VersionName != "" {
		extra["version_name"] = report.VersionName
	}
	if report.VersionCode != "" {
		extra["version_code"] = report.VersionCode
	}
	if len(report.DangerousPermissions) > 0 {
		extra["dangerous_permissions"] = strings.Join(report.DangerousPermissions, ",")
	}
	if report.TyposquattedPackage {
		extra["typosquatted_target"] = report.TyposquattedTarget
		extra["typosquatted_distance"] = strconv.Itoa(report.TyposquattedDistance)
	}
	if len(report.SuspiciousIndicators) > 0 {
		extra["suspicious_indicators"] = strings.Join(report.SuspiciousIndicators, ",")
	}
	if report.ManifestWarning != "" {
		extra["manifest_warning"] = report.ManifestWarning
	}
	if !manifestModTime.IsZero() {
		extra["timestamp_source"] = "apk_manifest_zip_mtime"
	}

	confidence := 0.95
	if !report.ManifestParsed {
		confidence = 0.70
	}

	summaryPkg := report.PackageName
	if summaryPkg == "" {
		summaryPkg = path.Base(logicalPath)
	}
	summary := fmt.Sprintf("Android APK triage pkg=%s version=%q dangerous_perms=%d dex_urls=%d dex_b64_urls=%d suspicious=%t",
		summaryPkg, report.VersionName, len(report.DangerousPermissions), len(report.DEX.URLs), len(report.DEX.Base64URLs), len(report.SuspiciousIndicators) > 0)
	if len(report.SuspiciousIndicators) > 0 {
		summary += " flags=[" + strings.Join(report.SuspiciousIndicators, ",") + "]"
	}

	const ref = "apk:triage"
	ev := model.Event{
		Timestamp:       manifestModTime,
		EventType:       EventAndroidAPKTriage,
		ArtifactType:    ArtifactAndroidAPK,
		Parser:          parserName,
		ProcessName:     report.PackageName,
		FilePath:        logicalPath,
		CommandLine:     summary,
		Confidence:      confidence,
		SourceReference: ref,
		Extra:           extra,
	}

	res := parsers.ParseResult{
		Events: []model.Event{ev},
		Raw:    []model.RawEvidence{{SourceReference: ref, Raw: string(extraJSONBytes)}},
		Coverage: &model.ParseCoverage{
			RecordsRead: len(zr.File),
			Mapped:      1,
		},
	}
	return res, nil
}

func extractDangerousPermissions(minfo *manifestInfo) []string {
	if minfo == nil {
		return nil
	}
	allPerms := make([]string, 0, len(minfo.Permissions)+len(minfo.ServicePermissions))
	allPerms = append(allPerms, minfo.Permissions...)
	allPerms = append(allPerms, minfo.ServicePermissions...)

	found := map[string]bool{}
	for _, perm := range allPerms {
		upper := strings.ToUpper(strings.TrimSpace(perm))
		for _, dp := range dangerousPermissions {
			if upper == dp || strings.HasSuffix(upper, "."+dp) {
				found[dp] = true
			}
		}
	}
	out := make([]string, 0, len(found))
	for _, dp := range dangerousPermissions {
		if found[dp] {
			out = append(out, dp)
		}
	}
	return out
}

func evalIndicators(report *triagePayload, minfo *manifestInfo) {
	if minfo == nil {
		return
	}
	hasPerm := func(name string) bool {
		for _, p := range report.DangerousPermissions {
			if p == name {
				return true
			}
		}
		return false
	}

	// AccessibilityService indicator.
	if hasPerm("BIND_ACCESSIBILITY_SERVICE") || minfo.AccessibilityIntent {
		report.AccessibilityService = true
	}
	for _, svc := range minfo.Services {
		lower := strings.ToLower(svc)
		if strings.Contains(lower, "accessibility") {
			report.AccessibilityService = true
		}
	}

	// Overlay capability indicator.
	if hasPerm("SYSTEM_ALERT_WINDOW") {
		report.OverlayCapability = true
	}
	for _, comp := range append(append([]string{}, minfo.Services...), minfo.Activities...) {
		lower := strings.ToLower(comp)
		if strings.Contains(lower, "overlay") || strings.Contains(lower, "fakelogin") || strings.Contains(lower, "screenoverlay") {
			report.OverlayCapability = true
		}
	}

	// Foreground / system update spoofing indicator.
	updateKeywords := []string{
		"systemupdate", "sysupdate", "appupdate", "foregroundupdate",
		"updateactivity", "updateservice", "installupdate", "fakeupdate", "securityupdate",
	}
	allComps := make([]string, 0, len(minfo.Services)+len(minfo.Activities)+len(minfo.Receivers))
	allComps = append(allComps, minfo.Services...)
	allComps = append(allComps, minfo.Activities...)
	allComps = append(allComps, minfo.Receivers...)
	for _, comp := range allComps {
		lower := strings.ToLower(comp)
		for _, kw := range updateKeywords {
			if strings.Contains(lower, kw) {
				report.UpdateSpoofing = true
				break
			}
		}
		if report.UpdateSpoofing {
			break
		}
	}
	if !report.UpdateSpoofing && hasPerm("REQUEST_INSTALL_PACKAGES") {
		pkgLower := strings.ToLower(minfo.PackageName)
		if strings.Contains(pkgLower, "update") || strings.Contains(pkgLower, "system") {
			report.UpdateSpoofing = true
		}
	}

	// SMS interception indicator.
	if hasPerm("RECEIVE_SMS") || hasPerm("READ_SMS") || minfo.SMSReceivedReceiver {
		report.SMSInterception = true
	}
}

func buildSuspiciousIndicators(report *triagePayload) []string {
	var flags []string
	if report.AccessibilityService {
		flags = append(flags, "accessibility_service")
	}
	if report.OverlayCapability {
		flags = append(flags, "overlay_capability")
	}
	if report.UpdateSpoofing {
		flags = append(flags, "update_spoofing")
	}
	if report.SMSInterception {
		flags = append(flags, "sms_interception")
	}
	if report.TyposquattedPackage {
		flags = append(flags, "typosquatted_system_package")
	}
	if len(report.DangerousPermissions) >= 3 {
		flags = append(flags, "high_dangerous_permission_count")
	}
	if len(report.DEX.RawIPEndpoints) > 0 {
		flags = append(flags, "dex_raw_ip_endpoint")
	}
	if len(report.DEX.Base64URLs) > 0 {
		flags = append(flags, "dex_base64_url")
	}
	return flags
}

// detectTyposquattedPackage checks whether pkg is within Levenshtein edit
// distance 1–2 of a canonical Android system package without matching it.
func detectTyposquattedPackage(pkg string) (string, int, bool) {
	lower := strings.ToLower(strings.TrimSpace(pkg))
	if lower == "" {
		return "", 0, false
	}
	for _, canon := range canonicalSystemPackages {
		if lower == canon {
			return "", 0, false
		}
	}
	bestTarget := ""
	bestDist := 3
	for _, canon := range canonicalSystemPackages {
		d := levenshtein(lower, canon)
		if d >= 1 && d <= 2 && d < bestDist {
			bestDist = d
			bestTarget = canon
		}
	}
	if bestTarget != "" {
		return bestTarget, bestDist, true
	}
	return "", 0, false
}

func levenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	if diff := len(ra) - len(rb); diff > 2 || diff < -2 {
		return 3
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

func scanDEXFiles(files []*zip.File) dexScanReport {
	var rep dexScanReport
	if len(files) == 0 {
		return rep
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	urlSet := map[string]bool{}
	ipSet := map[string]bool{}
	b64Set := map[string]bool{}

	var totalRead int64
	for _, f := range files {
		if totalRead >= maxTotalDEXScanBytes {
			rep.ScanTruncated = true
			break
		}
		remaining := maxTotalDEXScanBytes - totalRead
		perCap := int64(maxDEXScanBytes)
		if remaining < perCap {
			perCap = remaining
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		// Read up to perCap+1 to detect truncation cleanly.
		data, _ := io.ReadAll(io.LimitReader(rc, perCap+1))
		_ = rc.Close()
		if int64(len(data)) > perCap {
			data = data[:perCap]
			rep.ScanTruncated = true
		}
		totalRead += int64(len(data))
		rep.DEXFilesScanned = append(rep.DEXFilesScanned, f.Name)

		extractDEXIOCs(data, urlSet, ipSet, b64Set)
	}

	rep.URLs = sortedCappedKeys(urlSet, maxIOCEntries)
	rep.RawIPEndpoints = sortedCappedKeys(ipSet, maxIOCEntries)
	rep.Base64URLs = sortedCappedKeys(b64Set, maxIOCEntries)
	return rep
}

func extractDEXIOCs(data []byte, urlSet, ipSet, b64Set map[string]bool) {
	// 1. Plaintext HTTP/HTTPS URLs.
	for _, m := range urlRe.FindAll(data, 500) {
		u := strings.TrimRight(string(m), `.,;:'")}]`)
		if isBenignBoilerplateURL(u) {
			continue
		}
		urlSet[u] = true
		if host := extractHostFromURL(u); isNonLocalIPv4(host) {
			ipSet[u] = true
		}
	}

	// 2. Standalone raw IPv4:port endpoints.
	for _, m := range rawIPRe.FindAll(data, 500) {
		s := string(m)
		host, portStr, err := net.SplitHostPort(s)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		if isNonLocalIPv4(host) {
			ipSet[s] = true
		}
	}

	// 3. Base64-encoded http:// (aHR0cDov) and https:// (aHR0cHM6) URLs.
	for _, m := range b64URLRe.FindAll(data, 500) {
		if decoded, ok := decodeBase64URL(string(m)); ok && !isBenignBoilerplateURL(decoded) {
			b64Set[decoded] = true
			if host := extractHostFromURL(decoded); isNonLocalIPv4(host) {
				ipSet[decoded] = true
			}
		}
	}
}

func decodeBase64URL(s string) (string, bool) {
	// Trim trailing non-base64 noise if any.
	s = strings.TrimSpace(s)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		candidate := s
		if enc == base64.RawStdEncoding || enc == base64.RawURLEncoding {
			candidate = strings.TrimRight(candidate, "=")
		}
		raw, err := enc.DecodeString(candidate)
		if err != nil || len(raw) < 10 {
			continue
		}
		// Trim trailing NULs or unprintable tail from adjacent DEX string pool bytes.
		var clean []byte
		for _, b := range raw {
			if b >= 0x21 && b <= 0x7E {
				clean = append(clean, b)
			} else {
				break
			}
		}
		str := string(clean)
		if (strings.HasPrefix(str, "http://") || strings.HasPrefix(str, "https://")) && len(str) >= 11 {
			return str, true
		}
	}
	return "", false
}

func isBenignBoilerplateURL(u string) bool {
	lower := strings.ToLower(u)
	for _, prefix := range benignURLPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func extractHostFromURL(u string) string {
	rest := u
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.Index(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.Index(rest, ":"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

func isNonLocalIPv4(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 0 || v4[0] == 127 || (v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255) {
		return false
	}
	return true
}

func sortedCappedKeys(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
