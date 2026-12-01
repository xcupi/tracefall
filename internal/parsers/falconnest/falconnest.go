// Package falconnest parses CrowdStrike Falcon Complete / Falcon Nest
// quarantine archives (*.zip.aes) and manifests (fcnest.json) read-only in
// memory with strict zip-bomb bounds.
package falconnest

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/softether"
)

const (
	parserName           = "falconnest@1"
	keyEnvVar            = "TRACEFALL_FALCON_NEST_KEY"
	defaultFalconNestKey = "Q3Jvd2QkdHJpa2VFbmNyeXB0c0ZpbEVuY3J5cHQzZCE="

	maxEncryptedBytes    = 256 << 20 // 256 MiB
	maxEntries           = 2000
	maxTotalUncompressed = 256 << 20 // 256 MiB
	maxSingleFile        = 64 << 20  // 64 MiB
	maxNestDepth         = 2

	maxTextScanBytes        = 1 << 20   // 1 MiB
	maxExtensionlessText    = 512 << 10 // 512 KiB
	maxRedactedSnippetChars = 600
)

var (
	textScriptExts = map[string]bool{
		".bat":  true,
		".cmd":  true,
		".ps1":  true,
		".vbs":  true,
		".sql":  true,
		".txt":  true,
		".log":  true,
		".json": true,
		".cfg":  true,
		".ini":  true,
	}

	binaryExts = map[string]bool{
		".exe": true,
		".dll": true,
		".sys": true,
		".scr": true,
		".bin": true,
	}

	highSignalIndicators = []string{
		"sqlcmd",
		"curl",
		"iwr",
		"invoke-webrequest",
		"certutil",
		"http://",
		"https://",
		"openquery",
		"is_srvrolemember",
		"sp_oacreate",
		"xp_cmdshell",
		"data source=",
		"serverpassword",
		".lhr.life",
		"wscript.shell",
	}

	// Safe password/secret redaction regexes keeping key names intact so
	// indicators like ServerPassword remain visible while secret values are masked.
	scriptRedactions = []struct {
		re   *regexp.Regexp
		repl string
	}{
		{regexp.MustCompile(`(?i)((?:^|[\s;|&])-[Pp]\s+)("[^"]*"|'[^']*'|[^\s;|&"']+)`), `${1}[REDACTED]`},
		{regexp.MustCompile(`(?i)((?:^|[\s;|&])-[Pp])([^\s;|&"'-][^\s;|&"']*)`), `${1}[REDACTED]`},
		{regexp.MustCompile(`(?i)((?:^|[\s;|&])-(?:password|passwd|pwd)\s+)("[^"]*"|'[^']*'|[^\s;|&"']+)`), `${1}[REDACTED]`},
		{regexp.MustCompile(`(?i)((?:^|[\s;|&])/p:)("[^"]*"|'[^']*'|[^\s;|&"']+)`), `${1}[REDACTED]`},
		{regexp.MustCompile(`(?i)(\b(?:serverpassword|password|passwd|pwd)\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s;,\r\n"']+)`), `${1}[REDACTED]`},
	}

	reURL        = regexp.MustCompile(`(?i)https?://[^\s"'<>|]+`)
	reIPv4       = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reTunnelHost = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.lhr\.life)\b`)
	reDataSource = regexp.MustCompile(`(?i)\bdata\s+source\s*=\s*([^;,\s"']+)`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.EventArtifactTypeSource.
type Parser struct{}

var (
	_ parsers.ArtifactParser          = Parser{}
	_ parsers.ContextualParser        = Parser{}
	_ parsers.EventArtifactTypeSource = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactEDRFalconNest }

func (Parser) EventArtifactTypes() []string {
	return []string{model.ArtifactSoftEtherConfig}
}

// Detect matches **/falconcomplete/*.zip.aes (case-insensitive) or **/fcnest.json.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := path.Base(norm)
	if base == "fcnest.json" {
		return true
	}
	if strings.HasSuffix(base, ".zip.aes") && strings.Contains("/"+norm, "/falconcomplete/") {
		return true
	}
	return false
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxEncryptedBytes {
		return parsers.ParseResult{}, fmt.Errorf("falconnest: file exceeds %d bytes", maxEncryptedBytes)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = absPath
	}
	normBase := strings.ToLower(path.Base(strings.ReplaceAll(sourcePath, `\`, "/")))

	var out parsers.ParseResult
	out.Coverage = &model.ParseCoverage{}

	if normBase == "fcnest.json" {
		evs, raws, _, err := parseManifestJSON(data, sourcePath, "")
		if err != nil {
			return parsers.ParseResult{}, err
		}
		out.Events = append(out.Events, evs...)
		out.Raw = append(out.Raw, raws...)
		updateCoverage(out.Coverage, evs)
		return out, nil
	}

	// Encrypted *.zip.aes archive
	zipBytes, ok := decryptFalconNest(data)
	if !ok {
		sum := sha256.Sum256(data)
		ev := model.Event{
			EventType:       model.EventEDRQuarantineEncrypted,
			ArtifactType:    model.ArtifactEDRFalconNest,
			Parser:          parserName,
			FilePath:        sourcePath,
			SourceReference: "archive:encrypted",
			Confidence:      0.9,
			Extra: map[string]string{
				"decryption_status": "key_mismatch",
				"encryption_format": "falcon_nest_aes256_cbc",
				"archive_sha256":    hex.EncodeToString(sum[:]),
				"timestamp_basis":   "undated encrypted archive observation",
			},
		}
		rawBytes, _ := json.Marshal(map[string]any{
			"source":            sourcePath,
			"decryption_status": "key_mismatch",
			"archive_sha256":    ev.Extra["archive_sha256"],
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawBytes)})
		updateCoverage(out.Coverage, out.Events)
		return out, nil
	}

	budget := &zipBudget{}
	if err := inspectZipBytes(zipBytes, sourcePath, "", 0, budget, &out); err != nil {
		return parsers.ParseResult{}, err
	}
	updateCoverage(out.Coverage, out.Events)
	return out, nil
}

func updateCoverage(cov *model.ParseCoverage, evs []model.Event) {
	cov.RecordsRead = len(evs)
	cov.Mapped = len(evs)
	undated := 0
	for _, ev := range evs {
		if ev.Timestamp.IsZero() {
			undated++
		}
	}
	cov.Undated = undated
}

func candidateKeys() [][]byte {
	var keys [][]byte
	if envVal := strings.TrimSpace(os.Getenv(keyEnvVar)); envVal != "" {
		if k, err := base64.StdEncoding.DecodeString(envVal); err == nil && len(k) == 32 {
			keys = append(keys, k)
		}
	}
	if k, err := base64.StdEncoding.DecodeString(defaultFalconNestKey); err == nil && len(k) == 32 {
		keys = append(keys, k)
	}
	return keys
}

// decryptFalconNest decrypts a Falcon Nest AES-256-CBC container:
// [4-byte LE uint32 lenIV == 16][16-byte IV][PKCS7-padded AES-CBC ciphertext].
func decryptFalconNest(data []byte) ([]byte, bool) {
	if len(data) < 4+aes.BlockSize+aes.BlockSize {
		return nil, false
	}
	lenIV := binary.LittleEndian.Uint32(data[:4])
	if lenIV != aes.BlockSize {
		return nil, false
	}
	iv := data[4 : 4+aes.BlockSize]
	ct := data[4+aes.BlockSize:]
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, false
	}

	for _, key := range candidateKeys() {
		blk, err := aes.NewCipher(key)
		if err != nil {
			continue
		}
		plain := make([]byte, len(ct))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, ct)
		unpadded, ok := pkcs7Unpad(plain, aes.BlockSize)
		if !ok {
			continue
		}
		// Verify the decrypted payload is actually a valid ZIP archive so
		// coincidental 1-byte PKCS7 padding on wrong keys is rejected.
		if _, err := zip.NewReader(bytes.NewReader(unpadded), int64(len(unpadded))); err == nil {
			return unpadded, true
		}
	}
	return nil, false
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, bool) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, false
	}
	for i := len(data) - pad; i < len(data); i++ {
		if data[i] != byte(pad) {
			return nil, false
		}
	}
	return data[:len(data)-pad], true
}

type zipBudget struct {
	entries int
	total   int64
}

func inspectZipBytes(zipBytes []byte, archiveSource, prefix string, depth int, budget *zipBudget, out *parsers.ParseResult) error {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return fmt.Errorf("falconnest: opening zip: %w", err)
	}

	type readEntry struct {
		entryPath string
		data      []byte
	}
	var entries []readEntry
	manifestByStored := map[string]manifestItem{}

	// Pass 1: bounded read of entries and manifest parsing first so stored names
	// can be correlated with original paths.
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		budget.entries++
		if budget.entries > maxEntries {
			out.Coverage.LimitReached = true
			out.Coverage.Notes = append(out.Coverage.Notes, fmt.Sprintf("zip entry cap (%d) reached; remaining entries skipped", maxEntries))
			break
		}
		if f.UncompressedSize64 > maxSingleFile {
			out.Coverage.LimitReached = true
			continue
		}
		if budget.total+int64(f.UncompressedSize64) > maxTotalUncompressed {
			out.Coverage.LimitReached = true
			out.Coverage.Notes = append(out.Coverage.Notes, fmt.Sprintf("zip uncompressed byte cap (%d) reached; remaining entries skipped", maxTotalUncompressed))
			break
		}

		data, err := readZipEntryBounded(f, budget)
		if err != nil {
			out.Coverage.LimitReached = true
			continue
		}

		cleanName := sanitizeEntryName(f.Name)
		entryPath := cleanName
		if prefix != "" {
			entryPath = prefix + "!" + cleanName
		}

		if strings.EqualFold(path.Base(cleanName), "fcnest.json") {
			evs, raws, items, mErr := parseManifestJSON(data, entryPath, archiveSource)
			if mErr == nil {
				out.Events = append(out.Events, evs...)
				out.Raw = append(out.Raw, raws...)
				for _, it := range items {
					if it.storedName != "" {
						manifestByStored[strings.ToLower(path.Base(strings.ReplaceAll(it.storedName, `\`, "/")))] = it
					}
				}
			}
			continue
		}
		entries = append(entries, readEntry{entryPath: entryPath, data: data})
	}

	// Pass 2: inspect extracted entries (nested zips, binaries, SoftEther configs, scripts).
	for _, ent := range entries {
		base := strings.ToLower(path.Base(ent.entryPath))
		if strings.HasSuffix(base, ".zip") && depth < maxNestDepth && isZipMagic(ent.data) {
			if err := inspectZipBytes(ent.data, archiveSource, ent.entryPath, depth+1, budget, out); err != nil {
				out.Coverage.Notes = append(out.Coverage.Notes, fmt.Sprintf("nested zip %s skipped: %v", ent.entryPath, err))
			}
			continue
		}

		var origPath string
		if mi, ok := manifestByStored[base]; ok && mi.originalPath != "" {
			origPath = mi.originalPath
		}

		// Record binary PE (MZ) or SoftEther HamCore (HamC) artifacts.
		if binFmt := detectBinaryFormat(ent.data, base); binFmt != "" {
			sum := sha256.Sum256(ent.data)
			sha := hex.EncodeToString(sum[:])
			extra := map[string]string{
				"binary_format":      binFmt,
				"sha256":             sha,
				"size_bytes":         strconv.Itoa(len(ent.data)),
				"quarantine_archive": archiveSource,
				"archive_entry":      ent.entryPath,
				"timestamp_basis":    "undated quarantined binary",
			}
			if origPath != "" {
				extra["original_path"] = origPath
			}
			ref := "entry:" + ent.entryPath
			ev := model.Event{
				EventType:       model.EventEDRQuarantineBinary,
				ArtifactType:    model.ArtifactEDRFalconNest,
				Parser:          parserName,
				FilePath:        firstNonEmpty(origPath, ent.entryPath),
				SourceReference: ref,
				Confidence:      0.9,
				Extra:           extra,
			}
			rawBytes, _ := json.Marshal(map[string]any{
				"archive":       archiveSource,
				"entry":         ent.entryPath,
				"original_path": origPath,
				"binary_format": binFmt,
				"sha256":        sha,
				"size_bytes":    len(ent.data),
			})
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
			continue
		}

		// Skip huge files (> 1 MiB) for text scanning.
		if len(ent.data) > maxTextScanBytes || len(ent.data) == 0 {
			continue
		}

		text, ok := decodeSmallText(ent.data)
		if !ok {
			continue
		}

		// SoftEther configuration check.
		trimmedText := strings.TrimSpace(text)
		if strings.HasPrefix(trimmedText, "# Software Configuration File") && strings.Contains(text, "CascadeList") {
			if seEvents, err := softether.ParseConfigBytes([]byte(text), ent.entryPath); err == nil && len(seEvents) > 0 {
				for _, sev := range seEvents {
					if sev.Extra == nil {
						sev.Extra = map[string]string{}
					}
					sev.Extra["quarantine_archive"] = archiveSource
					sev.Extra["archive_entry"] = ent.entryPath
					if origPath != "" {
						sev.Extra["original_path"] = origPath
					}
					sev.SourceReference = "entry:" + ent.entryPath + ":" + sev.SourceReference
					rawBytes, _ := json.Marshal(map[string]any{
						"archive":      archiveSource,
						"entry":        ent.entryPath,
						"cascade_name": sev.Extra["cascade_name"],
						"network_dest": sev.NetworkDest,
						"port":         sev.NetworkDestPort,
					})
					out.Events = append(out.Events, sev)
					out.Raw = append(out.Raw, model.RawEvidence{SourceReference: sev.SourceReference, Raw: string(rawBytes)})
				}
				continue
			}
		}

		// Script/text IOC scan.
		ext := strings.ToLower(path.Ext(base))
		isEligible := textScriptExts[ext] || (ext == "" && len(ent.data) <= maxExtensionlessText)
		if !isEligible {
			continue
		}
		if ev, raw, matched := scanScriptIOC(text, ent.entryPath, origPath, archiveSource); matched {
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, raw)
		}
	}
	return nil
}

func readZipEntryBounded(f *zip.File, budget *zipBudget) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	remaining := maxTotalUncompressed - budget.total
	if remaining < 0 {
		return nil, fmt.Errorf("total uncompressed cap reached")
	}
	capBytes := int64(maxSingleFile)
	if remaining < capBytes {
		capBytes = remaining
	}
	data, err := io.ReadAll(io.LimitReader(rc, capBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > capBytes {
		return nil, fmt.Errorf("entry exceeds size cap")
	}
	budget.total += int64(len(data))
	return data, nil
}

func sanitizeEntryName(name string) string {
	clean := path.Clean("/" + strings.ReplaceAll(name, `\`, "/"))
	return strings.TrimPrefix(clean, "/")
}

func isZipMagic(b []byte) bool {
	return len(b) >= 4 && b[0] == 'P' && b[1] == 'K' && (b[2] == 0x03 || b[2] == 0x05)
}

func detectBinaryFormat(b []byte, base string) string {
	if len(b) >= 4 && string(b[:4]) == "HamC" {
		return "softether_hamcore"
	}
	if len(b) >= 2 && b[0] == 'M' && b[1] == 'Z' {
		ext := path.Ext(base)
		if binaryExts[ext] || bytes.IndexByte(b[:minInt(len(b), 512)], 0x00) >= 0 || bytes.Contains(b[:minInt(len(b), 1024)], []byte("PE\x00\x00")) {
			return "pe"
		}
	}
	return ""
}

func decodeSmallText(b []byte) (string, bool) {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return decodeUTF16(b[2:], true), true
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return decodeUTF16(b[2:], false), true
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	if bytes.IndexByte(b, 0x00) >= 0 {
		return "", false
	}
	if !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

func decodeUTF16(b []byte, le bool) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		if le {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		} else {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
	}
	return string(utf16.Decode(u))
}

func scanScriptIOC(text, entryPath, origPath, archiveSource string) (model.Event, model.RawEvidence, bool) {
	redacted := redactScriptSecrets(text)
	low := strings.ToLower(redacted)

	var matched []string
	for _, ind := range highSignalIndicators {
		if strings.Contains(low, ind) {
			matched = append(matched, ind)
		}
	}
	if len(matched) == 0 {
		return model.Event{}, model.RawEvidence{}, false
	}

	urls := uniqueMatches(reURL.FindAllString(redacted, 16))
	ips := uniqueValidIPs(reIPv4.FindAllStringSubmatch(redacted, 16))
	tunnels := uniqueSubmatches(reTunnelHost.FindAllStringSubmatch(redacted, 8))
	dataSources := uniqueSubmatches(reDataSource.FindAllStringSubmatch(redacted, 8))

	netDest := ""
	for _, rawURL := range urls {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			netDest = u.Hostname()
			break
		}
	}
	if netDest == "" && len(tunnels) > 0 {
		netDest = tunnels[0]
	}
	if netDest == "" && len(ips) > 0 {
		netDest = ips[0]
	}
	if netDest == "" && len(dataSources) > 0 {
		netDest = dataSources[0]
	}

	snippet := compactSnippet(redacted, maxRedactedSnippetChars)

	extra := map[string]string{
		"matched_indicators": strings.Join(matched, ","),
		"quarantine_archive": archiveSource,
		"archive_entry":      entryPath,
		"timestamp_basis":    "undated quarantined script content",
	}
	if origPath != "" {
		extra["original_path"] = origPath
	}
	if netDest != "" {
		extra["network_dest"] = netDest
	}
	if len(urls) > 0 {
		extra["extracted_urls"] = strings.Join(urls, ",")
	}
	if len(ips) > 0 {
		extra["extracted_ips"] = strings.Join(ips, ",")
	}

	ref := "entry:" + entryPath
	ev := model.Event{
		EventType:       model.EventEDRQuarantineScriptIOC,
		ArtifactType:    model.ArtifactEDRFalconNest,
		Parser:          parserName,
		FilePath:        firstNonEmpty(origPath, entryPath),
		CommandLine:     snippet,
		NetworkDest:     netDest,
		SourceReference: ref,
		Confidence:      0.9,
		Extra:           extra,
	}
	rawBytes, _ := json.Marshal(map[string]any{
		"archive":            archiveSource,
		"entry":              entryPath,
		"original_path":      origPath,
		"matched_indicators": matched,
		"network_dest":       netDest,
		"snippet":            snippet,
	})
	return ev, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)}, true
}

func redactScriptSecrets(s string) string {
	out := strings.ReplaceAll(cmdsem.Redact(s), "<redacted>", "[REDACTED]")
	for _, r := range scriptRedactions {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	return out
}

func compactSnippet(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxChars {
		return s
	}
	// Preserve rune boundaries when truncating.
	n := 0
	for i := range s {
		if n >= maxChars {
			return s[:i]
		}
		n++
	}
	return s
}

func uniqueMatches(in []string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, v := range in {
		v = strings.TrimRight(v, ".,;)'\"")
		if v == "" {
			continue
		}
		k := strings.ToLower(v)
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func uniqueSubmatches(in [][]string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, m := range in {
		if len(m) < 2 {
			continue
		}
		v := strings.TrimSpace(m[1])
		if v == "" {
			continue
		}
		k := strings.ToLower(v)
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func uniqueValidIPs(in [][]string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, m := range in {
		if len(m) < 2 {
			continue
		}
		ip := net.ParseIP(m[1])
		if ip == nil {
			continue
		}
		s := ip.String()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

type manifestItem struct {
	originalPath string
	creationUTC  string
	lastWriteUTC string
	sha256       string
	storedName   string
}

func parseManifestJSON(data []byte, sourcePath, archiveSource string) ([]model.Event, []model.RawEvidence, []manifestItem, error) {
	text, ok := decodeSmallText(data)
	if !ok {
		return nil, nil, nil, fmt.Errorf("falconnest: unreadable fcnest.json encoding")
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, nil, nil, nil
	}

	var rawItems []map[string]any
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &rawItems); err != nil {
			return nil, nil, nil, fmt.Errorf("falconnest: invalid fcnest.json array: %w", err)
		}
	} else if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return nil, nil, nil, fmt.Errorf("falconnest: invalid fcnest.json object: %w", err)
		}
		// Check if wrapper object holds an array field (e.g. Files/Items/Entries).
		foundArray := false
		for _, v := range obj {
			if arr, ok := v.([]any); ok {
				for _, elem := range arr {
					if m, ok := elem.(map[string]any); ok {
						rawItems = append(rawItems, m)
					}
				}
				foundArray = true
				break
			}
		}
		if !foundArray {
			rawItems = []map[string]any{obj}
		}
	} else {
		return nil, nil, nil, fmt.Errorf("falconnest: fcnest.json must be JSON object or array")
	}

	var events []model.Event
	var raws []model.RawEvidence
	var items []manifestItem

	for i, obj := range rawItems {
		it := manifestItem{
			originalPath: lookupStringCI(obj, "OriginalPath", "OriginalFilePath", "SourcePath", "FilePath"),
			creationUTC:  lookupStringCI(obj, "CreationTimeUTC", "CreationTimeUtc", "CreationTime"),
			lastWriteUTC: lookupStringCI(obj, "LastWriteTimeUTC", "LastWriteUtc", "LastWriteTime"),
			sha256:       lookupStringCI(obj, "SHA256", "Sha256", "FileHash", "Hash"),
			storedName:   lookupStringCI(obj, "StoredName", "QuarantineName", "ArchiveName", "FileName", "Name"),
		}
		if it.originalPath == "" && it.storedName == "" && it.sha256 == "" {
			continue
		}
		items = append(items, it)

		ts := parseManifestTimeUTC(it.creationUTC)
		extra := map[string]string{}
		if it.lastWriteUTC != "" {
			extra["last_write_utc"] = it.lastWriteUTC
		}
		if it.sha256 != "" {
			extra["sha256"] = it.sha256
		}
		if it.storedName != "" {
			extra["stored_name"] = it.storedName
		}
		if archiveSource != "" {
			extra["quarantine_archive"] = archiveSource
		}
		if !ts.IsZero() {
			extra["timestamp_basis"] = "fcnest_creation_time_utc"
		} else {
			extra["timestamp_basis"] = "undated manifest entry"
		}

		ref := fmt.Sprintf("manifest:%d", i+1)
		if archiveSource != "" {
			ref = fmt.Sprintf("entry:%s:manifest:%d", sourcePath, i+1)
		}
		ev := model.Event{
			EventType:       model.EventEDRQuarantineManifest,
			ArtifactType:    model.ArtifactEDRFalconNest,
			Parser:          parserName,
			Timestamp:       ts,
			FilePath:        it.originalPath,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}
		rawBytes, _ := json.Marshal(obj)
		events = append(events, ev)
		raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
	}
	return events, raws, items, nil
}

func lookupStringCI(m map[string]any, keys ...string) string {
	for _, want := range keys {
		for k, v := range m {
			if strings.EqualFold(k, want) {
				if s, ok := v.(string); ok {
					s = strings.TrimSpace(s)
					if s != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}

func parseManifestTimeUTC(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"1/2/2006 3:04:05 PM",
		"01/02/2006 03:04:05 PM",
		"1/2/2006 15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
