// Package zoomdesktop parses Zoom Desktop client forensic artifacts:
//   - Zoom.us.ini (client configuration: UI language, data directory, and
//     whether a DPAPI-wrapped OS encryption key is present)
//   - Encrypted SQLCipher databases (zoomus.enc.db, zoommeeting.enc.db,
//     calendar-history-meeting.enc.db, *.encks.db): inventory and metadata
//     only
//   - <jid>@xmpp.zoom.us/client.config (per-account IM preferences)
//
// The encrypted databases and the DPAPI-wrapped OS encryption key are never
// decrypted, unwrapped, or brute-forced. No key material is emitted: the
// inventory records only that the key exists and, when the value carries a
// recognised scheme tag, that non-secret tag (for example ZWOSKEY). The
// base64 DPAPI blob itself never leaves the parser, and neither do tokens or
// session cookies.
package zoomdesktop

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "zoomdesktop@1"
	maxFileBytes    = 64 << 20
	maxEventsPerRun = 4000
	maxSniffBytes   = 512
	maxFieldLen     = 1024
	// minEncryptedDBSize is the smallest plausible SQLCipher database. A
	// 1024-byte floor rejects truncated placeholders that would otherwise be
	// reported as encrypted evidence.
	minEncryptedDBSize = 1024
	// encryptedHeaderEntropy is the Shannon entropy floor (bits per byte) for
	// a SQLCipher-encrypted header. Random ciphertext sits near 7.9; plaintext
	// INI/JSON/log content sits far below 7.0.
	encryptedHeaderEntropy = 7.0
	// maxEncryptedHeaderPrintable is the printable-byte ratio ceiling for an
	// encrypted header. Ciphertext is ~37% printable; text is >95%.
	maxEncryptedHeaderPrintable = 0.60
)

// ArtifactZoomDesktop is the artifact type Zoom Desktop inventory events carry.
// It is intentionally package-local: model.Artifact* covers artifacts that the
// artifact catalog renders, and Zoom inventory is emitted as collab session
// records (record_kind distinguishes config/database/profile rows).
const ArtifactZoomDesktop = "zoom_desktop"

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return ArtifactZoomDesktop }

// Detect matches Zoom Desktop client artifacts. Every match is confirmed by
// the bytes: a file merely called Zoom.us.ini is not evidence.
func (p *Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	if !strings.Contains(norm, "zoom") {
		return false
	}
	base := path.Base(norm)
	switch base {
	case "zoom.us.ini":
		return true
	case "client.config":
		// Per-account IM preferences live under <jid>@xmpp.zoom.us/.
		return strings.Contains(norm, "@xmpp.zoom.us/")
	}
	return isEncryptedDBName(base)
}

// ConfirmContent identifies the three Zoom artifact families from a header
// sniff. It never decrypts anything: an encrypted database is recognized by
// what it is not (plaintext SQLite) and by the entropy of its header.
func (p *Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	sample := header
	if len(sample) > maxSniffBytes {
		sample = sample[:maxSniffBytes]
	}
	sample = bytes.TrimPrefix(sample, []byte{0xef, 0xbb, 0xbf}) // UTF-8 BOM

	// Zoom.us.ini and client.config are INI text.
	lower := strings.ToLower(string(sample))
	if strings.Contains(lower, "[zoomchat]") ||
		strings.Contains(lower, "win_osencrypt_key=") ||
		strings.Contains(lower, "com.zoom.") ||
		strings.Contains(lower, "[zoom_new_im]") {
		return true
	}

	// Encrypted SQLCipher database: high-entropy header that is not a
	// plaintext SQLite file. This is an inventory check, not a decryption.
	if bytes.HasPrefix(sample, []byte("SQLite format 3\x00")) {
		return false
	}
	if len(sample) < 128 {
		return false
	}
	return shannonEntropy(sample) >= encryptedHeaderEntropy &&
		printableRatio(sample) <= maxEncryptedHeaderPrintable
}

func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("zoomdesktop: file %d bytes exceeds limit", st.Size())
	}

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, `\`, "/"))
	}
	evPath = strings.ReplaceAll(evPath, `\`, "/")
	base := strings.ToLower(path.Base(evPath))
	user := inferUser(evPath)

	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if !p.ConfirmContent(data) {
		// Name matched but the bytes did not: leave the file to the generic
		// inventory instead of fabricating Zoom evidence.
		return parsers.ParseResult{}, nil
	}

	switch base {
	case "zoom.us.ini":
		return p.parseZoomINI(evPath, user, data), nil
	case "client.config":
		return p.parseClientConfig(evPath, user, data), nil
	default:
		return p.parseEncryptedDB(evPath, user, st.Size()), nil
	}
}

// parseZoomINI inventories Zoom.us.ini. The DPAPI-wrapped OS encryption key is
// recorded only as presence plus a recognised scheme tag; the blob is never
// copied into an event, a raw-evidence row, or a log line.
func (p *Parser) parseZoomINI(evPath, user string, data []byte) parsers.ParseResult {
	entries := parseINI(data)
	hasKey := false
	keyPrefix := ""
	langID := ""
	var sections []string
	sectionsSeen := map[string]bool{}
	for _, e := range entries {
		if e.section != "" && !sectionsSeen[e.section] {
			sectionsSeen[e.section] = true
			sections = append(sections, e.section)
		}
		switch strings.ToLower(e.key) {
		case "win_osencrypt_key":
			if e.value != "" {
				hasKey = true
				keyPrefix = zoomKeyPrefix(e.value)
			}
		case "lang_id", "langid":
			if langID == "" {
				langID = e.value
			}
		}
	}
	if len(sections) > 16 {
		sections = sections[:16]
	}

	ref := "zoom_ini:0"
	extra := map[string]string{
		"app":                     "zoom",
		"record_kind":             "zoom_config_inventory",
		"has_dpapi_osencrypt_key": strconv.FormatBool(hasKey),
		"data_directory":          clip(path.Dir(evPath), maxFieldLen),
	}
	if keyPrefix != "" {
		extra["key_prefix"] = keyPrefix
	}
	if langID != "" {
		extra["lang_id"] = clip(langID, maxFieldLen)
	}
	if len(sections) > 0 {
		extra["sections"] = clip(strings.Join(sections, ","), maxFieldLen)
	}
	return parsers.ParseResult{
		Events: []model.Event{{
			ArtifactType:    ArtifactZoomDesktop,
			EventType:       model.EventCollabSession,
			User:            user,
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("Zoom desktop config: lang=%s dpapi_osencrypt_key=%t", orDash(langID), hasKey),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		}},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             fmt.Sprintf("zoom.us.ini data_directory=%q lang_id=%q has_osencrypt_key=%t key_prefix=%q", path.Dir(evPath), langID, hasKey, keyPrefix),
		}},
	}
}

// parseClientConfig inventories the per-account IM preferences in client.config
// under <jid>@xmpp.zoom.us/.
func (p *Parser) parseClientConfig(evPath, user string, data []byte) parsers.ParseResult {
	jid := xmppJIDFromPath(evPath)
	lastPage := ""
	startWithVideo := ""
	for _, e := range parseINI(data) {
		switch strings.ToLower(e.key) {
		case "last_im_selected_page":
			if lastPage == "" {
				lastPage = e.value
			}
		case "is_start_with_video":
			if startWithVideo == "" {
				startWithVideo = e.value
			}
		}
	}

	ref := "zoom_profile:0"
	extra := map[string]string{
		"app":         "zoom",
		"record_kind": "zoom_profile_inventory",
	}
	if jid != "" {
		extra["xmpp_jid"] = jid
	}
	if lastPage != "" {
		extra["last_im_selected_page"] = clip(lastPage, maxFieldLen)
	}
	if startWithVideo != "" {
		extra["is_start_with_video"] = clip(startWithVideo, maxFieldLen)
	}
	return parsers.ParseResult{
		Events: []model.Event{{
			ArtifactType:    ArtifactZoomDesktop,
			EventType:       model.EventCollabSession,
			User:            user,
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("Zoom profile %s: last_im_selected_page=%s start_with_video=%s", orDash(jid), orDash(lastPage), orDash(startWithVideo)),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra:           extra,
		}},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             fmt.Sprintf("client.config jid=%q last_im_selected_page=%q is_start_with_video=%q", jid, lastPage, startWithVideo),
		}},
	}
}

// parseEncryptedDB inventories an encrypted Zoom database without touching its
// contents. SQLCipher decryption needs the DPAPI-unwrapped key, which this
// parser deliberately never handles.
func (p *Parser) parseEncryptedDB(evPath, user string, size int64) parsers.ParseResult {
	if size < minEncryptedDBSize {
		return parsers.ParseResult{}
	}
	base := path.Base(evPath)
	jid := xmppJIDFromPath(evPath)

	ref := "zoom_db:0"
	extra := map[string]string{
		"app":               "zoom",
		"record_kind":       "zoom_encrypted_db_inventory",
		"db_name":           base,
		"file_size_bytes":   strconv.FormatInt(size, 10),
		"encryption_format": "sqlcipher_dpapi_protected",
	}
	if jid != "" {
		extra["xmpp_jid"] = jid
	}
	return parsers.ParseResult{
		Events: []model.Event{{
			ArtifactType:    ArtifactZoomDesktop,
			EventType:       model.EventCollabSession,
			User:            user,
			FilePath:        evPath,
			CommandLine:     fmt.Sprintf("Zoom encrypted database %s (%d bytes, SQLCipher/DPAPI)", base, size),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		}},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             fmt.Sprintf("zoom encrypted db name=%q size=%d format=sqlcipher_dpapi_protected jid=%q", base, size, jid),
		}},
	}
}

// iniEntry is one key/value pair, with the section it appeared under.
type iniEntry struct {
	section string
	key     string
	value   string
}

// parseINI reads the section/key/value shape shared by Zoom.us.ini and
// client.config. Values keep everything after the first '=' (base64 padding
// and query strings use '=' themselves); the caller decides what is safe to
// emit.
func parseINI(data []byte) []iniEntry {
	if len(data) > maxFileBytes {
		data = data[:maxFileBytes]
	}
	var out []iniEntry
	section := ""
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if end := strings.IndexByte(line, ']'); end > 1 {
				section = line[1:end]
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if key == "" {
			continue
		}
		out = append(out, iniEntry{section: section, key: key, value: val})
	}
	return out
}

// isEncryptedDBName reports whether base names a Zoom SQLCipher database.
func isEncryptedDBName(base string) bool {
	switch base {
	case "zoomus.enc.db", "zoommeeting.enc.db", "calendar-history-meeting.enc.db":
		return true
	}
	return strings.HasSuffix(base, ".encks.db")
}

// xmppJIDFromPath returns the <jid>@xmpp.zoom.us path segment that scopes Zoom
// per-account data, or "" when the path has none.
func xmppJIDFromPath(evPath string) string {
	segs := strings.Split(strings.ReplaceAll(evPath, `\`, "/"), "/")
	for _, s := range segs {
		if strings.HasSuffix(strings.ToLower(s), "@xmpp.zoom.us") && len(s) > len("@xmpp.zoom.us") {
			return s
		}
	}
	return ""
}

// zoomKeyPrefix returns the non-secret scheme tag of a DPAPI-wrapped Zoom OS
// encryption key. Zoom prefixes the blob with ZWOSKEY; anything else is
// reported as present without echoing any of the value, because a base64 DPAPI
// blob is key material even in its first bytes.
func zoomKeyPrefix(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(v), "ZWOSKEY") {
		return "ZWOSKEY"
	}
	return ""
}

// shannonEntropy returns the Shannon entropy of b in bits per byte.
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

// printableRatio returns the fraction of bytes that are printable ASCII or
// common whitespace.
func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

func inferUser(evPath string) string {
	parts := strings.Split(strings.ReplaceAll(evPath, `\`, "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "users") || strings.EqualFold(parts[i], "home") {
			u := parts[i+1]
			if u != "" && !strings.EqualFold(u, "public") && !strings.EqualFold(u, "default") {
				return u
			}
		}
	}
	return ""
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
