package androiddb

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// EventAndroidSharedPref is emitted for high-signal Android SharedPreferences
	// entries (config/secret/C2/accessibility/admin keys).
	EventAndroidSharedPref = "android_shared_pref"

	simpleCacheInitialMagic = uint64(0xfcfb6d1ba7725c30)
	simpleCacheHeaderPacked = 20
	simpleCacheHeaderPadded = 24
	simpleCacheMaxKeyLen    = 64 << 10
	simpleCacheMaxFileBytes = 16 << 20
	simpleCacheMaxGunzip    = 2 << 20
	simpleCacheMaxHeaderLen = 32 << 10
)

var (
	htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

	// highSignalPrefTokens are matched on camelCase / delimiter-split preference
	// key tokens so high-value config/secret/C2/accessibility keys surface
	// without flooding on benign UI preferences (e.g. keyboard_height, theme).
	highSignalPrefTokens = map[string]string{
		"key":           "key",
		"aes":           "aes",
		"secret":        "secret",
		"token":         "token",
		"c2":            "c2",
		"url":           "url",
		"urls":          "url",
		"server":        "server",
		"accessibility": "accessibility",
		"admin":         "admin",
	}

	// highSignalPrefCompounds catches concatenated keys without separators
	// (e.g. "aeskey", "c2url", "baseurl", "authtoken", "deviceadmin").
	highSignalPrefCompounds = []struct {
		substr string
		signal string
	}{
		{"aeskey", "aes"},
		{"apikey", "key"},
		{"enckey", "key"},
		{"secretkey", "secret"},
		{"privatekey", "key"},
		{"c2url", "c2"},
		{"c2server", "c2"},
		{"baseurl", "url"},
		{"serverurl", "server"},
		{"authtoken", "token"},
		{"accesstoken", "token"},
		{"deviceadmin", "admin"},
	}
)

func isAndroidSharedPrefsPath(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if !strings.HasSuffix(norm, ".xml") {
		return false
	}
	base := path.Base(norm)
	if base == "" || strings.HasPrefix(base, "._") {
		return false
	}
	return strings.Contains(norm, "/shared_prefs/") || strings.HasPrefix(norm, "shared_prefs/")
}

func isAndroidChromeSimpleCachePath(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	base := path.Base(norm)
	if !strings.HasSuffix(base, "_0") || len(base) < 6 {
		return false
	}
	stem := strings.TrimSuffix(base, "_0")
	for i := 0; i < len(stem); i++ {
		c := stem[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	if strings.Contains(norm, "/cache/cache/") || strings.HasPrefix(norm, "cache/cache/") {
		return true
	}
	if strings.Contains(norm, "com.android.chrome") && strings.Contains(norm, "/cache/") {
		return true
	}
	if (strings.Contains(norm, "/data/data/") || strings.HasPrefix(norm, "data/data/") ||
		strings.Contains(norm, "/data/user/") || strings.HasPrefix(norm, "data/user/")) &&
		strings.Contains(norm, "/cache/") {
		return true
	}
	return false
}

func sniffChromeSimpleCache(header []byte) bool {
	if len(header) < simpleCacheHeaderPacked {
		return false
	}
	if binary.LittleEndian.Uint64(header[0:8]) != simpleCacheInitialMagic {
		return false
	}
	keyLen := binary.LittleEndian.Uint32(header[12:16])
	return keyLen > 0 && keyLen <= simpleCacheMaxKeyLen
}

func extractAndroidPackageFromPath(evPath string) string {
	norm := strings.ReplaceAll(evPath, `\`, "/")
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts); i++ {
		lower := strings.ToLower(parts[i])
		if lower == "data" && i+2 < len(parts) && strings.ToLower(parts[i+1]) == "data" {
			return parts[i+2]
		}
		if lower == "user" && i+2 < len(parts) {
			// /data/user/<uid>/<pkg>/...
			if _, err := strconv.Atoi(parts[i+1]); err == nil {
				return parts[i+2]
			}
		}
		if lower == "shared_prefs" && i > 0 {
			return parts[i-1]
		}
	}
	return ""
}

// matchHighSignalPrefKey splits a preference key into lowercase tokens (on
// delimiters and camelCase boundaries) and returns matched forensic signals.
func matchHighSignalPrefKey(key string) []string {
	tokens := splitIdentifierTokens(key)
	seen := map[string]bool{}
	var signals []string
	add := func(sig string) {
		if !seen[sig] {
			seen[sig] = true
			signals = append(signals, sig)
		}
	}
	for _, tok := range tokens {
		if sig, ok := highSignalPrefTokens[tok]; ok {
			add(sig)
		}
	}
	lower := strings.ToLower(key)
	for _, c := range highSignalPrefCompounds {
		if strings.Contains(lower, c.substr) {
			add(c.signal)
		}
	}
	return signals
}

func splitIdentifierTokens(s string) []string {
	var out []string
	var cur []rune
	runes := []rune(s)
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			if unicode.IsLower(prev) || unicode.IsDigit(prev) {
				flush()
			} else if unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return out
}

func (p *Parser) parseSharedPrefsXML(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	pkg := extractAndroidPackageFromPath(evPath)
	prefFile := path.Base(strings.ReplaceAll(evPath, `\`, "/"))

	dec := xml.NewDecoder(bytes.NewReader(raw))
	var res parsers.ParseResult
	idx := 0

	for {
		tok, err := dec.Token()
		if err != nil || len(res.Events) >= maxEventsPerRun {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		tag := strings.ToLower(se.Name.Local)
		switch tag {
		case "string", "boolean", "int", "long", "float", "set":
		default:
			continue
		}

		var nameAttr, valAttr string
		for _, a := range se.Attr {
			switch a.Name.Local {
			case "name":
				nameAttr = a.Value
			case "value":
				valAttr = a.Value
			}
		}
		if nameAttr == "" {
			continue
		}

		var val string
		switch tag {
		case "string":
			var text string
			if err := dec.DecodeElement(&text, &se); err != nil {
				continue
			}
			val = strings.TrimSpace(text)
		case "set":
			var setEl struct {
				Items []string `xml:"string"`
			}
			if err := dec.DecodeElement(&setEl, &se); err != nil {
				continue
			}
			val = strings.Join(setEl.Items, ",")
		default:
			val = valAttr
		}

		signals := matchHighSignalPrefKey(nameAttr)
		if len(signals) == 0 {
			continue
		}

		idx++
		if len(val) > 512 {
			val = val[:512] + "..."
		}
		foundURL := urlRe.FindString(val)
		ref := fmt.Sprintf("shared_pref:%s:%d", prefFile, idx)
		summary := fmt.Sprintf("Android shared_prefs pkg=%s file=%s %s(%s)=%q [signals=%s]",
			pkg, prefFile, nameAttr, tag, val, strings.Join(signals, ","))

		extra := map[string]string{
			"platform":        "android",
			"record_kind":     "shared_pref",
			"package_name":    pkg,
			"pref_file":       prefFile,
			"pref_key":        nameAttr,
			"pref_type":       tag,
			"pref_value":      val,
			"matched_signals": strings.Join(signals, ","),
		}
		if foundURL != "" {
			extra["url"] = foundURL
		}

		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactAndroidDatabase,
			EventType:       EventAndroidSharedPref,
			ProcessName:     pkg,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.90,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseChromeSimpleCache(absPath, evPath string) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > simpleCacheMaxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("androiddb: simple cache file %d bytes exceeds limit", st.Size())
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(data) < simpleCacheHeaderPacked || binary.LittleEndian.Uint64(data[0:8]) != simpleCacheInitialMagic {
		return parsers.ParseResult{}, fmt.Errorf("androiddb: invalid Chrome Simple Cache magic")
	}

	version := binary.LittleEndian.Uint32(data[8:12])
	keyLen := int(binary.LittleEndian.Uint32(data[12:16]))
	if keyLen <= 0 || keyLen > simpleCacheMaxKeyLen {
		return parsers.ParseResult{}, fmt.Errorf("androiddb: invalid Chrome Simple Cache key length %d", keyLen)
	}

	keyOffset := simpleCacheHeaderPacked
	if simpleCacheHeaderPadded+keyLen <= len(data) &&
		!looksLikeCacheKey(data[simpleCacheHeaderPacked:min(simpleCacheHeaderPacked+keyLen, len(data))]) &&
		looksLikeCacheKey(data[simpleCacheHeaderPadded:simpleCacheHeaderPadded+keyLen]) {
		keyOffset = simpleCacheHeaderPadded
	}
	if keyOffset+keyLen > len(data) {
		return parsers.ParseResult{}, fmt.Errorf("androiddb: truncated Chrome Simple Cache key")
	}

	cacheKey := strings.ToValidUTF8(string(data[keyOffset:keyOffset+keyLen]), "")
	cachedURL := extractURLFromSimpleCacheKey(cacheKey)
	rest := data[keyOffset+keyLen:]

	statusLine, statusCode, headers := extractSimpleCacheHTTPHeaders(rest)
	contentType := headers["content-type"]
	contentEncoding := strings.ToLower(headers["content-encoding"])
	htmlTitle := extractHTMLTitleFromCacheBody(rest, contentEncoding)

	pkg := extractAndroidPackageFromPath(evPath)
	if pkg == "" {
		pkg = "com.android.chrome"
	}

	headersJSON, _ := json.Marshal(headers)
	extra := map[string]string{
		"platform":    "android",
		"app":         pkg,
		"record_kind": "chrome_simple_cache",
		"cache_key":   cacheKey,
		"version":     strconv.FormatUint(uint64(version), 10),
		"claim_note":  "Android Chrome Simple Cache entry; indicates a cached HTTP response rather than confirmed user navigation.",
	}
	if cachedURL != "" {
		extra["url"] = cachedURL
	}
	if statusLine != "" {
		extra["http_status"] = statusLine
	}
	if statusCode > 0 {
		extra["http_status_code"] = strconv.Itoa(statusCode)
	}
	if contentType != "" {
		extra["content_type"] = contentType
	}
	if len(headers) > 0 {
		extra["http_headers"] = string(headersJSON)
	}
	if htmlTitle != "" {
		extra["html_title"] = htmlTitle
		extra["page_title"] = htmlTitle
	}

	summary := fmt.Sprintf("Android Chrome Simple Cache url=%s status=%q", cachedURL, statusLine)
	if htmlTitle != "" {
		summary += fmt.Sprintf(" title=%q", htmlTitle)
	}
	ref := "simple_cache:" + path.Base(strings.ReplaceAll(evPath, `\`, "/"))
	rawJSON, _ := json.Marshal(map[string]any{
		"cache_key":        cacheKey,
		"url":              cachedURL,
		"http_status":      statusLine,
		"http_status_code": statusCode,
		"http_headers":     headers,
		"html_title":       htmlTitle,
	})

	ev := model.Event{
		ArtifactType:    model.ArtifactAndroidDatabase,
		EventType:       model.EventBrowserCacheEntry,
		ProcessName:     pkg,
		FilePath:        evPath,
		NetworkDest:     hostFromCacheURL(cachedURL),
		CommandLine:     summary,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw:    []model.RawEvidence{{SourceReference: ref, Raw: string(rawJSON)}},
	}, nil
}

func looksLikeCacheKey(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7F {
			printable++
		}
	}
	return printable*10 >= len(b)*9 && strings.Contains(string(b), "://")
}

// extractURLFromSimpleCacheKey extracts the resource URL from either a plain
// URL key or a partitioned Chromium cache key ("1/0/_dk_<site> <frame> <url>").
func extractURLFromSimpleCacheKey(key string) string {
	matches := urlRe.FindAllString(key, -1)
	if len(matches) == 0 {
		return ""
	}
	return matches[len(matches)-1]
}

func extractSimpleCacheHTTPHeaders(body []byte) (statusLine string, statusCode int, headers map[string]string) {
	headers = map[string]string{}
	if len(body) == 0 {
		return "", 0, headers
	}

	// Scan for "HTTP/1." / "HTTP/2" / "HTTP/3" across the file (stream 0 often
	// sits near the end of a Simple Cache *_0 file, after stream 1 payload).
	var idx = -1
	for _, prefix := range [][]byte{[]byte("HTTP/1."), []byte("HTTP/2"), []byte("HTTP/3")} {
		if pos := bytes.LastIndex(body, prefix); pos >= 0 {
			idx = pos
			break
		}
	}
	if idx < 0 {
		return "", 0, headers
	}

	rest := body[idx:]
	if len(rest) > simpleCacheMaxHeaderLen {
		rest = rest[:simpleCacheMaxHeaderLen]
	}

	// Chromium HttpResponseInfo separates header lines with NUL (\x00) and
	// terminates with \x00\x00; also tolerate CRLF (\r\n) headers.
	var lines []string
	if endNul := bytes.Index(rest, []byte{0x00, 0x00}); endNul > 0 && bytes.IndexByte(rest[:endNul], 0x00) >= 0 {
		lines = strings.Split(string(rest[:endNul]), "\x00")
	} else if endCRLF := bytes.Index(rest, []byte("\r\n\r\n")); endCRLF > 0 {
		lines = strings.Split(string(rest[:endCRLF]), "\r\n")
	} else {
		// Fall back to NUL-delimited scan stopping at control/EOF boundary.
		if endNul := bytes.IndexByte(rest, 0x00); endNul > 0 {
			lines = strings.Split(string(rest[:min(len(rest), 4096)]), "\x00")
		} else {
			lines = strings.Split(string(rest[:min(len(rest), 4096)]), "\n")
		}
	}

	if len(lines) == 0 {
		return "", 0, headers
	}
	statusLine = strings.TrimSpace(lines[0])
	fields := strings.Fields(statusLine)
	if len(fields) >= 2 {
		if code, err := strconv.Atoi(fields[1]); err == nil && code >= 100 && code <= 599 {
			statusCode = code
		}
	}
	if statusCode == 0 {
		return "", 0, headers
	}

	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		if !isValidHTTPHeaderName(k) {
			break
		}
		if len(v) > 512 {
			v = v[:512]
		}
		if _, exists := headers[k]; !exists {
			headers[k] = v
		}
	}
	return statusLine, statusCode, headers
}

func isValidHTTPHeaderName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func extractHTMLTitleFromCacheBody(body []byte, contentEncoding string) string {
	// 1. Check plain/uncompressed body bytes first.
	if title := matchHTMLTitle(body); title != "" {
		return title
	}
	// 2. If gzip-encoded (or gzip magic present in stream), safely gunzip up to cap.
	if strings.Contains(contentEncoding, "gzip") || bytes.Contains(body, []byte{0x1f, 0x8b, 0x08}) {
		if gzIdx := bytes.Index(body, []byte{0x1f, 0x8b, 0x08}); gzIdx >= 0 {
			if gr, err := gzip.NewReader(bytes.NewReader(body[gzIdx:])); err == nil {
				inflated, _ := io.ReadAll(io.LimitReader(gr, simpleCacheMaxGunzip))
				_ = gr.Close()
				if title := matchHTMLTitle(inflated); title != "" {
					return title
				}
			}
		}
	}
	return ""
}

func matchHTMLTitle(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > simpleCacheMaxGunzip {
		b = b[:simpleCacheMaxGunzip]
	}
	m := htmlTitleRe.FindSubmatch(b)
	if len(m) < 2 {
		return ""
	}
	title := html.UnescapeString(strings.ToValidUTF8(string(m[1]), ""))
	title = strings.Join(strings.Fields(title), " ")
	if len(title) > 256 {
		title = title[:256]
	}
	return title
}

func hostFromCacheURL(u string) string {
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
