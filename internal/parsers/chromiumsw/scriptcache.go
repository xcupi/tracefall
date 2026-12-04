package chromiumsw

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	simpleCacheInitialMagic    = uint64(0xfcfb6d1ba7725c30)
	simpleCacheFinalMagic      = uint64(0xf4fa6f45970d41d8)
	simpleCacheHeaderPacked    = 20
	simpleCacheHeaderPadded    = 24
	simpleCacheEOFSize         = 24
	simpleCacheFlagHasKeySHA25 = uint32(0x02)
	simpleCacheMaxKeyLen       = 64 << 10
	simpleCacheMaxFileBytes    = 16 << 20
	simpleCacheMaxGunzipBytes  = 4 << 20
	maxExtractedURLs           = 16
)

var (
	reScriptURL = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s"'` + "`" + `<>\\()\[\]{},;]+`)

	benignDocDomains = map[string]bool{
		"w3.org":                 true,
		"www.w3.org":             true,
		"mozilla.org":            true,
		"developer.mozilla.org":  true,
		"mdn.mozilla.org":        true,
		"chromium.org":           true,
		"www.chromium.org":       true,
		"bugs.chromium.org":      true,
		"crbug.com":              true,
		"schemas.xmlsoap.org":    true,
		"schemas.microsoft.com":  true,
		"purl.org":               true,
		"creativecommons.org":    true,
		"json-schema.org":        true,
		"ecma-international.org": true,
		"tc39.es":                true,
		"apache.org":             true,
		"www.apache.org":         true,
		"opensource.org":         true,
		"spdx.org":               true,
		"example.com":            false, // keep non-doc domains
	}
)

type scriptTriage struct {
	BodySHA256         string
	BodySize           int
	CookieAPIs         []string
	StorageAPIs        []string
	PrivilegedAPIs     []string
	NetworkAPIs        []string
	ObfuscationSignals []string
	ExtractedURLs      []string
	ScriptIndicators   []string
}

// parseSimpleCacheScript parses a Chromium Simple Cache v5+ *_0 file from
// Service Worker/ScriptCache and returns the cache key (decimal resource_id)
// and the extracted JavaScript body bytes.
func parseSimpleCacheScript(data []byte) (resourceID string, body []byte, ok bool) {
	if len(data) < simpleCacheHeaderPacked {
		return "", nil, false
	}
	if binary.LittleEndian.Uint64(data[0:8]) != simpleCacheInitialMagic {
		return "", nil, false
	}
	keyLen := int(binary.LittleEndian.Uint32(data[12:16]))
	if keyLen <= 0 || keyLen > simpleCacheMaxKeyLen {
		return "", nil, false
	}

	// SimpleFileHeader is 24 bytes on disk due to 8-byte alignment (uint64 + 4*uint32).
	// Tolerate a 20-byte packed header if byte 24 does not hold the printable key.
	headerSize := simpleCacheHeaderPadded
	if headerSize+keyLen <= len(data) && isPrintableCacheKey(data[headerSize:headerSize+keyLen]) {
		// standard 24-byte header
	} else if simpleCacheHeaderPacked+keyLen <= len(data) && isPrintableCacheKey(data[simpleCacheHeaderPacked:simpleCacheHeaderPacked+keyLen]) {
		headerSize = simpleCacheHeaderPacked
	} else {
		return "", nil, false
	}

	resourceID = strings.TrimSpace(string(data[headerSize : headerSize+keyLen]))
	payloadStart := headerSize + keyLen

	// Extract Stream 0 (at file tail) and Stream 1 (before Stream 0) using
	// SimpleFileEOF records (final_magic = 0xf4fa6f45970d41d8, 24 bytes padded
	// or 20 bytes packed). In Chromium's Simple Cache on disk, Stream 1 (the
	// cached script body) starts at payloadStart and runs up to Stream 1's EOF
	// record, whose stream_size field is commonly 0 because its bounds are
	// implied by [payloadStart : prevEOFOffset].
	var tailStream, leadStream []byte
	var foundEOF bool

	matchEOF := func(end int) (eofStart int, flags uint32, streamSize int, ok bool) {
		for _, sz := range []int{simpleCacheEOFSize, 20} {
			if end-sz >= payloadStart && binary.LittleEndian.Uint64(data[end-sz:end-sz+8]) == simpleCacheFinalMagic {
				eof := data[end-sz : end]
				return end - sz, binary.LittleEndian.Uint32(eof[8:12]), int(binary.LittleEndian.Uint32(eof[16:20])), true
			}
		}
		return 0, 0, 0, false
	}

	if tailEOFStart, tailFlags, tailSize, ok := matchEOF(len(data)); ok {
		foundEOF = true
		tailEnd := tailEOFStart
		if tailFlags&simpleCacheFlagHasKeySHA25 != 0 {
			tailEnd -= 32
		}
		tailStart := tailEnd - tailSize
		if tailStart >= payloadStart && tailStart <= tailEnd {
			tailStream = maybeGunzip(data[tailStart:tailEnd])

			// Check for a preceding SimpleFileEOF (Stream 1) right before tailStart.
			if prevEOFStart, prevFlags, prevSize, ok := matchEOF(tailStart); ok {
				leadEnd := prevEOFStart
				if prevFlags&simpleCacheFlagHasKeySHA25 != 0 {
					leadEnd -= 32
				}
				leadStart := payloadStart
				if prevSize > 0 && leadEnd-prevSize >= payloadStart {
					leadStart = leadEnd - prevSize
				}
				if leadStart >= payloadStart && leadStart <= leadEnd {
					leadStream = maybeGunzip(data[leadStart:leadEnd])
				}
			} else if tailStart > payloadStart {
				leadStream = maybeGunzip(data[payloadStart:tailStart])
			}
		}
	}

	// Pick the JavaScript body stream cleanly regardless of whether Stream 0 or
	// Stream 1 carries the response metadata vs. script body.
	switch {
	case len(tailStream) > 0 && !isHTTPResponseMetadata(tailStream) && isLikelyUTF8Script(tailStream):
		body = tailStream
	case len(leadStream) > 0 && !isHTTPResponseMetadata(leadStream) && isLikelyUTF8Script(leadStream):
		body = leadStream
	case len(leadStream) > 0 && !isHTTPResponseMetadata(leadStream):
		body = leadStream
	case len(tailStream) > 0 && !isHTTPResponseMetadata(tailStream):
		body = tailStream
	case !foundEOF && payloadStart < len(data):
		// Fallback for truncated files lacking a trailing SimpleFileEOF.
		rem := data[payloadStart:]
		var magicBytes [8]byte
		binary.LittleEndian.PutUint64(magicBytes[:], simpleCacheFinalMagic)
		if idx := bytes.Index(rem, magicBytes[:]); idx > 0 {
			rem = rem[:idx]
		}
		body = maybeGunzip(rem)
	}

	return resourceID, body, true
}

func isPrintableCacheKey(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func maybeGunzip(b []byte) []byte {
	if len(b) < 3 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 0x08 {
		return b
	}
	gr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return b
	}
	defer gr.Close()
	inflated, err := io.ReadAll(io.LimitReader(gr, simpleCacheMaxGunzipBytes))
	if err != nil && len(inflated) == 0 {
		return b
	}
	return inflated
}

// isHTTPResponseMetadata identifies Chromium HttpResponseInfo binary pickles or
// raw HTTP response header blocks so they are not mistaken for the JS body.
func isHTTPResponseMetadata(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if bytes.HasPrefix(b, []byte("HTTP/1.")) || bytes.HasPrefix(b, []byte("HTTP/2")) || bytes.HasPrefix(b, []byte("HTTP/3")) {
		return true
	}
	head := b
	if len(head) > 256 {
		head = head[:256]
	}
	checkNul := head
	if len(checkNul) > 64 {
		checkNul = checkNul[:64]
	}
	if bytes.IndexByte(checkNul, 0x00) >= 0 {
		if bytes.Contains(head, []byte("HTTP/1.")) ||
			bytes.Contains(head, []byte("HTTP/2")) ||
			bytes.Contains(head, []byte("HTTP/3")) ||
			bytes.Contains(head, []byte("OK\x00")) {
			return true
		}
	}
	return false
}

func isLikelyUTF8Script(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sample := b
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	if bytes.IndexByte(sample, 0x00) >= 0 {
		return false
	}
	if !utf8.Valid(sample) {
		// Allow slight UTF-8 cut at the 4096-byte slice boundary.
		if len(sample) > 4 && !utf8.Valid(sample[:len(sample)-4]) {
			return false
		}
	}
	printable := 0
	for _, c := range sample {
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' || c >= 0x80 {
			printable++
		}
	}
	return printable*10 >= len(sample)*9
}

// triageServiceWorkerScript performs static JavaScript triage on a cached
// Service Worker body, extracting browser API access, obfuscation/WASM signals,
// external URLs, and content hash/size.
func triageServiceWorkerScript(body []byte) scriptTriage {
	sum := sha256.Sum256(body)
	res := scriptTriage{
		BodySHA256: hex.EncodeToString(sum[:]),
		BodySize:   len(body),
	}
	if len(body) == 0 {
		return res
	}

	text := string(body)
	lower := strings.ToLower(text)

	// 1. Cookie APIs
	cookieMatchers := []struct {
		label  string
		needle string
		ident  bool
	}{
		{"chrome.cookies", "chrome.cookies", true},
		{"browser.cookies", "browser.cookies", true},
		{"cookies.getAll", "cookies.getAll", true},
		{"cookies.get", "cookies.get(", true},
		{"cookies.onChanged", "cookies.onChanged", true},
	}
	for _, m := range cookieMatchers {
		if matchToken(text, m.needle, m.ident) {
			res.CookieAPIs = append(res.CookieAPIs, m.label)
		}
	}

	// 2. Storage APIs
	for _, needle := range []string{
		"chrome.storage.managed",
		"chrome.storage.local",
		"chrome.storage.sync",
		"browser.storage",
	} {
		if matchToken(text, needle, true) {
			res.StorageAPIs = append(res.StorageAPIs, needle)
		}
	}

	// 3. Privileged browser APIs
	for _, needle := range []string{
		"chrome.webRequest",
		"chrome.declarativeNetRequest",
		"chrome.debugger",
		"chrome.scripting",
		"tabs.executeScript",
		"chrome.identity",
		"chrome.management",
		"sendNativeMessage",
		"chrome.history",
		"chrome.downloads",
	} {
		if matchToken(text, needle, true) {
			res.PrivilegedAPIs = append(res.PrivilegedAPIs, needle)
		}
	}

	// 4. Network APIs
	networkMatchers := []struct {
		label  string
		needle string
	}{
		{"fetch(", "fetch("},
		{"XMLHttpRequest", "XMLHttpRequest"},
		{"WebSocket", "WebSocket"},
		{"sendBeacon", "sendBeacon"},
	}
	for _, m := range networkMatchers {
		if matchToken(text, m.needle, true) {
			res.NetworkAPIs = append(res.NetworkAPIs, m.label)
		}
	}

	// 5. Obfuscation / WASM / Crypto signals
	obfMatchers := []struct {
		label  string
		needle string
	}{
		{"WebAssembly", "WebAssembly"},
		{"eval(", "eval("},
		{"new Function", "new Function"},
		{"crypto.subtle", "crypto.subtle"},
		{"atob(", "atob("},
		{"fromCharCode", "fromCharCode"},
	}
	for _, m := range obfMatchers {
		if matchToken(text, m.needle, true) {
			res.ObfuscationSignals = append(res.ObfuscationSignals, m.label)
		}
	}
	if matchToken(text, "Uint8Array", true) && hasXorOrCryptoLoop(lower) {
		res.ObfuscationSignals = append(res.ObfuscationSignals, "Uint8Array+xor_crypto")
	}

	// 6. Extracted external URLs (up to 16 unique, excluding doc/schema domains)
	res.ExtractedURLs = extractScriptURLs(text)

	// 7. Combined indicator tags
	if len(res.CookieAPIs) > 0 {
		res.ScriptIndicators = append(res.ScriptIndicators, "cookie_api_access")
	}
	hasManagedStorage := false
	hasOtherStorage := false
	for _, s := range res.StorageAPIs {
		if s == "chrome.storage.managed" {
			hasManagedStorage = true
		} else {
			hasOtherStorage = true
		}
	}
	if hasManagedStorage {
		res.ScriptIndicators = append(res.ScriptIndicators, "managed_storage_access")
	}
	if hasOtherStorage {
		res.ScriptIndicators = append(res.ScriptIndicators, "extension_storage_access")
	}
	if len(res.PrivilegedAPIs) > 0 {
		res.ScriptIndicators = append(res.ScriptIndicators, "privileged_browser_api")
	}
	if len(res.NetworkAPIs) > 0 {
		res.ScriptIndicators = append(res.ScriptIndicators, "network_exfil_api")
	}
	if len(res.ObfuscationSignals) > 0 {
		res.ScriptIndicators = append(res.ScriptIndicators, "wasm_or_obfuscation")
	}

	return res
}

// matchToken checks for needle in text while ensuring the match does not start
// in the middle of a larger JS identifier (e.g. "prefetch(" != "fetch(",
// "retrieval(" != "eval(").
func matchToken(text, needle string, requireIdentStart bool) bool {
	start := 0
	for {
		idx := strings.Index(text[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		if !requireIdentStart || pos == 0 || !isJSIdentChar(text[pos-1]) {
			return true
		}
		start = pos + len(needle)
	}
}

func isJSIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

func hasXorOrCryptoLoop(lower string) bool {
	for _, kw := range []string{"^=", " ^ ", "xor", "decrypt", "cipher", "chacha", "aes-", "rc4"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	// Detect compact XOR expressions like `b[i]^k[i]` inside a loop.
	if strings.Contains(lower, "for") && strings.Contains(lower, "^") {
		return true
	}
	return false
}

func extractScriptURLs(text string) []string {
	matches := reScriptURL.FindAllString(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range matches {
		cleaned := strings.TrimRight(raw, ".,;:!?)'\"`")
		if len(cleaned) < 10 {
			continue
		}
		u, err := url.Parse(cleaned)
		if err != nil || u.Host == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || isBenignDocDomain(host) {
			continue
		}
		if len(cleaned) > 256 {
			cleaned = cleaned[:256]
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
			if len(out) >= maxExtractedURLs {
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func isBenignDocDomain(host string) bool {
	if benignDocDomains[host] {
		return true
	}
	for dom, skip := range benignDocDomains {
		if skip && strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}
