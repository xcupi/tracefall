package pcap

import (
	"bytes"
	"math"
	"net/netip"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

const defaultMaxObjects = 20_000

// ExtractedObject represents a transferred payload classified from network
// traffic (HTTP/HTTP2 response/upload) with SHA-256 hash, exact streaming
// Shannon entropy, magic-byte signature, and MIME/extension masquerading check.
type ExtractedObject struct {
	Time          time.Time
	Client        netip.Addr
	Server        netip.Addr
	ClientPort    uint16
	ServerPort    uint16
	Protocol      string // "http", "http2", "smb2"
	Host          string // HTTP Host header, when available
	Filename      string
	URI           string
	ContentType   string
	MagicType     string // sniffed binary magic (e.g. "pe", "elf", "zip", "pdf")
	Size          uint64
	SHA256        string
	Entropy       float64 // 0.0..8.0 Shannon entropy over complete body
	MagicMismatch bool    // true when executable/archive magic masquerades as image/text/document

	// Optional HTTP transfer metadata (populated for multipart uploads and
	// other directional transfers while remaining zero-valued for legacy downloads).
	Direction     string   // e.g. "upload"
	Mechanism     string   // e.g. "http_multipart"
	HTTPMethod    string   // e.g. "POST", "PUT"
	HTTPURI       string   // request URI
	HTTPHost      string   // HTTP Host header
	HTTPUserAgent string   // HTTP User-Agent header
	HTTPStatus    int      // HTTP response status code, when observed
	ScriptMarkers []string // generic server-side script/webshell markers
}

// ShannonEntropyHistogram computes exact Shannon entropy (bits per byte, 0..8)
// from a 256-entry byte frequency histogram without holding the payload in RAM.
func ShannonEntropyHistogram(hist [256]uint64, total uint64) float64 {
	if total == 0 {
		return 0
	}
	var ent float64
	inv := 1.0 / float64(total)
	for _, c := range hist {
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*1000) / 1000
}

// isExecutableOrArchiveMagic reports whether a sniffed magic signature names
// a binary executable, script container, or archive of high forensic interest.
func isExecutableOrArchiveMagic(sig string) bool {
	s := strings.ToLower(strings.TrimSpace(sig))
	switch s {
	case "pe", "elf", "macho", "zip", "7z", "rar", "gzip", "tar", "cab", "msi", "ole", "ole2", "iso", "lnk":
		return true
	}
	return strings.Contains(s, "pe") || strings.Contains(s, "elf") || strings.Contains(s, "zip") || strings.Contains(s, "7-zip") || strings.Contains(s, "7z") || strings.Contains(s, "rar") || strings.Contains(s, "executable")
}

// classifyMagicType classifies a payload prefix (and optional filename hint for
// server-side script disambiguation) into a canonical short magic_type token
// (zip, 7z, rar, gzip, tar, sqlite, kdbx, pe, elf, pdf, ole2, png, jpeg,
// script_aspx, script_php, script_jsp). Returns "" when unrecognized.
func classifyMagicType(sniff []byte, filename string) string {
	if len(sniff) == 0 {
		return ""
	}
	switch {
	case bytes.HasPrefix(sniff, []byte("PK\x03\x04")),
		bytes.HasPrefix(sniff, []byte("PK\x05\x06")),
		bytes.HasPrefix(sniff, []byte("PK\x07\x08")):
		return "zip"
	case bytes.HasPrefix(sniff, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}):
		return "7z"
	case bytes.HasPrefix(sniff, []byte("Rar!")):
		return "rar"
	case bytes.HasPrefix(sniff, []byte{0x1f, 0x8b}):
		return "gzip"
	case len(sniff) >= 262 && bytes.Equal(sniff[257:262], []byte("ustar")):
		return "tar"
	case bytes.HasPrefix(sniff, []byte("SQLite format 3\x00")):
		return "sqlite"
	case bytes.HasPrefix(sniff, []byte{0x03, 0xd9, 0xa2, 0x9a}):
		return "kdbx"
	case bytes.HasPrefix(sniff, []byte("MZ")):
		return "pe"
	case bytes.HasPrefix(sniff, []byte{0x7f, 'E', 'L', 'F'}):
		return "elf"
	case bytes.HasPrefix(sniff, []byte("%PDF")):
		return "pdf"
	case bytes.HasPrefix(sniff, []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}):
		return "ole2"
	case bytes.HasPrefix(sniff, []byte{0x89, 'P', 'N', 'G'}):
		return "png"
	case bytes.HasPrefix(sniff, []byte{0xff, 0xd8, 0xff}):
		return "jpeg"
	}

	// Text/script signatures require valid printable UTF-8 text so random binary
	// bytes containing "<%" are not misclassified as server-side scripts.
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(sniff, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) == 0 || !isValidUTF8TextSample(trimmed, trimmed) {
		return ""
	}
	low := strings.ToLower(string(trimmed))
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))

	if strings.HasPrefix(low, "<?php") || strings.HasPrefix(low, "<?=") || strings.Contains(low, "<?php") {
		return "script_php"
	}
	if strings.Contains(low, "<%") {
		switch ext {
		case ".jsp", ".jspx", ".jspf":
			return "script_jsp"
		case ".aspx", ".ashx", ".asmx", ".ascx", ".asax", ".asp":
			return "script_aspx"
		}
		if strings.Contains(low, "java.") || strings.Contains(low, "runtime.getruntime") ||
			strings.Contains(low, "processbuilder") || strings.Contains(low, "import=") {
			return "script_jsp"
		}
		return "script_aspx"
	}
	switch ext {
	case ".aspx", ".ashx", ".asmx", ".ascx", ".asax", ".asp":
		if strings.Contains(low, "runat=") {
			return "script_aspx"
		}
	}
	return ""
}

func isArchiveMagic(sig string) bool {
	s := strings.ToLower(strings.TrimSpace(sig))
	if s == "" {
		return false
	}
	switch s {
	case "zip", "7z", "rar", "cab", "iso":
		return true
	}
	return strings.Contains(s, "zip") || strings.Contains(s, "7-zip") || strings.Contains(s, "7z") || strings.Contains(s, "rar")
}

// detectMagicMismatch returns true when an executable binary (PE/ELF/Mach-O)
// is delivered under a misleading image/text/document Content-Type or filename
// extension, or when an archive (7z/ZIP) masquerades as an .exe/.dll.
func detectMagicMismatch(sig, contentType, filename string) bool {
	s := strings.ToLower(strings.TrimSpace(sig))
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))

	isExec := s == "pe" || s == "elf" || s == "macho" || strings.Contains(s, "pe32") || strings.Contains(s, "executable")
	if isExec {
		ct := strings.ToLower(strings.TrimSpace(contentType))
		if strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "text/") || strings.HasPrefix(ct, "font/") || strings.HasPrefix(ct, "audio/") || strings.HasPrefix(ct, "video/") {
			return true
		}
		switch ext {
		case ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg", ".txt", ".css", ".html", ".json", ".xml", ".pdf", ".docx", ".xlsx":
			return true
		}
		return false
	}

	// Archive-as-EXE/DLL mismatch (e.g., 7z or ZIP delivered with .exe/.dll extension).
	if (ext == ".exe" || ext == ".dll") && isArchiveMagic(s) {
		return true
	}
	return false
}

func isTextClaim(contentType, filename string) bool {
	mt := normalizedMediaType(contentType)
	if strings.HasPrefix(mt, "text/") || mt == "application/javascript" || mt == "application/x-javascript" {
		return true
	}
	switch strings.ToLower(path.Ext(strings.TrimSpace(filename))) {
	case ".html", ".htm", ".txt", ".css", ".js":
		return true
	}
	return false
}

func isImageClaim(contentType, filename string) bool {
	mt := normalizedMediaType(contentType)
	if strings.HasPrefix(mt, "image/") {
		return true
	}
	switch strings.ToLower(path.Ext(strings.TrimSpace(filename))) {
	case ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico":
		return true
	}
	return false
}

func isSQLOrDataDump(contentType, filename string) bool {
	mt := normalizedMediaType(contentType)
	switch mt {
	case "application/x-sql", "application/sql", "text/x-sql", "text/csv", "application/vnd.sqlite3", "application/x-sqlite3":
		return true
	}
	switch strings.ToLower(path.Ext(strings.TrimSpace(filename))) {
	case ".sql", ".csv", ".sqlite", ".sqlite3":
		return true
	}
	return false
}

func isCompressedTransfer(contentEncoding, magic string) bool {
	ce := strings.ToLower(strings.TrimSpace(contentEncoding))
	if strings.Contains(ce, "gzip") || strings.Contains(ce, "deflate") || strings.Contains(ce, "br") || strings.Contains(ce, "zstd") {
		return true
	}
	ms := strings.ToLower(strings.TrimSpace(magic))
	return strings.Contains(ms, "gzip")
}

func countPrintableASCII(hist [256]uint64) uint64 {
	var n uint64
	n += hist['\t'] + hist['\n'] + hist['\r']
	for i := 0x20; i <= 0x7e; i++ {
		n += hist[i]
	}
	return n
}

func countNonPrintableASCII(hist [256]uint64, total uint64) uint64 {
	p := countPrintableASCII(hist)
	if p >= total {
		return 0
	}
	return total - p
}

// isValidUTF8TextSample reports whether a body sample is valid UTF-8 text
// free of NUL and binary control characters.
func isValidUTF8TextSample(sample, sniff []byte) bool {
	b := sample
	if len(b) == 0 {
		b = sniff
	}
	if len(b) == 0 {
		return false
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	for len(b) > 0 {
		r, sz := utf8.DecodeRune(b)
		if r == utf8.RuneError && sz == 1 {
			if len(b) < utf8.UTFMax && !utf8.FullRune(b) {
				break
			}
			return false
		}
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\r' && r != '\n' && r != '\f' && r != '\v') {
			return false
		}
		b = b[sz:]
	}
	return true
}

func hasValidImageMagic(sniff, sample []byte) bool {
	b := sample
	if len(b) == 0 {
		b = sniff
	}
	if len(b) == 0 {
		return false
	}
	switch {
	case bytes.HasPrefix(b, []byte{0x89, 'P', 'N', 'G'}): // PNG
		return true
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}): // JPEG
		return true
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")): // GIF
		return true
	case len(b) >= 14 && b[0] == 'B' && b[1] == 'M' && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0: // BMP
		return true
	case len(b) >= 12 && bytes.HasPrefix(b, []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")): // WEBP
		return true
	case bytes.HasPrefix(b, []byte{0x00, 0x00, 0x01, 0x00}), bytes.HasPrefix(b, []byte{0x00, 0x00, 0x02, 0x00}): // ICO/CUR
		return true
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf}))
	low := strings.ToLower(string(trimmed[:min(len(trimmed), 256)]))
	if strings.HasPrefix(low, "<svg") || (strings.HasPrefix(low, "<?xml") && strings.Contains(low, "<svg")) {
		return true
	}
	return false
}

func hasScriptOrBase64InImage(sample, sniff []byte) bool {
	b := sample
	if len(b) == 0 {
		b = sniff
	}
	if len(b) == 0 {
		return false
	}
	low := strings.ToLower(string(b))
	for _, kw := range []string{"powershell", "function", "var ", "eval", "frombase64string", "invoke-"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return hasLongBase64Run(b, 64)
}

func isObjectBase64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
}

func hasLongBase64Run(b []byte, minLen int) bool {
	runStart := -1
	flush := func(end int) bool {
		if runStart < 0 || end-runStart < minLen {
			return false
		}
		var seen [256]bool
		distinct := 0
		var hasUpper, hasLower, hasDigit bool
		for i := runStart; i < end; i++ {
			c := b[i]
			if !seen[c] {
				seen[c] = true
				distinct++
			}
			switch {
			case c >= 'A' && c <= 'Z':
				hasUpper = true
			case c >= 'a' && c <= 'z':
				hasLower = true
			case c >= '0' && c <= '9':
				hasDigit = true
			}
		}
		return distinct >= 6 && ((hasUpper && hasLower) || (hasDigit && (hasUpper || hasLower)))
	}
	for i, c := range b {
		if isObjectBase64Byte(c) {
			if runStart < 0 {
				runStart = i
			}
		} else {
			if flush(i) {
				return true
			}
			runStart = -1
		}
	}
	return flush(len(b))
}

func (a *analyzer) recordHTTPObject(tx HTTPTransaction, hist [256]uint64, sniff, sample []byte) {
	if tx.BodySize == 0 {
		return
	}
	ent := ShannonEntropyHistogram(hist, tx.BodySize)
	fname := tx.Disposition
	if fname == "" && tx.URI != "" {
		u := strings.SplitN(tx.URI, "?", 2)[0]
		base := path.Base(u)
		if base != "" && base != "/" && base != "." {
			fname = base
		}
	}
	magic := tx.Signature
	mismatch := detectMagicMismatch(magic, tx.ContentType, fname)

	// Binary/XOR-encrypted payload masquerading as text/* (.html/.htm/.txt/.css/.js).
	if !mismatch && tx.BodySize >= 256 && isTextClaim(tx.ContentType, fname) && !isCompressedTransfer(tx.ContentEncoding, magic) {
		nonPrint := countNonPrintableASCII(hist, tx.BodySize)
		if float64(nonPrint)/float64(tx.BodySize) >= 0.15 && !isValidUTF8TextSample(sample, sniff) {
			mismatch = true
			if magic == "" {
				magic = "binary_or_xor_in_text"
			}
		}
	}

	// Text/Base64/Script payload masquerading as image/* (.png/.jpg/.gif/.ico).
	if !mismatch && tx.BodySize > 0 && isImageClaim(tx.ContentType, fname) && !isCompressedTransfer(tx.ContentEncoding, magic) {
		if !hasValidImageMagic(sniff, sample) && countPrintableASCII(hist)*100 >= tx.BodySize*85 && hasScriptOrBase64InImage(sample, sniff) {
			mismatch = true
			magic = "text_or_script_in_image"
		}
	}

	// Plaintext DB / SQL / CSV / SQLite dump transfers >= 4096 bytes.
	isDataDump := tx.BodySize >= 4096 && isSQLOrDataDump(tx.ContentType, fname)
	if isDataDump && magic == "" {
		magic = "sql_or_data_dump"
	}

	interesting := mismatch || isExecutableOrArchiveMagic(magic) || isDataDump || (tx.BodySize >= 4096 && ent >= 7.35)
	if !interesting {
		return
	}
	maxObj := a.lim.MaxObjects
	if maxObj <= 0 {
		maxObj = defaultMaxObjects
	}
	if len(a.an.Objects) >= maxObj {
		return
	}
	a.an.Objects = append(a.an.Objects, ExtractedObject{
		Time:          tx.ResponseAt,
		Client:        tx.Client,
		Server:        tx.Server,
		ClientPort:    tx.ClientPort,
		ServerPort:    tx.ServerPort,
		Protocol:      "http",
		Host:          tx.Host,
		Filename:      fname,
		URI:           tx.URI,
		ContentType:   tx.ContentType,
		MagicType:     magic,
		Size:          tx.BodySize,
		SHA256:        tx.BodySHA256,
		Entropy:       ent,
		MagicMismatch: mismatch,
	})
}
