// Package scripttriage performs bounded, static DFIR triage and iterative
// deobfuscation of standalone scripts, HTA/WSH payloads, server-side
// webshells, client-side HTML smuggling pages, and KDE Plasma plasmoids.
//
// Strictly anti-noise: clean, benign scripts and webroot files return 0 events.
package scripttriage

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"html"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxDeobfuscationPasses = 4
	maxDeobfuscatedBytes   = 256 << 10 // 256 KiB cap across all decoded outputs
	maxPreviewBytes        = 512
)

// deobfuscateResult captures the bounded output and telemetry of iterative
// static deobfuscation.
type deobfuscateResult struct {
	NormalizedOriginal string
	WorkingText        string
	DecodedChunks      []string
	Stages             []string
	Applied            bool
	ConstCount         int
	ArrayCount         int
	EncodedBlobCount   int
	PHPResolvedFuncs   []string // dangerous PHP function names reconstructed via str_replace/concat
	PHPResolvedVarCall bool     // true when a reconstructed PHP function variable is invoked as $var(...)
}

var (
	reJSUnescapeSingle = regexp.MustCompile(`(?i)(?:unescape|decodeURIComponent)\s*\(\s*'((?:[^'\\]|\\.){8,})'\s*\)`)
	reJSUnescapeDouble = regexp.MustCompile(`(?i)(?:unescape|decodeURIComponent)\s*\(\s*"((?:[^"\\]|\\.){8,})"\s*\)`)
	rePercentRun       = regexp.MustCompile(`(?:%[0-9a-fA-F]{2}|%u[0-9a-fA-F]{4}){6,}`)
	rePSBacktick       = regexp.MustCompile("([A-Za-z])`([A-Za-z])")
	reBatCaret         = regexp.MustCompile(`([A-Za-z])\^([A-Za-z])`)
	reSingleConcat     = regexp.MustCompile(`'([^'\r\n]{1,128})'\s*\+\s*'([^'\r\n]{1,128})'`)
	reDoubleConcat     = regexp.MustCompile(`"([^"\r\n]{1,128})"\s*[+&]\s*"([^"\r\n]{1,128})"`)
	rePSEncCmd         = regexp.MustCompile(`(?i)(?:^|[\s;|&"'(-])-(?:e|ec|enc|enco|encod|encode|encoded|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{16,})['"]?`)
	reFromBase64       = regexp.MustCompile(`(?i)FromBase64String\s*\(\s*['"]([A-Za-z0-9+/=\s]{16,})['"]\s*\)`)
	reShellRevB64      = regexp.MustCompile(`(?i)(?:echo|printf)\s+(?:-[neE]+\s+)*['"]?([A-Za-z0-9+/=\s]{12,})['"]?\s*\|\s*rev\s*\|\s*base64\s+(?:-d|--decode|-D)\b`)
	reShellRevHereB64  = regexp.MustCompile(`(?i)rev\s*<<<\s*['"]?([A-Za-z0-9+/=]{12,})['"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b`)
	reShellEchoB64     = regexp.MustCompile(`(?i)(?:echo|printf)\s+(?:-[neE]+\s+)*['"]?([A-Za-z0-9+/=\s]{12,})['"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b`)
	reShellHereB64     = regexp.MustCompile(`(?i)base64\s+(?:-d|--decode|-D)\s*<<<\s*['"]?([A-Za-z0-9+/=]{12,})['"]?`)
	rePHPGzInflateB64  = regexp.MustCompile(`(?i)gzinflate\s*\(\s*base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)\s*\)`)
	rePHPGzUncompB64   = regexp.MustCompile(`(?i)gzuncompress\s*\(\s*base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)\s*\)`)
	rePHPBase64        = regexp.MustCompile(`(?i)base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)`)
	rePHPRot13         = regexp.MustCompile(`(?i)str_rot13\s*\(\s*['"]([^'\r\n]{8,})['"]\s*\)`)
	reJSAtob           = regexp.MustCompile(`(?i)\batob\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)`)
	reFromCharCode     = regexp.MustCompile(`(?i)String\s*\.\s*fromCharCode\s*\(\s*([0-9xXa-fA-F,\s]{7,})\s*\)`)
	reVBSChrChain      = regexp.MustCompile(`(?i)(?:ChrW?\s*\(\s*(?:&H[0-9a-fA-F]+|\d+(?:\s*[+-]\s*\d+)?)\s*\)(?:\s*[&+]\s*)?){4,}`)
	reVBSChrItem       = regexp.MustCompile(`(?i)ChrW?\s*\(\s*(&H[0-9a-fA-F]+|\d+(?:\s*[+-]\s*\d+)?)\s*\)`)
	reVBSConst         = regexp.MustCompile(`(?im)^\s*(?:Public\s+|Private\s+)?Const\s+[A-Za-z_][A-Za-z0-9_]*\s*=`)
	reIntArray         = regexp.MustCompile(`(?i)\bArray\s*\(\s*(?:-?\d+\s*,\s*){3,}-?\d+\s*\)`)
	reLargeB64Blob     = regexp.MustCompile(`['"]([A-Za-z0-9+/]{64,}={0,2})['"]`)
)

// decodeTextBytes converts UTF-8 or UTF-16LE/BE script bytes into a UTF-8
// string, stripping any leading BOM.
func decodeTextBytes(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		return string(data[3:])
	}
	if bytes.HasPrefix(data, []byte{0xff, 0xfe}) {
		return decodeUTF16(data[2:], binary.LittleEndian)
	}
	if bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
		return decodeUTF16(data[2:], binary.BigEndian)
	}
	if order, ok := detectUTF16WithoutBOM(data); ok {
		return decodeUTF16(data, order)
	}
	return string(data)
}

func decodeUTF16(b []byte, order binary.ByteOrder) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = order.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

func detectUTF16WithoutBOM(b []byte) (binary.ByteOrder, bool) {
	if len(b) < 8 {
		return nil, false
	}
	sample := b
	if len(sample) > 512 {
		sample = sample[:512]
	}
	pairs := len(sample) / 2
	if pairs < 4 {
		return nil, false
	}
	leHits := 0
	beHits := 0
	for i := 0; i < pairs; i++ {
		lo, hi := sample[2*i], sample[2*i+1]
		if hi == 0x00 && isTextByte(lo) {
			leHits++
		}
		if lo == 0x00 && isTextByte(hi) {
			beHits++
		}
	}
	if leHits*10 >= pairs*8 {
		return binary.LittleEndian, true
	}
	if beHits*10 >= pairs*8 {
		return binary.BigEndian, true
	}
	return nil, false
}

func isTextByte(c byte) bool {
	return (c >= 0x20 && c <= 0x7e) || c == '\r' || c == '\n' || c == '\t'
}

// deobfuscate runs up to maxDeobfuscationPasses bounded static deobfuscation
// passes over data, tracking applied stages and decoded payloads.
func deobfuscate(ext string, data []byte) deobfuscateResult {
	orig := decodeTextBytes(data)
	res := deobfuscateResult{
		NormalizedOriginal: orig,
		WorkingText:        orig,
	}
	if orig == "" {
		return res
	}

	// Count structural obfuscation heuristics on original source.
	res.ConstCount = len(reVBSConst.FindAllStringIndex(orig, 500))
	res.ArrayCount = len(reIntArray.FindAllStringIndex(orig, 500))
	res.EncodedBlobCount = len(reLargeB64Blob.FindAllStringIndex(orig, 200))

	stageSeen := map[string]bool{}
	addStage := func(stage string) {
		if stage == "" || stageSeen[stage] {
			return
		}
		stageSeen[stage] = true
		res.Stages = append(res.Stages, stage)
		res.Applied = true
	}

	chunkSeen := map[string]bool{}
	decodedBytes := 0
	addChunk := func(chunk string) bool {
		chunk = strings.TrimSpace(chunk)
		if len(chunk) < 4 || chunkSeen[chunk] {
			return false
		}
		if decodedBytes >= maxDeobfuscatedBytes {
			return false
		}
		remain := maxDeobfuscatedBytes - decodedBytes
		if len(chunk) > remain {
			chunk = truncateUTF8(chunk, remain)
		}
		chunkSeen[chunk] = true
		res.DecodedChunks = append(res.DecodedChunks, chunk)
		decodedBytes += len(chunk)
		return true
	}

	working := orig
	isBatch := ext == ".bat" || ext == ".cmd"
	isPHP := ext == ".php" || ext == ".phtml" || ext == ".php5" || strings.Contains(strings.ToLower(orig), "<?php")

	// Pre-pass for PHP: resolve literal string assignments, PHP dot-concatenation,
	// and str_replace($search, $replace, $expr) obfuscation (common in Weevely,
	// b374k, and custom PHP variable-function webshell loaders).
	if isPHP {
		phpRes := deobfuscatePHPStrReplace(working)
		if phpRes.applied {
			addStage("php_str_replace")
			res.PHPResolvedFuncs = phpRes.resolvedFuncs
			res.PHPResolvedVarCall = phpRes.resolvedVarCall
			for _, chunk := range phpRes.chunks {
				if addChunk(chunk) {
					if len(working) < maxDeobfuscatedBytes*2 {
						working = working + "\n" + chunk
						if len(working) > maxDeobfuscatedBytes*2 {
							working = truncateUTF8(working, maxDeobfuscatedBytes*2)
						}
					}
				}
			}
		}
	}

	for pass := 0; pass < maxDeobfuscationPasses; pass++ {
		changed := false
		var passNewChunks []string

		// 1. PowerShell backtick stripping (when >= 3 obfuscation backticks appear).
		if btCount := len(rePSBacktick.FindAllStringIndex(working, 50)); btCount >= 3 {
			cleaned := working
			for i := 0; i < 4; i++ {
				next := rePSBacktick.ReplaceAllString(cleaned, "$1$2")
				if next == cleaned {
					break
				}
				cleaned = next
			}
			if cleaned != working {
				working = cleaned
				addStage("backtick_strip")
				changed = true
			}
		}

		// 1b. Batch caret obfuscation stripping (when >= 6 carets split letters).
		if isBatch {
			if cCount := len(reBatCaret.FindAllStringIndex(working, 50)); cCount >= 6 {
				cleaned := working
				for i := 0; i < 4; i++ {
					next := reBatCaret.ReplaceAllString(cleaned, "$1$2")
					if next == cleaned {
						break
					}
					cleaned = next
				}
				if cleaned != working {
					working = cleaned
					addStage("caret_strip")
					changed = true
				}
			}
		}

		// 2. Quoted string literal concatenation folding ('a'+'b', "a"+"b", "a"&"b").
		if folded, count := foldStringConcat(working); count >= 2 && folded != working {
			working = folded
			addStage("string_concat")
			changed = true
		}

		// 3. JS unescape(...) / decodeURIComponent(...) and heavy %XX runs.
		for _, re := range []*regexp.Regexp{reJSUnescapeSingle, reJSUnescapeDouble} {
			if matches := re.FindAllStringSubmatch(working, 32); len(matches) > 0 {
				for _, m := range matches {
					decoded, ok := decodeJSUnescape(m[1])
					if ok && isMostlyPrintable(decoded) {
						addStage("unescape")
						if addChunk(decoded) {
							passNewChunks = append(passNewChunks, decoded)
							changed = true
						}
					}
				}
			}
		}
		if pctMatches := rePercentRun.FindAllString(working, 16); len(pctMatches) > 0 {
			for _, rawPct := range pctMatches {
				decoded, ok := decodeJSUnescape(rawPct)
				if ok && len(decoded) >= 8 && isMostlyPrintable(decoded) {
					addStage("unescape")
					if addChunk(decoded) {
						passNewChunks = append(passNewChunks, decoded)
						changed = true
					}
				}
			}
		}

		// 4. VBS/JS String.fromCharCode(...) and Chr/ChrW chains.
		if matches := reFromCharCode.FindAllStringSubmatch(working, 32); len(matches) > 0 {
			for _, m := range matches {
				if decoded, ok := decodeFromCharCode(m[1]); ok && isMostlyPrintable(decoded) {
					addStage("fromcharcode")
					if addChunk(decoded) {
						passNewChunks = append(passNewChunks, decoded)
						changed = true
					}
				}
			}
		}
		if chrMatches := reVBSChrChain.FindAllString(working, 32); len(chrMatches) > 0 {
			for _, chain := range chrMatches {
				if decoded, ok := decodeVBSChrChain(chain); ok && isMostlyPrintable(decoded) {
					addStage("chr_decode")
					if addChunk(decoded) {
						passNewChunks = append(passNewChunks, decoded)
						changed = true
					}
				}
			}
		}

		// 5. PHP str_rot13('...'). Replace in-place so nested wrappers like
		// base64_decode(str_rot13('...')) unwrap on the next pass.
		if matches := rePHPRot13.FindAllStringSubmatch(working, 16); len(matches) > 0 {
			working = rePHPRot13.ReplaceAllStringFunc(working, func(full string) string {
				sm := rePHPRot13.FindStringSubmatch(full)
				if len(sm) < 2 {
					return full
				}
				decoded := rot13(sm[1])
				if !isMostlyPrintable(decoded) {
					return full
				}
				addStage("rot13")
				if addChunk(decoded) {
					passNewChunks = append(passNewChunks, decoded)
				}
				changed = true
				return "'" + strings.ReplaceAll(decoded, "'", "") + "'"
			})
		}

		// 6. PHP gzinflate(base64_decode('...')) and gzuncompress(base64_decode('...')).
		if matches := rePHPGzInflateB64.FindAllStringSubmatch(working, 16); len(matches) > 0 {
			for _, m := range matches {
				if rawB, ok := decodeBase64Flex(m[1]); ok {
					res.EncodedBlobCount++
					if inflated, ok := gunzipOrInflate(rawB, "inflate"); ok {
						text := decodeDecodedPayload(inflated)
						if isMostlyPrintable(text) {
							addStage("base64")
							addStage("gzinflate")
							if addChunk(text) {
								passNewChunks = append(passNewChunks, text)
								changed = true
							}
						}
					}
				}
			}
		}
		if matches := rePHPGzUncompB64.FindAllStringSubmatch(working, 16); len(matches) > 0 {
			for _, m := range matches {
				if rawB, ok := decodeBase64Flex(m[1]); ok {
					res.EncodedBlobCount++
					if inflated, ok := gunzipOrInflate(rawB, "zlib"); ok {
						text := decodeDecodedPayload(inflated)
						if isMostlyPrintable(text) {
							addStage("base64")
							addStage("gzuncompress")
							if addChunk(text) {
								passNewChunks = append(passNewChunks, text)
								changed = true
							}
						}
					}
				}
			}
		}

		// 7. Shell rev | base64 -d (must run before plain echo|base64).
		for _, re := range []*regexp.Regexp{reShellRevB64, reShellRevHereB64} {
			if matches := re.FindAllStringSubmatch(working, 16); len(matches) > 0 {
				for _, m := range matches {
					revStr := reverseString(strings.Join(strings.Fields(m[1]), ""))
					if text, extraStage, ok := decodeBase64AndDecompress(revStr, false, false); ok {
						res.EncodedBlobCount++
						addStage("rev")
						addStage("base64")
						if extraStage != "" {
							addStage(extraStage)
						}
						if addChunk(text) {
							passNewChunks = append(passNewChunks, text)
							changed = true
						}
					}
				}
			}
		}

		// 8. Shell echo/printf | base64 -d and base64 -d <<< ...
		for _, re := range []*regexp.Regexp{reShellEchoB64, reShellHereB64} {
			if matches := re.FindAllStringSubmatch(working, 16); len(matches) > 0 {
				for _, m := range matches {
					if text, extraStage, ok := decodeBase64AndDecompress(m[1], false, false); ok {
						res.EncodedBlobCount++
						addStage("base64")
						if extraStage != "" {
							addStage(extraStage)
						}
						if addChunk(text) {
							passNewChunks = append(passNewChunks, text)
							changed = true
						}
					}
				}
			}
		}

		// 9. PowerShell -enc/-ec/-EncodedCommand (UTF-16LE preferred, UTF-8/gzip fallback).
		if matches := rePSEncCmd.FindAllStringSubmatch(working, 16); len(matches) > 0 {
			for _, m := range matches {
				if text, extraStage, ok := decodeBase64AndDecompress(m[1], true, false); ok {
					res.EncodedBlobCount++
					addStage("base64")
					if extraStage != "" {
						addStage(extraStage)
					}
					if addChunk(text) {
						passNewChunks = append(passNewChunks, text)
						changed = true
					}
				}
			}
		}

		// 10. .NET / PowerShell FromBase64String('...').
		hasDeflateHint := strings.Contains(strings.ToLower(working), "deflatestream")
		if matches := reFromBase64.FindAllStringSubmatch(working, 16); len(matches) > 0 {
			for _, m := range matches {
				if text, extraStage, ok := decodeBase64AndDecompress(m[1], true, hasDeflateHint); ok {
					res.EncodedBlobCount++
					addStage("base64")
					if extraStage != "" {
						addStage(extraStage)
					}
					if addChunk(text) {
						passNewChunks = append(passNewChunks, text)
						changed = true
					}
				}
			}
		}

		// 11. PHP base64_decode('...') and JS atob('...').
		for _, re := range []*regexp.Regexp{rePHPBase64, reJSAtob} {
			if matches := re.FindAllStringSubmatch(working, 16); len(matches) > 0 {
				for _, m := range matches {
					if text, extraStage, ok := decodeBase64AndDecompress(m[1], false, false); ok {
						addStage("base64")
						if extraStage != "" {
							addStage(extraStage)
						}
						if addChunk(text) {
							passNewChunks = append(passNewChunks, text)
							changed = true
						}
					}
				}
			}
		}

		if !changed {
			break
		}
		// Append newly decoded chunks to working text (bounded) so subsequent
		// passes can peel nested layers (e.g. unescape -> FromBase64String -> gzip).
		if len(passNewChunks) > 0 && len(working) < maxDeobfuscatedBytes*2 {
			working = working + "\n" + strings.Join(passNewChunks, "\n")
			if len(working) > maxDeobfuscatedBytes*2 {
				working = truncateUTF8(working, maxDeobfuscatedBytes*2)
			}
		}
	}

	res.WorkingText = working
	return res
}

func foldStringConcat(s string) (string, int) {
	total := 0
	cur := s
	for iter := 0; iter < 8; iter++ {
		n1 := len(reSingleConcat.FindAllStringIndex(cur, 200))
		if n1 > 0 {
			cur = reSingleConcat.ReplaceAllString(cur, "'$1$2'")
			total += n1
		}
		n2 := len(reDoubleConcat.FindAllStringIndex(cur, 200))
		if n2 > 0 {
			cur = reDoubleConcat.ReplaceAllString(cur, `"$1$2"`)
			total += n2
		}
		if n1 == 0 && n2 == 0 {
			break
		}
	}
	return cur, total
}

func decodeJSUnescape(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return "", false
	}
	var out strings.Builder
	out.Grow(len(s))
	decoded := 0
	for i := 0; i < len(s); {
		if s[i] == '%' {
			if i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') {
				if v, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
					out.WriteRune(rune(v))
					i += 6
					decoded++
					continue
				}
			}
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					out.WriteByte(byte(v))
					i += 3
					decoded++
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	if decoded < 3 {
		return "", false
	}
	return out.String(), true
}

func decodeFromCharCode(argList string) (string, bool) {
	parts := strings.Split(argList, ",")
	if len(parts) < 4 || len(parts) > 8192 {
		return "", false
	}
	var out strings.Builder
	out.Grow(len(parts))
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			continue
		}
		v, err := strconv.ParseInt(tok, 0, 32)
		if err != nil || v < 0 || v > 0x10FFFF {
			return "", false
		}
		out.WriteRune(rune(v))
	}
	res := out.String()
	if len(res) < 4 {
		return "", false
	}
	return res, true
}

func decodeVBSChrChain(chain string) (string, bool) {
	matches := reVBSChrItem.FindAllStringSubmatch(chain, 4096)
	if len(matches) < 4 {
		return "", false
	}
	var out strings.Builder
	out.Grow(len(matches))
	for _, m := range matches {
		v, ok := evalSimpleIntExpr(m[1])
		if !ok || v < 0 || v > 0x10FFFF {
			return "", false
		}
		out.WriteRune(rune(v))
	}
	res := out.String()
	if len(res) < 4 {
		return "", false
	}
	return res, true
}

func evalSimpleIntExpr(expr string) (int64, bool) {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(strings.ToUpper(expr), "&H") {
		v, err := strconv.ParseInt(expr[2:], 16, 32)
		return v, err == nil
	}
	if v, err := strconv.ParseInt(expr, 10, 32); err == nil {
		return v, true
	}
	if idx := strings.IndexAny(expr, "+-"); idx > 0 {
		op := expr[idx]
		lhs, err1 := strconv.ParseInt(strings.TrimSpace(expr[:idx]), 10, 32)
		rhs, err2 := strconv.ParseInt(strings.TrimSpace(expr[idx+1:]), 10, 32)
		if err1 != nil || err2 != nil {
			return 0, false
		}
		if op == '+' {
			return lhs + rhs, true
		}
		return lhs - rhs, true
	}
	return 0, false
}

func rot13(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			out.WriteByte('a' + (c-'a'+13)%26)
		case c >= 'A' && c <= 'Z':
			out.WriteByte('A' + (c-'A'+13)%26)
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

func reverseString(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func decodeBase64Flex(s string) ([]byte, bool) {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if len(cleaned) < 8 || len(cleaned) > maxDeobfuscatedBytes*2 {
		return nil, false
	}
	cleaned = strings.ReplaceAll(cleaned, "-", "+")
	cleaned = strings.ReplaceAll(cleaned, "_", "/")
	switch len(cleaned) % 4 {
	case 1:
		return nil, false
	case 2:
		cleaned += "=="
	case 3:
		cleaned += "="
	}
	raw, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

func decodeBase64AndDecompress(encoded string, tryUTF16 bool, tryRawDeflate bool) (text string, extraStage string, ok bool) {
	raw, decOK := decodeBase64Flex(encoded)
	if !decOK {
		return "", "", false
	}

	// Gzip header (\x1f\x8b)
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		if inflated, gzOK := gunzipOrInflate(raw, "gzip"); gzOK {
			t := decodeDecodedPayload(inflated)
			if isMostlyPrintable(t) {
				return t, "gzip", true
			}
		}
	}

	// Optional raw deflate (e.g. .NET DeflateStream)
	if tryRawDeflate {
		if inflated, flOK := gunzipOrInflate(raw, "inflate"); flOK {
			t := decodeDecodedPayload(inflated)
			if isMostlyPrintable(t) {
				return t, "deflate", true
			}
		}
	}

	if tryUTF16 {
		if order, isU16 := detectUTF16WithoutBOM(raw); isU16 {
			t := decodeUTF16(raw, order)
			if isMostlyPrintable(t) {
				return t, "utf16le", true
			}
		}
		if bytes.HasPrefix(raw, []byte{0xff, 0xfe}) {
			t := decodeUTF16(raw[2:], binary.LittleEndian)
			if isMostlyPrintable(t) {
				return t, "utf16le", true
			}
		}
	}

	t := decodeDecodedPayload(raw)
	if isMostlyPrintable(t) {
		return t, "", true
	}
	return "", "", false
}

func decodeDecodedPayload(b []byte) string {
	if bytes.HasPrefix(b, []byte{0xff, 0xfe}) {
		return decodeUTF16(b[2:], binary.LittleEndian)
	}
	if order, ok := detectUTF16WithoutBOM(b); ok {
		return decodeUTF16(b, order)
	}
	return string(b)
}

func gunzipOrInflate(raw []byte, mode string) ([]byte, bool) {
	var r io.ReadCloser
	var err error
	switch mode {
	case "gzip":
		r, err = gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false
		}
		defer r.Close()
	case "zlib":
		r, err = zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false
		}
		defer r.Close()
	case "inflate":
		rc := flate.NewReader(bytes.NewReader(raw))
		defer rc.Close()
		r = rc
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, maxDeobfuscatedBytes))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func isMostlyPrintable(s string) bool {
	if len(s) < 4 {
		return false
	}
	total := 0
	printable := 0
	for _, r := range s {
		if total >= 512 {
			break
		}
		total++
		if r == '\r' || r == '\n' || r == '\t' || (r >= 0x20 && r <= 0x7e) || (r > 0x7f && unicode.IsPrint(r)) {
			printable++
		}
	}
	return total > 0 && printable*100 >= total*85
}

func sanitizePreview(s string, maxBytes int) string {
	var b strings.Builder
	prevSpace := true
	for _, r := range s {
		if b.Len() >= maxBytes {
			break
		}
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if (r >= 0x20 && r <= 0x7e) || (r > 0x7f && unicode.IsPrint(r)) {
			if b.Len()+utf8.RuneLen(r) > maxBytes {
				break
			}
			b.WriteRune(r)
			prevSpace = false
		}
	}
	return strings.TrimSpace(b.String())
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// ---------------- Generic PHP str_replace & Variable-Function Reconstruction ----------------

const (
	maxPHPVars          = 200
	maxPHPVarBytes      = 64 << 10
	maxPHPStrReplaces   = 64
	maxPHPResolvedBytes = 128 << 10
)

var phpDangerousFuncNames = map[string]bool{
	"create_function":      true,
	"eval":                 true,
	"assert":               true,
	"system":               true,
	"shell_exec":           true,
	"passthru":             true,
	"exec":                 true,
	"popen":                true,
	"proc_open":            true,
	"pcntl_exec":           true,
	"call_user_func":       true,
	"call_user_func_array": true,
	"preg_replace":         true,
	"base64_decode":        true,
	"gzinflate":            true,
	"gzuncompress":         true,
}

type phpStrReplaceResult struct {
	applied         bool
	chunks          []string
	resolvedFuncs   []string
	resolvedVarCall bool
}

// deobfuscatePHPStrReplace statically resolves bounded PHP string variable
// assignments ($v = '...' / "..."), dot-concatenation ($a.$b), and
// str_replace($needle, $repl, $expr) calls, plus checks whether any variable
// holding a reconstructed dangerous PHP execution primitive is invoked via
// variable-function syntax ($fn(...)).
func deobfuscatePHPStrReplace(src string) phpStrReplaceResult {
	var out phpStrReplaceResult
	if len(src) == 0 || !strings.Contains(strings.ToLower(src), "str_replace") {
		return out
	}

	vars := make(map[string]string, 32)
	dangerousVars := make(map[string]string, 8)
	funcSeen := make(map[string]bool, 8)
	chunkSeen := make(map[string]bool, 16)
	totalResolved := 0
	replaceCount := 0

	recordFunc := func(name string) {
		low := strings.ToLower(strings.TrimSpace(name))
		if phpDangerousFuncNames[low] && !funcSeen[low] {
			funcSeen[low] = true
			out.resolvedFuncs = append(out.resolvedFuncs, low)
		}
	}

	recordChunk := func(val string) {
		trimmed := strings.TrimSpace(val)
		if len(trimmed) < 8 || chunkSeen[trimmed] || !isMostlyPrintable(trimmed) {
			return
		}
		if totalResolved+len(trimmed) > maxPHPResolvedBytes {
			return
		}
		chunkSeen[trimmed] = true
		totalResolved += len(trimmed)
		out.chunks = append(out.chunks, trimmed)
	}

	// Scan PHP statements sequentially so variable assignments feed subsequent
	// str_replace(...) calls in declaration order.
	n := len(src)
	for i := 0; i < n; i++ {
		if src[i] != '$' {
			continue
		}
		// Parse variable name $ident
		vStart := i
		j := i + 1
		if j >= n || !isPHPIdentStart(src[j]) {
			continue
		}
		j++
		for j < n && isPHPIdentChar(src[j]) {
			j++
		}
		varName := src[vStart:j]

		// Skip whitespace
		k := skipPHPWS(src, j)

		// Check variable-function invocation: $varName(
		if k < n && src[k] == '(' {
			if _, isDangerous := dangerousVars[varName]; isDangerous {
				out.resolvedVarCall = true
			}
			continue
		}

		// Check assignment: $varName = <rhs>;
		if k >= n || src[k] != '=' || (k+1 < n && src[k+1] == '=') {
			continue
		}
		rhsStart := skipPHPWS(src, k+1)
		if rhsStart >= n {
			continue
		}

		// Case A: $var = str_replace(arg1, arg2, arg3)
		if hasFoldPrefix(src[rhsStart:], "str_replace") {
			openIdx := skipPHPWS(src, rhsStart+len("str_replace"))
			if openIdx < n && src[openIdx] == '(' && replaceCount < maxPHPStrReplaces {
				args, endIdx, ok := parsePHPCallArgs(src, openIdx)
				if ok && len(args) >= 3 {
					needle, ok1 := evalPHPStringExpr(args[0], vars)
					repl, ok2 := evalPHPStringExpr(args[1], vars)
					hay, ok3 := evalPHPStringExpr(args[2], vars)
					if ok1 && ok2 && ok3 && needle != "" && strings.Contains(hay, needle) {
						resolved := strings.ReplaceAll(hay, needle, repl)
						replaceCount++
						out.applied = true
						if len(vars) < maxPHPVars && len(resolved) <= maxPHPVarBytes {
							vars[varName] = resolved
						}
						lowRes := strings.ToLower(strings.TrimSpace(resolved))
						if phpDangerousFuncNames[lowRes] {
							dangerousVars[varName] = lowRes
							recordFunc(lowRes)
							recordChunk(resolved)
						} else if len(resolved) >= 16 {
							recordChunk(resolved)
						}
						i = endIdx
						continue
					}
				}
			}
		}

		// Case B: $var = 'literal' . "literal" . $other;
		if len(vars) < maxPHPVars {
			val, endIdx, ok := parsePHPStringExprUntilDelim(src, rhsStart, ';', vars)
			if ok && len(val) <= maxPHPVarBytes {
				vars[varName] = val
				lowVal := strings.ToLower(strings.TrimSpace(val))
				if phpDangerousFuncNames[lowVal] {
					dangerousVars[varName] = lowVal
				}
				i = endIdx
			}
		}
	}

	return out
}

func isPHPIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isPHPIdentChar(c byte) bool {
	return isPHPIdentStart(c) || (c >= '0' && c <= '9')
}

func skipPHPWS(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
		i++
	}
	return i
}

func hasFoldPrefix(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return strings.EqualFold(s[:len(prefix)], prefix)
}

// parsePHPStringLiteral parses a single- or double-quoted PHP string literal
// starting at index i and returns its unescaped contents and the next index.
func parsePHPStringLiteral(s string, i int) (string, int, bool) {
	if i >= len(s) || (s[i] != '\'' && s[i] != '"') {
		return "", i, false
	}
	quote := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			nxt := s[i+1]
			if quote == '\'' {
				if nxt == '\'' || nxt == '\\' {
					b.WriteByte(nxt)
					i += 2
					continue
				}
				b.WriteByte('\\')
				i++
				continue
			}
			switch nxt {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '"', '$':
				b.WriteByte(nxt)
			default:
				b.WriteByte('\\')
				b.WriteByte(nxt)
			}
			i += 2
			continue
		}
		if c == quote {
			return b.String(), i + 1, true
		}
		b.WriteByte(c)
		i++
	}
	return "", i, false
}

// parsePHPCallArgs splits top-level comma-separated argument expressions inside
// a balanced '(' ... ')' starting at openIdx.
func parsePHPCallArgs(s string, openIdx int) ([]string, int, bool) {
	if openIdx >= len(s) || s[openIdx] != '(' {
		return nil, openIdx, false
	}
	depth := 1
	argStart := openIdx + 1
	var args []string
	for i := openIdx + 1; i < len(s); i++ {
		c := s[i]
		if c == '\'' || c == '"' {
			_, nextIdx, ok := parsePHPStringLiteral(s, i)
			if !ok {
				return nil, openIdx, false
			}
			i = nextIdx - 1
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				args = append(args, strings.TrimSpace(s[argStart:i]))
				return args, i, true
			}
		case ',':
			if depth == 1 {
				args = append(args, strings.TrimSpace(s[argStart:i]))
				argStart = i + 1
			}
		}
	}
	return nil, openIdx, false
}

// evalPHPStringExpr evaluates a PHP expression consisting solely of quoted
// string literals and previously resolved $variables joined by '.'.
func evalPHPStringExpr(expr string, vars map[string]string) (string, bool) {
	val, endIdx, ok := parsePHPStringExprUntilDelim(expr, 0, 0, vars)
	if !ok {
		return "", false
	}
	if skipPHPWS(expr, endIdx) != len(expr) {
		return "", false
	}
	return val, true
}

func parsePHPStringExprUntilDelim(s string, start int, delim byte, vars map[string]string) (string, int, bool) {
	var b strings.Builder
	i := skipPHPWS(s, start)
	parts := 0
	for i < len(s) {
		if s[i] == '\'' || s[i] == '"' {
			lit, nextIdx, ok := parsePHPStringLiteral(s, i)
			if !ok {
				return "", start, false
			}
			if b.Len()+len(lit) > maxPHPVarBytes {
				return "", start, false
			}
			b.WriteString(lit)
			i = skipPHPWS(s, nextIdx)
			parts++
		} else if s[i] == '$' && i+1 < len(s) && isPHPIdentStart(s[i+1]) {
			j := i + 2
			for j < len(s) && isPHPIdentChar(s[j]) {
				j++
			}
			vname := s[i:j]
			val, exists := vars[vname]
			if !exists {
				return "", start, false
			}
			if b.Len()+len(val) > maxPHPVarBytes {
				return "", start, false
			}
			b.WriteString(val)
			i = skipPHPWS(s, j)
			parts++
		} else {
			return "", start, false
		}

		if i >= len(s) {
			break
		}
		if s[i] == '.' {
			i = skipPHPWS(s, i+1)
			continue
		}
		if delim != 0 && s[i] == delim {
			return b.String(), i, parts > 0
		}
		if delim == 0 {
			return b.String(), i, parts > 0
		}
		return "", start, false
	}
	if delim != 0 {
		return "", start, false
	}
	return b.String(), i, parts > 0
}

// ---------------- HTML Entity & Smuggled Base64 Helpers ----------------

// unescapeHTMLBounded repeatedly decodes HTML character references (decimal
// numeric &#97;, hex numeric &#x61;, and HTML5 named entities such as &sol;
// and &colon;) up to maxPasses to handle nested/double-encoded entities.
// Returns the decoded string and true if at least one entity was decoded.
func unescapeHTMLBounded(s string, maxPasses int) (string, bool) {
	if s == "" || !strings.Contains(s, "&") {
		return s, false
	}
	if maxPasses <= 0 {
		maxPasses = 4
	}
	cur := s
	changed := false
	for pass := 0; pass < maxPasses; pass++ {
		if !strings.Contains(cur, "&") {
			break
		}
		next := html.UnescapeString(cur)
		if next == cur {
			break
		}
		cur = next
		changed = true
	}
	return cur, changed
}

// decodeSmuggledBase64 decodes a bounded (up to maxFileBytes) base64 payload
// embedded in an HTML data: URI. It tolerates ASCII whitespace, URL-encoded
// base64 delimiters (%2B/%2F/%3D), URL-safe alphabets (-/_), missing padding,
// and truncation at the parser's 4 MiB file read boundary.
func decodeSmuggledBase64(raw string) ([]byte, bool) {
	if len(raw) < 4 {
		return nil, false
	}
	s := raw
	if strings.Contains(s, "%") {
		// Preserve literal '+' while unescaping %2B, %2F, %3D, etc.
		if u, err := url.QueryUnescape(strings.ReplaceAll(s, "+", "%2B")); err == nil {
			s = u
		}
	}
	maxB64Len := (maxFileBytes/3 + 1) * 4
	var b strings.Builder
	if len(s) < maxB64Len {
		b.Grow(len(s))
	} else {
		b.Grow(maxB64Len)
	}
	for i := 0; i < len(s) && b.Len() < maxB64Len; i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		switch c {
		case '-':
			c = '+'
		case '_':
			c = '/'
		}
		b.WriteByte(c)
	}
	cleaned := b.String()
	if len(cleaned) < 4 {
		return nil, false
	}
	// Trim any trailing characters after standard '=' padding.
	if eq := strings.IndexByte(cleaned, '='); eq >= 0 {
		end := eq
		for end < len(cleaned) && cleaned[end] == '=' && end-eq < 2 {
			end++
		}
		cleaned = cleaned[:end]
	}
	switch len(cleaned) % 4 {
	case 1:
		cleaned = cleaned[:len(cleaned)-1]
	case 2:
		cleaned += "=="
	case 3:
		cleaned += "="
	}
	if len(cleaned) < 4 {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		// Tolerate partial truncation near the 4 MiB read limit.
		for cut := (len(cleaned) / 4) * 4; cut >= 4 && cut >= len(cleaned)-16; cut -= 4 {
			if d, err2 := base64.StdEncoding.DecodeString(cleaned[:cut]); err2 == nil && len(d) > 0 {
				decoded = d
				err = nil
				break
			}
		}
	}
	if err != nil || len(decoded) == 0 {
		return nil, false
	}
	if len(decoded) > maxFileBytes {
		decoded = decoded[:maxFileBytes]
	}
	return decoded, true
}
