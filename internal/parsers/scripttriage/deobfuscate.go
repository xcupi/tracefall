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
	"io"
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
}

var (
	reJSUnescapeSingle = regexp.MustCompile(`(?i)(?:unescape|decodeURIComponent)\s*\(\s*'((?:[^'\\]|\\.){8,})'\s*\)`)
	reJSUnescapeDouble = regexp.MustCompile(`(?i)(?:unescape|decodeURIComponent)\s*\(\s*"((?:[^"\\]|\\.){8,})"\s*\)`)
	rePercentRun      = regexp.MustCompile(`(?:%[0-9a-fA-F]{2}|%u[0-9a-fA-F]{4}){6,}`)
	rePSBacktick      = regexp.MustCompile("([A-Za-z])`([A-Za-z])")
	reBatCaret        = regexp.MustCompile(`([A-Za-z])\^([A-Za-z])`)
	reSingleConcat    = regexp.MustCompile(`'([^'\r\n]{1,128})'\s*\+\s*'([^'\r\n]{1,128})'`)
	reDoubleConcat    = regexp.MustCompile(`"([^"\r\n]{1,128})"\s*[+&]\s*"([^"\r\n]{1,128})"`)
	rePSEncCmd        = regexp.MustCompile(`(?i)(?:^|[\s;|&"'(-])-(?:e|ec|enc|enco|encod|encode|encoded|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{16,})['"]?`)
	reFromBase64      = regexp.MustCompile(`(?i)FromBase64String\s*\(\s*['"]([A-Za-z0-9+/=\s]{16,})['"]\s*\)`)
	reShellRevB64     = regexp.MustCompile(`(?i)(?:echo|printf)\s+(?:-[neE]+\s+)*['"]?([A-Za-z0-9+/=\s]{12,})['"]?\s*\|\s*rev\s*\|\s*base64\s+(?:-d|--decode|-D)\b`)
	reShellRevHereB64 = regexp.MustCompile(`(?i)rev\s*<<<\s*['"]?([A-Za-z0-9+/=]{12,})['"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b`)
	reShellEchoB64    = regexp.MustCompile(`(?i)(?:echo|printf)\s+(?:-[neE]+\s+)*['"]?([A-Za-z0-9+/=\s]{12,})['"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b`)
	reShellHereB64    = regexp.MustCompile(`(?i)base64\s+(?:-d|--decode|-D)\s*<<<\s*['"]?([A-Za-z0-9+/=]{12,})['"]?`)
	rePHPGzInflateB64 = regexp.MustCompile(`(?i)gzinflate\s*\(\s*base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)\s*\)`)
	rePHPGzUncompB64  = regexp.MustCompile(`(?i)gzuncompress\s*\(\s*base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)\s*\)`)
	rePHPBase64       = regexp.MustCompile(`(?i)base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)`)
	rePHPRot13        = regexp.MustCompile(`(?i)str_rot13\s*\(\s*['"]([^'\r\n]{8,})['"]\s*\)`)
	reJSAtob          = regexp.MustCompile(`(?i)\batob\s*\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)`)
	reFromCharCode    = regexp.MustCompile(`(?i)String\s*\.\s*fromCharCode\s*\(\s*([0-9xXa-fA-F,\s]{7,})\s*\)`)
	reVBSChrChain     = regexp.MustCompile(`(?i)(?:ChrW?\s*\(\s*(?:&H[0-9a-fA-F]+|\d+(?:\s*[+-]\s*\d+)?)\s*\)(?:\s*[&+]\s*)?){4,}`)
	reVBSChrItem      = regexp.MustCompile(`(?i)ChrW?\s*\(\s*(&H[0-9a-fA-F]+|\d+(?:\s*[+-]\s*\d+)?)\s*\)`)
	reVBSConst        = regexp.MustCompile(`(?im)^\s*(?:Public\s+|Private\s+)?Const\s+[A-Za-z_][A-Za-z0-9_]*\s*=`)
	reIntArray        = regexp.MustCompile(`(?i)\bArray\s*\(\s*(?:-?\d+\s*,\s*){3,}-?\d+\s*\)`)
	reLargeB64Blob    = regexp.MustCompile(`['"]([A-Za-z0-9+/]{64,}={0,2})['"]`)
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
