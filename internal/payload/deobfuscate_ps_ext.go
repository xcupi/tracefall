package payload

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var (
	// Matches PowerShell format-operator expressions:
	//   ("{2}{0}{1}" -f 'a','b','c')  or  '{1}{0}' -f "x","y"
	psFormatExprRe = regexp.MustCompile(`(?i)\(?\s*(?:'([^'\r\n]{3,256})'|"([^"\r\n]{3,256})")\s*-f\s*((?:(?:'(?:[^']|'')*'|"(?:[^"\\]|\\.)*")(?:\s*,\s*(?:'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"))*))\s*\)?`)
	psFormatArgRe  = regexp.MustCompile(`'((?:[^']|'')*)'|"((?:[^"\\]|\\.)*)"`)
	psFormatSlotRe = regexp.MustCompile(`\{(\d{1,2})\}`)

	// Detects PowerShell string-reversal idioms used with reversed Base64 payloads.
	psReverseHintRe   = regexp.MustCompile(`(?i)(?:\[array\]::reverse\b|-1\s*\.\.\s*-\s*\(?|righttoleft|\|\s*rev\b)`)
	psQuotedB64CandRe = regexp.MustCompile(`['"]([A-Za-z0-9+/=]{16,})['"]`)

	// Detects Invoke-Obfuscation special-character / symbol-variable digit counter chains:
	//   ${;}=+$(); ${=}=${;}; ${+}=++${;}; ... [char](${+}+${...})
	psSymVarInitZeroRe = regexp.MustCompile(`\$\{([^}\r\n]{1,32})\}\s*=\s*\+?\s*\$\(\s*\)`)
	psSymVarAssignRe   = regexp.MustCompile(`\$\{([^}\r\n]{1,32})\}\s*=\s*(\+\+)?\s*\$\{([^}\r\n]{1,32})\}`)
	psSymVarIncrRe     = regexp.MustCompile(`\+\+\s*\$\{([^}\r\n]{1,32})\}`)
	psSymCharExprRe    = regexp.MustCompile(`(?i)\[char\]\s*\(([^)\r\n]{3,256})\)`)
	psSymVarRefRe      = regexp.MustCompile(`\$\{([^}\r\n]{1,32})\}`)
)

// decodeFormatOperatorStrings statically folds PowerShell -f format-string
// expressions (e.g. "{1}{0}" -f "bar","foo" -> "foobar") across a script so
// obfuscated cmdlets, URLs, and type names become readable to downstream stages.
func decodeFormatOperatorStrings(text string) []decodedStage {
	if !strings.Contains(strings.ToLower(text), "-f") {
		return nil
	}
	matches := psFormatExprRe.FindAllStringSubmatchIndex(text, 64)
	if len(matches) == 0 {
		return nil
	}
	var foldedParts []string
	var rebuilt strings.Builder
	last := 0
	changed := false

	for _, idx := range matches {
		fullStart, fullEnd := idx[0], idx[1]
		var tmpl string
		if idx[2] >= 0 && idx[3] >= 0 {
			tmpl = text[idx[2]:idx[3]]
		} else if idx[4] >= 0 && idx[5] >= 0 {
			tmpl = text[idx[4]:idx[5]]
		}
		if !psFormatSlotRe.MatchString(tmpl) {
			continue
		}
		argsRaw := text[idx[6]:idx[7]]
		argMatches := psFormatArgRe.FindAllStringSubmatch(argsRaw, 32)
		if len(argMatches) == 0 {
			continue
		}
		args := make([]string, 0, len(argMatches))
		for _, am := range argMatches {
			if am[1] != "" || strings.HasPrefix(am[0], "'") {
				args = append(args, strings.ReplaceAll(am[1], "''", "'"))
			} else {
				args = append(args, am[2])
			}
		}
		valid := true
		resolved := psFormatSlotRe.ReplaceAllStringFunc(tmpl, func(tok string) string {
			n, err := strconv.Atoi(tok[1 : len(tok)-1])
			if err != nil || n < 0 || n >= len(args) {
				valid = false
				return tok
			}
			return args[n]
		})
		if !valid || resolved == tmpl {
			continue
		}
		rebuilt.WriteString(text[last:fullStart])
		rebuilt.WriteString(resolved)
		last = fullEnd
		changed = true
		if len(resolved) >= 3 {
			foldedParts = append(foldedParts, resolved)
		}
	}
	if !changed {
		return nil
	}
	rebuilt.WriteString(text[last:])
	out := []decodedStage{{
		technique: "ps_format_operator",
		output:    strings.TrimSpace(rebuilt.String()),
	}}
	// Also emit joined folded tokens when multiple format fragments assemble a command.
	if len(foldedParts) >= 2 {
		joined := strings.TrimSpace(strings.Join(foldedParts, " "))
		if joined != out[0].output && len(joined) >= 6 {
			out = append(out, decodedStage{
				technique: "ps_format_operator_tokens",
				output:    joined,
			})
		}
	}
	return out
}

// decodeReversedBase64 detects reversed Base64 string payloads commonly used in
// PowerShell download cradles (e.g. $s[-1..-$s.Length] -join ” or [array]::Reverse)
// as well as quoted Base64 strings starting with "=" / "==" padding.
func decodeReversedBase64(text string) []decodedStage {
	hasHint := psReverseHintRe.MatchString(text)
	matches := psQuotedB64CandRe.FindAllStringSubmatch(text, 16)
	if len(matches) == 0 {
		return nil
	}
	var out []decodedStage
	seen := map[string]bool{}
	for _, m := range matches {
		cand := m[1]
		// Without an explicit reversal construct, only test strings that clearly
		// begin with Base64 padding ("=" or "=="), which cannot be forward Base64.
		if !hasHint && !strings.HasPrefix(cand, "=") {
			continue
		}
		rev := reverseASCII(cand)
		raw, ok := decodeBase64Flexible(rev)
		if !ok || len(raw) < 6 {
			continue
		}
		// Try UTF-16LE, UTF-8, or gzip/raw-deflate decoded text.
		var decoded string
		var tech string
		if s, ok := decodeUTF16LEText(raw); ok {
			decoded, tech = s, "reversed_base64_utf16le"
		} else if s, ok := decodePrintableText(raw); ok {
			decoded, tech = s, "reversed_base64_utf8"
		} else if s, ok := tryDecompressText(raw); ok {
			decoded, tech = s, "reversed_base64_compressed"
		}
		if decoded != "" && !seen[decoded] {
			seen[decoded] = true
			out = append(out, decodedStage{technique: tech, output: decoded})
		}
	}
	return out
}

func reverseASCII(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func tryDecompressText(raw []byte) (string, bool) {
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		if gr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			buf, _ := io.ReadAll(io.LimitReader(gr, maxDecompressedBytes))
			_ = gr.Close()
			if s, ok := decodePrintableText(buf); ok {
				return s, true
			}
		}
	}
	fr := flate.NewReader(bytes.NewReader(raw))
	buf, _ := io.ReadAll(io.LimitReader(fr, maxDecompressedBytes))
	_ = fr.Close()
	if s, ok := decodePrintableText(buf); ok {
		return s, true
	}
	return "", false
}

// decodeSymbolCounterCharObfuscation statically folds Invoke-Obfuscation
// special-character / symbol-variable digit encodings where ${...}=$() initializes
// 0 and subsequent ++${...} assignments build digits 1..9 used inside [char](...).
func decodeSymbolCounterCharObfuscation(text string) []decodedStage {
	if !strings.Contains(text, "${") || !strings.Contains(strings.ToLower(text), "[char]") {
		return nil
	}
	vars := map[string]int{}
	// Walk statements separated by ';' or newlines to evaluate 0..9 counter variables.
	stmts := strings.FieldsFunc(text, func(r rune) bool { return r == ';' || r == '\n' || r == '\r' })
	for _, stmt := range stmts {
		s := strings.TrimSpace(stmt)
		if s == "" {
			continue
		}
		if m := psSymVarInitZeroRe.FindStringSubmatch(s); m != nil {
			vars[m[1]] = 0
			continue
		}
		if m := psSymVarAssignRe.FindStringSubmatch(s); m != nil {
			dst, inc, src := m[1], m[2], m[3]
			if v, ok := vars[src]; ok {
				if inc == "++" {
					v++
					vars[src] = v
				}
				vars[dst] = v
			}
			continue
		}
		if m := psSymVarIncrRe.FindStringSubmatch(s); m != nil {
			if v, ok := vars[m[1]]; ok {
				vars[m[1]] = v + 1
			}
		}
	}
	if len(vars) < 2 {
		return nil
	}

	charMatches := psSymCharExprRe.FindAllStringSubmatch(text, 2048)
	if len(charMatches) < 4 {
		return nil
	}
	var decoded strings.Builder
	for _, cm := range charMatches {
		expr := strings.TrimSpace(cm[1])
		// Evaluate either digit concatenation (`${a}+${b}` with string-coerced digits)
		// or integer sum depending on whether the expression joins single digits or sums.
		refs := psSymVarRefRe.FindAllStringSubmatch(expr, 16)
		if len(refs) == 0 {
			continue
		}
		// Check if expression uses string-concatenation of digits (e.g. "${1}${0}${5}" or "${1}+${0}+${5}" in Invoke-Obfuscation).
		allResolved := true
		var digits strings.Builder
		sum := 0
		for _, r := range refs {
			v, ok := vars[r[1]]
			if !ok || v < 0 || v > 255 {
				allResolved = false
				break
			}
			digits.WriteString(strconv.Itoa(v))
			sum += v
		}
		if !allResolved {
			continue
		}
		// Prefer decimal concatenation when it yields a printable ASCII code (32..126) or tab/newline.
		if code, err := strconv.Atoi(digits.String()); err == nil && ((code >= 32 && code <= 126) || code == '\t' || code == '\n' || code == '\r') {
			decoded.WriteByte(byte(code))
			continue
		}
		if (sum >= 32 && sum <= 126) || sum == '\t' || sum == '\n' || sum == '\r' {
			decoded.WriteByte(byte(sum))
		}
	}
	res := strings.TrimSpace(decoded.String())
	if len(res) < 4 {
		return nil
	}
	return []decodedStage{{
		technique: "ps_symbol_counter_char",
		output:    res,
	}}
}
