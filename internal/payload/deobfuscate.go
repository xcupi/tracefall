package payload

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxDeobfuscationDepth = 4
	maxDeobfuscateInput   = 2 << 20 // 2 MiB safety cap
	maxDecompressedBytes  = 256 << 10
	maxLayersTotal        = 32
)

// Script threat kinds returned by InspectScriptThreat.
const (
	ThreatKindClickFix    = "clickfix"
	ThreatKindEtherHiding = "etherhiding"
	ThreatKindSquiblydoo  = "squiblydoo"
)

// DeobfuscationLayer records one decoded stage produced by DeobfuscatePowerShell.
type DeobfuscationLayer struct {
	Depth     int    `json:"depth"`
	Technique string `json:"technique"`
	Output    string `json:"output"`
}

// DeobfuscationResult holds the recursively decoded PowerShell layers and all
// IOCs extracted across every layer.
type DeobfuscationResult struct {
	Original          string               `json:"original"`
	FinalText         string               `json:"final_text"`
	Layers            []DeobfuscationLayer `json:"layers,omitempty"`
	DepthReached      int                  `json:"depth_reached"`
	XORKeys           []string             `json:"xor_keys,omitempty"`
	URLs              []string             `json:"urls,omitempty"`
	IPv4              []string             `json:"ipv4,omitempty"`
	LOLBins           []string             `json:"lolbins,omitempty"`
	ReconstructedURLs []string             `json:"reconstructed_urls,omitempty"`
}

// ScriptThreat represents one static triage detection from InspectScriptThreat.
type ScriptThreat struct {
	Kind              string   `json:"kind"`
	Confidence        float64  `json:"confidence"`
	Summary           string   `json:"summary"`
	Indicators        []string `json:"indicators,omitempty"`
	URLs              []string `json:"urls,omitempty"`
	RPCEndpoints      []string `json:"rpc_endpoints,omitempty"`
	ContractAddresses []string `json:"contract_addresses,omitempty"`
	FunctionSelectors []string `json:"function_selectors,omitempty"`
	SCTURLs           []string `json:"sct_urls,omitempty"`
	PayloadURLs       []string `json:"payload_urls,omitempty"`
}

// ---------------------------------------------------------------------------
// Multi-Layer PowerShell Deobfuscation
// ---------------------------------------------------------------------------

var (
	// Matches PowerShell -e / -ec / -en / -enc / ... / -encodedcommand (and /e...)
	// case-insensitively without matching -ExecutionPolicy or -ErrorAction.
	psEncodedFlagRe = regexp.MustCompile(`(?i)(?:^|[\s;|&"'(=])(?:-|/)(?:encodedcommand|encodedcomman|encodedcomma|encodedcomm|encodedcom|encodedco|encodedc|encoded|encode|encod|enco|enc|en|ec|e)[\s:=]+["']?([A-Za-z0-9+/=]{16,})["']?`)

	// Matches inline FromBase64String('...') and FromBase64String($var).
	psFromBase64LitRe = regexp.MustCompile(`(?i)FromBase64String\s*\(\s*['"]([A-Za-z0-9+/=\s]{8,})['"]\s*\)`)
	psFromBase64VarRe = regexp.MustCompile(`(?i)FromBase64String\s*\(\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*\)`)

	// Matches PowerShell variable assignments: SV / Set-Variable / $var = '...'.
	psSVAssignRe  = regexp.MustCompile(`(?i)\b(?:sv|set-variable)\s+(?:-name\s+)?['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s+(?:-value\s+)?(?:'([^']+)'|"([^"]+)")`)
	psVarAssignRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:'([^']+)'|"([^"]+)")`)

	// Matches chained .Replace('a','b') / -replace 'a','b' on a string literal or $var.
	psReplaceLiteralChainRe = regexp.MustCompile(`(?i)(?:'([^']{6,})'|"([^"]{6,})")\s*\)?\s*((?:\s*(?:\.\s*replace\s*\(\s*['"][^'"]*['"]\s*,\s*['"][^'"]*['"]\s*\)|-c?replace\s+['"][^'"]*['"]\s*,\s*['"][^'"]*['"]))+)\s*`)
	psReplaceVarChainRe     = regexp.MustCompile(`(?i)\$([A-Za-z_][A-Za-z0-9_]*)\s*((?:\s*(?:\.\s*replace\s*\(\s*['"][^'"]*['"]\s*,\s*['"][^'"]*['"]\s*\)|-c?replace\s+['"][^'"]*['"]\s*,\s*['"][^'"]*['"]))+)\s*`)
	psSingleReplaceRe       = regexp.MustCompile(`(?i)(?:\.\s*replace\s*\(\s*(?:'([^']*)'|"([^"]*)")\s*,\s*(?:'([^']*)'|"([^"]*)")\s*\)|-c?replace\s+(?:'([^']*)'|"([^"]*)")\s*,\s*(?:'([^']*)'|"([^"]*)"))`)

	// Matches standalone hex strings of >= 16 hex chars (even length checked in code).
	psHexLiteralRe = regexp.MustCompile(`['"]([0-9a-fA-F]{16,})['"]`)

	// Matches [char][int]72 + [char][int]101 ... chains.
	psCharCastChainRe = regexp.MustCompile(`(?i)(?:\[char\](?:\s*\[(?:int|byte|uint16)\])?\s*\(?\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*\)?(?:\s*[+,]\s*|\s+)){3,}\[char\](?:\s*\[(?:int|byte|uint16)\])?\s*\(?\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*\)?`)
	psCharCastOneRe   = regexp.MustCompile(`(?i)\[char\](?:\s*\[(?:int|byte|uint16)\])?\s*\(?\s*(0x[0-9a-fA-F]{1,2}|\d{1,3})\s*\)?`)

	// Matches decimal byte arrays like 72,101,108,108,111 (at least 5 numbers).
	psDecArrayRe = regexp.MustCompile(`(?:^|[^\d.])(\d{1,3}(?:\s*,\s*\d{1,3}){4,})(?:[^\d.]|$)`)

	// Matches single-byte XOR keys (-bxor 0x.. / -bxor 90 / ^ 0x..).
	psXORRe = regexp.MustCompile(`(?i)(?:-bxor\s*(0x[0-9a-fA-F]{1,8}|\d{1,3})|\^\s*(0x[0-9a-fA-F]{1,2}))\b`)

	// Matches variable concatenation like $hx+$pth or "$hx$pth".
	psVarConcatRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*\$([A-Za-z_][A-Za-z0-9_]*)`)
	psVarInterpRe = regexp.MustCompile(`"\$([A-Za-z_][A-Za-z0-9_]*)\$([A-Za-z_][A-Za-z0-9_]*)"`)

	// Matches URLs cleanly without trailing PowerShell punctuation.
	deobURLRe = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\)\]\};,` + "`" + `\x00-\x1f]{4,240}`)
)

type lolbinPattern struct {
	name string
	re   *regexp.Regexp
}

var lolbinPatterns = []lolbinPattern{
	{"powershell", regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b`)},
	{"pwsh", regexp.MustCompile(`(?i)\bpwsh(?:\.exe)?\b`)},
	{"cmd", regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\b`)},
	{"mshta", regexp.MustCompile(`(?i)\bmshta(?:\.exe)?\b`)},
	{"regsvr32", regexp.MustCompile(`(?i)\bregsvr32(?:\.exe)?\b`)},
	{"rundll32", regexp.MustCompile(`(?i)\brundll32(?:\.exe)?\b`)},
	{"certutil", regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b`)},
	{"bitsadmin", regexp.MustCompile(`(?i)\bbitsadmin(?:\.exe)?\b`)},
	{"wscript", regexp.MustCompile(`(?i)\bwscript(?:\.exe)?\b`)},
	{"cscript", regexp.MustCompile(`(?i)\bcscript(?:\.exe)?\b`)},
	{"msiexec", regexp.MustCompile(`(?i)\bmsiexec(?:\.exe)?\b`)},
	{"schtasks", regexp.MustCompile(`(?i)\bschtasks(?:\.exe)?\b`)},
	{"curl", regexp.MustCompile(`(?i)\bcurl(?:\.exe)?\b`)},
	{"scrobj.dll", regexp.MustCompile(`(?i)\bscrobj\.dll\b`)},
	{"iex", regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\b`)},
	{"irm", regexp.MustCompile(`(?i)\b(?:irm|invoke-restmethod)\b`)},
	{"iwr", regexp.MustCompile(`(?i)\b(?:iwr|invoke-webrequest)\b`)},
	{"downloadstring", regexp.MustCompile(`(?i)\bdownloadstring\s*\(`)},
	{"downloadfile", regexp.MustCompile(`(?i)\bdownloadfile\s*\(`)},
	{"start-process", regexp.MustCompile(`(?i)\bstart-process\b`)},
}

// DeobfuscatePowerShell recursively decodes multi-layer obfuscated PowerShell
// commands and scripts (up to 4 layers), extracting XOR keys, URLs, IPv4
// addresses, and LOLBins discovered across all decoded layers.
func DeobfuscatePowerShell(input string) DeobfuscationResult {
	if len(input) > maxDeobfuscateInput {
		input = input[:maxDeobfuscateInput]
	}
	res := DeobfuscationResult{
		Original:  input,
		FinalText: input,
	}
	if strings.TrimSpace(input) == "" {
		return res
	}

	seen := map[string]bool{input: true}
	reconURLSeen := map[string]bool{}
	frontier := []string{input}

	for depth := 1; depth <= maxDeobfuscationDepth && len(frontier) > 0 && len(res.Layers) < maxLayersTotal; depth++ {
		var next []string
		addLayer := func(tech, out string) {
			out = strings.TrimSpace(out)
			if out == "" || seen[out] || len(res.Layers) >= maxLayersTotal {
				return
			}
			seen[out] = true
			res.Layers = append(res.Layers, DeobfuscationLayer{
				Depth:     depth,
				Technique: tech,
				Output:    out,
			})
			res.DepthReached = depth
			res.FinalText = out
			next = append(next, out)
		}

		for _, text := range frontier {
			// 1. Recursive -e / -enc / -encodedcommand / -enCOdeDC Base64 UTF-16LE decoding.
			for _, dec := range decodeEncodedCommandFlags(text) {
				addLayer(dec.technique, dec.output)
			}

			// 2. Character substitution (.Replace / -replace) + hex-pair decoding.
			for _, dec := range decodeReplaceAndHex(text) {
				addLayer(dec.technique, dec.output)
			}

			// 3. [char][int] chains and decimal byte array obfuscation.
			for _, dec := range decodeCharAndDecimalArrays(text) {
				addLayer(dec.technique, dec.output)
			}

			// 4. Inline FromBase64String('...') / FromBase64String($var) calls.
			for _, dec := range decodeFromBase64Calls(text) {
				addLayer(dec.technique, dec.output)
			}

			// 5. Hex-encoded protocol variables (SV hx '68747470733a2f2f'; SV pth 'host/path').
			protoLayers, reconURLs := decodeHexProtocolVariables(text)
			for _, u := range reconURLs {
				if !reconURLSeen[u] {
					reconURLSeen[u] = true
					res.ReconstructedURLs = append(res.ReconstructedURLs, u)
				}
			}
			for _, dec := range protoLayers {
				addLayer(dec.technique, dec.output)
			}

			// 6. PowerShell -f format-string operator static folding.
			for _, dec := range decodeFormatOperatorStrings(text) {
				addLayer(dec.technique, dec.output)
			}

			// 7. Reversed Base64 payloads (-1..-(len) / [array]::Reverse / leading "=" padding).
			for _, dec := range decodeReversedBase64(text) {
				addLayer(dec.technique, dec.output)
			}

			// 8. Invoke-Obfuscation symbol-variable counter [char](...) folding.
			for _, dec := range decodeSymbolCounterCharObfuscation(text) {
				addLayer(dec.technique, dec.output)
			}
		}
		frontier = next
	}

	// Collect XOR keys, URLs, IPv4 addresses, and LOLBins across all layers.
	allTexts := make([]string, 0, 1+len(res.Layers)+len(res.ReconstructedURLs))
	allTexts = append(allTexts, input)
	for _, l := range res.Layers {
		allTexts = append(allTexts, l.Output)
	}
	allTexts = append(allTexts, res.ReconstructedURLs...)

	xorSeen := map[string]bool{}
	urlSeen := map[string]bool{}
	ipSeen := map[string]bool{}
	lolSeen := map[string]bool{}

	for _, u := range res.ReconstructedURLs {
		if !urlSeen[u] {
			urlSeen[u] = true
			res.URLs = append(res.URLs, u)
		}
	}

	for _, txt := range allTexts {
		for _, m := range psXORRe.FindAllStringSubmatch(txt, 16) {
			tok := m[1]
			if tok == "" {
				tok = m[2]
			}
			key := normalizePayloadXORKey(tok)
			if key != "" && !xorSeen[key] {
				xorSeen[key] = true
				res.XORKeys = append(res.XORKeys, key)
			}
		}
		for _, u := range deobURLRe.FindAllString(txt, 32) {
			u = strings.TrimRight(u, ".,;)'\"")
			if !urlSeen[u] {
				urlSeen[u] = true
				res.URLs = append(res.URLs, u)
			}
		}
		for _, ip := range ipRe.FindAllString(txt, 32) {
			if !strings.HasPrefix(ip, "0.") && ip != "127.0.0.1" && !ipSeen[ip] {
				ipSeen[ip] = true
				res.IPv4 = append(res.IPv4, ip)
			}
		}
		for _, lp := range lolbinPatterns {
			if !lolSeen[lp.name] && lp.re.MatchString(txt) {
				lolSeen[lp.name] = true
				res.LOLBins = append(res.LOLBins, lp.name)
			}
		}
	}

	sort.Strings(res.XORKeys)
	sort.Strings(res.LOLBins)
	return res
}

type decodedStage struct {
	technique string
	output    string
}

func decodeEncodedCommandFlags(text string) []decodedStage {
	var out []decodedStage
	matches := psEncodedFlagRe.FindAllStringSubmatch(text, 8)
	for _, m := range matches {
		b64 := strings.TrimSpace(m[1])
		raw, ok := decodeBase64Flexible(b64)
		if !ok || len(raw) < 4 {
			continue
		}
		if s, ok := decodeUTF16LEText(raw); ok {
			out = append(out, decodedStage{technique: "encoded_command_utf16le", output: s})
		} else if s, ok := decodePrintableText(raw); ok {
			out = append(out, decodedStage{technique: "encoded_command_utf8", output: s})
		}
	}
	return out
}

func extractPSVariables(text string) map[string]string {
	vars := map[string]string{}
	for _, m := range psSVAssignRe.FindAllStringSubmatch(text, 64) {
		name := strings.ToLower(m[1])
		val := m[2]
		if val == "" {
			val = m[3]
		}
		vars[name] = val
	}
	for _, m := range psVarAssignRe.FindAllStringSubmatch(text, 64) {
		name := strings.ToLower(m[1])
		val := m[2]
		if val == "" {
			val = m[3]
		}
		vars[name] = val
	}
	return vars
}

func applyReplaceChain(s, chain string) (string, bool) {
	ops := psSingleReplaceRe.FindAllStringSubmatch(chain, 32)
	if len(ops) == 0 {
		return s, false
	}
	cur := s
	changed := false
	for _, op := range ops {
		var oldVal, newVal string
		if op[1] != "" || op[2] != "" {
			oldVal = op[1]
			if oldVal == "" {
				oldVal = op[2]
			}
			newVal = op[3]
			if newVal == "" {
				newVal = op[4]
			}
		} else {
			oldVal = op[5]
			if oldVal == "" {
				oldVal = op[6]
			}
			newVal = op[7]
			if newVal == "" {
				newVal = op[8]
			}
		}
		if oldVal == "" {
			continue
		}
		next := strings.ReplaceAll(cur, oldVal, newVal)
		if next != cur {
			changed = true
			cur = next
		}
	}
	return cur, changed
}

func decodeReplaceAndHex(text string) []decodedStage {
	var out []decodedStage
	vars := extractPSVariables(text)
	seen := map[string]bool{}
	emit := func(tech, val string) {
		if val != "" && !seen[tech+"|"+val] {
			seen[tech+"|"+val] = true
			out = append(out, decodedStage{technique: tech, output: val})
		}
	}

	// 1. Literal string followed by .Replace(...) / -replace ... chain.
	for _, m := range psReplaceLiteralChainRe.FindAllStringSubmatch(text, 16) {
		lit := m[1]
		if lit == "" {
			lit = m[2]
		}
		transformed, changed := applyReplaceChain(lit, m[3])
		if !changed {
			continue
		}
		if dec, ok := tryDecodeHexString(transformed); ok {
			emit("replace_hex", dec)
		} else if isInterestingDecodedText(transformed) {
			emit("string_replace", transformed)
		}
	}

	// 2. Variable followed by .Replace(...) / -replace ... chain.
	for _, m := range psReplaceVarChainRe.FindAllStringSubmatch(text, 16) {
		name := strings.ToLower(m[1])
		orig, ok := vars[name]
		if !ok {
			continue
		}
		transformed, changed := applyReplaceChain(orig, m[2])
		if !changed {
			continue
		}
		vars[name] = transformed
		if dec, ok := tryDecodeHexString(transformed); ok {
			emit("replace_hex", dec)
		} else if isInterestingDecodedText(transformed) {
			emit("string_replace", transformed)
		}
	}

	// 3. Standalone hex-encoded string literals when paired with hex conversion
	// hints or decoding to clearly recognizable script/URL content.
	low := strings.ToLower(text)
	hasHexCue := strings.Contains(low, "tobyte") ||
		strings.Contains(low, "toint16") ||
		strings.Contains(low, "toint32") ||
		strings.Contains(low, "fromhexstring") ||
		strings.Contains(low, "-split '(..)'") ||
		strings.Contains(low, `,16)`) ||
		strings.Contains(low, `, 16)`)

	for _, m := range psHexLiteralRe.FindAllStringSubmatch(text, 16) {
		hexStr := m[1]
		if len(hexStr)%2 != 0 {
			continue
		}
		dec, ok := tryDecodeHexString(hexStr)
		if !ok {
			continue
		}
		if hasHexCue || looksLikeDecodedScriptOrURL(dec) {
			emit("hex_string", dec)
		}
	}

	return out
}

func decodeCharAndDecimalArrays(text string) []decodedStage {
	var out []decodedStage
	seen := map[string]bool{}
	emit := func(val string) {
		val = strings.TrimSpace(val)
		if val != "" && !seen[val] {
			seen[val] = true
			out = append(out, decodedStage{technique: "char_int_array", output: val})
		}
	}

	// 1. [char][int]72 + [char][int]101 ... chains.
	for _, chain := range psCharCastChainRe.FindAllString(text, 16) {
		casts := psCharCastOneRe.FindAllStringSubmatch(chain, 2048)
		if len(casts) < 4 {
			continue
		}
		var b bytes.Buffer
		valid := true
		for _, c := range casts {
			v, err := parseByteToken(c[1])
			if err != nil || !isAllowedScriptByte(v) {
				valid = false
				break
			}
			b.WriteByte(v)
		}
		if valid && b.Len() >= 4 {
			emit(b.String())
		}
	}

	// 2. Comma-separated decimal byte arrays like 72,101,108,108,111.
	for _, m := range psDecArrayRe.FindAllStringSubmatch(text, 16) {
		parts := strings.Split(m[1], ",")
		if len(parts) < 5 || len(parts) > 8192 {
			continue
		}
		var b bytes.Buffer
		letters := 0
		valid := true
		for _, p := range parts {
			p = strings.TrimSpace(p)
			v, err := strconv.Atoi(p)
			if err != nil || v < 0 || v > 126 || !isAllowedScriptByte(byte(v)) {
				valid = false
				break
			}
			if (v >= 'a' && v <= 'z') || (v >= 'A' && v <= 'Z') {
				letters++
			}
			b.WriteByte(byte(v))
		}
		if valid && letters >= 3 {
			emit(b.String())
		}
	}

	return out
}

func decodeFromBase64Calls(text string) []decodedStage {
	var out []decodedStage
	seen := map[string]bool{}
	low := strings.ToLower(text)
	hasDeflate := strings.Contains(low, "deflatestream")

	decodeCandidate := func(b64 string) {
		raw, ok := decodeBase64Flexible(b64)
		if !ok || len(raw) < 4 {
			return
		}
		tech := "from_base64_string"
		if bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
			if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
				if dec, err := io.ReadAll(io.LimitReader(zr, maxDecompressedBytes)); err == nil && len(dec) > 0 {
					raw = dec
					tech = "from_base64_gzip"
				}
				_ = zr.Close()
			}
		} else if hasDeflate {
			fr := flate.NewReader(bytes.NewReader(raw))
			if dec, err := io.ReadAll(io.LimitReader(fr, maxDecompressedBytes)); err == nil && len(dec) > 0 {
				raw = dec
				tech = "from_base64_deflate"
			}
			_ = fr.Close()
		}

		var s string
		if u16, ok := decodeUTF16LEText(raw); ok {
			s = u16
		} else if txt, ok := decodePrintableText(raw); ok {
			s = txt
		}
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, decodedStage{technique: tech, output: s})
		}
	}

	for _, m := range psFromBase64LitRe.FindAllStringSubmatch(text, 16) {
		decodeCandidate(m[1])
	}
	vars := extractPSVariables(text)
	for _, m := range psFromBase64VarRe.FindAllStringSubmatch(text, 16) {
		if val, ok := vars[strings.ToLower(m[1])]; ok {
			decodeCandidate(val)
		}
	}

	return out
}

func decodeHexProtocolVariables(text string) ([]decodedStage, []string) {
	vars := extractPSVariables(text)
	if len(vars) == 0 {
		return nil, nil
	}

	resolved := map[string]string{}
	decodedAnyHex := map[string]string{}
	for name, val := range vars {
		if dec, ok := tryDecodeHexString(val); ok {
			resolved[name] = dec
			decodedAnyHex[name] = dec
		} else {
			resolved[name] = val
		}
	}

	var reconURLs []string
	urlSeen := map[string]bool{}
	addURL := func(u string) {
		u = strings.TrimSpace(u)
		if (strings.HasPrefix(strings.ToLower(u), "http://") || strings.HasPrefix(strings.ToLower(u), "https://")) && len(u) >= 11 && !strings.ContainsAny(u, " \t\r\n") {
			if !urlSeen[u] {
				urlSeen[u] = true
				reconURLs = append(reconURLs, u)
			}
		}
	}

	// 1. Explicit variable concatenations ($a+$b or "$a$b").
	for _, re := range []*regexp.Regexp{psVarConcatRe, psVarInterpRe} {
		for _, m := range re.FindAllStringSubmatch(text, 32) {
			a, okA := resolved[strings.ToLower(m[1])]
			b, okB := resolved[strings.ToLower(m[2])]
			if okA && okB {
				addURL(a + b)
			}
		}
	}

	// 2. Any hex-decoded protocol prefix (http:// or https://) paired with a
	// sibling host/path variable (e.g. SV hx '68747470733a2f2f'; SV pth 'host/path').
	var schemeVars []string
	for name, val := range decodedAnyHex {
		low := strings.ToLower(val)
		if low == "http://" || low == "https://" {
			schemeVars = append(schemeVars, name)
		} else if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			addURL(val)
		}
	}
	sort.Strings(schemeVars)
	if len(schemeVars) > 0 {
		var otherNames []string
		for name := range resolved {
			otherNames = append(otherNames, name)
		}
		sort.Strings(otherNames)
		for _, sName := range schemeVars {
			scheme := resolved[sName]
			for _, oName := range otherNames {
				if oName == sName {
					continue
				}
				cand := strings.TrimSpace(resolved[oName])
				if looksLikeHostOrPath(cand) {
					addURL(scheme + strings.TrimLeft(cand, "/"))
				}
			}
		}
	}

	var stages []decodedStage
	if len(reconURLs) > 0 {
		stages = append(stages, decodedStage{
			technique: "hex_protocol_var",
			output:    strings.Join(reconURLs, "\n"),
		})
	} else if len(decodedAnyHex) > 0 {
		var parts []string
		var names []string
		for k := range decodedAnyHex {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			v := decodedAnyHex[k]
			if looksLikeDecodedScriptOrURL(v) || strings.HasPrefix(strings.ToLower(v), "http") {
				parts = append(parts, fmt.Sprintf("$%s=%s", k, v))
			}
		}
		if len(parts) > 0 {
			stages = append(stages, decodedStage{
				technique: "hex_protocol_var",
				output:    strings.Join(parts, "; "),
			})
		}
	}
	return stages, reconURLs
}

func looksLikeHostOrPath(s string) bool {
	if len(s) < 3 || len(s) > 220 || strings.ContainsAny(s, " \t\r\n'\"") {
		return false
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return false
	}
	// Either contains a path slash with valid host prefix (e.g. "host/path", "evil.com/a.ps1")
	// or looks like a dotted hostname/IP.
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		host := s[:slash]
		for i := 0; i < len(host); i++ {
			c := host[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':') {
				return false
			}
		}
		return true
	}
	return strings.Contains(s, ".") && !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".")
}

func decodeBase64Flexible(s string) ([]byte, bool) {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if len(cleaned) < 4 {
		return nil, false
	}
	if raw, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return raw, true
	}
	trimmed := strings.TrimRight(cleaned, "=")
	if raw, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
		return raw, true
	}
	return nil, false
}

func decodeUTF16LEText(raw []byte) (string, bool) {
	if len(raw) < 4 || len(raw)%2 != 0 {
		return "", false
	}
	// Verify high-byte zero ratio typical of ASCII/Latin UTF-16LE PowerShell payloads.
	zeroHigh := 0
	n := len(raw) / 2
	for i := 0; i < len(raw); i += 2 {
		if raw[i+1] == 0 {
			zeroHigh++
		}
	}
	if zeroHigh*10 < n*8 { // require >= 80% zero high bytes
		return "", false
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
	}
	s := strings.TrimRight(string(utf16.Decode(u16)), "\x00")
	if !isPrintableText(s) {
		return "", false
	}
	return s, true
}

func decodePrintableText(raw []byte) (string, bool) {
	s := strings.TrimRight(string(raw), "\x00")
	if !utf8.ValidString(s) || !isPrintableText(s) {
		return "", false
	}
	return s, true
}

func isPrintableText(s string) bool {
	if len(s) < 3 {
		return false
	}
	good := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r' {
			good++
		} else if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return good*10 >= len(s)*9
}

func tryDecodeHexString(s string) (string, bool) {
	clean := strings.TrimSpace(s)
	if len(clean) < 8 || len(clean)%2 != 0 {
		return "", false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", false
		}
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) < 4 {
		return "", false
	}
	if u16, ok := decodeUTF16LEText(raw); ok {
		return u16, true
	}
	return decodePrintableText(raw)
}

func isInterestingDecodedText(s string) bool {
	if !isPrintableText(s) || len(s) < 6 {
		return false
	}
	return looksLikeDecodedScriptOrURL(s)
}

func looksLikeDecodedScriptOrURL(s string) bool {
	low := strings.ToLower(s)
	for _, kw := range []string{
		"http://", "https://", "powershell", "iex", "irm", "invoke-",
		"downloadstring", "downloadfile", "new-object", "frombase64",
		"sv ", "set-variable", "mshta", "regsvr32", "cmd.exe", "cmd /c",
		"-bxor", "virtualalloc", "eth_call", "scrobj.dll", "$",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func parseByteToken(tok string) (byte, error) {
	tok = strings.TrimSpace(tok)
	if strings.HasPrefix(strings.ToLower(tok), "0x") {
		v, err := strconv.ParseUint(tok[2:], 16, 8)
		return byte(v), err
	}
	v, err := strconv.ParseUint(tok, 10, 8)
	return byte(v), err
}

func isAllowedScriptByte(c byte) bool {
	return (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r'
}

func normalizePayloadXORKey(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(tok), "0x") {
		if v, err := strconv.ParseUint(tok[2:], 16, 32); err == nil {
			if v <= 0xff {
				return fmt.Sprintf("0x%02x", v)
			}
			return fmt.Sprintf("0x%x", v)
		}
		return strings.ToLower(tok)
	}
	if v, err := strconv.ParseUint(tok, 10, 32); err == nil {
		if v <= 0xff {
			return fmt.Sprintf("0x%02x", v)
		}
		return fmt.Sprintf("0x%x", v)
	}
	return ""
}

// ---------------------------------------------------------------------------
// ClickFix / EtherHiding / Squiblydoo Static Triage
// ---------------------------------------------------------------------------

var (
	// ClickFix clipboard hijacking primitives.
	cfWriteTextRe     = regexp.MustCompile(`(?i)navigator\.clipboard\.writeText\s*\(`)
	cfClipboardItemRe = regexp.MustCompile(`(?i)\bnew\s+ClipboardItem\b|\bClipboardItem\b`)
	cfExecCopyRe      = regexp.MustCompile(`(?i)execCommand\s*\(\s*['"]copy['"]\s*\)`)

	// ClickFix execution & social-engineering lure markers.
	cfWinRRe = regexp.MustCompile(`(?i)(?:win(?:dows)?\s*\+\s*r\b|press\s+(?:the\s+)?windows\s+key|open\s+(?:the\s+)?run\s+dialog|ctrl\s*\+\s*v\b)`)
	cfExecRe = regexp.MustCompile(`(?i)\b(mshta(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s+/c|iex\b|invoke-expression|irm\b|invoke-restmethod|conhost(?:\.exe)?|wscript(?:\.exe)?)\b`)

	// EtherHiding / ClearShort blockchain RPC & EVM patterns.
	ehRPCHostRe = regexp.MustCompile(`(?i)(?:https?://[^\s"'<>\)\]\};,]*?(?:bsc-testnet|bnbchain|drpc\.org|publicnode|binance\.org:8545|bsc-dataseed|ankr\.com|llamarpc|infura\.io|alchemy\.com)[^\s"'<>\)\]\};,]*|\b[a-z0-9._-]*(?:bsc-testnet|bnbchain|drpc\.org|publicnode|binance\.org:8545|bsc-dataseed)[a-z0-9._:/-]*)`)
	ehRPCMethRe = regexp.MustCompile(`(?i)\b(eth_call|eth_getCode|eth_getStorageAt)\b`)
	ehAddrRe    = regexp.MustCompile(`(?:^|[^0-9a-fA-F])(0x[0-9a-fA-F]{40})(?:[^0-9a-fA-F]|$)`)
	ehDataSelRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])["']?(?:data|input)["']?\s*[:=]\s*["'](0x[0-9a-fA-F]{8})`)
	ehSelRe     = regexp.MustCompile(`(?:^|[^0-9a-fA-F])(0x[0-9a-fA-F]{8})(?:[^0-9a-fA-F]|$)`)

	// Squiblydoo regsvr32 + scrobj.dll + remote .sct patterns.
	sqRegsvrRe      = regexp.MustCompile(`(?i)\bregsvr32(?:\.exe)?\b[^\r\n]{0,400}`)
	sqRemoteIRe     = regexp.MustCompile(`(?i)(?:/|-)i\s*:\s*["']?(https?://[^\s"'<>]+)["']?`)
	sqFlagRe        = regexp.MustCompile(`(?i)(?:^|\s)(?:/|-)([snu])\b`)
	sqScriptBlockRe = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)
)

// InspectScriptThreat statically inspects text (HTML, JS, HTA, PowerShell,
// SCT scriptlets, or command lines) for ClickFix, EtherHiding/ClearShort, and
// Squiblydoo threat patterns.
func InspectScriptThreat(input string) []ScriptThreat {
	if len(input) > maxDeobfuscateInput {
		input = input[:maxDeobfuscateInput]
	}
	if strings.TrimSpace(input) == "" {
		return nil
	}

	// Build a combined corpus including any recursively decoded PowerShell layers
	// so obfuscated ClickFix / EtherHiding / Squiblydoo payloads are caught too.
	deob := DeobfuscatePowerShell(input)
	corpus := input
	if len(deob.Layers) > 0 || len(deob.ReconstructedURLs) > 0 {
		var sb strings.Builder
		sb.WriteString(input)
		for _, l := range deob.Layers {
			sb.WriteByte('\n')
			sb.WriteString(l.Output)
		}
		for _, u := range deob.ReconstructedURLs {
			sb.WriteByte('\n')
			sb.WriteString(u)
		}
		corpus = sb.String()
	}

	var threats []ScriptThreat
	if th, ok := detectClickFix(corpus, deob.URLs); ok {
		threats = append(threats, th)
	}
	if th, ok := detectEtherHiding(corpus); ok {
		threats = append(threats, th)
	}
	if th, ok := detectSquiblydoo(corpus); ok {
		threats = append(threats, th)
	}
	return threats
}

func detectClickFix(corpus string, extraURLs []string) (ScriptThreat, bool) {
	var clipInds []string
	if cfWriteTextRe.MatchString(corpus) {
		clipInds = append(clipInds, "clipboard:navigator.clipboard.writeText")
	}
	if cfClipboardItemRe.MatchString(corpus) {
		clipInds = append(clipInds, "clipboard:ClipboardItem")
	}
	if cfExecCopyRe.MatchString(corpus) {
		clipInds = append(clipInds, "clipboard:execCommand_copy")
	}
	if len(clipInds) == 0 {
		return ScriptThreat{}, false
	}

	var lureInds []string
	lureSeen := map[string]bool{}
	hasWinR := false
	hasExec := false
	if cfWinRRe.MatchString(corpus) {
		hasWinR = true
		lureInds = append(lureInds, "lure:win_r")
		lureSeen["lure:win_r"] = true
	}
	for _, m := range cfExecRe.FindAllStringSubmatch(corpus, 16) {
		tok := strings.ToLower(strings.Fields(m[1])[0])
		tok = strings.TrimSuffix(tok, ".exe")
		key := "exec:" + tok
		if !lureSeen[key] {
			lureSeen[key] = true
			lureInds = append(lureInds, key)
			hasExec = true
		}
	}
	if !hasWinR && !hasExec {
		return ScriptThreat{}, false
	}

	inds := append(clipInds, lureInds...)
	sort.Strings(inds)

	urls := uniqueURLs(corpus, extraURLs)
	conf := 0.85
	if hasWinR && hasExec {
		conf = 0.95
	}
	return ScriptThreat{
		Kind:       ThreatKindClickFix,
		Confidence: conf,
		Summary:    fmt.Sprintf("ClickFix clipboard-hijacking lure (%s)", strings.Join(inds, ", ")),
		Indicators: inds,
		URLs:       urls,
	}, true
}

func detectEtherHiding(corpus string) (ScriptThreat, bool) {
	rpcSeen := map[string]bool{}
	var rpcs []string
	for _, m := range ehRPCHostRe.FindAllString(corpus, 16) {
		ep := strings.TrimRight(strings.TrimSpace(m), ".,;)'\"")
		if ep != "" && !rpcSeen[strings.ToLower(ep)] {
			rpcSeen[strings.ToLower(ep)] = true
			rpcs = append(rpcs, ep)
		}
	}

	methSeen := map[string]bool{}
	var methods []string
	for _, m := range ehRPCMethRe.FindAllStringSubmatch(corpus, 8) {
		meth := m[1]
		if !methSeen[strings.ToLower(meth)] {
			methSeen[strings.ToLower(meth)] = true
			methods = append(methods, meth)
		}
	}

	addrSeen := map[string]bool{}
	var addrs []string
	for _, m := range ehAddrRe.FindAllStringSubmatch(corpus, 16) {
		addr := strings.ToLower(m[1])
		if !addrSeen[addr] {
			addrSeen[addr] = true
			addrs = append(addrs, m[1])
		}
	}

	selSeen := map[string]bool{}
	var sels []string
	for _, m := range ehDataSelRe.FindAllStringSubmatch(corpus, 16) {
		sel := strings.ToLower(m[1])
		if !selSeen[sel] {
			selSeen[sel] = true
			sels = append(sels, sel)
		}
	}
	for _, m := range ehSelRe.FindAllStringSubmatch(corpus, 16) {
		sel := strings.ToLower(m[1])
		if sel == "0x00000000" || sel == "0xffffffff" {
			continue
		}
		if !selSeen[sel] {
			selSeen[sel] = true
			sels = append(sels, sel)
		}
	}

	// Conservative EtherHiding gate:
	// Require (RPC method like eth_call + at least one of RPC endpoint / contract / selector)
	// OR (blockchain RPC endpoint + 40-hex EVM contract address).
	hasMethod := len(methods) > 0
	hasRPC := len(rpcs) > 0
	hasContract := len(addrs) > 0
	hasSelector := len(sels) > 0
	if !((hasMethod && (hasRPC || hasContract || hasSelector)) || (hasRPC && hasContract)) {
		return ScriptThreat{}, false
	}

	var inds []string
	for _, m := range methods {
		inds = append(inds, "jsonrpc:"+strings.ToLower(m))
	}
	if hasRPC {
		inds = append(inds, "blockchain_rpc")
	}
	if hasContract {
		inds = append(inds, "evm_contract_address")
	}
	if hasSelector {
		inds = append(inds, "evm_function_selector")
	}
	sort.Strings(inds)

	conf := 0.85
	if hasMethod && hasRPC && hasContract {
		conf = 0.95
	}

	return ScriptThreat{
		Kind:              ThreatKindEtherHiding,
		Confidence:        conf,
		Summary:           fmt.Sprintf("EtherHiding/ClearShort blockchain C2 (%d RPC endpoint(s), %d contract(s), %d selector(s))", len(rpcs), len(addrs), len(sels)),
		Indicators:        inds,
		URLs:              uniqueURLs(corpus, nil),
		RPCEndpoints:      rpcs,
		ContractAddresses: addrs,
		FunctionSelectors: sels,
	}, true
}

func detectSquiblydoo(corpus string) (ScriptThreat, bool) {
	low := strings.ToLower(corpus)
	var inds []string
	indSeen := map[string]bool{}
	addInd := func(s string) {
		if !indSeen[s] {
			indSeen[s] = true
			inds = append(inds, s)
		}
	}

	sctSeen := map[string]bool{}
	var sctURLs []string
	addSCT := func(u string) {
		u = strings.TrimRight(strings.TrimSpace(u), ".,;)'\"")
		if u != "" && !sctSeen[u] {
			sctSeen[u] = true
			sctURLs = append(sctURLs, u)
		}
	}

	hasRegsvr := false
	hasScrobj := strings.Contains(low, "scrobj.dll")
	if hasScrobj {
		addInd("scrobj_dll")
	}

	for _, line := range sqRegsvrRe.FindAllString(corpus, 16) {
		m := sqRemoteIRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		hasRegsvr = true
		addInd("regsvr32_remote_i")
		addSCT(m[1])
		for _, fm := range sqFlagRe.FindAllStringSubmatch(line, 8) {
			addInd("flag_" + strings.ToLower(fm[1]))
		}
	}

	// Extract any embedded <script> block payload URLs (e.g. inside fetched .sct XML).
	payloadSeen := map[string]bool{}
	var payloadURLs []string
	hasScriptlet := strings.Contains(low, "<scriptlet") && strings.Contains(low, "<script")
	for _, sm := range sqScriptBlockRe.FindAllStringSubmatch(corpus, 16) {
		block := sm[1]
		if hasScriptlet || hasRegsvr || hasScrobj {
			addInd("sct_script_block")
			for _, u := range deobURLRe.FindAllString(block, 16) {
				u = strings.TrimRight(u, ".,;)'\"")
				if !sctSeen[u] && !payloadSeen[u] {
					payloadSeen[u] = true
					payloadURLs = append(payloadURLs, u)
				}
			}
		}
	}

	// Gate: require regsvr32 with /i:http... paired with scrobj.dll or /u|/n|/s,
	// OR a <scriptlet> block paired with scrobj.dll / WScript.Shell / ActiveXObject.
	isRegsvrSquiblydoo := hasRegsvr && (hasScrobj || indSeen["flag_u"] || indSeen["flag_n"] || indSeen["flag_s"])
	isScriptletPayload := hasScriptlet && (hasScrobj || strings.Contains(low, "wscript.shell") || strings.Contains(low, "activexobject"))
	if !isRegsvrSquiblydoo && !isScriptletPayload {
		return ScriptThreat{}, false
	}

	sort.Strings(inds)
	conf := 0.9
	if hasRegsvr && hasScrobj {
		conf = 0.95
	}

	allURLs := make([]string, 0, len(sctURLs)+len(payloadURLs))
	allURLs = append(allURLs, sctURLs...)
	allURLs = append(allURLs, payloadURLs...)

	return ScriptThreat{
		Kind:        ThreatKindSquiblydoo,
		Confidence:  conf,
		Summary:     fmt.Sprintf("Squiblydoo regsvr32/SCT execution (%d SCT URL(s), %d embedded payload URL(s))", len(sctURLs), len(payloadURLs)),
		Indicators:  inds,
		URLs:        allURLs,
		SCTURLs:     sctURLs,
		PayloadURLs: payloadURLs,
	}, true
}

func uniqueURLs(text string, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(u string) {
		u = strings.TrimRight(strings.TrimSpace(u), ".,;)'\"")
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	for _, u := range extra {
		add(u)
	}
	for _, u := range deobURLRe.FindAllString(text, 32) {
		add(u)
	}
	return out
}

// isLikelyTextPayload checks whether a sample is predominantly text/script
// (or UTF-16LE text) so Inspect can run deobfuscation and script triage
// safely without burning CPU on large opaque binaries.
func isLikelyTextPayload(data []byte) (string, bool) {
	if len(data) == 0 {
		return "", false
	}
	n := len(data)
	if n > maxDeobfuscateInput {
		n = maxDeobfuscateInput
	}
	sample := data[:n]

	// Check UTF-16LE BOM or UTF-16LE text script.
	if bytes.HasPrefix(sample, []byte{0xff, 0xfe}) {
		if s, ok := decodeUTF16LEText(sample[2:]); ok {
			return s, true
		}
	}
	check := sample
	if len(check) > 4096 {
		check = check[:4096]
	}
	printableCount := 0
	nulls := 0
	for _, c := range check {
		if (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r' {
			printableCount++
		} else if c == 0 {
			nulls++
		}
	}
	if len(check) > 0 && printableCount*10 >= len(check)*8 && nulls == 0 {
		return string(sample), true
	}
	return "", false
}
