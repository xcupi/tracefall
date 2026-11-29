package detect

import (
	"fmt"
	"strconv"
	"strings"
)

// Bounded in-repo declarative YAML subset parser for custom detection rules.
//
// Supported subset:
//   - Multi-document streams separated by "---" (optional "..." end marker)
//   - Comments ("# ...") on full lines and inline after whitespace outside quotes
//   - Block mappings (key: value, nested blocks, quoted keys, duplicate-key rejection)
//   - Block sequences ("- item", object items "- id: ...", nested blocks)
//   - Inline flow sequences ([a, b, "c"]) and inline flow mappings ({k: v})
//   - Multiline block scalars (|, |-, >, >-)
//   - Scalars: double-quoted strings, single-quoted strings, booleans, base-10 ints, null/~, strings
//
// Deliberately excluded: YAML anchors/aliases, merge keys, custom tags, and
// complex multi-line keys. This keeps parsing linear, bounded, and immune to
// alias-expansion ("billion laughs") attacks without adding any external dependency.

const (
	maxYAMLDepth = 16
	maxYAMLLines = 65536
)

type yamlLine struct {
	num    int    // 1-based original line number
	indent int    // number of leading spaces
	raw    string // original line after stripping \r (for block scalars)
	text   string // trimmed content after indent and comment stripping
}

type rawDocLine struct {
	num  int
	text string
}

// parseYAMLSubsetDocuments parses one or more YAML documents from input.
// Empty documents (only whitespace/comments) are omitted.
func parseYAMLSubsetDocuments(data []byte) ([]any, error) {
	if len(data) > MaxCustomRuleFileBytes {
		return nil, fmt.Errorf("YAML input exceeds maximum size of %d bytes", MaxCustomRuleFileBytes)
	}
	src := string(data)
	src = strings.TrimPrefix(src, "\xef\xbb\xbf") // UTF-8 BOM
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")

	rawLines := strings.Split(src, "\n")
	if len(rawLines) > maxYAMLLines {
		return nil, fmt.Errorf("YAML input exceeds maximum line count of %d", maxYAMLLines)
	}

	// Split raw lines into documents by top-level --- and ... markers.
	var docChunks [][]rawDocLine
	var cur []rawDocLine
	flush := func() {
		if len(cur) > 0 {
			docChunks = append(docChunks, cur)
			cur = nil
		}
	}
	for i, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if isDocMarker(trimmed, "---") {
				flush()
				continue
			}
			if isDocMarker(trimmed, "...") {
				flush()
				continue
			}
		}
		cur = append(cur, rawDocLine{num: i + 1, text: line})
	}
	flush()

	var docs []any
	for _, chunk := range docChunks {
		lines, err := preprocessYAMLLines(chunk)
		if err != nil {
			return nil, err
		}
		if len(lines) == 0 {
			continue
		}
		p := &yamlParser{lines: lines, rawByNum: make(map[int]string, len(chunk))}
		for _, rl := range chunk {
			p.rawByNum[rl.num] = rl.text
		}
		val, err := p.parseNode(lines[0].indent, 0)
		if err != nil {
			return nil, err
		}
		if p.pos < len(p.lines) {
			return nil, fmt.Errorf("line %d: unexpected trailing content %q", p.lines[p.pos].num, p.lines[p.pos].text)
		}
		if val != nil {
			docs = append(docs, val)
		}
	}
	return docs, nil
}

func isDocMarker(trimmed, marker string) bool {
	if trimmed == marker {
		return true
	}
	if !strings.HasPrefix(trimmed, marker) {
		return false
	}
	rest := strings.TrimSpace(trimmed[len(marker):])
	return rest == "" || strings.HasPrefix(rest, "#")
}

func preprocessYAMLLines(chunk []rawDocLine) ([]yamlLine, error) {
	var out []yamlLine
	inBlock := false
	blockParentIndent := -1
	for _, rl := range chunk {
		// Count leading spaces; reject leading tabs outside block scalars.
		indent := 0
		for indent < len(rl.text) && rl.text[indent] == ' ' {
			indent++
		}
		if inBlock {
			if strings.TrimSpace(rl.text) == "" {
				continue
			}
			if indent > blockParentIndent {
				out = append(out, yamlLine{
					num:    rl.num,
					indent: indent,
					raw:    rl.text,
					text:   rl.text[indent:],
				})
				continue
			}
			inBlock = false
			blockParentIndent = -1
		}
		if indent < len(rl.text) && rl.text[indent] == '\t' {
			// Allow tab-only blank lines; reject tabs before content.
			if strings.TrimSpace(rl.text) != "" {
				return nil, fmt.Errorf("line %d: tabs are not allowed for indentation", rl.num)
			}
			continue
		}
		body := rl.text[indent:]
		if strings.TrimSpace(body) == "" {
			continue
		}
		if strings.HasPrefix(body, "#") {
			continue
		}
		stripped, err := stripYAMLInlineComment(body)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", rl.num, err)
		}
		stripped = strings.TrimRight(stripped, " \t")
		if stripped == "" {
			continue
		}
		out = append(out, yamlLine{
			num:    rl.num,
			indent: indent,
			raw:    rl.text,
			text:   stripped,
		})
		if opensBlockScalar(stripped) {
			inBlock = true
			blockParentIndent = indent
		}
	}
	return out, nil
}

func opensBlockScalar(stripped string) bool {
	if isSequenceLine(stripped) && len(stripped) > 2 {
		rest := strings.TrimSpace(stripped[2:])
		if _, ok := blockScalarStyle(rest); ok {
			return true
		}
		if _, valStr, isMap, err := splitMappingLine(rest); err == nil && isMap {
			_, ok := blockScalarStyle(valStr)
			return ok
		}
		return false
	}
	if _, valStr, isMap, err := splitMappingLine(stripped); err == nil && isMap {
		_, ok := blockScalarStyle(valStr)
		return ok
	}
	return false
}

func isQuoteStartBoundary(s string, i int) bool {
	if i == 0 {
		return true
	}
	switch s[i-1] {
	case ' ', '\t', '[', '{', ',', ':':
		return true
	}
	return false
}

// stripYAMLInlineComment removes an unquoted inline "# ..." comment preceded by
// whitespace while preserving '#' inside single or double quotes.
func stripYAMLInlineComment(s string) (string, error) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++ // escaped ''
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++ // skip escaped char
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			if isQuoteStartBoundary(s, i) {
				inSingle = true
			}
		case '"':
			if isQuoteStartBoundary(s, i) {
				inDouble = true
			}
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i], nil
			}
		}
	}
	if inSingle {
		return "", fmt.Errorf("unterminated single-quoted string")
	}
	if inDouble {
		return "", fmt.Errorf("unterminated double-quoted string")
	}
	return s, nil
}

type yamlParser struct {
	lines    []yamlLine
	pos      int
	rawByNum map[int]string
}

func (p *yamlParser) parseNode(minIndent, depth int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: maximum nesting depth (%d) exceeded", p.lines[p.pos].num, maxYAMLDepth)
	}
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	cur := p.lines[p.pos]
	if cur.indent < minIndent {
		return nil, nil
	}
	if isSequenceLine(cur.text) {
		return p.parseSequence(cur.indent, depth+1)
	}
	if _, _, ok, err := splitMappingLine(cur.text); err != nil {
		return nil, fmt.Errorf("line %d: %w", cur.num, err)
	} else if ok {
		return p.parseMapping(cur.indent, depth+1)
	}
	// Single scalar or flow collection node.
	p.pos++
	return parseYAMLScalarOrFlow(cur.text, cur.num, depth+1)
}

func isSequenceLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func (p *yamlParser) parseSequence(seqIndent, depth int) ([]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: maximum nesting depth (%d) exceeded", p.lines[p.pos].num, maxYAMLDepth)
	}
	var out []any
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < seqIndent {
			break
		}
		if cur.indent > seqIndent {
			return nil, fmt.Errorf("line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, seqIndent)
		}
		if !isSequenceLine(cur.text) {
			break
		}
		p.pos++
		if cur.text == "-" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				item, err := p.parseNode(p.lines[p.pos].indent, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, item)
			} else {
				out = append(out, nil)
			}
			continue
		}

		// "- <rest>"
		afterDash := cur.text[2:]
		extraSpaces := 0
		for extraSpaces < len(afterDash) && afterDash[extraSpaces] == ' ' {
			extraSpaces++
		}
		rest := afterDash[extraSpaces:]
		contentIndent := seqIndent + 2 + extraSpaces

		// Block scalar directly as a sequence item (rare, e.g. "- |").
		if style, ok := blockScalarStyle(rest); ok {
			val := p.consumeBlockScalar(cur.num, seqIndent, style)
			out = append(out, val)
			continue
		}

		// Inline mapping item starting on the same line: "- id: foo"
		key, valStr, isMap, err := splitMappingLine(rest)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", cur.num, err)
		}
		if isMap {
			m := make(map[string]any)
			v, err := p.parseMappingValue(cur.num, contentIndent, valStr, depth+1)
			if err != nil {
				return nil, err
			}
			m[key] = v
			// Parse any remaining keys belonging to this object at contentIndent.
			if err := p.parseMappingInto(m, contentIndent, depth+1); err != nil {
				return nil, err
			}
			out = append(out, m)
			continue
		}

		item, err := parseYAMLScalarOrFlow(rest, cur.num, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (p *yamlParser) parseMapping(mapIndent, depth int) (map[string]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: maximum nesting depth (%d) exceeded", p.lines[p.pos].num, maxYAMLDepth)
	}
	m := make(map[string]any)
	if err := p.parseMappingInto(m, mapIndent, depth); err != nil {
		return nil, err
	}
	return m, nil
}

func (p *yamlParser) parseMappingInto(m map[string]any, mapIndent, depth int) error {
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < mapIndent {
			break
		}
		if cur.indent > mapIndent {
			return fmt.Errorf("line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, mapIndent)
		}
		if isSequenceLine(cur.text) {
			break
		}
		key, valStr, ok, err := splitMappingLine(cur.text)
		if err != nil {
			return fmt.Errorf("line %d: %w", cur.num, err)
		}
		if !ok {
			return fmt.Errorf("line %d: expected mapping entry 'key: value', got %q", cur.num, cur.text)
		}
		if _, exists := m[key]; exists {
			return fmt.Errorf("line %d: duplicate key %q", cur.num, key)
		}
		p.pos++
		v, err := p.parseMappingValue(cur.num, mapIndent, valStr, depth+1)
		if err != nil {
			return err
		}
		m[key] = v
	}
	return nil
}

func (p *yamlParser) parseMappingValue(lineNum, keyIndent int, valStr string, depth int) (any, error) {
	if style, ok := blockScalarStyle(valStr); ok {
		return p.consumeBlockScalar(lineNum, keyIndent, style), nil
	}
	if valStr != "" {
		return parseYAMLScalarOrFlow(valStr, lineNum, depth)
	}
	// Empty value after ':' — check for nested block or same-indent sequence.
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	next := p.lines[p.pos]
	if next.indent > keyIndent {
		return p.parseNode(next.indent, depth)
	}
	if next.indent == keyIndent && isSequenceLine(next.text) {
		return p.parseSequence(next.indent, depth)
	}
	return nil, nil
}

type blockScalarKind int

const (
	blockScalarNone blockScalarKind = iota
	blockScalarLiteral
	blockScalarLiteralStrip
	blockScalarFolded
	blockScalarFoldedStrip
)

func blockScalarStyle(valStr string) (blockScalarKind, bool) {
	switch valStr {
	case "|":
		return blockScalarLiteral, true
	case "|-":
		return blockScalarLiteralStrip, true
	case ">":
		return blockScalarFolded, true
	case ">-":
		return blockScalarFoldedStrip, true
	default:
		return blockScalarNone, false
	}
}

func (p *yamlParser) consumeBlockScalar(headerLineNum, parentIndent int, style blockScalarKind) string {
	// Advance p.pos over all preprocessed lines that belong to this block
	// (strictly more indented than parentIndent), then reconstruct exact text
	// from rawByNum so blank lines and '#' characters inside the block scalar
	// are preserved faithfully.
	startPos := p.pos
	for p.pos < len(p.lines) && p.lines[p.pos].indent > parentIndent {
		p.pos++
	}
	if p.pos == startPos {
		return ""
	}
	firstLineNum := p.lines[startPos].num
	lastLineNum := p.lines[p.pos-1].num

	// Determine block indentation from the first non-empty raw line > headerLineNum.
	blockIndent := -1
	var blockLines []string
	for ln := headerLineNum + 1; ln <= lastLineNum; ln++ {
		raw, ok := p.rawByNum[ln]
		if !ok {
			continue
		}
		if strings.TrimSpace(raw) == "" {
			if blockIndent >= 0 {
				blockLines = append(blockLines, "")
			}
			continue
		}
		ind := 0
		for ind < len(raw) && raw[ind] == ' ' {
			ind++
		}
		if ind <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = ind
		}
		if ind >= blockIndent {
			blockLines = append(blockLines, raw[blockIndent:])
		} else {
			blockLines = append(blockLines, strings.TrimLeft(raw, " "))
		}
	}
	_ = firstLineNum

	// Trim trailing empty lines.
	for len(blockLines) > 0 && blockLines[len(blockLines)-1] == "" {
		blockLines = blockLines[:len(blockLines)-1]
	}
	if len(blockLines) == 0 {
		return ""
	}

	var out string
	if style == blockScalarFolded || style == blockScalarFoldedStrip {
		var b strings.Builder
		for i, l := range blockLines {
			if i > 0 {
				if l == "" || blockLines[i-1] == "" {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
			}
			b.WriteString(l)
		}
		out = b.String()
	} else {
		out = strings.Join(blockLines, "\n")
	}
	if style == blockScalarLiteral || style == blockScalarFolded {
		out += "\n"
	}
	return out
}

// splitMappingLine splits "key: value" into (key, value, true, nil).
// Returns (..., false, nil) if the line is not a mapping entry.
func splitMappingLine(text string) (string, string, bool, error) {
	if text == "" {
		return "", "", false, nil
	}
	// Quoted key?
	if text[0] == '"' || text[0] == '\'' {
		quote := text[0]
		end := findClosingQuote(text, quote)
		if end < 0 {
			return "", "", false, fmt.Errorf("unterminated quoted key")
		}
		rest := strings.TrimLeft(text[end+1:], " \t")
		if !strings.HasPrefix(rest, ":") {
			return "", "", false, nil
		}
		afterColon := rest[1:]
		if afterColon != "" && afterColon[0] != ' ' && afterColon[0] != '\t' {
			return "", "", false, nil
		}
		key, err := unquoteYAMLString(text[:end+1])
		if err != nil {
			return "", "", false, err
		}
		return key, strings.TrimSpace(afterColon), true, nil
	}

	// Flow collections at start of line are not block mappings.
	if text[0] == '[' || text[0] == '{' {
		return "", "", false, nil
	}

	// Find first ':' followed by end-of-line or whitespace (outside quotes).
	inSingle := false
	inDouble := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(text) && text[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			if isQuoteStartBoundary(text, i) {
				inSingle = true
			}
		case '"':
			if isQuoteStartBoundary(text, i) {
				inDouble = true
			}
		case ':':
			if i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t' {
				key := strings.TrimSpace(text[:i])
				if key == "" {
					return "", "", false, fmt.Errorf("empty mapping key")
				}
				val := strings.TrimSpace(text[i+1:])
				return key, val, true, nil
			}
		}
	}
	return "", "", false, nil
}

func parseYAMLScalarOrFlow(s string, lineNum, depth int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: maximum nesting depth (%d) exceeded", lineNum, maxYAMLDepth)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if s[0] == '[' {
		return parseFlowList(s, lineNum, depth+1)
	}
	if s[0] == '{' {
		return parseFlowMap(s, lineNum, depth+1)
	}
	return parseYAMLScalar(s, lineNum)
}

func parseFlowList(s string, lineNum, depth int) ([]any, error) {
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, fmt.Errorf("line %d: unterminated flow list %q", lineNum, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNum)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("line %d: empty element in flow list", lineNum)
		}
		v, err := parseYAMLScalarOrFlow(part, lineNum, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseFlowMap(s string, lineNum, depth int) (map[string]any, error) {
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return nil, fmt.Errorf("line %d: unterminated flow mapping %q", lineNum, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	out := make(map[string]any)
	if inner == "" {
		return out, nil
	}
	parts, err := splitFlowItems(inner, lineNum)
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, valStr, ok, err := splitMappingLine(part)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if !ok {
			return nil, fmt.Errorf("line %d: invalid flow mapping entry %q", lineNum, part)
		}
		if _, exists := out[k]; exists {
			return nil, fmt.Errorf("line %d: duplicate key %q", lineNum, k)
		}
		v, err := parseYAMLScalarOrFlow(valStr, lineNum, depth+1)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func splitFlowItems(s string, lineNum int) ([]string, error) {
	var parts []string
	start := 0
	depthBracket := 0
	depthBrace := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			if isQuoteStartBoundary(s, i) {
				inSingle = true
			}
		case '"':
			if isQuoteStartBoundary(s, i) {
				inDouble = true
			}
		case '[':
			depthBracket++
		case ']':
			depthBracket--
			if depthBracket < 0 {
				return nil, fmt.Errorf("line %d: unexpected ']'", lineNum)
			}
		case '{':
			depthBrace++
		case '}':
			depthBrace--
			if depthBrace < 0 {
				return nil, fmt.Errorf("line %d: unexpected '}'", lineNum)
			}
		case ',':
			if depthBracket == 0 && depthBrace == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	if inSingle || inDouble || depthBracket != 0 || depthBrace != 0 {
		return nil, fmt.Errorf("line %d: unbalanced quotes or brackets in flow collection", lineNum)
	}
	parts = append(parts, s[start:])
	return parts, nil
}

func parseYAMLScalar(s string, lineNum int) (any, error) {
	if s == "" {
		return nil, nil
	}
	if s[0] == '"' || s[0] == '\'' {
		end := findClosingQuote(s, s[0])
		if end != len(s)-1 {
			return nil, fmt.Errorf("line %d: invalid quoted scalar %q", lineNum, s)
		}
		v, err := unquoteYAMLString(s)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		return v, nil
	}
	switch strings.ToLower(s) {
	case "null", "~":
		return nil, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if isPlainDecimalInt(s) {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, nil
		}
	}
	return s, nil
}

func isPlainDecimalInt(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	// Preserve leading-zero strings like "007" as strings; only "0" is zero.
	if len(s)-start > 1 && s[start] == '0' {
		return false
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func findClosingQuote(s string, quote byte) int {
	if len(s) < 2 || s[0] != quote {
		return -1
	}
	if quote == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				return i
			}
		}
		return -1
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func unquoteYAMLString(s string) (string, error) {
	if len(s) < 2 {
		return "", fmt.Errorf("unterminated quoted string")
	}
	if s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	if s[0] == '"' && s[len(s)-1] == '"' {
		var b strings.Builder
		b.Grow(len(s) - 2)
		inner := s[1 : len(s)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] != '\\' {
				b.WriteByte(inner[i])
				continue
			}
			if i+1 >= len(inner) {
				return "", fmt.Errorf("dangling escape in double-quoted string")
			}
			i++
			switch inner[i] {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '/':
				b.WriteByte('/')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '0':
				b.WriteByte(0)
			default:
				return "", fmt.Errorf("unsupported escape sequence \\%c in double-quoted string", inner[i])
			}
		}
		return b.String(), nil
	}
	return "", fmt.Errorf("invalid quoted string")
}
