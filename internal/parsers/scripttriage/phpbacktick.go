package scripttriage

import (
	"regexp"
	"strings"
)

// PHP's backtick operator runs its contents as a shell command. Paired with
// HTTP request input it is a complete webshell that never touches eval() or
// system() -- `echo `$_GET['s1']`;` passes every sink-list scanner. The
// heuristics below look for that pairing while staying quiet on the backticks
// PHP files legitimately carry: MySQL identifier quoting inside SQL strings,
// and shell commands that interpolate variables assembled from constants
// rather than from the request.
//
// The filename extension gates the PHP branch, but deobfuscated PHP can also
// surface through the generic content path (an extension-less payload in an
// e-mail attachment); both callers share this detector.

const (
	// phpBacktickSpanLimit bounds a single shell-execution span. The operator
	// does not usefully span more than a line, and a runaway span (an
	// unterminated backtick in a minified file) must not swallow the file.
	phpBacktickSpanLimit = 512
	// phpBacktickContextBefore/After bound the source window inspected for
	// SQL text around a candidate span.
	phpBacktickContextBefore = 160
	phpBacktickContextAfter  = 80
)

var (
	// A span that opens directly onto an HTTP superglobal, optionally through
	// PHP's complex-variable syntax: `$_GET['cmd']` or `{$_POST['cmd']}`.
	rePHPBacktickSuperGlobal = regexp.MustCompile(`(?i)^\s*[({]?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`)
	// An interpolated variable inside a span: `$cmd` or `{$cmd}`.
	rePHPBacktickVar = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)
	// Any HTTP superglobal reference in the file.
	rePHPSuperGlobalAny = regexp.MustCompile(`(?i)\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`)
	// The request-derived subset: $_SERVER/$_ENV/$_FILES are routinely read by
	// benign CLI and upload code, so the loose fallback below ignores them.
	rePHPRequestSuperGlobal = regexp.MustCompile(`(?i)\$_(?:GET|POST|REQUEST|COOKIE)\b`)
	// A variable assigned from request input, including the ".=" append form
	// and calls such as $cmd = trim($_GET['c']);.
	rePHPSuperGlobalAssigned = regexp.MustCompile(`(?i)\$([A-Za-z_][A-Za-z0-9_]*)\s*\.?=\s*[^;{}\r\n]{0,160}\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b`)
	// SQL text around a span. Backticks that are identifier quoting sit inside
	// a query, not in a shell command.
	rePHPSQLBacktickContext = regexp.MustCompile(`(?i)\b(?:select|insert\s+into|update\s+\w+\s+set|delete\s+from|replace\s+into|order\s+by|group\s+by|create\s+table|alter\s+table|drop\s+table|inner\s+join|left\s+join)\b`)
)

// phpBacktickSpan is one candidate shell-execution span in the source.
type phpBacktickSpan struct {
	start int // offset of the opening backtick
	end   int // offset just past the closing backtick
	body  string
}

// detectPHPBacktickWebshell reports whether src pairs PHP's shell-execution
// operator with HTTP request input. It recognises three shapes, strongest
// first:
//
//  1. the span itself reads a superglobal: `$_GET['c']` or `{$_POST['c']}`
//  2. the span interpolates a variable that was assigned from request input
//  3. the span interpolates any variable in a file that reads request input
//     (catches shells that assemble the command without an assignment the
//     regexp can follow, e.g. extract($_GET) followed by `$cmd`)
func detectPHPBacktickWebshell(src string) bool {
	spans := phpBacktickSpans(src)
	if len(spans) == 0 {
		return false
	}
	for _, sp := range spans {
		if rePHPBacktickSuperGlobal.MatchString(sp.body) {
			return true
		}
	}
	if !rePHPSuperGlobalAny.MatchString(src) {
		return false
	}
	inputVars := make(map[string]struct{}, 8)
	for _, m := range rePHPSuperGlobalAssigned.FindAllStringSubmatch(src, 32) {
		inputVars[m[1]] = struct{}{}
	}
	for _, sp := range spans {
		for _, ref := range rePHPBacktickVar.FindAllString(sp.body, 8) {
			if _, ok := inputVars[strings.TrimPrefix(ref, "$")]; ok {
				return true
			}
		}
	}
	if !rePHPRequestSuperGlobal.MatchString(src) {
		return false
	}
	for _, sp := range spans {
		if rePHPBacktickVar.MatchString(sp.body) {
			return true
		}
	}
	return false
}

// phpBacktickSpans returns real PHP shell-execution backtick spans in src.
// It lexes PHP tags, comments (/* ... */, //, #), multi-line single/double
// quoted string literals, and heredoc/nowdoc blocks so PHPDoc inline code
// annotations (e.g. `/** Uses `$wp_query` */`), SQL identifier quoting inside
// strings, and HTML/JS ES6 template literals outside `<?php ... ?>` are never
// misclassified as PHP execution operators.
func phpBacktickSpans(src string) []phpBacktickSpan {
	if !strings.Contains(src, "`") {
		return nil
	}
	var spans []phpBacktickSpan
	// If the source contains explicit PHP open tags, scan only inside PHP
	// code regions; otherwise treat bare deobfuscated snippets as PHP code.
	inPHP := !strings.Contains(src, "<?")
	n := len(src)
	for i := 0; i < n; {
		if !inPHP {
			idx := strings.Index(src[i:], "<?")
			if idx < 0 {
				break
			}
			i += idx
			// Ignore XML processing instructions (<?xml ... ?>).
			if i+5 <= n && strings.EqualFold(src[i:i+5], "<?xml") {
				i += 5
				continue
			}
			inPHP = true
			if i+5 <= n && strings.EqualFold(src[i:i+5], "<?php") {
				i += 5
			} else if i+3 <= n && src[i:i+3] == "<?=" {
				i += 3
			} else {
				i += 2
			}
			continue
		}

		c := src[i]
		// Exit PHP block on ?>.
		if c == '?' && i+1 < n && src[i+1] == '>' {
			inPHP = false
			i += 2
			continue
		}
		// Block / PHPDoc comment: /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			continue
		}
		// Line comment: // ... or # ... (note: #[...] PHP 8 attributes are also non-executable comments/metadata).
		if (c == '/' && i+1 < n && src[i+1] == '/') || c == '#' {
			// In PHP, ?> terminates a single-line comment early.
			rest := src[i:]
			nl := strings.IndexByte(rest, '\n')
			closeTag := strings.Index(rest, "?>")
			if closeTag >= 0 && (nl < 0 || closeTag < nl) {
				inPHP = false
				i += closeTag + 2
				continue
			}
			if nl < 0 {
				break
			}
			i += nl + 1
			continue
		}
		// Single- or double-quoted string literal (may span multiple lines).
		if c == '\'' || c == '"' {
			quote := c
			i++
			for i < n {
				if src[i] == '\\' {
					i += 2
					continue
				}
				if src[i] == quote {
					i++
					break
				}
				i++
			}
			continue
		}
		// Heredoc / nowdoc: <<<['"]?IDENT['"]?\r?\n ... \nIDENT
		if c == '<' && i+3 < n && src[i+1] == '<' && src[i+2] == '<' {
			if next, ok := skipPHPHeredoc(src, i); ok {
				i = next
				continue
			}
		}
		if c != '`' {
			i++
			continue
		}

		limit := i + 1 + phpBacktickSpanLimit
		if limit > n {
			limit = n
		}
		j := i + 1
		for j < limit && src[j] != '`' && src[j] != '\n' {
			if src[j] == '\\' && j+1 < limit {
				j += 2
				continue
			}
			j++
		}
		if j >= limit || src[j] != '`' {
			i++
			continue
		}
		body := src[i+1 : j]
		if !rePHPSQLBacktickContext.MatchString(phpBacktickContext(src, i, j+1)) {
			spans = append(spans, phpBacktickSpan{start: i, end: j + 1, body: body})
		}
		i = j + 1
	}
	return spans
}

// skipPHPHeredoc advances past a PHP heredoc/nowdoc block starting at <<<.
func skipPHPHeredoc(src string, start int) (int, bool) {
	n := len(src)
	i := start + 3
	for i < n && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	var quote byte
	if i < n && (src[i] == '\'' || src[i] == '"') {
		quote = src[i]
		i++
	}
	idStart := i
	for i < n && ((src[i] >= 'A' && src[i] <= 'Z') || (src[i] >= 'a' && src[i] <= 'z') || (src[i] >= '0' && src[i] <= '9') || src[i] == '_') {
		i++
	}
	if i == idStart {
		return 0, false
	}
	ident := src[idStart:i]
	if quote != 0 {
		if i >= n || src[i] != quote {
			return 0, false
		}
		i++
	}
	if i < n && src[i] == '\r' {
		i++
	}
	if i >= n || src[i] != '\n' {
		return 0, false
	}
	i++
	// Find closing identifier at start of a line (with optional PHP 7.3+ indentation).
	for i < n {
		lineStart := i
		nl := strings.IndexByte(src[i:], '\n')
		var lineEnd int
		if nl < 0 {
			lineEnd = n
		} else {
			lineEnd = i + nl
		}
		trimmed := strings.TrimLeft(src[lineStart:lineEnd], " \t")
		if strings.HasPrefix(trimmed, ident) {
			after := trimmed[len(ident):]
			if after == "" || after[0] == ';' || after[0] == '\r' || after[0] == ',' || after[0] == ')' {
				if nl < 0 {
					return n, true
				}
				return lineEnd + 1, true
			}
		}
		if nl < 0 {
			return n, true
		}
		i = lineEnd + 1
	}
	return n, true
}

// phpBacktickContext returns the source around a candidate span used to decide
// whether it sits in a SQL statement.
func phpBacktickContext(src string, start, end int) string {
	from := start - phpBacktickContextBefore
	if from < 0 {
		from = 0
	}
	to := end + phpBacktickContextAfter
	if to > len(src) {
		to = len(src)
	}
	return src[from:to]
}
