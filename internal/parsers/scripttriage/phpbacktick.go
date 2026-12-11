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

// phpBacktickSpans returns the shell-execution spans in src. Backticks that
// open inside a single- or double-quoted string literal are skipped: those are
// SQL identifier quoting or inline text, not the operator.
func phpBacktickSpans(src string) []phpBacktickSpan {
	if !strings.Contains(src, "`") {
		return nil
	}
	var spans []phpBacktickSpan
	lineStart := 0
	for i := 0; i < len(src); i++ {
		switch src[i] {
		case '\n':
			lineStart = i + 1
			continue
		case '`':
		default:
			continue
		}
		if phpInStringLiteral(src[lineStart:i]) {
			continue
		}
		limit := i + 1 + phpBacktickSpanLimit
		if limit > len(src) {
			limit = len(src)
		}
		j := i + 1
		for j < limit && src[j] != '`' && src[j] != '\n' {
			j++
		}
		if j >= limit || src[j] != '`' {
			continue
		}
		body := src[i+1 : j]
		if !rePHPSQLBacktickContext.MatchString(phpBacktickContext(src, i, j+1)) {
			spans = append(spans, phpBacktickSpan{start: i, end: j + 1, body: body})
		}
		i = j
	}
	return spans
}

// phpInStringLiteral reports whether prefix ends inside an open '...' or "..."
// literal. PHP backtick spans inside strings are data, never commands.
func phpInStringLiteral(prefix string) bool {
	single, double := 0, 0
	for i := 0; i < len(prefix); i++ {
		switch prefix[i] {
		case '\\':
			i++ // escaped byte: \" does not close a literal
		case '\'':
			single++
		case '"':
			double++
		}
	}
	return single%2 == 1 || double%2 == 1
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
