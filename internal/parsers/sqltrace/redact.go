package sqltrace

import "regexp"

// secretAssignment matches a credential-bearing assignment in statement text.
//
// The value alternation tries a quoted SQL literal FIRST, so a password that
// contains a comma, a space or a newline is consumed whole instead of being
// left half-redacted. SQL Server itself masks a changed password in the trace
// as PASSWORD=N'<newline>******', and that masked form is redacted too: the
// output must not depend on the server having masked it.
var secretAssignment = regexp.MustCompile(`(?i)\b(password|pwd|secret|token)\b(\s*[=:]\s*)(N?'(?:[^']|'')*'|[^\s,;)]+)`)

// Redact replaces credential values in statement or message text. It is
// applied to TextData before that text enters an event or a raw rendering;
// the column it came from is never printed unredacted.
func Redact(s string) string {
	if s == "" {
		return s
	}
	return secretAssignment.ReplaceAllString(s, "${1}${2}***REDACTED***")
}
