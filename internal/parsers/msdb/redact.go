package msdb

import "regexp"

// secretAssignment matches a credential-bearing assignment in job command text
// or a message. The value alternation tries a quoted SQL literal first, so a
// password containing a comma, a space or a newline is consumed whole instead
// of half-redacted. The masked form SQL Server itself writes (PASSWORD=N'
// ******') is matched too: the output must not depend on the server having
// masked it.
//
// The pattern is deliberately the same contract as the sqltrace parser's: a
// secret that reaches a job step must not reach an event or a raw rendering.
var secretAssignment = regexp.MustCompile(`(?i)\b(password|pwd|secret|token|apikey|api_key)\b(\s*[=:]\s*)(N?'(?:[^']|'')*'|[^\s,;)]+)`)

// Redact replaces credential values in command or message text.
func Redact(s string) string {
	if s == "" {
		return s
	}
	return secretAssignment.ReplaceAllString(s, "${1}${2}***REDACTED***")
}
