package detect

import (
	"path"
	"strings"

	"tracefall/internal/procclass"
)

// codeExtensions are file types that are run or loaded as code. A user-writable
// path of one of these in a Run key's arguments is as suspicious as a
// user-writable program; a user-writable *data* file (a recovery file, a log,
// a document) is not.
var codeExtensions = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".com": true, ".cpl": true, ".ocx": true, ".sys": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".vbs": true, ".vbe": true, ".js": true,
	".jse": true, ".wsf": true, ".wsh": true, ".hta": true, ".msi": true, ".lnk": true, ".jar": true, ".py": true,
}

// splitRunTarget separates a Run-key value into its program and the rest.
// The program is the quoted first token or, unquoted, everything up to the
// first space after a ".exe"-like extension (unquoted paths with spaces are
// common in Run values).
func splitRunTarget(v string) (program, args string) {
	s := strings.TrimSpace(v)
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			return s[1 : end+1], strings.TrimSpace(s[end+2:])
		}
		return strings.Trim(s, `"`), ""
	}
	low := strings.ToLower(s)
	for _, ext := range []string{".exe", ".com", ".bat", ".cmd", ".scr"} {
		if i := strings.Index(low, ext); i >= 0 {
			cut := i + len(ext)
			if cut == len(s) || s[cut] == ' ' || s[cut] == '\t' {
				return s[:cut], strings.TrimSpace(s[cut:])
			}
		}
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], strings.TrimSpace(s[i:])
	}
	return s, ""
}

// runKeyTargetSuspicious reports whether a Run-key value runs user-writable
// code: the program itself is in a user-writable location, or an argument
// names a code file there. dataOnly reports user-writable paths in the
// arguments that are not code (stated in the finding, not escalated).
func runKeyTargetSuspicious(v string) (suspicious, dataOnly bool) {
	program, args := splitRunTarget(v)
	if procclass.HasSuspiciousPath(program) {
		return true, false
	}
	if args == "" || !procclass.HasSuspiciousPath(args) {
		return false, false
	}
	for _, tok := range strings.FieldsFunc(args, func(r rune) bool { return r == '"' || r == ';' || r == ',' || r == ' ' || r == '\t' }) {
		if procclass.HasSuspiciousPath(tok) && codeExtensions[strings.ToLower(path.Ext(strings.ReplaceAll(tok, `\`, "/")))] {
			return true, false
		}
	}
	// A quoted argument path with spaces is split above; check whole quoted
	// segments too so "C:\Users\a b\x.ps1" is still seen as code.
	for _, seg := range strings.Split(args, `"`) {
		seg = strings.TrimSpace(seg)
		if procclass.HasSuspiciousPath(seg) && codeExtensions[strings.ToLower(path.Ext(strings.ReplaceAll(seg, `\`, "/")))] {
			return true, false
		}
	}
	return false, true
}
