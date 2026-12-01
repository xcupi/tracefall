package winevent

import (
	"encoding/base64"
	"regexp"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// PowerShell Operational lifecycle markers. The meanings are the provider's
// own message text:
//
//	40961 "PowerShell console is starting up"
//	40962 "PowerShell console is ready for user input"
//	53504 "Windows PowerShell has started an IPC listening thread on process:
//	       <pid> in AppDomain: <name>."
//	8193  "Creating Runspace object ... Instance Id: <id>"
//	8194  "Creating RunspacePool object ... InstanceId <id> ... MinRunspaces ... MaxRunspaces ..."
//	8195  "Opening RunspacePool"
//	8197  "Runspace state changed to <state>"
//
// They establish that a host, runspace or IPC listener started or changed
// state. They carry no command and no script text, and are not proof of
// execution; the System Security UserID and ProcessID stay native provenance
// and are never promoted to the event's user. The provider/channel constants
// live in ps_error_events.go.
func normalizePowerShellOperationalEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if in.EventID == 4104 && strings.Contains(strings.ToLower(in.Channel), "powershell") {
		annotateFalconNestQuarantineKey(ev, firstNonEmpty(in.Data["ScriptBlockText"], in.Description))
		return false, false
	}
	switch in.EventID {
	case 40961, 40962, 53504, 8193, 8194, 8195, 8197:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Channel, psOperationalChannel) || !strings.EqualFold(in.Provider, psOperationalProvider) {
		return true, false
	}
	p := in.Data
	switch in.EventID {
	case 40961:
		ev.Extra["action"] = "console_starting"
		ev.Extra["evidence_meaning"] = "PowerShell recorded that a console/host is starting up."
		ev.Extra["limitations"] = "A startup marker, not proof that a command ran, what it was, or who typed it. The emitting process and Security UserID are System provenance, not an account recorded in the payload."
	case 40962:
		ev.Extra["action"] = "console_ready"
		ev.Extra["evidence_meaning"] = "PowerShell recorded that a console/host is ready for user input."
		ev.Extra["limitations"] = "A ready marker. It does not establish that input followed, that a user was at the keyboard, or that anything executed; non-interactive hosts can emit it too."
	case 53504:
		pid := strings.TrimSpace(dashToEmpty(p["param1"]))
		if pid == "" {
			return true, false
		}
		ev.Extra["action"] = "ipc_listener_started"
		ev.Extra["process_id"] = pid
		setExtra(ev, "app_domain", p["param2"])
		ev.Extra["evidence_meaning"] = "PowerShell recorded that it started an IPC listening thread in the process and AppDomain shown."
		ev.Extra["limitations"] = "An IPC-listener startup marker, not a remote connection, a command, or proof that any client used it. Process ids are reused over time."
	case 8193:
		instance := strings.TrimSpace(dashToEmpty(p["param1"]))
		if instance == "" {
			return true, false
		}
		ev.Extra["action"] = "runspace_created"
		ev.Extra["instance_id"] = instance
		ev.Extra["evidence_meaning"] = "PowerShell recorded that it created a runspace object with the instance id shown."
		ev.Extra["limitations"] = "A runspace construction marker, not a command, a session, an authenticated user, or proof that the runspace was used."
	case 8194:
		instance := strings.TrimSpace(dashToEmpty(p["InstanceId"]))
		if instance == "" {
			return true, false
		}
		ev.Extra["action"] = "runspace_pool_created"
		ev.Extra["instance_id"] = instance
		setRecorded(ev, "min_runspaces", p, "MinRunspaces")
		setRecorded(ev, "max_runspaces", p, "MaxRunspaces")
		ev.Extra["evidence_meaning"] = "PowerShell recorded that it created a runspace pool with the instance id and runspace bounds shown."
		ev.Extra["limitations"] = "A runspace-pool construction marker; the bounds are configuration as recorded, not proof of use, execution, or a user."
	case 8195:
		ev.Extra["action"] = "runspace_pool_opening"
		ev.Extra["evidence_meaning"] = "PowerShell recorded that it is opening a runspace pool."
		ev.Extra["limitations"] = "An opening marker with no identifiers in the payload; it does not establish that the pool opened, what ran, or who used it."
	case 8197:
		state := strings.TrimSpace(dashToEmpty(p["param1"]))
		if state == "" {
			return true, false
		}
		ev.Extra["action"] = "runspace_state_changed"
		ev.Extra["runspace_state"] = state
		ev.Extra["evidence_meaning"] = "PowerShell recorded that a runspace state changed to the state shown."
		ev.Extra["limitations"] = "The state string is retained verbatim, including Broken; it does not establish a cause, an actor, or that any command ran."
	}
	ev.EventType = model.EventPowerShellEngineLifecycle
	ev.Extra["outcome"] = "observed"
	return true, true
}

// Redaction for script-block (4104) and module-logging (4103) text. The text
// is evidence data and is never executed. cmdsem.Redact masks known
// command-line secret shapes; the patterns below additionally mask the
// PowerShell-specific forms named by the brief (ConvertTo-SecureString
// -String, -Password, tokens/keys and Bearer values) with a single stable
// marker. This is best-effort masking, not a guarantee.
var psExtraRedactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)(\bConvertTo-SecureString\s+(?:-String\s+)?)("(?:[^"]|"")*"|'[^']*'|[^\s;,"']+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\s-(?:password|passwd|pwd)\s+)("(?:[^"]|"")*"|'[^']*'|[^\s;,"']+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(^|[\s"'])(-(?:token|access[_-]?token|api[_-]?key|key|secret|client[_-]?secret)\s+)("(?:[^"]|"")*"|'[^']*'|[^\s;,"']+)`), `${1}${2}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\b(?:token|access[_-]?token|api[_-]?key|client[_-]?secret)\s*[:=]\s*)("(?:[^"]|"")*"|'[^']*'|[^\s;,"']+)`), `${1}[REDACTED]`},
	{regexp.MustCompile(`(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+`), `${1}[REDACTED]`},
}

var reFalconNestPasswordAssign = regexp.MustCompile(`(?i)\$password\s*=\s*["']([A-Za-z0-9+/]{16,}={0,2})["']`)

func annotateFalconNestQuarantineKey(ev *model.Event, raw string) {
	if raw == "" || !strings.Contains(strings.ToUpper(raw), "### FALCON NEST ###") {
		return
	}
	m := reFalconNestPasswordAssign.FindStringSubmatch(raw)
	if m == nil {
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(m[1])
	}
	if err != nil || len(decoded) < 16 {
		return
	}
	ev.Extra["edr_quarantine_key_present"] = "true"
	ev.Extra["edr_quarantine_format"] = "falcon_nest_aes256_cbc"
}

func psRedactText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(cmdsem.Redact(s), "<redacted>", "[REDACTED]")
	for _, r := range psExtraRedactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}
