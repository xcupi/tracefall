package syslog

import (
	"html"
	"path"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
)

// sysmonPriorityThreshold is the per-file Sysmon-for-Linux emitted event count
// at which forensic priority filtering engages for noisy FileCreate/FileDelete
// (EID 11/23) chatter. Declared as a var so unit tests can exercise it with
// small fixtures.
var sysmonPriorityThreshold = 25_000

// sysmonHardCap is an upper bound on Sysmon-for-Linux events emitted from a
// single syslog file to bound downstream ingestion on extreme captures.
var sysmonHardCap = 250_000

// isLinuxSysmonXML performs a fast check for Sysmon for Linux XML payloads
// embedded in syslog messages.
func isLinuxSysmonXML(msg string) bool {
	if !strings.HasPrefix(msg, "<Event") {
		return false
	}
	return strings.Contains(msg, `Name="Linux-Sysmon"`) ||
		strings.Contains(msg, `Name='Linux-Sysmon'`) ||
		strings.Contains(msg, `<Channel>Linux-Sysmon/Operational</Channel>`)
}

// extractSysmonEventID extracts the integer EventID from a Linux-Sysmon XML
// line before doing full field parsing so unmapped events (such as EID 4/5)
// can be skipped in nanoseconds.
func extractSysmonEventID(xmlStr string) (int, bool) {
	raw := extractXMLTag(xmlStr, "EventID")
	if raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, false
	}
	return n, true
}

// parseLinuxSysmonEvent parses a supported Linux-Sysmon XML line into a
// normalized Tracefall event. Returns (ev, mapped, droppedByPriority).
func parseLinuxSysmonEvent(msg, syslogHost, syslogPID string, extra map[string]string, sysmonEmitted int) (model.Event, bool, bool) {
	eid, ok := extractSysmonEventID(msg)
	if !ok {
		return model.Event{}, false, false
	}
	switch eid {
	case 1, 3, 9, 11, 16, 23:
	default:
		// Skip noisy EID 4 (Sysmon service state), EID 5 (ProcessTerminate),
		// and other unmapped EventIDs.
		return model.Event{}, false, false
	}

	data := extractSysmonData(msg)

	// Forensic priority cap: once a single syslog exceeds sysmonPriorityThreshold
	// Sysmon events, always keep EID 1/3/9/16 and high-value EID 11/23 paths
	// while dropping routine /proc, /sys, and cache file churn.
	if (eid == 11 || eid == 23) && sysmonEmitted >= sysmonPriorityThreshold {
		if !isInterestingSysmonPath(data["TargetFilename"]) {
			return model.Event{}, false, true
		}
	}

	sysTime := extractSystemTime(msg)
	var ts time.Time
	if parsed, ok := parseSysmonTimestamp(sysTime, data["UtcTime"]); ok {
		ts = parsed
		extra["timestamp_known"] = "true"
		extra["timestamp_basis"] = "Sysmon for Linux SystemTime UTC timestamp"
		delete(extra, "timestamp_partial")
	}

	host := strings.TrimSpace(extractXMLTag(msg, "Computer"))
	if host == "" {
		host = syslogHost
	}
	if recID := strings.TrimSpace(extractXMLTag(msg, "EventRecordID")); recID != "" {
		extra["event_record_id"] = recID
	}
	if syslogPID != "" {
		extra["sysmon_daemon_pid"] = syslogPID
	}
	extra["sysmon_event_id"] = strconv.Itoa(eid)
	extra["channel"] = "Linux-Sysmon/Operational"

	ev := model.Event{
		Timestamp:  ts,
		Host:       normalize.Host(host),
		Provider:   "Linux-Sysmon",
		EventID:    eid,
		Confidence: 0.95,
	}

	switch eid {
	case 1: // ProcessCreate
		img := sysmonClean(data["Image"])
		parentImg := sysmonClean(data["ParentImage"])
		ev.EventType = model.EventProcessCreate
		ev.ProcessPath = img
		ev.ProcessName = linuxBaseName(img)
		ev.FilePath = img
		ev.CommandLine = sysmonClean(data["CommandLine"])
		ev.ParentProcessPath = parentImg
		ev.ParentProcessName = linuxBaseName(parentImg)
		ev.PID = parseInt64Safe(data["ProcessId"])
		ev.PPID = parseInt64Safe(data["ParentProcessId"])
		ev.User = sysmonClean(data["User"])
		setIfNonEmpty(extra, "parent_command_line", sysmonClean(data["ParentCommandLine"]))
		setIfNonEmpty(extra, "current_directory", sysmonClean(data["CurrentDirectory"]))
		setIfNonEmpty(extra, "hashes", sysmonClean(data["Hashes"]))
		setIfNonEmpty(extra, "process_guid", sysmonClean(data["ProcessGuid"]))
		setIfNonEmpty(extra, "parent_process_guid", sysmonClean(data["ParentProcessGuid"]))
		setIfNonEmpty(extra, "parent_user", sysmonClean(data["ParentUser"]))

	case 3: // NetworkConnect
		img := sysmonClean(data["Image"])
		ev.EventType = model.EventNetworkConnection
		ev.ProcessPath = img
		ev.ProcessName = linuxBaseName(img)
		ev.PID = parseInt64Safe(data["ProcessId"])
		ev.User = sysmonClean(data["User"])
		ev.NetworkSource = sysmonClean(data["SourceIp"])
		ev.NetworkDest = sysmonClean(data["DestinationIp"])
		if p, err := strconv.Atoi(strings.TrimSpace(data["DestinationPort"])); err == nil && p > 0 {
			ev.NetworkDestPort = p
		}
		setIfNonEmpty(extra, "protocol", sysmonClean(data["Protocol"]))
		setIfNonEmpty(extra, "source_port", sysmonClean(data["SourcePort"]))
		setIfNonEmpty(extra, "destination_hostname", sysmonClean(data["DestinationHostname"]))
		setIfNonEmpty(extra, "source_hostname", sysmonClean(data["SourceHostname"]))
		setIfNonEmpty(extra, "initiated", sysmonClean(data["Initiated"]))

	case 11: // FileCreate
		img := sysmonClean(data["Image"])
		ev.EventType = model.EventFileCreate
		ev.ProcessPath = img
		ev.ProcessName = linuxBaseName(img)
		ev.PID = parseInt64Safe(data["ProcessId"])
		ev.User = sysmonClean(data["User"])
		ev.FilePath = sysmonClean(data["TargetFilename"])

	case 23: // FileDelete
		img := sysmonClean(data["Image"])
		ev.EventType = model.EventFileDelete
		ev.ProcessPath = img
		ev.ProcessName = linuxBaseName(img)
		ev.PID = parseInt64Safe(data["ProcessId"])
		ev.User = sysmonClean(data["User"])
		ev.FilePath = sysmonClean(data["TargetFilename"])
		setIfNonEmpty(extra, "hashes", sysmonClean(data["Hashes"]))

	case 9: // RawAccessRead
		img := sysmonClean(data["Image"])
		dev := sysmonClean(data["Device"])
		ev.EventType = model.EventServiceMessage
		ev.ProcessPath = img
		ev.ProcessName = linuxBaseName(img)
		ev.PID = parseInt64Safe(data["ProcessId"])
		ev.FilePath = dev
		extra["category"] = "sysmon_raw_access_read"
		extra["program"] = "sysmon"
		setIfNonEmpty(extra, "device", dev)
		extra["message"] = clip("Sysmon raw access read on "+dev, 500)
		extra["meaning"] = "Sysmon for Linux recorded raw device read access (EventID 9)."

	case 16: // ConfigChange
		cfg := sysmonClean(data["Configuration"])
		ev.EventType = model.EventServiceMessage
		ev.ProcessName = "sysmon"
		ev.FilePath = cfg
		extra["category"] = "sysmon_config_change"
		extra["program"] = "sysmon"
		setIfNonEmpty(extra, "configuration", cfg)
		setIfNonEmpty(extra, "configuration_file_hash", sysmonClean(data["ConfigurationFileHash"]))
		extra["message"] = clip("Sysmon configuration changed: "+cfg, 500)
		extra["meaning"] = "Sysmon for Linux recorded a configuration state change (EventID 16)."
	}

	return ev, true, false
}

// isInterestingSysmonPath reports whether a Linux file path in Sysmon EID 11/23
// is forensically high-value and should always be retained when priority
// filtering is active on large logs.
func isInterestingSysmonPath(target string) bool {
	p := strings.TrimSpace(target)
	if p == "" {
		return false
	}
	lower := strings.ToLower(p)
	// Always drop obvious kernel/virtual/package-cache churn.
	for _, noisy := range []string{
		"/proc/", "/sys/", "/run/", "/var/cache/", "/var/lib/apt/",
		"/var/lib/dpkg/", "/var/log/journal/", "/dev/pts/",
	} {
		if strings.HasPrefix(lower, noisy) {
			return false
		}
	}
	// Hidden dot-files or dot-directories anywhere in the path.
	if strings.Contains(lower, "/.") {
		return true
	}
	for _, prefix := range []string{
		"/tmp/", "/dev/shm/", "/var/tmp/", "/opt/", "/var/www/",
		"/etc/", "/home/", "/root/", "/var/spool/cron/", "/usr/share/.",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	base := path.Base(lower)
	if base == "authorized_keys" || base == "crontab" {
		return true
	}
	for _, ext := range []string{
		".sh", ".py", ".pl", ".rb", ".php", ".jsp", ".jspx",
		".elf", ".bin", ".so", ".tar", ".gz", ".tgz", ".zip", ".7z", ".bz2", ".xz",
		".service", ".timer", ".conf", ".key", ".pub", ".pem",
	} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func extractXMLTag(xmlStr, tag string) string {
	openPrefix := "<" + tag
	idx := strings.Index(xmlStr, openPrefix)
	if idx < 0 {
		return ""
	}
	rest := xmlStr[idx+len(openPrefix):]
	if len(rest) == 0 || (rest[0] != '>' && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '/') {
		return ""
	}
	gt := strings.IndexByte(rest, '>')
	if gt < 0 {
		return ""
	}
	if gt > 0 && rest[gt-1] == '/' {
		return ""
	}
	body := rest[gt+1:]
	closeTag := "</" + tag + ">"
	end := strings.Index(body, closeTag)
	if end < 0 {
		return ""
	}
	val := body[:end]
	if strings.ContainsRune(val, '&') {
		val = html.UnescapeString(val)
	}
	return val
}

func extractSystemTime(xmlStr string) string {
	idx := strings.Index(xmlStr, "<TimeCreated")
	if idx < 0 {
		return ""
	}
	rest := xmlStr[idx:]
	gt := strings.IndexByte(rest, '>')
	if gt < 0 {
		return ""
	}
	tag := rest[:gt]
	for _, prefix := range []string{`SystemTime="`, `SystemTime='`} {
		if p := strings.Index(tag, prefix); p >= 0 {
			q := prefix[len(prefix)-1]
			val := tag[p+len(prefix):]
			if end := strings.IndexByte(val, q); end >= 0 {
				return val[:end]
			}
		}
	}
	return ""
}

func extractSysmonData(xmlStr string) map[string]string {
	start := strings.Index(xmlStr, "<EventData>")
	if start < 0 {
		start = strings.Index(xmlStr, "<EventData ")
	}
	if start < 0 {
		return nil
	}
	rest := xmlStr[start:]
	if end := strings.Index(rest, "</EventData>"); end >= 0 {
		rest = rest[:end]
	}

	out := make(map[string]string, 20)
	for {
		idx := strings.Index(rest, "<Data ")
		if idx < 0 {
			break
		}
		rest = rest[idx+6:]
		gt := strings.IndexByte(rest, '>')
		if gt < 0 {
			break
		}
		attrs := rest[:gt]
		selfClosing := gt > 0 && rest[gt-1] == '/'
		rest = rest[gt+1:]

		name := extractNamedAttr(attrs, "Name")
		if selfClosing {
			if name != "" {
				out[name] = ""
			}
			continue
		}
		closeIdx := strings.Index(rest, "</Data>")
		if closeIdx < 0 {
			break
		}
		val := rest[:closeIdx]
		rest = rest[closeIdx+7:]
		if name == "" {
			continue
		}
		if strings.ContainsRune(val, '&') {
			val = html.UnescapeString(val)
		}
		out[name] = val
	}
	return out
}

func extractNamedAttr(attrs, attr string) string {
	for _, q := range []byte{'"', '\''} {
		pat := attr + "=" + string(q)
		if idx := strings.Index(attrs, pat); idx >= 0 {
			rem := attrs[idx+len(pat):]
			if end := strings.IndexByte(rem, q); end >= 0 {
				return rem[:end]
			}
		}
	}
	return ""
}

func parseSysmonTimestamp(sysTime, utcTime string) (time.Time, bool) {
	if s := strings.TrimSpace(sysTime); s != "" {
		if ts, ok := parseISOSyslogTime(s); ok {
			return ts, true
		}
	}
	if u := strings.TrimSpace(utcTime); u != "" {
		for _, layout := range []string{
			"2006-01-02 15:04:05.999999999",
			"2006-01-02 15:04:05",
		} {
			if ts, err := time.Parse(layout, u); err == nil {
				return ts.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func sysmonClean(s string) string {
	s = strings.TrimSpace(s)
	if s == "-" {
		return ""
	}
	return s
}

func linuxBaseName(p string) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, `\`, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 && i+1 < len(p) {
		return p[i+1:]
	}
	return p
}

func parseInt64Safe(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func setIfNonEmpty(m map[string]string, k, v string) {
	if v != "" {
		m[k] = v
	}
}
