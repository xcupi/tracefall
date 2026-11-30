// Package zeek parses Zeek (formerly Bro) Network Security Monitoring logs in
// both official ASCII TSV (#separator / #fields) and JSON Lines formats.
//
// Supported Zeek log types:
//   - conn.log        -> EventNetworkConnection (uid, conn_state, bytes/pkts, duration, service)
//   - dns.log         -> EventDNSQuery (query, qtype_name, rcode_name, answers)
//   - http.log        -> EventWebRequest (method, host, uri, status_code, user_agent, mime)
//   - ssl.log         -> EventTLSHandshake (SNI, version, cipher, JA3/JA3S/JA4, subject/issuer)
//   - x509.log        -> EventTLSHandshake (cert subject/issuer/serial/validity/fingerprint)
//   - files.log       -> EventNetworkFileTransfer (fuid, source, mime_type, md5/sha1/sha256, bytes)
//   - kerberos.log    -> EventNetworkKerberos (request_type, client, service, cipher, success)
//   - notice.log      -> EventNetworkAlert (note, msg, sub, src, dst)
//   - smb_mapping.log, smb_files.log, ntlm.log, rdp.log, ssh.log, smtp.log, ftp.log, dhcp.log
//     -> structured EventNetworkConnection / EventNetworkFileTransfer correlated by zeek_uid.
package zeek

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "zeek@1"
	maxFileBytes = 512 << 20 // 512 MiB
	maxEvents    = 100_000
)

// ErrNotZeekLog indicates the file is neither Zeek TSV nor Zeek JSON Lines.
var ErrNotZeekLog = errors.New("zeek: unrecognized Zeek log format")

var knownLogStems = map[string]bool{
	"conn":        true,
	"dns":         true,
	"http":        true,
	"ssl":         true,
	"x509":        true,
	"files":       true,
	"smb_mapping": true,
	"smb_files":   true,
	"kerberos":    true,
	"ntlm":        true,
	"rdp":         true,
	"ssh":         true,
	"smtp":        true,
	"ftp":         true,
	"dhcp":        true,
	"notice":      true,
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactZeekLog }

// Detect matches canonical Zeek log filenames (including rotated names like
// conn.2026-04-15-00-00-00.log). All matches are verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !strings.HasSuffix(base, ".log") && !strings.HasSuffix(base, ".json") && !strings.HasSuffix(base, ".ndjson") {
		return false
	}
	stem := extractLogStem(base)
	if knownLogStems[stem] {
		return true
	}
	return strings.Contains(norm, "/zeek/") || strings.Contains(norm, "/bro/")
}

// DetectContent recognizes Zeek ASCII TSV headers (#separator + #fields/#path)
// or Zeek JSON Lines objects (ts + id.orig_h/id.resp_h or Zeek-specific schemas)
// regardless of filename.
func (Parser) DetectContent(header []byte) bool {
	return isZeekTSVHeader(header) || isZeekJSONHeader(header)
}

// ConfirmContent confirms that the file header is genuine Zeek TSV or JSON.
func (Parser) ConfirmContent(header []byte) bool {
	return isZeekTSVHeader(header) || isZeekJSONHeader(header)
}

func isZeekTSVHeader(header []byte) bool {
	if len(header) < 16 || bytes.IndexByte(header, 0x00) >= 0 {
		return false
	}
	text := string(header)
	hasSep := false
	hasMeta := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if strings.HasPrefix(line, "#separator ") {
			hasSep = true
		} else if strings.HasPrefix(line, "#fields") || strings.HasPrefix(line, "#path") || strings.HasPrefix(line, "#set_separator") {
			hasMeta = true
		}
	}
	return hasSep && hasMeta
}

func isZeekJSONHeader(header []byte) bool {
	if len(header) < 16 || bytes.IndexByte(header, 0x00) >= 0 {
		return false
	}
	for _, raw := range strings.Split(string(header), "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "{") {
			return false
		}
		// Never steal Suricata EVE JSON records.
		if strings.Contains(line, `"event_type"`) && strings.Contains(line, `"flow_id"`) {
			return false
		}
		hasTS := strings.Contains(line, `"ts"`)
		if !hasTS {
			return false
		}
		if strings.Contains(line, `"id.orig_h"`) && strings.Contains(line, `"id.resp_h"`) {
			return true
		}
		if strings.Contains(line, `"fuid"`) && (strings.Contains(line, `"tx_hosts"`) || strings.Contains(line, `"rx_hosts"`) || strings.Contains(line, `"mime_type"`)) {
			return true
		}
		if strings.Contains(line, `"fingerprint"`) && strings.Contains(line, `"certificate.subject"`) {
			return true
		}
		if strings.Contains(line, `"client_addr"`) && strings.Contains(line, `"assigned_addr"`) && strings.Contains(line, `"mac"`) {
			return true
		}
		if strings.Contains(line, `"note"`) && strings.Contains(line, `"msg"`) && (strings.Contains(line, `"uid"`) || strings.Contains(line, `"src"`)) {
			return true
		}
		return false
	}
	return false
}

// Parse parses a Zeek log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext streams a Zeek TSV or JSON Lines log and emits normalized events.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("zeek: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = filepath.Base(absPath)
	}
	fileStem := extractLogStem(filepath.Base(strings.ReplaceAll(evPath, `\`, "/")))

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var (
		res      parsers.ParseResult
		mode     string // "tsv" or "json"
		sep      = "\t"
		emptyVal = "(empty)"
		unsetVal = "-"
		logType  = fileStem
		fields   []string
		lineNo   int
	)

	for sc.Scan() && len(res.Events) < maxEvents {
		lineNo++
		rawLine := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}

		if mode == "" {
			if strings.HasPrefix(trimmed, "#") {
				mode = "tsv"
			} else if strings.HasPrefix(trimmed, "{") {
				mode = "json"
			} else {
				return parsers.ParseResult{}, ErrNotZeekLog
			}
		}

		if mode == "tsv" {
			if strings.HasPrefix(rawLine, "#") {
				if strings.HasPrefix(rawLine, "#separator ") {
					sep = decodeZeekSeparator(strings.TrimPrefix(rawLine, "#separator "))
				} else if strings.HasPrefix(rawLine, "#empty_field") {
					if parts := strings.SplitN(rawLine, sep, 2); len(parts) == 2 {
						emptyVal = parts[1]
					}
				} else if strings.HasPrefix(rawLine, "#unset_field") {
					if parts := strings.SplitN(rawLine, sep, 2); len(parts) == 2 {
						unsetVal = parts[1]
					}
				} else if strings.HasPrefix(rawLine, "#path") {
					if parts := strings.SplitN(rawLine, sep, 2); len(parts) == 2 {
						logType = strings.ToLower(strings.TrimSpace(parts[1]))
					}
				} else if strings.HasPrefix(rawLine, "#fields") {
					parts := strings.Split(rawLine, sep)
					if len(parts) > 1 {
						fields = parts[1:]
					}
				}
				continue
			}
			if len(fields) == 0 {
				continue
			}
			cols := strings.Split(rawLine, sep)
			rec := make(map[string]string, len(fields))
			for i, colName := range fields {
				if i >= len(cols) {
					break
				}
				val := cols[i]
				if val == unsetVal || val == emptyVal {
					continue
				}
				rec[colName] = val
			}
			lt := inferLogType(logType, rec)
			if ev, ok := buildZeekEvent(lt, rec, evPath, lineNo); ok {
				res.Events = append(res.Events, ev)
				res.Raw = append(res.Raw, model.RawEvidence{
					SourceReference: ev.SourceReference,
					Raw:             rawLine,
				})
			}
			continue
		}

		// JSON Lines mode
		var rawMap map[string]any
		if err := json.Unmarshal([]byte(trimmed), &rawMap); err != nil {
			continue
		}
		rec := flattenZeekJSON(rawMap)
		lt := logType
		if pVal := strings.ToLower(rec["_path"]); pVal != "" {
			lt = pVal
		}
		lt = inferLogType(lt, rec)
		if ev, ok := buildZeekEvent(lt, rec, evPath, lineNo); ok {
			res.Events = append(res.Events, ev)
			res.Raw = append(res.Raw, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             trimmed,
			})
		}
	}
	if err := sc.Err(); err != nil {
		return parsers.ParseResult{}, err
	}

	return res, nil
}

func decodeZeekSeparator(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `\x`) && len(s) == 4 {
		if b, err := strconv.ParseUint(s[2:], 16, 8); err == nil {
			return string([]byte{byte(b)})
		}
	}
	if s == "" {
		return "\t"
	}
	return s
}

func extractLogStem(base string) string {
	base = strings.ToLower(base)
	for _, ext := range []string{".log", ".json", ".ndjson"} {
		base = strings.TrimSuffix(base, ext)
	}
	if idx := strings.IndexByte(base, '.'); idx > 0 {
		base = base[:idx]
	}
	return base
}

func flattenZeekJSON(m map[string]any) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if v == nil {
			continue
		}
		switch val := v.(type) {
		case string:
			if val != "" && val != "-" {
				out[k] = val
			}
		case float64:
			if math.Trunc(val) == val && math.Abs(val) < 1e15 {
				out[k] = strconv.FormatInt(int64(val), 10)
			} else {
				out[k] = strconv.FormatFloat(val, 'f', -1, 64)
			}
		case bool:
			out[k] = strconv.FormatBool(val)
		case []any:
			parts := make([]string, 0, len(val))
			for _, item := range val {
				s := fmt.Sprint(item)
				if s != "" && s != "<nil>" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				out[k] = strings.Join(parts, ",")
			}
		case map[string]any:
			for subK, subV := range flattenZeekJSON(val) {
				out[k+"."+subK] = subV
			}
		}
	}
	return out
}

func inferLogType(hint string, rec map[string]string) string {
	if knownLogStems[hint] {
		return hint
	}
	switch {
	case rec["note"] != "" && rec["msg"] != "":
		return "notice"
	case rec["query"] != "" && (rec["qtype_name"] != "" || rec["rcode_name"] != "" || rec["qtype"] != ""):
		return "dns"
	case rec["method"] != "" && rec["uri"] != "":
		return "http"
	case rec["server_name"] != "" || rec["ja3"] != "" || rec["validation_status"] != "":
		return "ssl"
	case rec["certificate.subject"] != "" || rec["certificate.issuer"] != "":
		return "x509"
	case rec["fuid"] != "" && (rec["mime_type"] != "" || rec["total_bytes"] != "" || rec["sha256"] != ""):
		return "files"
	case rec["request_type"] != "" && (rec["cipher"] != "" || rec["forwardable"] != ""):
		return "kerberos"
	case rec["share_type"] != "" || (rec["path"] != "" && strings.HasPrefix(rec["path"], `\\`)):
		return "smb_mapping"
	case rec["action"] != "" && strings.HasPrefix(rec["action"], "SMB::"):
		return "smb_files"
	case rec["domainname"] != "" && rec["server_nb_computer_name"] != "":
		return "ntlm"
	case rec["cookie"] != "" && rec["security_protocol"] != "":
		return "rdp"
	case rec["hassh"] != "" || rec["hasshServer"] != "" || rec["auth_success"] != "":
		return "ssh"
	case rec["mailfrom"] != "" || rec["rcptto"] != "":
		return "smtp"
	case rec["command"] != "" && rec["reply_code"] != "":
		return "ftp"
	case rec["assigned_addr"] != "" && rec["mac"] != "":
		return "dhcp"
	case rec["conn_state"] != "" || rec["orig_bytes"] != "":
		return "conn"
	default:
		if hint != "" {
			return hint
		}
		return "conn"
	}
}

func parseZeekTimestamp(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 946684800 && f < 4102444800 {
		sec := int64(f)
		nsec := int64(math.Round((f - float64(sec)) * 1e9))
		return time.Unix(sec, nsec).UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func parsePort(s string) int {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 0 || p > 65535 {
		return 0
	}
	return p
}

func buildZeekEvent(logType string, rec map[string]string, evPath string, lineNo int) (model.Event, bool) {
	ts := parseZeekTimestamp(rec["ts"])
	uid := rec["uid"]
	origH := rec["id.orig_h"]
	respH := rec["id.resp_h"]
	origP := rec["id.orig_p"]
	respP := parsePort(rec["id.resp_p"])

	ref := fmt.Sprintf("%s:line:%d", logType, lineNo)
	extra := map[string]string{
		"zeek_log_type": logType,
	}
	set := func(k, v string) {
		if v != "" {
			extra[k] = v
		}
	}
	set("zeek_uid", uid)
	set("client_port", origP)

	ev := model.Event{
		Timestamp:       ts,
		Provider:        "Zeek-" + logType,
		FilePath:        evPath,
		NetworkSource:   origH,
		NetworkDest:     respH,
		NetworkDestPort: respP,
		ArtifactType:    model.ArtifactZeekLog,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}

	switch logType {
	case "conn":
		ev.EventType = model.EventNetworkConnection
		set("protocol", strings.ToLower(rec["proto"]))
		set("application", strings.ToLower(rec["service"]))
		set("service", rec["service"])
		set("duration", rec["duration"])
		set("bytes_to_server", rec["orig_bytes"])
		set("bytes_to_client", rec["resp_bytes"])
		set("packets_to_server", rec["orig_pkts"])
		set("packets_to_client", rec["resp_pkts"])
		set("conn_state", rec["conn_state"])
		set("history", rec["history"])
		set("orig_ip_bytes", rec["orig_ip_bytes"])
		set("resp_ip_bytes", rec["resp_ip_bytes"])

	case "dns":
		q := rec["query"]
		if q == "" {
			return model.Event{}, false
		}
		ev.EventType = model.EventDNSQuery
		ev.NetworkDest = q
		set("dns_query", q)
		set("query_type", rec["qtype_name"])
		if extra["query_type"] == "" {
			set("query_type", rec["qtype"])
		}
		set("rcode_name", rec["rcode_name"])
		set("rcode", rec["rcode"])
		set("answers", rec["answers"])
		set("ttls", rec["TTLs"])
		set("resolver", respH)
		set("protocol", strings.ToLower(rec["proto"]))

	case "http":
		ev.EventType = model.EventWebRequest
		ev.User = rec["username"]
		set("method", rec["method"])
		set("http_host", rec["host"])
		set("uri", rec["uri"])
		set("status", rec["status_code"])
		set("user_agent", rec["user_agent"])
		set("referrer", rec["referrer"])
		set("content_type", rec["resp_mime_types"])
		set("request_body_size", rec["request_body_len"])
		set("response_size", rec["response_body_len"])
		set("orig_fuids", rec["orig_fuids"])
		set("resp_fuids", rec["resp_fuids"])

	case "ssl":
		ev.EventType = model.EventTLSHandshake
		set("application", "tls")
		set("tls_server_name", rec["server_name"])
		set("tls_version", rec["version"])
		set("tls_cipher", rec["cipher"])
		set("ja3", rec["ja3"])
		set("ja3s", rec["ja3s"])
		set("ja4", rec["ja4"])
		set("cert_subject", rec["subject"])
		set("cert_issuer", rec["issuer"])
		set("validation_status", rec["validation_status"])
		set("cert_chain_fuids", rec["cert_chain_fuids"])
		valLow := strings.ToLower(rec["validation_status"])
		if (rec["subject"] != "" && rec["subject"] == rec["issuer"]) || strings.Contains(valLow, "self signed") || strings.Contains(valLow, "self-signed") {
			extra["cert_self_signed"] = "true"
		}

	case "x509":
		ev.EventType = model.EventTLSHandshake
		set("cert_sha256", rec["fingerprint"])
		set("cert_subject", rec["certificate.subject"])
		set("cert_issuer", rec["certificate.issuer"])
		set("cert_serial", rec["certificate.serial"])
		if nb := parseZeekTimestamp(rec["certificate.not_valid_before"]); !nb.IsZero() {
			extra["cert_not_before"] = nb.Format(time.RFC3339)
		}
		if na := parseZeekTimestamp(rec["certificate.not_valid_after"]); !na.IsZero() {
			extra["cert_not_after"] = na.Format(time.RFC3339)
		}
		if rec["certificate.subject"] != "" && rec["certificate.subject"] == rec["certificate.issuer"] {
			extra["cert_self_signed"] = "true"
		}
		set("san_dns", rec["san.dns"])
		set("fuid", rec["id"])

	case "files":
		ev.EventType = model.EventNetworkFileTransfer
		ev.NetworkSource = firstCSVItem(rec["tx_hosts"])
		ev.NetworkDest = firstCSVItem(rec["rx_hosts"])
		if fn := rec["filename"]; fn != "" {
			ev.FilePath = fn
			extra["filename"] = fn
		}
		set("fuid", rec["fuid"])
		set("zeek_uid", firstCSVItem(rec["conn_uids"]))
		set("source", rec["source"])
		set("mime_type", rec["mime_type"])
		set("md5", rec["md5"])
		set("sha1", rec["sha1"])
		set("sha256", rec["sha256"])
		set("total_bytes", rec["total_bytes"])
		set("seen_bytes", rec["seen_bytes"])

	case "kerberos":
		ev.EventType = model.EventNetworkKerberos
		ev.User = rec["client"]
		set("krb_request_type", rec["request_type"])
		set("krb_client", rec["client"])
		set("krb_service", rec["service"])
		set("krb_success", rec["success"])
		set("krb_error_msg", rec["error_msg"])
		set("krb_cipher", rec["cipher"])
		set("krb_forwardable", rec["forwardable"])
		set("krb_renewable", rec["renewable"])

	case "notice":
		ev.EventType = model.EventNetworkAlert
		if ev.NetworkSource == "" {
			ev.NetworkSource = rec["src"]
		}
		if ev.NetworkDest == "" {
			ev.NetworkDest = rec["dst"]
		}
		if ev.NetworkDestPort == 0 {
			ev.NetworkDestPort = parsePort(rec["p"])
		}
		note := rec["note"]
		set("notice_note", note)
		set("alert_signature", note)
		set("alert_message", rec["msg"])
		set("notice_sub", rec["sub"])
		set("alert_action", rec["actions"])
		extra["alert_severity"] = classifyZeekNoticeSeverity(note)

	case "smb_mapping":
		ev.EventType = model.EventNetworkConnection
		ev.FilePath = rec["path"]
		set("application", "smb2")
		set("smb_event", "true")
		set("smb_action", "tree_connect")
		set("smb_share", rec["path"])
		set("share_type", rec["share_type"])

	case "smb_files":
		ev.EventType = model.EventNetworkConnection
		fullPath := rec["name"]
		if rec["path"] != "" && rec["name"] != "" {
			fullPath = rec["path"] + `\` + rec["name"]
		}
		if fullPath != "" {
			ev.FilePath = fullPath
		}
		set("application", "smb2")
		set("smb_event", "true")
		set("smb_action", strings.ToLower(strings.TrimPrefix(rec["action"], "SMB::")))
		set("smb_share", rec["path"])
		set("smb_file", rec["name"])
		set("file_size", rec["size"])

	case "ntlm":
		ev.EventType = model.EventNetworkConnection
		ev.User = rec["username"]
		set("application", "ntlm")
		set("smb_user", rec["username"])
		set("smb_domain", rec["domainname"])
		set("smb_workstation", rec["hostname"])
		set("smb_target", rec["server_nb_computer_name"])
		set("auth_success", rec["success"])

	case "rdp":
		ev.EventType = model.EventNetworkConnection
		ev.User = rec["cookie"]
		set("application", "rdp")
		set("rdp_cookie_user", rec["cookie"])
		set("rdp_result", rec["result"])
		set("rdp_security_protocol", rec["security_protocol"])
		set("rdp_client_name", rec["client_name"])

	case "ssh":
		ev.EventType = model.EventNetworkConnection
		set("application", "ssh")
		set("ssh_client", rec["client"])
		set("ssh_server", rec["server"])
		set("hassh", rec["hassh"])
		set("hassh_server", rec["hasshServer"])
		set("auth_success", rec["auth_success"])
		set("auth_attempts", rec["auth_attempts"])
		set("direction", rec["direction"])

	case "smtp":
		ev.EventType = model.EventNetworkConnection
		set("application", "smtp")
		set("smtp_helo", rec["helo"])
		set("smtp_mailfrom", rec["mailfrom"])
		set("smtp_rcptto", rec["rcptto"])
		set("smtp_from", rec["from"])
		set("smtp_to", rec["to"])
		set("smtp_subject", rec["subject"])
		set("smtp_msg_id", rec["msg_id"])
		set("fuids", rec["fuids"])

	case "ftp":
		cmd := strings.ToUpper(rec["command"])
		if cmd == "RETR" || cmd == "STOR" {
			ev.EventType = model.EventNetworkFileTransfer
		} else {
			ev.EventType = model.EventNetworkConnection
		}
		ev.User = rec["user"]
		set("application", "ftp")
		set("ftp_command", cmd)
		// Never store plaintext FTP PASS arguments.
		if cmd != "PASS" {
			set("ftp_arg", rec["arg"])
			if cmd == "RETR" || cmd == "STOR" {
				ev.FilePath = rec["arg"]
			}
		}
		set("ftp_reply_code", rec["reply_code"])
		set("ftp_reply_msg", rec["reply_msg"])
		set("fuid", rec["fuid"])

	case "dhcp":
		ev.EventType = model.EventNetworkConnection
		ev.NetworkSource = rec["client_addr"]
		ev.NetworkDest = rec["assigned_addr"]
		ev.Host = rec["host_name"]
		set("application", "dhcp")
		set("dhcp_mac", rec["mac"])
		set("dhcp_assigned_ip", rec["assigned_addr"])
		set("dhcp_hostname", rec["host_name"])
		set("dhcp_domain", rec["domain"])
		set("dhcp_lease_time", rec["lease_time"])

	default:
		ev.EventType = model.EventNetworkConnection
	}

	return ev, true
}

func firstCSVItem(s string) string {
	if s == "" {
		return ""
	}
	if i := strings.IndexByte(s, ','); i > 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func classifyZeekNoticeSeverity(note string) string {
	low := strings.ToLower(note)
	switch {
	case strings.Contains(low, "intel::"),
		strings.Contains(low, "exploit"),
		strings.Contains(low, "attack"),
		strings.Contains(low, "c2"),
		strings.Contains(low, "malware"),
		strings.Contains(low, "shellshock"),
		strings.Contains(low, "heartbleed"),
		strings.Contains(low, "eternalblue"),
		strings.Contains(low, "password_guessing"),
		strings.Contains(low, "bruteforc"):
		return "high"
	case strings.Contains(low, "scan::"),
		strings.Contains(low, "ssl::invalid"),
		strings.Contains(low, "weird"),
		strings.Contains(low, "http::sql"),
		strings.Contains(low, "dns::"):
		return "medium"
	default:
		return "low"
	}
}
