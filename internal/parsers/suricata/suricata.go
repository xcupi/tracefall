// Package suricata parses Suricata EVE JSON Lines (eve.json) network IDS and
// protocol telemetry records natively in Go (zero external dependencies).
//
// Supported EVE event_type records:
//   - alert / anomaly -> EventNetworkAlert (signature, signature_id, category, severity, action)
//   - dns             -> EventDNSQuery (rrname, rrtype, rcode, answers)
//   - http            -> EventWebRequest (method, hostname, url, status, user_agent, content_type)
//   - tls             -> EventTLSHandshake (SNI, version, subject/issuer, fingerprint, JA3/JA3S/JA4)
//   - flow            -> EventNetworkConnection (bytes/pkts to/from server, app_proto, state)
//   - krb5            -> EventNetworkKerberos (msg_type, cname, realm, sname, encryption, weak_encryption)
//   - fileinfo        -> EventNetworkFileTransfer (filename, magic, size, md5/sha1/sha256)
//   - ssh / smb / rdp -> structured EventNetworkConnection linked by flow_id.
package suricata

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "suricata@1"
	maxFileBytes = 512 << 20 // 512 MiB
	maxEvents    = 100_000
)

// ErrNotSuricataEVE indicates the file is not a valid Suricata EVE JSON Lines log.
var ErrNotSuricataEVE = errors.New("suricata: unrecognized EVE JSON format")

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
func (Parser) ArtifactType() string { return model.ArtifactSuricataEVE }

// Detect matches eve.json, eve-*.json, suricata*.json, or JSON logs under a
// suricata/ directory. All matches are verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !strings.HasSuffix(base, ".json") && !strings.HasSuffix(base, ".ndjson") && !strings.HasSuffix(base, ".jsonl") {
		return false
	}
	if base == "eve.json" || strings.HasPrefix(base, "eve-") || strings.HasPrefix(base, "eve_") || strings.HasPrefix(base, "suricata") {
		return true
	}
	return strings.Contains(norm, "/suricata/")
}

// DetectContent recognizes Suricata EVE JSON lines strictly by schema markers
// so it never conflicts with Docker, MongoDB, Velociraptor, or Zeek JSON logs.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeSuricataEVE(header)
}

// ConfirmContent validates the Suricata EVE JSON header before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeSuricataEVE(header)
}

func looksLikeSuricataEVE(header []byte) bool {
	if len(header) < 20 || bytes.IndexByte(header, 0x00) >= 0 {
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
		// Never steal Zeek JSON logs.
		if strings.Contains(line, `"id.orig_h"`) {
			return false
		}
		hasEventType := strings.Contains(line, `"event_type"`)
		hasTimestamp := strings.Contains(line, `"timestamp"`)
		hasSuricataKey := strings.Contains(line, `"flow_id"`) ||
			(strings.Contains(line, `"src_ip"`) && strings.Contains(line, `"dest_ip"`)) ||
			strings.Contains(line, `"in_iface"`) ||
			strings.Contains(line, `"stats"`)
		return hasEventType && hasTimestamp && hasSuricataKey
	}
	return false
}

// Parse reads an eve.json file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext streams Suricata EVE JSON Lines and normalizes security events.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("suricata: file exceeds %d bytes", maxFileBytes)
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

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var res parsers.ParseResult
	lineNo := 0
	for sc.Scan() && len(res.Events) < maxEvents {
		lineNo++
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var rec eveRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.EventType == "" || rec.EventType == "stats" {
			continue
		}
		if ev, ok := mapEVERecord(rec, evPath, lineNo); ok {
			res.Events = append(res.Events, ev)
			res.Raw = append(res.Raw, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             line,
			})
		}
	}
	if err := sc.Err(); err != nil {
		return parsers.ParseResult{}, err
	}
	return res, nil
}

type eveRecord struct {
	Timestamp string      `json:"timestamp"`
	FlowID    json.Number `json:"flow_id"`
	EventType string      `json:"event_type"`
	InIface   string      `json:"in_iface"`
	SrcIP     string      `json:"src_ip"`
	SrcPort   int         `json:"src_port"`
	DestIP    string      `json:"dest_ip"`
	DestPort  int         `json:"dest_port"`
	Proto     string      `json:"proto"`
	AppProto  string      `json:"app_proto"`
	Host      string      `json:"host"`

	Alert    *eveAlert    `json:"alert"`
	Anomaly  *eveAnomaly  `json:"anomaly"`
	DNS      *eveDNS      `json:"dns"`
	HTTP     *eveHTTP     `json:"http"`
	TLS      *eveTLS      `json:"tls"`
	Flow     *eveFlow     `json:"flow"`
	SSH      *eveSSH      `json:"ssh"`
	SMB      *eveSMB      `json:"smb"`
	Krb5     *eveKrb5     `json:"krb5"`
	RDP      *eveRDP      `json:"rdp"`
	Fileinfo *eveFileinfo `json:"fileinfo"`
}

type eveAlert struct {
	Action      string `json:"action"`
	GID         int    `json:"gid"`
	SignatureID int    `json:"signature_id"`
	Rev         int    `json:"rev"`
	Signature   string `json:"signature"`
	Category    string `json:"category"`
	Severity    int    `json:"severity"`
}

type eveAnomaly struct {
	Type  string `json:"type"`
	Event string `json:"event"`
	Layer string `json:"layer"`
}

type eveDNS struct {
	Type    string `json:"type"`
	RRName  string `json:"rrname"`
	RRType  string `json:"rrtype"`
	RCode   string `json:"rcode"`
	RData   string `json:"rdata"`
	Queries []struct {
		RRName string `json:"rrname"`
		RRType string `json:"rrtype"`
	} `json:"queries"`
	Answers []struct {
		RRName string `json:"rrname"`
		RRType string `json:"rrtype"`
		RData  string `json:"rdata"`
	} `json:"answers"`
}

type eveHTTP struct {
	Hostname        string `json:"hostname"`
	URL             string `json:"url"`
	HTTPUserAgent   string `json:"http_user_agent"`
	HTTPContentType string `json:"http_content_type"`
	HTTPMethod      string `json:"http_method"`
	HTTPRefer       string `json:"http_refer"`
	Protocol        string `json:"protocol"`
	Status          int    `json:"status"`
	Length          int64  `json:"length"`
}

type eveTLS struct {
	Subject     string `json:"subject"`
	IssuerDN    string `json:"issuerdn"`
	Serial      string `json:"serial"`
	Fingerprint string `json:"fingerprint"`
	SNI         string `json:"sni"`
	Version     string `json:"version"`
	NotBefore   string `json:"notbefore"`
	NotAfter    string `json:"notafter"`
	JA4         string `json:"ja4"`
	JA3         *struct {
		Hash string `json:"hash"`
	} `json:"ja3"`
	JA3S *struct {
		Hash string `json:"hash"`
	} `json:"ja3s"`
}

type eveFlow struct {
	PktsToServer  int64  `json:"pkts_toserver"`
	PktsToClient  int64  `json:"pkts_toclient"`
	BytesToServer int64  `json:"bytes_toserver"`
	BytesToClient int64  `json:"bytes_toclient"`
	Start         string `json:"start"`
	End           string `json:"end"`
	State         string `json:"state"`
	Reason        string `json:"reason"`
}

type eveSSH struct {
	Client *struct {
		ProtoVersion    string `json:"proto_version"`
		SoftwareVersion string `json:"software_version"`
		HASSH           *struct {
			Hash string `json:"hash"`
		} `json:"hassh"`
	} `json:"client"`
	Server *struct {
		ProtoVersion    string `json:"proto_version"`
		SoftwareVersion string `json:"software_version"`
		HASSH           *struct {
			Hash string `json:"hash"`
		} `json:"hassh"`
	} `json:"server"`
}

type eveSMB struct {
	Command  string `json:"command"`
	Status   string `json:"status"`
	Share    string `json:"share"`
	Filename string `json:"filename"`
	Dialect  string `json:"dialect"`
	NTLMSSP  *struct {
		Domain string `json:"domain"`
		User   string `json:"user"`
		Host   string `json:"host"`
	} `json:"ntlmssp"`
}

type eveKrb5 struct {
	MsgType        string `json:"msg_type"`
	CName          string `json:"cname"`
	Realm          string `json:"realm"`
	SName          string `json:"sname"`
	Encryption     string `json:"encryption"`
	WeakEncryption bool   `json:"weak_encryption"`
	ErrorCode      string `json:"error_code"`
}

type eveRDP struct {
	EventType string `json:"event_type"`
	Cookie    string `json:"cookie"`
	Protocol  string `json:"protocol"`
}

type eveFileinfo struct {
	Filename string `json:"filename"`
	Magic    string `json:"magic"`
	State    string `json:"state"`
	MD5      string `json:"md5"`
	SHA1     string `json:"sha1"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

func parseEVETimestamp(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func mapEVERecord(rec eveRecord, evPath string, lineNo int) (model.Event, bool) {
	ts := parseEVETimestamp(rec.Timestamp)
	et := strings.ToLower(rec.EventType)
	ref := fmt.Sprintf("eve:%s:line:%d", et, lineNo)

	extra := map[string]string{
		"suricata_event_type": et,
	}
	set := func(k, v string) {
		if v != "" {
			extra[k] = v
		}
	}
	set("flow_id", rec.FlowID.String())
	set("protocol", strings.ToLower(rec.Proto))
	set("application", strings.ToLower(rec.AppProto))
	set("in_iface", rec.InIface)
	if rec.SrcPort > 0 {
		extra["client_port"] = strconv.Itoa(rec.SrcPort)
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            rec.Host,
		Provider:        "Suricata-EVE",
		FilePath:        evPath,
		NetworkSource:   rec.SrcIP,
		NetworkDest:     rec.DestIP,
		NetworkDestPort: rec.DestPort,
		ArtifactType:    model.ArtifactSuricataEVE,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}

	switch et {
	case "alert":
		if rec.Alert == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkAlert
		ev.EventID = rec.Alert.SignatureID
		set("alert_signature", rec.Alert.Signature)
		set("signature_id", strconv.Itoa(rec.Alert.SignatureID))
		set("alert_category", rec.Alert.Category)
		set("alert_action", rec.Alert.Action)
		set("alert_severity_num", strconv.Itoa(rec.Alert.Severity))
		extra["alert_severity"] = mapSuricataSeverity(rec.Alert.Severity)

	case "anomaly":
		if rec.Anomaly == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkAlert
		sig := rec.Anomaly.Event
		if sig == "" {
			sig = rec.Anomaly.Type
		}
		set("alert_signature", "Suricata anomaly: "+sig)
		set("anomaly_type", rec.Anomaly.Type)
		set("anomaly_layer", rec.Anomaly.Layer)
		extra["alert_severity"] = "medium"

	case "dns":
		if rec.DNS == nil {
			return model.Event{}, false
		}
		qname := rec.DNS.RRName
		qtype := rec.DNS.RRType
		if qname == "" && len(rec.DNS.Queries) > 0 {
			qname = rec.DNS.Queries[0].RRName
			if qtype == "" {
				qtype = rec.DNS.Queries[0].RRType
			}
		}
		if qname == "" {
			return model.Event{}, false
		}
		ev.EventType = model.EventDNSQuery
		ev.NetworkDest = qname
		set("dns_query", qname)
		set("query_type", qtype)
		set("dns_type", rec.DNS.Type)
		set("rcode_name", rec.DNS.RCode)
		set("resolver", rec.DestIP)
		var ans []string
		if rec.DNS.RData != "" {
			ans = append(ans, rec.DNS.RData)
		}
		for _, a := range rec.DNS.Answers {
			if a.RData != "" {
				ans = append(ans, a.RData)
			}
		}
		if len(ans) > 0 {
			extra["answers"] = strings.Join(ans, ",")
		}

	case "http":
		if rec.HTTP == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventWebRequest
		set("method", rec.HTTP.HTTPMethod)
		set("http_host", rec.HTTP.Hostname)
		set("uri", rec.HTTP.URL)
		if rec.HTTP.Status > 0 {
			extra["status"] = strconv.Itoa(rec.HTTP.Status)
		}
		set("user_agent", rec.HTTP.HTTPUserAgent)
		set("referrer", rec.HTTP.HTTPRefer)
		set("content_type", rec.HTTP.HTTPContentType)
		if rec.HTTP.Length > 0 {
			extra["response_size"] = strconv.FormatInt(rec.HTTP.Length, 10)
		}

	case "tls":
		if rec.TLS == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventTLSHandshake
		extra["application"] = "tls"
		set("tls_server_name", rec.TLS.SNI)
		set("tls_version", rec.TLS.Version)
		set("cert_subject", rec.TLS.Subject)
		set("cert_issuer", rec.TLS.IssuerDN)
		set("cert_serial", rec.TLS.Serial)
		set("cert_sha256", strings.ToLower(strings.ReplaceAll(rec.TLS.Fingerprint, ":", "")))
		set("cert_not_before", rec.TLS.NotBefore)
		set("cert_not_after", rec.TLS.NotAfter)
		set("ja4", rec.TLS.JA4)
		if rec.TLS.JA3 != nil {
			set("ja3", rec.TLS.JA3.Hash)
		}
		if rec.TLS.JA3S != nil {
			set("ja3s", rec.TLS.JA3S.Hash)
		}
		if rec.TLS.Subject != "" && rec.TLS.Subject == rec.TLS.IssuerDN {
			extra["cert_self_signed"] = "true"
		}

	case "flow":
		if rec.Flow == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkConnection
		extra["bytes_to_server"] = strconv.FormatInt(rec.Flow.BytesToServer, 10)
		extra["bytes_to_client"] = strconv.FormatInt(rec.Flow.BytesToClient, 10)
		extra["packets_to_server"] = strconv.FormatInt(rec.Flow.PktsToServer, 10)
		extra["packets_to_client"] = strconv.FormatInt(rec.Flow.PktsToClient, 10)
		set("flow_state", rec.Flow.State)
		set("flow_reason", rec.Flow.Reason)
		set("flow_start", rec.Flow.Start)
		set("flow_end", rec.Flow.End)

	case "ssh":
		if rec.SSH == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkConnection
		extra["application"] = "ssh"
		if rec.SSH.Client != nil {
			set("ssh_client", rec.SSH.Client.SoftwareVersion)
			if rec.SSH.Client.HASSH != nil {
				set("hassh", rec.SSH.Client.HASSH.Hash)
			}
		}
		if rec.SSH.Server != nil {
			set("ssh_server", rec.SSH.Server.SoftwareVersion)
			if rec.SSH.Server.HASSH != nil {
				set("hassh_server", rec.SSH.Server.HASSH.Hash)
			}
		}

	case "smb":
		if rec.SMB == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkConnection
		extra["application"] = "smb2"
		extra["smb_event"] = "true"
		set("smb_action", strings.ToLower(rec.SMB.Command))
		set("smb_status", rec.SMB.Status)
		set("smb_share", rec.SMB.Share)
		set("smb_file", rec.SMB.Filename)
		if rec.SMB.Filename != "" {
			ev.FilePath = rec.SMB.Filename
		} else if rec.SMB.Share != "" {
			ev.FilePath = rec.SMB.Share
		}
		if rec.SMB.NTLMSSP != nil {
			ev.User = rec.SMB.NTLMSSP.User
			set("smb_user", rec.SMB.NTLMSSP.User)
			set("smb_domain", rec.SMB.NTLMSSP.Domain)
			set("smb_workstation", rec.SMB.NTLMSSP.Host)
		}

	case "krb5":
		if rec.Krb5 == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkKerberos
		ev.User = rec.Krb5.CName
		set("krb_request_type", rec.Krb5.MsgType)
		set("krb_client", rec.Krb5.CName)
		set("krb_realm", rec.Krb5.Realm)
		set("krb_service", rec.Krb5.SName)
		set("krb_cipher", rec.Krb5.Encryption)
		if rec.Krb5.WeakEncryption {
			extra["krb_weak_encryption"] = "true"
		}
		set("krb_error_msg", rec.Krb5.ErrorCode)

	case "rdp":
		if rec.RDP == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkConnection
		extra["application"] = "rdp"
		ev.User = rec.RDP.Cookie
		set("rdp_cookie_user", rec.RDP.Cookie)
		set("rdp_event_type", rec.RDP.EventType)
		set("rdp_security_protocol", rec.RDP.Protocol)

	case "fileinfo":
		if rec.Fileinfo == nil {
			return model.Event{}, false
		}
		ev.EventType = model.EventNetworkFileTransfer
		if rec.Fileinfo.Filename != "" {
			ev.FilePath = rec.Fileinfo.Filename
			extra["filename"] = rec.Fileinfo.Filename
		}
		set("mime_type", rec.Fileinfo.Magic)
		set("file_state", rec.Fileinfo.State)
		set("md5", rec.Fileinfo.MD5)
		set("sha1", rec.Fileinfo.SHA1)
		set("sha256", rec.Fileinfo.SHA256)
		if rec.Fileinfo.Size > 0 {
			extra["total_bytes"] = strconv.FormatInt(rec.Fileinfo.Size, 10)
		}

	default:
		return model.Event{}, false
	}

	return ev, true
}

func mapSuricataSeverity(sev int) string {
	switch sev {
	case 1:
		return "high"
	case 2:
		return "medium"
	default:
		return "low"
	}
}
