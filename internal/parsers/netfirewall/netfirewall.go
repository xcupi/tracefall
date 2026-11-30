// Package netfirewall parses enterprise perimeter firewall logs natively in Go
// (zero external dependencies):
//   - Cisco ASA syslog (%ASA-*-302013/302014/302015/302016/106023/106100 + NAT)
//   - Palo Alto PAN-OS TRAFFIC & THREAT CSV logs (with App-ID & NAT)
//   - Fortinet FortiGate key=value traffic & UTM/IPS/AV logs (with NAT)
//   - pfSense / OPNsense filterlog CSV syslog lines
package netfirewall

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "netfirewall@1"
	maxFileBytes = 512 << 20 // 512 MiB
	maxEvents    = 100_000
)

// ErrNotPerimeterFirewall indicates the file does not match any supported perimeter firewall log format.
var ErrNotPerimeterFirewall = errors.New("netfirewall: unrecognized perimeter firewall log format")

var (
	// Cisco ASA syslog patterns
	reASAMsg = regexp.MustCompile(`%ASA-(\d)-(\d{6}):\s*(.+)$`)
	// Built outbound TCP connection 123 for outside:198.51.100.20/443 (198.51.100.20/443) to inside:10.0.0.5/51000 (203.0.113.1/51000)
	reASABuilt = regexp.MustCompile(`(?i)Built\s+(inbound|outbound)\s+(TCP|UDP)\s+connection\s+\d+\s+for\s+[^:]+:([0-9a-fA-F:.]+)/(\d+)\s+\(([^)]+)\)\s+to\s+[^:]+:([0-9a-fA-F:.]+)/(\d+)\s+\(([^)]+)\)`)
	// Teardown TCP connection 123 for outside:198.51.100.20/443 to inside:10.0.0.5/51000 duration 0:00:12 bytes 20480 TCP FINs
	reASATeardown = regexp.MustCompile(`(?i)Teardown\s+(TCP|UDP)\s+connection\s+\d+\s+for\s+[^:]+:([0-9a-fA-F:.]+)/(\d+)\s+to\s+[^:]+:([0-9a-fA-F:.]+)/(\d+)\s+duration\s+(\S+)\s+bytes\s+(\d+)`)
	// Deny tcp src inside:10.0.0.5/51000 dst outside:198.51.100.20/4444 by access-group "inside_in"
	reASADeny = regexp.MustCompile(`(?i)Deny\s+(\w+)\s+src\s+[^:]+:([0-9a-fA-F:.]+)(?:/(\d+))?\s+dst\s+[^:]+:([0-9a-fA-F:.]+)(?:/(\d+))?`)

	// pfSense / OPNsense filterlog
	reFilterlog = regexp.MustCompile(`filterlog\[\d+\]:\s*(.+)$`)

	// Key=value tokens for FortiGate (supports quoted values with spaces)
	reKV = regexp.MustCompile(`([a-zA-Z0-9_.-]+)=("([^"]*)"|([^\s]+))`)
)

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
func (Parser) ArtifactType() string { return model.ArtifactPerimeterFirewall }

// Detect matches common enterprise perimeter firewall log filenames while
// excluding Windows Defender Firewall (pfirewall.log). Verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if base == "pfirewall.log" || strings.HasPrefix(base, "pfirewall") {
		return false
	}
	if !strings.HasSuffix(base, ".log") && !strings.HasSuffix(base, ".csv") && !strings.HasSuffix(base, ".txt") {
		return false
	}
	for _, tok := range []string{"asa", "panos", "paloalto", "fortigate", "fortinet", "filterlog", "pfsense", "opnsense", "firewall"} {
		if strings.Contains(base, tok) || strings.Contains(norm, "/"+tok+"/") {
			return true
		}
	}
	return false
}

// DetectContent recognizes ASA, PAN-OS, FortiGate, or pfSense filterlog lines strictly.
func (Parser) DetectContent(header []byte) bool {
	return sniffVendor(header) != ""
}

// ConfirmContent validates the perimeter firewall format before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return sniffVendor(header) != ""
}

func sniffVendor(header []byte) string {
	if len(header) < 24 || bytes.IndexByte(header, 0x00) >= 0 {
		return ""
	}
	for _, raw := range strings.Split(string(header), "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if reASAMsg.MatchString(line) {
			return "cisco_asa"
		}
		if reFilterlog.MatchString(line) {
			return "pfsense"
		}
		if strings.Contains(line, "devname=") && (strings.Contains(line, "logid=") || (strings.Contains(line, "srcip=") && strings.Contains(line, "dstip="))) {
			return "fortigate"
		}
		if isPANOSLine(line) {
			return "panos"
		}
	}
	return ""
}

func isPANOSLine(line string) bool {
	if !strings.Contains(line, ",TRAFFIC,") && !strings.Contains(line, ",THREAT,") {
		return false
	}
	r := csv.NewReader(strings.NewReader(line))
	cols, err := r.Read()
	if err != nil || len(cols) < 18 {
		return false
	}
	typ := strings.ToUpper(strings.TrimSpace(cols[3]))
	if typ != "TRAFFIC" && typ != "THREAT" {
		return false
	}
	_, err1 := netip.ParseAddr(strings.TrimSpace(cols[7]))
	_, err2 := netip.ParseAddr(strings.TrimSpace(cols[8]))
	return err1 == nil && err2 == nil
}

// Parse reads a perimeter firewall log without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext streams ASA, PAN-OS, FortiGate, or pfSense logs into normalized events.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("netfirewall: file exceeds %d bytes", maxFileBytes)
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
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	var res parsers.ParseResult
	lineNo := 0
	for sc.Scan() && len(res.Events) < maxEvents {
		lineNo++
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" {
			continue
		}
		var (
			ev model.Event
			ok bool
		)
		switch {
		case reASAMsg.MatchString(line):
			ev, ok = parseASALine(line, lineNo, evPath)
		case reFilterlog.MatchString(line):
			ev, ok = parseFilterlogLine(line, lineNo, evPath)
		case strings.Contains(line, "devname=") && (strings.Contains(line, "srcip=") || strings.Contains(line, "logid=")):
			ev, ok = parseFortiGateLine(line, lineNo, evPath)
		case strings.Contains(line, ",TRAFFIC,") || strings.Contains(line, ",THREAT,"):
			ev, ok = parsePANOSLine(line, lineNo, evPath)
		}
		if ok {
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

func parseASALine(line string, lineNo int, evPath string) (model.Event, bool) {
	m := reASAMsg.FindStringSubmatch(line)
	if m == nil {
		return model.Event{}, false
	}
	msgID := m[2]
	body := m[3]
	ts := parseLeadingSyslogTime(line)

	extra := map[string]string{
		"firewall_vendor": "cisco_asa",
		"asa_message_id":  msgID,
	}
	var srcIP, dstIP, proto, action string
	var srcPort, dstPort int

	if bm := reASABuilt.FindStringSubmatch(body); bm != nil {
		dir := strings.ToLower(bm[1])
		proto = strings.ToLower(bm[2])
		action = "allow"
		extra["direction"] = dir
		if dir == "outbound" {
			// For outbound: "for outside:dst/dport (natDst) to inside:src/sport (natSrc)"
			dstIP = bm[3]
			dstPort, _ = strconv.Atoi(bm[4])
			srcIP = bm[6]
			srcPort, _ = strconv.Atoi(bm[7])
			extra["nat_dest"] = bm[5]
			extra["nat_source"] = bm[8]
		} else {
			srcIP = bm[3]
			srcPort, _ = strconv.Atoi(bm[4])
			dstIP = bm[6]
			dstPort, _ = strconv.Atoi(bm[7])
			extra["nat_source"] = bm[5]
			extra["nat_dest"] = bm[8]
		}
	} else if tm := reASATeardown.FindStringSubmatch(body); tm != nil {
		proto = strings.ToLower(tm[1])
		action = "teardown"
		dstIP = tm[2]
		dstPort, _ = strconv.Atoi(tm[3])
		srcIP = tm[4]
		srcPort, _ = strconv.Atoi(tm[5])
		extra["duration"] = tm[6]
		extra["bytes_to_server"] = tm[7]
	} else if dm := reASADeny.FindStringSubmatch(body); dm != nil {
		proto = strings.ToLower(dm[1])
		action = "deny"
		srcIP = dm[2]
		srcPort, _ = strconv.Atoi(dm[3])
		dstIP = dm[4]
		dstPort, _ = strconv.Atoi(dm[5])
	} else {
		return model.Event{}, false
	}

	extra["protocol"] = proto
	extra["firewall_action"] = action
	if srcPort > 0 {
		extra["client_port"] = strconv.Itoa(srcPort)
	}

	return model.Event{
		Timestamp:       ts,
		EventType:       model.EventNetworkConnection,
		Provider:        "Cisco-ASA",
		FilePath:        evPath,
		NetworkSource:   srcIP,
		NetworkDest:     dstIP,
		NetworkDestPort: dstPort,
		ArtifactType:    model.ArtifactPerimeterFirewall,
		SourceReference: fmt.Sprintf("asa:line:%d", lineNo),
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func parsePANOSLine(line string, lineNo int, evPath string) (model.Event, bool) {
	r := csv.NewReader(strings.NewReader(line))
	cols, err := r.Read()
	if err != nil || len(cols) < 28 {
		return model.Event{}, false
	}
	typ := strings.ToUpper(strings.TrimSpace(cols[3]))
	if typ != "TRAFFIC" && typ != "THREAT" {
		return model.Event{}, false
	}
	srcIP := strings.TrimSpace(cols[7])
	dstIP := strings.TrimSpace(cols[8])
	if _, err1 := netip.ParseAddr(srcIP); err1 != nil {
		return model.Event{}, false
	}
	if _, err2 := netip.ParseAddr(dstIP); err2 != nil {
		return model.Event{}, false
	}

	ts := parsePANOSTime(cols[1])
	subtype := strings.TrimSpace(cols[4])
	natSrc := strings.TrimSpace(cols[9])
	natDst := strings.TrimSpace(cols[10])
	rule := strings.TrimSpace(cols[11])
	srcUser := strings.TrimSpace(cols[12])
	app := strings.TrimSpace(cols[14])
	srcPort, _ := strconv.Atoi(strings.TrimSpace(cols[24]))
	dstPort, _ := strconv.Atoi(strings.TrimSpace(cols[25]))
	proto := strings.ToLower(strings.TrimSpace(cols[29]))
	action := strings.ToLower(strings.TrimSpace(cols[30]))

	extra := map[string]string{
		"firewall_vendor": "panos",
		"panos_log_type":  strings.ToLower(typ),
		"panos_subtype":   subtype,
		"firewall_rule":   rule,
		"firewall_action": action,
		"protocol":        proto,
		"application":     app,
	}
	if natSrc != "" && natSrc != "0.0.0.0" {
		extra["nat_source"] = natSrc
	}
	if natDst != "" && natDst != "0.0.0.0" {
		extra["nat_dest"] = natDst
	}
	if srcPort > 0 {
		extra["client_port"] = strconv.Itoa(srcPort)
	}

	evType := model.EventNetworkConnection
	if typ == "TRAFFIC" {
		if len(cols) > 33 {
			if bs := strings.TrimSpace(cols[32]); bs != "" {
				extra["bytes_to_server"] = bs
			}
			if br := strings.TrimSpace(cols[33]); br != "" {
				extra["bytes_to_client"] = br
			}
		} else if len(cols) > 31 {
			if b := strings.TrimSpace(cols[31]); b != "" {
				extra["bytes_to_server"] = b
			}
		}
	} else {
		// THREAT log -> EventNetworkAlert
		evType = model.EventNetworkAlert
		if len(cols) > 32 {
			extra["alert_signature"] = strings.TrimSpace(cols[32])
		}
		if len(cols) > 33 {
			extra["alert_category"] = strings.TrimSpace(cols[33])
		}
		if len(cols) > 34 {
			extra["alert_severity"] = normalizeFWSeverity(cols[34])
		} else {
			extra["alert_severity"] = "high"
		}
	}

	return model.Event{
		Timestamp:       ts,
		User:            srcUser,
		EventType:       evType,
		Provider:        "PaloAlto-PANOS",
		FilePath:        evPath,
		NetworkSource:   srcIP,
		NetworkDest:     dstIP,
		NetworkDestPort: dstPort,
		ArtifactType:    model.ArtifactPerimeterFirewall,
		SourceReference: fmt.Sprintf("panos:line:%d", lineNo),
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func parseFortiGateLine(line string, lineNo int, evPath string) (model.Event, bool) {
	kv := make(map[string]string)
	for _, m := range reKV.FindAllStringSubmatch(line, -1) {
		k := strings.ToLower(m[1])
		v := m[3]
		if v == "" {
			v = m[4]
		}
		kv[k] = v
	}
	srcIP := kv["srcip"]
	dstIP := kv["dstip"]
	if srcIP == "" && dstIP == "" {
		return model.Event{}, false
	}

	var ts time.Time
	if kv["date"] != "" && kv["time"] != "" {
		if t, err := time.Parse("2006-01-02 15:04:05", kv["date"]+" "+kv["time"]); err == nil {
			ts = t.UTC()
		}
	}
	srcPort, _ := strconv.Atoi(kv["srcport"])
	dstPort, _ := strconv.Atoi(kv["dstport"])

	extra := map[string]string{
		"firewall_vendor": "fortigate",
		"firewall_action": strings.ToLower(kv["action"]),
		"protocol":        normalizeProtoNum(kv["proto"]),
		"application":     strings.ToLower(kv["app"]),
	}
	set := func(k, v string) {
		if v != "" {
			extra[k] = v
		}
	}
	set("forti_type", kv["type"])
	set("forti_subtype", kv["subtype"])
	set("firewall_rule", kv["policyid"])
	set("nat_source", kv["transip"])
	set("bytes_to_server", kv["sentbyte"])
	set("bytes_to_client", kv["rcvdbyte"])
	set("packets_to_server", kv["sentpkt"])
	set("packets_to_client", kv["rcvdpkt"])
	if srcPort > 0 {
		extra["client_port"] = strconv.Itoa(srcPort)
	}

	evType := model.EventNetworkConnection
	if strings.EqualFold(kv["type"], "utm") && (kv["attack"] != "" || kv["virus"] != "" || kv["msg"] != "") {
		evType = model.EventNetworkAlert
		sig := kv["attack"]
		if sig == "" {
			sig = kv["virus"]
		}
		if sig == "" {
			sig = kv["msg"]
		}
		extra["alert_signature"] = sig
		extra["alert_category"] = kv["subtype"]
		extra["alert_severity"] = normalizeFWSeverity(firstNonEmpty(kv["crlevel"], kv["severity"], kv["level"]))
	}

	return model.Event{
		Timestamp:       ts,
		Host:            kv["devname"],
		User:            kv["user"],
		EventType:       evType,
		Provider:        "Fortinet-FortiGate",
		FilePath:        evPath,
		NetworkSource:   srcIP,
		NetworkDest:     dstIP,
		NetworkDestPort: dstPort,
		ArtifactType:    model.ArtifactPerimeterFirewall,
		SourceReference: fmt.Sprintf("fortigate:line:%d", lineNo),
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func parseFilterlogLine(line string, lineNo int, evPath string) (model.Event, bool) {
	m := reFilterlog.FindStringSubmatch(line)
	if m == nil {
		return model.Event{}, false
	}
	cols := strings.Split(m[1], ",")
	// pfSense filterlog IPv4 CSV:
	// 0:rule, 4:iface, 5:reason, 6:action, 7:dir, 8:ipver, 16:protoName, 18:srcIP, 19:dstIP, 20:srcPort, 21:dstPort
	if len(cols) < 20 || cols[8] != "4" {
		return model.Event{}, false
	}
	srcIP := strings.TrimSpace(cols[18])
	dstIP := strings.TrimSpace(cols[19])
	if _, err := netip.ParseAddr(srcIP); err != nil {
		return model.Event{}, false
	}
	if _, err := netip.ParseAddr(dstIP); err != nil {
		return model.Event{}, false
	}
	var srcPort, dstPort int
	if len(cols) >= 22 {
		srcPort, _ = strconv.Atoi(strings.TrimSpace(cols[20]))
		dstPort, _ = strconv.Atoi(strings.TrimSpace(cols[21]))
	}
	extra := map[string]string{
		"firewall_vendor": "pfsense",
		"firewall_rule":   cols[0],
		"interface":       cols[4],
		"firewall_action": strings.ToLower(cols[6]),
		"direction":       strings.ToLower(cols[7]),
		"protocol":        strings.ToLower(cols[16]),
	}
	if srcPort > 0 {
		extra["client_port"] = strconv.Itoa(srcPort)
	}

	return model.Event{
		Timestamp:       parseLeadingSyslogTime(line),
		EventType:       model.EventNetworkConnection,
		Provider:        "pfSense-filterlog",
		FilePath:        evPath,
		NetworkSource:   srcIP,
		NetworkDest:     dstIP,
		NetworkDestPort: dstPort,
		ArtifactType:    model.ArtifactPerimeterFirewall,
		SourceReference: fmt.Sprintf("filterlog:line:%d", lineNo),
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func parseLeadingSyslogTime(line string) time.Time {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, fields[0]); err == nil {
		return t.UTC()
	}
	if len(fields) >= 4 {
		// "Apr 15 2026 10:00:00" (Cisco ASA with year)
		if t, err := time.Parse("Jan 2 2006 15:04:05", strings.Join(fields[:4], " ")); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func parsePANOSTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{"2006/01/02 15:04:05", "2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func normalizeFWSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "alert", "emerg":
		return "high"
	case "medium", "warning", "warn":
		return "medium"
	default:
		return "low"
	}
}

func normalizeProtoNum(s string) string {
	switch strings.TrimSpace(s) {
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "1":
		return "icmp"
	default:
		return strings.ToLower(s)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
