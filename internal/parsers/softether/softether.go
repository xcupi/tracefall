// Package softether parses SoftEther VPN configuration files
// (vpn_server.config, vpn_bridge.config, vpn_client.config, or confirmed
// "# Software Configuration File" .cfg files) for CascadeList relay definitions.
package softether

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "softether@1"
	maxFileBytes = 32 << 20 // 32 MiB
	headerMarker = "# Software Configuration File"
)

// ErrNotSoftEtherConfig indicates the input lacks the SoftEther configuration header.
var ErrNotSoftEtherConfig = errors.New("softether: missing '# Software Configuration File' header")

var reCertCN = regexp.MustCompile(`(?i)\bCN\s*=\s*([^,/\r\n;]+)`)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactSoftEtherConfig }

// Detect matches standard SoftEther config filenames or any .cfg file (which is
// subsequently gated by ConfirmContent).
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	switch base {
	case "vpn_server.config", "vpn_bridge.config", "vpn_client.config":
		return true
	}
	return strings.HasSuffix(base, ".cfg")
}

// ConfirmContent checks for the SoftEther "# Software Configuration File" header
// so unrelated .cfg files are never claimed.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < len(headerMarker) || bytes.IndexByte(header, 0x00) >= 0 {
		return false
	}
	trimmed := bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF})
	return bytes.Contains(trimmed, []byte(headerMarker))
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("softether: file exceeds %d bytes", maxFileBytes)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = absPath
	}
	events, err := ParseConfigBytes(data, sourcePath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	raw := make([]model.RawEvidence, 0, len(events))
	for _, ev := range events {
		rec := map[string]any{
			"source":       sourcePath,
			"cascade_name": ev.Extra["cascade_name"],
			"network_dest": ev.NetworkDest,
			"port":         ev.NetworkDestPort,
			"hub_name":     ev.Extra["hub_name"],
			"username":     ev.User,
		}
		if cn := ev.Extra["server_cert_cn"]; cn != "" {
			rec["server_cert_cn"] = cn
		}
		if ip := ev.Extra["virtual_host_ip"]; ip != "" {
			rec["virtual_host_ip"] = ip
		}
		if mac := ev.Extra["virtual_host_mac"]; mac != "" {
			rec["virtual_host_mac"] = mac
		}
		b, _ := json.Marshal(rec)
		raw = append(raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             string(b),
		})
	}
	n := len(events)
	return parsers.ParseResult{
		Events: events,
		Raw:    raw,
		Coverage: &model.ParseCoverage{
			RecordsRead: n,
			Mapped:      n,
			Undated:     n,
		},
	}, nil
}

// ParseConfigBytes parses SoftEther VPN configuration bytes and emits one
// softether_cascade_config event per CascadeList entry. Exported so other
// parsers (such as falconnest@1) can parse decrypted configs in-memory.
func ParseConfigBytes(data []byte, sourcePath string) ([]model.Event, error) {
	trimmed := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if !bytes.Contains(trimmed, []byte(headerMarker)) {
		return nil, ErrNotSoftEtherConfig
	}

	root := parseBlockTree(trimmed)
	fileVHostIP, fileVHostMAC := findVirtualHostFields(root)

	var events []model.Event
	var walk func(b *cfgBlock, virtualHub, hubVHostIP, hubVHostMAC string)
	walk = func(b *cfgBlock, virtualHub, hubVHostIP, hubVHostMAC string) {
		if strings.EqualFold(b.name, "VirtualHUB") {
			for _, hub := range b.children {
				vIP, vMAC := findVirtualHostFields(hub)
				if vIP == "" {
					vIP = hubVHostIP
				}
				if vMAC == "" {
					vMAC = hubVHostMAC
				}
				walk(hub, hub.name, vIP, vMAC)
			}
			return
		}
		if strings.EqualFold(b.name, "CascadeList") {
			for _, cascade := range b.children {
				ev, ok := buildCascadeEvent(cascade, sourcePath, virtualHub, firstNonEmpty(hubVHostIP, fileVHostIP), firstNonEmpty(hubVHostMAC, fileVHostMAC))
				if ok {
					events = append(events, ev)
				}
			}
			return
		}
		for _, ch := range b.children {
			walk(ch, virtualHub, hubVHostIP, hubVHostMAC)
		}
	}

	walk(root, "", fileVHostIP, fileVHostMAC)
	return events, nil
}

type cfgBlock struct {
	name     string
	fields   map[string]string // lowercased key -> value
	children []*cfgBlock
}

func parseBlockTree(data []byte) *cfgBlock {
	root := &cfgBlock{name: "document", fields: map[string]string{}}
	stack := []*cfgBlock{root}
	var pending *cfgBlock

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "{" {
			if pending != nil {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, pending)
				stack = append(stack, pending)
				pending = nil
			}
			continue
		}
		if line == "}" {
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			pending = nil
			continue
		}
		if strings.HasPrefix(line, "declare ") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "declare "))
			openInline := false
			if strings.HasSuffix(rest, "{") {
				openInline = true
				rest = strings.TrimSpace(strings.TrimSuffix(rest, "{"))
			}
			blk := &cfgBlock{name: rest, fields: map[string]string{}}
			if openInline {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, blk)
				stack = append(stack, blk)
				pending = nil
			} else {
				pending = blk
			}
			continue
		}
		// Property line: "<type> <key> <value>" (e.g., "string Hostname 203.0.113.55")
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		key := strings.ToLower(parts[1])
		// Preserve value beyond the second whitespace-separated token.
		val := extractFieldValue(line)
		if val == "$" {
			val = ""
		}
		cur := stack[len(stack)-1]
		if _, exists := cur.fields[key]; !exists || val != "" {
			cur.fields[key] = val
		}
	}
	return root
}

func extractFieldValue(line string) string {
	// Skip <type> and <key> tokens.
	i := 0
	for tok := 0; tok < 2; tok++ {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
	}
	return strings.TrimSpace(line[i:])
}

func collectFieldsRecursive(b *cfgBlock, out map[string]string) {
	for k, v := range b.fields {
		if v != "" {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	for _, ch := range b.children {
		collectFieldsRecursive(ch, out)
	}
}

func findVirtualHostFields(b *cfgBlock) (ip, mac string) {
	if v := b.fields["virtualhostip"]; v != "" {
		ip = v
	}
	if v := b.fields["virtualhostmacaddress"]; v != "" {
		mac = v
	}
	for _, ch := range b.children {
		if strings.EqualFold(ch.name, "CascadeList") {
			continue
		}
		cip, cmac := findVirtualHostFields(ch)
		if ip == "" && cip != "" {
			ip = cip
		}
		if mac == "" && cmac != "" {
			mac = cmac
		}
	}
	return ip, mac
}

func buildCascadeEvent(cascade *cfgBlock, sourcePath, virtualHub, fallbackVHostIP, fallbackVHostMAC string) (model.Event, bool) {
	fields := map[string]string{}
	collectFieldsRecursive(cascade, fields)

	hostname := strings.TrimSpace(fields["hostname"])
	hubName := strings.TrimSpace(fields["hubname"])
	username := strings.TrimSpace(fields["username"])
	serverCertRaw := strings.TrimSpace(fields["servercert"])
	vHostIP := firstNonEmpty(strings.TrimSpace(fields["virtualhostip"]), fallbackVHostIP)
	vHostMAC := firstNonEmpty(strings.TrimSpace(fields["virtualhostmacaddress"]), fallbackVHostMAC)

	port := 0
	if pStr := strings.TrimSpace(fields["port"]); pStr != "" {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
			port = p
		}
	}

	if hostname == "" && hubName == "" && username == "" && serverCertRaw == "" {
		return model.Event{}, false
	}

	extra := map[string]string{
		"cascade_name":    cascade.name,
		"timestamp_basis": "undated configuration snapshot",
	}
	if virtualHub != "" {
		extra["virtual_hub"] = virtualHub
	}
	if hubName != "" {
		extra["hub_name"] = hubName
	}
	if username != "" {
		extra["username"] = username
	}
	if serverCertRaw != "" {
		if cn, subj := parseServerCertCN(serverCertRaw); cn != "" {
			extra["server_cert_cn"] = cn
			if subj != "" {
				extra["server_cert_subject"] = subj
			}
		}
	}
	if vHostIP != "" {
		extra["virtual_host_ip"] = vHostIP
	}
	if vHostMAC != "" {
		extra["virtual_host_mac"] = vHostMAC
	}

	ref := "cascade:" + cascade.name
	if virtualHub != "" {
		ref = "cascade:" + virtualHub + "/" + cascade.name
	}

	return model.Event{
		EventType:       model.EventSoftEtherCascadeConfig,
		ArtifactType:    model.ArtifactSoftEtherConfig,
		Parser:          parserName,
		FilePath:        sourcePath,
		User:            username,
		NetworkDest:     hostname,
		NetworkDestPort: port,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func parseServerCertCN(raw string) (cn string, subject string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	// 1. PEM certificate
	if strings.Contains(raw, "BEGIN CERTIFICATE") {
		if blk, _ := pem.Decode([]byte(raw)); blk != nil {
			if cert, err := x509.ParseCertificate(blk.Bytes); err == nil {
				return cert.Subject.CommonName, cert.Subject.String()
			}
		}
	}
	// 2. Base64 DER certificate (SoftEther "byte ServerCert <base64>")
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if der, err := enc.DecodeString(compact); err == nil && len(der) > 16 {
			if cert, err := x509.ParseCertificate(der); err == nil {
				return cert.Subject.CommonName, cert.Subject.String()
			}
		}
	}
	// 3. Plain text subject string carrying CN=...
	if m := reCertCN.FindStringSubmatch(raw); m != nil {
		return strings.TrimSpace(m[1]), raw
	}
	return "", ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
