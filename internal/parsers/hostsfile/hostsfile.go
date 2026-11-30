// Package hostsfile parses static system hostname-to-IP override files
// (Windows C:\Windows\System32\drivers\etc\hosts and Unix /etc/hosts).
//
// # Forensic semantics
//
// A hosts file is a static configuration snapshot with no per-entry timestamps.
// Emitted events carry a zero Timestamp (file modification time is never
// fabricated as an edit instant). Stock OS loopback mappings are retained in
// the timeline with hosts_baseline="true" so downstream detection rules alert
// only on genuine DNS hijacks or security-domain sinkholing.
package hostsfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "hostsfile@1"
	maxFileBytes = 2 << 20 // 2 MiB
	maxEntries   = 10_000
)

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
func (Parser) ArtifactType() string { return model.ArtifactHostsFile }

// Detect strictly matches system hosts file paths (drivers/etc/hosts or
// /etc/hosts) so unrelated files named "hosts" in random directories are never
// misclassified.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	return norm == "etc/hosts" ||
		norm == "drivers/etc/hosts" ||
		strings.HasSuffix(norm, "/etc/hosts") ||
		strings.HasSuffix(norm, "/drivers/etc/hosts")
}

// ConfirmContent rejects binary, non-UTF-8, HTML, XML, or JSON content.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	body := bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF})
	validUTF8 := false
	for trim := 0; trim <= 3 && trim <= len(body); trim++ {
		if utf8.Valid(body[:len(body)-trim]) {
			validUTF8 = true
			break
		}
	}
	if !validUTF8 {
		return false
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "<") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false
	}
	// Require at least one comment line or valid "<IP> <host>" mapping line.
	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			return true
		}
		if bodyPart, _, _ := strings.Cut(line, "#"); bodyPart != "" {
			fields := strings.Fields(bodyPart)
			if len(fields) >= 2 && net.ParseIP(fields[0]) != nil {
				return true
			}
		}
	}
	return false
}

// Parse parses a hosts file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses all active IP-to-hostname mappings in a hosts file.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("hostsfile: file exceeds %d bytes", maxFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	text := string(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))

	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}

	var out parsers.ParseResult
	emitted := 0
	for idx, rawLine := range strings.Split(text, "\n") {
		if emitted >= maxEntries {
			break
		}
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		body, comment, _ := strings.Cut(line, "#")
		fields := strings.Fields(body)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		ipStr := ip.String()
		primaryHost := strings.ToLower(strings.TrimSpace(fields[1]))
		if primaryHost == "" {
			continue
		}
		aliases := make([]string, 0, len(fields)-2)
		allHosts := make([]string, 0, len(fields)-1)
		allHosts = append(allHosts, primaryHost)
		for _, a := range fields[2:] {
			al := strings.ToLower(strings.TrimSpace(a))
			if al != "" {
				aliases = append(aliases, al)
				allHosts = append(allHosts, al)
			}
		}

		isLoopback := ip.IsLoopback() || ip.IsUnspecified()
		baseline := isBaselineHostsEntry(ipStr, allHosts)
		lineNo := idx + 1
		ref := fmt.Sprintf("hosts:%s:line:%d", filepath.Base(sourcePath), lineNo)

		extra := map[string]string{
			"hosts_file":       sourcePath,
			"hostname":         primaryHost,
			"all_hostnames":    strings.Join(allHosts, " "),
			"is_loopback":      strconv.FormatBool(isLoopback),
			"hosts_baseline":   strconv.FormatBool(baseline),
			"line_number":      strconv.Itoa(lineNo),
			"timestamp_known":  "false",
			"timestamp_basis":  "Static hosts configuration file; per-entry modification times are not recorded",
			"evidence_meaning": "Static local hostname-to-IP override in the system hosts file; overrides DNS resolution on this host.",
		}
		if len(aliases) > 0 {
			extra["aliases"] = strings.Join(aliases, " ")
		}
		if c := strings.TrimSpace(comment); c != "" {
			if len(c) > 256 {
				c = c[:256]
			}
			extra["comment"] = c
		}

		ev := model.Event{
			EventType:       model.EventHostsEntry,
			NetworkDest:     ipStr,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactHostsFile,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(map[string]any{
			"hosts_file":  sourcePath,
			"line_number": lineNo,
			"ip":          ipStr,
			"hostnames":   allHosts,
			"comment":     strings.TrimSpace(comment),
			"baseline":    baseline,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
		emitted++
	}

	return out, nil
}

var stockLoopbackHosts = map[string]bool{
	"localhost":                  true,
	"localhost.localdomain":      true,
	"localhost4":                 true,
	"localhost4.localdomain4":    true,
	"localhost6":                 true,
	"localhost6.localdomain6":    true,
	"ip6-localhost":              true,
	"ip6-loopback":               true,
	"ip6-localnet":               true,
	"ip6-mcastprefix":            true,
	"ip6-allnodes":               true,
	"ip6-allrouters":             true,
	"broadcasthost":              true,
	"host.docker.internal":       true,
	"gateway.docker.internal":    true,
	"kubernetes.docker.internal": true,
}

func isBaselineHostsEntry(ip string, hostnames []string) bool {
	// Standard multicast/IPv6 localnet rows shipped in /etc/hosts.
	switch ip {
	case "fe00::", "ff00::", "ff02::1", "ff02::2":
		return true
	}
	// Standard Debian/Ubuntu 127.0.1.1 <short-machine-name> (single-label non-FQDN)
	// or localhost aliases.
	if ip == "127.0.1.1" && len(hostnames) <= 2 {
		allSimple := true
		for _, h := range hostnames {
			if strings.Contains(h, ".com") || strings.Contains(h, ".net") || strings.Contains(h, ".org") || strings.Contains(h, ".io") {
				allSimple = false
			}
		}
		if allSimple {
			return true
		}
	}
	if ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" {
		for _, h := range hostnames {
			if !stockLoopbackHosts[h] {
				return false
			}
		}
		return true
	}
	return false
}
