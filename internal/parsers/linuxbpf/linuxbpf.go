// Package linuxbpf parses Linux eBPF, Netfilter firewall, and open file/socket
// live-response triage exports:
//   - bpftool prog show (--json or text) and bpftool map show -> EventLinuxBPFProgram
//   - iptables-save, ip6tables-save, iptables -L, nft list ruleset -> EventLinuxNetfilterRule
//   - lsof -nP / lsof.txt -> EventLinuxLSOFEntry (deleted binaries, /memfd:*,
//     /dev/shm or /tmp mapped executables, and active TCP/UDP network sockets)
package linuxbpf

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "linuxbpf@1"
	maxFileBytes = 64 << 20
	maxEvents    = 30000
)

var (
	bpfTextProgRe = regexp.MustCompile(`^(\d+):\s+([a-z0-9_]+)\s+(?:name\s+(\S+)\s+)?tag\s+([0-9a-f]{8,16})`)
	bpfLoadedAtRe = regexp.MustCompile(`loaded_at\s+([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[+-][0-9]{4}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)`)
	bpfUIDRe      = regexp.MustCompile(`\buid\s+(\d+)`)
	lsofHeaderRe  = regexp.MustCompile(`^COMMAND\s+PID\s+(?:TID\s+)?USER\s+FD\s+TYPE\s+DEVICE\s+SIZE/OFF\s+NODE\s+NAME`)
	ipv4PortRe    = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}):(\d+)`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactLinuxBPFFirewall }

func (p *Parser) Detect(relPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, "\\", "/")))
	switch {
	case strings.HasPrefix(base, "bpftool") && (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".log")):
		return true
	case base == "iptables-save" || base == "ip6tables-save" || base == "iptables.rules" || base == "rules.v4" || base == "rules.v6":
		return true
	case (strings.HasPrefix(base, "iptables") || strings.HasPrefix(base, "ip6tables") || strings.HasPrefix(base, "nftables") || strings.HasPrefix(base, "nft_")) && (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".rules") || strings.HasSuffix(base, ".conf")):
		return true
	case base == "nftables.conf":
		return true
	case (base == "lsof.txt" || (strings.HasPrefix(base, "lsof_") && strings.HasSuffix(base, ".txt"))):
		return true
	}
	return false
}

func (p *Parser) ConfirmContent(header []byte) bool {
	s := strings.TrimSpace(string(header))
	if s == "" {
		return false
	}
	// JSON bpftool prog show
	if strings.HasPrefix(s, "[") && strings.Contains(s, `"type"`) && strings.Contains(s, `"tag"`) {
		return true
	}
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if bpfTextProgRe.MatchString(t) {
			return true
		}
		if lsofHeaderRe.MatchString(t) {
			return true
		}
		if strings.HasPrefix(t, "*filter") || strings.HasPrefix(t, "*nat") || strings.HasPrefix(t, "*mangle") ||
			strings.HasPrefix(t, "*raw") || strings.HasPrefix(t, "Chain INPUT ") || strings.HasPrefix(t, "Chain OUTPUT ") ||
			strings.HasPrefix(t, "Chain PREROUTING ") || strings.HasPrefix(t, "table inet ") || strings.HasPrefix(t, "table ip ") ||
			strings.HasPrefix(t, "-A ") || strings.HasPrefix(t, ":INPUT ") {
			return true
		}
	}
	return false
}

func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("linuxbpf: file exceeds %d bytes", maxFileBytes)
	}
	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(evPath, "\\", "/")))

	switch {
	case strings.HasPrefix(base, "bpftool"):
		return p.parseBPFTool(absPath, evPath)
	case strings.HasPrefix(base, "lsof"):
		return p.parseLSOF(absPath, evPath)
	default:
		return p.parseNetfilter(absPath, evPath)
	}
}

func (p *Parser) parseBPFTool(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		return p.parseBPFToolJSON([]byte(trimmed), evPath)
	}
	return p.parseBPFToolText(trimmed, evPath)
}

func (p *Parser) parseBPFToolJSON(raw []byte, evPath string) (parsers.ParseResult, error) {
	var progs []struct {
		ID       int    `json:"id"`
		Type     string `json:"type"`
		Name     string `json:"name"`
		Tag      string `json:"tag"`
		GPL      bool   `json:"gpl_compatible"`
		LoadedAt int64  `json:"loaded_at"`
		UID      int    `json:"uid"`
		BTFID    int    `json:"btf_id"`
		PIDs     []struct {
			PID  int    `json:"pid"`
			Comm string `json:"comm"`
		} `json:"pids"`
	}
	if err := json.Unmarshal(raw, &progs); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("bpftool json: %w", err)
	}
	var res parsers.ParseResult
	for i, pr := range progs {
		if len(res.Events) >= maxEvents {
			break
		}
		var ts time.Time
		if pr.LoadedAt > 1e8 && pr.LoadedAt < 4e9 {
			ts = time.Unix(pr.LoadedAt, 0).UTC()
		}
		var procName string
		var pid int64
		if len(pr.PIDs) > 0 {
			procName = pr.PIDs[0].Comm
			pid = int64(pr.PIDs[0].PID)
		}
		ref := fmt.Sprintf("bpftool:json:%d:id:%d", i, pr.ID)
		summary := fmt.Sprintf("eBPF prog id=%d type=%s name=%q tag=%s uid=%d gpl=%t btf_id=%d",
			pr.ID, pr.Type, pr.Name, pr.Tag, pr.UID, pr.GPL, pr.BTFID)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactLinuxBPFFirewall,
			EventType:       model.EventLinuxBPFProgram,
			ProcessName:     procName,
			PID:             pid,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"triage_kind":   "bpftool_prog",
				"bpf_id":        strconv.Itoa(pr.ID),
				"bpf_type":      pr.Type,
				"bpf_name":      pr.Name,
				"bpf_tag":       pr.Tag,
				"bpf_uid":       strconv.Itoa(pr.UID),
				"bpf_gpl":       fmt.Sprintf("%t", pr.GPL),
				"bpf_btf_id":    strconv.Itoa(pr.BTFID),
				"evidence_kind": "live_response",
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, nil
}

func (p *Parser) parseBPFToolText(content, evPath string) (parsers.ParseResult, error) {
	var res parsers.ParseResult
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	type curProg struct {
		id, ptype, name, tag, uid string
		ts                        time.Time
		lineNo                    int
		rawLines                  []string
	}
	var cur *curProg
	flush := func() {
		if cur == nil || len(res.Events) >= maxEvents {
			cur = nil
			return
		}
		ref := fmt.Sprintf("bpftool:line:%d:id:%s", cur.lineNo, cur.id)
		summary := fmt.Sprintf("eBPF prog id=%s type=%s name=%q tag=%s uid=%s", cur.id, cur.ptype, cur.name, cur.tag, cur.uid)
		res.Events = append(res.Events, model.Event{
			Timestamp:       cur.ts,
			ArtifactType:    model.ArtifactLinuxBPFFirewall,
			EventType:       model.EventLinuxBPFProgram,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"triage_kind":   "bpftool_prog",
				"bpf_id":        cur.id,
				"bpf_type":      cur.ptype,
				"bpf_name":      cur.name,
				"bpf_tag":       cur.tag,
				"bpf_uid":       cur.uid,
				"evidence_kind": "live_response",
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: strings.Join(cur.rawLines, " | ")})
		cur = nil
	}

	for i, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" {
			continue
		}
		if m := bpfTextProgRe.FindStringSubmatch(trim); len(m) == 5 {
			flush()
			cur = &curProg{
				id:       m[1],
				ptype:    m[2],
				name:     m[3],
				tag:      m[4],
				lineNo:   i + 1,
				rawLines: []string{trim},
			}
			continue
		}
		if cur != nil {
			cur.rawLines = append(cur.rawLines, trim)
			if lm := bpfLoadedAtRe.FindStringSubmatch(trim); len(lm) == 2 {
				for _, layout := range []string{"2006-01-02T15:04:05-0700", time.RFC3339} {
					if ts, err := time.Parse(layout, lm[1]); err == nil {
						cur.ts = ts.UTC()
						break
					}
				}
			}
			if um := bpfUIDRe.FindStringSubmatch(trim); len(um) == 2 {
				cur.uid = um[1]
			}
		}
	}
	flush()
	return res, nil
}

func (p *Parser) parseNetfilter(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	curTable := "filter"
	curChain := ""
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if len(res.Events) >= maxEvents {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || line == "COMMIT" {
			continue
		}
		if strings.HasPrefix(line, "*") && !strings.Contains(line, " ") {
			curTable = strings.TrimPrefix(line, "*")
			continue
		}
		if strings.HasPrefix(line, "table ") {
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				curTable = parts[1] + ":" + parts[2]
			}
			continue
		}
		if strings.HasPrefix(line, "chain ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				curChain = parts[1]
			}
			continue
		}
		if strings.HasPrefix(line, "Chain ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				curChain = parts[1]
			}
		}

		// Record policies, explicit rules (-A/-I), and nftables action rules.
		isPolicy := strings.HasPrefix(line, ":") || strings.Contains(line, "(policy ") || strings.Contains(line, "policy accept") || strings.Contains(line, "policy drop")
		isRule := strings.HasPrefix(line, "-A ") || strings.HasPrefix(line, "-I ") ||
			strings.Contains(line, "redirect") || strings.Contains(line, "dnat") ||
			strings.Contains(line, "masquerade") || strings.Contains(line, "accept") ||
			strings.Contains(line, "drop") || strings.Contains(line, "REDIRECT") ||
			strings.Contains(line, "DNAT") || strings.Contains(line, "ACCEPT") || strings.Contains(line, "DROP")
		if !isPolicy && !isRule {
			continue
		}

		chain := curChain
		if strings.HasPrefix(line, "-A ") || strings.HasPrefix(line, "-I ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				chain = parts[1]
			}
		} else if strings.HasPrefix(line, ":") {
			parts := strings.Fields(strings.TrimPrefix(line, ":"))
			if len(parts) >= 1 {
				chain = parts[0]
			}
		}
		ref := fmt.Sprintf("netfilter:line:%d", lineNo)
		redacted := cmdsem.Redact(line)
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactLinuxBPFFirewall,
			EventType:       model.EventLinuxNetfilterRule,
			FilePath:        evPath,
			CommandLine:     redacted,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"triage_kind":   "netfilter_rule",
				"rule_table":    curTable,
				"rule_chain":    chain,
				"is_policy":     fmt.Sprintf("%t", isPolicy),
				"evidence_kind": "live_response",
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: redacted})
	}
	return res, sc.Err()
}

func (p *Parser) parseLSOF(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if len(res.Events) >= maxEvents {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || lsofHeaderRe.MatchString(line) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		comm := fields[0]
		pid, _ := strconv.ParseInt(fields[1], 10, 64)
		// Handle optional TID column when lsof includes threads.
		userIdx := 2
		if _, err := strconv.Atoi(fields[2]); err == nil && len(fields) >= 10 {
			userIdx = 3
		}
		user := fields[userIdx]
		fd := fields[userIdx+1]
		ftype := fields[userIdx+2]
		name := strings.Join(fields[userIdx+6:], " ")
		lowName := strings.ToLower(name)

		isDeleted := strings.Contains(lowName, "(deleted)")
		isMemfd := strings.Contains(lowName, "/memfd:") || strings.Contains(lowName, "memfd:")
		isTempExec := (fd == "txt" || fd == "mem") && (strings.HasPrefix(lowName, "/tmp/") || strings.HasPrefix(lowName, "/dev/shm/") || strings.HasPrefix(lowName, "/var/tmp/"))
		isSocket := ftype == "IPv4" || ftype == "IPv6" || strings.Contains(name, "->") || strings.Contains(name, "(LISTEN)") || strings.Contains(name, "(ESTABLISHED)")
		if !isDeleted && !isMemfd && !isTempExec && !isSocket {
			continue
		}

		var srcIP, dstIP string
		var dstPort int
		if isSocket {
			if lhs, rhs, ok := strings.Cut(name, "->"); ok {
				if m := ipv4PortRe.FindStringSubmatch(lhs); len(m) == 3 {
					srcIP = m[1]
				}
				if m := ipv4PortRe.FindStringSubmatch(rhs); len(m) == 3 {
					dstIP = m[1]
					dstPort, _ = strconv.Atoi(m[2])
				}
			}
		}
		ref := fmt.Sprintf("lsof:line:%d:pid:%d", lineNo, pid)
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactLinuxBPFFirewall,
			EventType:       model.EventLinuxLSOFEntry,
			User:            user,
			ProcessName:     comm,
			PID:             pid,
			FilePath:        name,
			NetworkSource:   srcIP,
			NetworkDest:     dstIP,
			NetworkDestPort: dstPort,
			CommandLine:     fmt.Sprintf("lsof %s (pid=%d user=%s fd=%s type=%s) %s", comm, pid, user, fd, ftype, name),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"triage_kind":   "lsof_entry",
				"fd":            fd,
				"file_type":     ftype,
				"deleted":       fmt.Sprintf("%t", isDeleted),
				"memfd":         fmt.Sprintf("%t", isMemfd),
				"temp_exec":     fmt.Sprintf("%t", isTempExec),
				"is_socket":     fmt.Sprintf("%t", isSocket),
				"evidence_kind": "live_response",
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: line})
	}
	return res, sc.Err()
}
