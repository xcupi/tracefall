// Package linuxshell parses Linux interactive shell & operator client artifacts
// not covered by bashhistory@1:
//   - Fish shell YAML history (fish_history: "- cmd:" + "when:" epoch UTC)
//   - OpenSSH client config (~/.ssh/config: Host, ProxyCommand, ProxyJump,
//     LocalForward, RemoteForward, DynamicForward SOCKS tunnels)
//   - OpenSSH known_hosts (~/.ssh/known_hosts: unhashed outbound SSH targets)
//
// Secrets/passwords in commands are redacted via cmdsem.Redact; private keys
// are never read or emitted.
package linuxshell

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "linuxshell@1"
	maxFileBytes = 32 << 20
	maxEvents    = 20000
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactLinuxShellHistory }

func (p *Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)
	if base == "fish_history" || base == ".fish_history" {
		return true
	}
	if base == "known_hosts" && (strings.Contains(norm, "/.ssh/") || strings.Contains(norm, "/ssh/")) {
		return true
	}
	if base == "config" && strings.Contains(norm, "/.ssh/") {
		return true
	}
	return false
}

func (p *Parser) ConfirmContent(header []byte) bool {
	s := string(header)
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "- cmd:") {
			return true
		}
		// SSH config directives
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "host ") || strings.HasPrefix(low, "hostname ") ||
			strings.HasPrefix(low, "proxycommand ") || strings.HasPrefix(low, "proxyjump ") ||
			strings.HasPrefix(low, "dynamicforward ") || strings.HasPrefix(low, "localforward ") ||
			strings.HasPrefix(low, "remoteforward ") {
			return true
		}
		// SSH known_hosts entries
		if strings.Contains(t, " ssh-rsa ") || strings.Contains(t, " ssh-ed25519 ") ||
			strings.Contains(t, " ecdsa-sha2-") || strings.Contains(t, " ssh-dss ") {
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
		return parsers.ParseResult{}, fmt.Errorf("linuxshell: file exceeds %d bytes", maxFileBytes)
	}
	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(evPath, "\\", "/")))
	user := inferLinuxUser(evPath)

	switch {
	case base == "fish_history" || base == ".fish_history":
		return p.parseFishHistory(absPath, evPath, user)
	case base == "known_hosts":
		return p.parseKnownHosts(absPath, evPath, user)
	default:
		return p.parseSSHConfig(absPath, evPath, user)
	}
}

func (p *Parser) parseFishHistory(absPath, evPath, user string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	var curCmd string
	var curWhen time.Time
	var curLine int
	flush := func() {
		if curCmd == "" || len(res.Events) >= maxEvents {
			curCmd = ""
			curWhen = time.Time{}
			return
		}
		redacted := cmdsem.Redact(curCmd)
		ref := fmt.Sprintf("fish:line:%d", curLine)
		res.Events = append(res.Events, model.Event{
			Timestamp:       curWhen,
			ArtifactType:    model.ArtifactLinuxShellHistory,
			EventType:       model.EventLinuxShellCommand,
			User:            user,
			FilePath:        evPath,
			CommandLine:     redacted,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"shell_kind": "fish",
				"command":    redacted,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             fmt.Sprintf("- cmd: %s (when=%s)", redacted, curWhen.Format(time.RFC3339)),
		})
		curCmd = ""
		curWhen = time.Time{}
	}

	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		trim := strings.TrimSpace(raw)
		if strings.HasPrefix(trim, "- cmd:") {
			flush()
			curCmd = strings.TrimSpace(strings.TrimPrefix(trim, "- cmd:"))
			curCmd = strings.ReplaceAll(curCmd, `\n`, "\n")
			curLine = lineNo
		} else if strings.HasPrefix(trim, "when:") && curCmd != "" {
			val := strings.TrimSpace(strings.TrimPrefix(trim, "when:"))
			if sec, err := strconv.ParseInt(val, 10, 64); err == nil && sec > 1e8 && sec < 4e9 {
				curWhen = time.Unix(sec, 0).UTC()
			}
		}
	}
	flush()
	return res, sc.Err()
}

func (p *Parser) parseSSHConfig(absPath, evPath, user string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	curHost := "*"
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if len(res.Events) >= maxEvents {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		key := strings.ToLower(parts[0])
		val := strings.Join(parts[1:], " ")
		if key == "host" {
			curHost = val
			continue
		}
		switch key {
		case "hostname", "proxycommand", "proxyjump", "localforward", "remoteforward", "dynamicforward":
			redactedVal := cmdsem.Redact(val)
			ref := fmt.Sprintf("ssh_config:line:%d", lineNo)
			cmd := fmt.Sprintf("Host %s: %s %s", curHost, parts[0], redactedVal)
			dest := ""
			if key == "hostname" {
				dest = redactedVal
			}
			res.Events = append(res.Events, model.Event{
				ArtifactType:    model.ArtifactLinuxShellHistory,
				EventType:       model.EventLinuxShellCommand,
				User:            user,
				FilePath:        evPath,
				NetworkDest:     dest,
				CommandLine:     cmd,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.9,
				Extra: map[string]string{
					"shell_kind":    "ssh_client_config",
					"ssh_host":      curHost,
					"ssh_directive": key,
					"ssh_value":     redactedVal,
				},
			})
			res.Raw = append(res.Raw, model.RawEvidence{
				SourceReference: ref,
				Raw:             cmd,
			})
		}
	}
	return res, sc.Err()
}

func (p *Parser) parseKnownHosts(absPath, evPath, user string) (parsers.ParseResult, error) {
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
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		hostField := fields[0]
		keyType := fields[1]
		if !strings.HasPrefix(keyType, "ssh-") && !strings.HasPrefix(keyType, "ecdsa-") && !strings.HasPrefix(keyType, "sk-") {
			continue
		}
		hashed := strings.HasPrefix(hostField, "|1|")
		ref := fmt.Sprintf("known_hosts:line:%d", lineNo)
		dest := ""
		if !hashed {
			dest = strings.Trim(strings.SplitN(hostField, ",", 2)[0], "[]")
		}
		summary := fmt.Sprintf("SSH known_hosts entry host=%s key_type=%s hashed=%t", hostField, keyType, hashed)
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactLinuxShellHistory,
			EventType:       model.EventLinuxShellCommand,
			User:            user,
			FilePath:        evPath,
			NetworkDest:     dest,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.85,
			Extra: map[string]string{
				"shell_kind":   "ssh_known_hosts",
				"known_host":   hostField,
				"ssh_key_type": keyType,
				"hashed":       fmt.Sprintf("%t", hashed),
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             fmt.Sprintf("%s %s [KEY_TRUNCATED]", hostField, keyType),
		})
	}
	return res, sc.Err()
}

func inferLinuxUser(evPath string) string {
	norm := strings.ReplaceAll(evPath, "\\", "/")
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts); i++ {
		if parts[i] == "root" {
			return "root"
		}
		if (parts[i] == "home" || parts[i] == "Users") && i+1 < len(parts) && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return ""
}
