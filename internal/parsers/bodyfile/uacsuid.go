package bodyfile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// UACSpecialBitsParserName identifies the UAC SUID/SGID companion parser.
	UACSpecialBitsParserName = "uacspecialbits@1"

	// EventLinuxSUIDBinary is emitted for each binary listed in UAC system/suid.txt.
	EventLinuxSUIDBinary = "linux_suid_binary"

	// EventLinuxSGIDBinary is emitted for each binary listed in UAC system/sgid.txt.
	EventLinuxSGIDBinary = "linux_sgid_binary"

	maxSpecialBitsFileBytes = 8 << 20
	maxSpecialBitsEvents    = 50_000
)

var (
	standardSystemBinPrefixes = []string{
		"/usr/bin/",
		"/bin/",
		"/usr/sbin/",
		"/sbin/",
		"/usr/lib/",
		"/lib/",
		"/usr/libexec/",
	}

	// standardUbuntuSpecialBitBinaries lists stock Ubuntu/Debian SUID/SGID helpers.
	// Any binary outside this set — or located outside standard system bin/lib
	// directories — is flagged as a non-standard special-bit binary.
	standardUbuntuSpecialBitBinaries = map[string]bool{
		"sudo":                      true,
		"su":                        true,
		"passwd":                    true,
		"mount":                     true,
		"umount":                    true,
		"mount.nfs":                 true,
		"chsh":                      true,
		"chfn":                      true,
		"newgrp":                    true,
		"gpasswd":                   true,
		"pkexec":                    true,
		"ksu":                       true,
		"fusermount":                true,
		"fusermount3":               true,
		"dbus-daemon-launch-helper": true,
		"ssh-keysign":               true,
		"polkit-agent-helper-1":     true,
		"unix_chkpwd":               true,
		"crontab":                   true,
		"chage":                     true,
		"expiry":                    true,
		"wall":                      true,
		"write":                     true,
		"bsd-write":                 true,
		"pam_extrausers_chkpwd":     true,
		"snap-confine":              true,
		"ssh-agent":                 true,
		"xorg.wrap":                 true,
		"vmware-user-suid-wrapper":  true,
		"pppd":                      true,
	}
)

// UACSpecialBitsParser parses UAC triage bundle system/suid.txt and
// system/sgid.txt inventories.
type UACSpecialBitsParser struct{}

var (
	_ parsers.ArtifactParser   = (*UACSpecialBitsParser)(nil)
	_ parsers.ContextualParser = (*UACSpecialBitsParser)(nil)
	_ parsers.ContentConfirmer = (*UACSpecialBitsParser)(nil)
)

// NewUACSpecialBitsParser returns a new UAC SUID/SGID parser instance.
func NewUACSpecialBitsParser() *UACSpecialBitsParser { return &UACSpecialBitsParser{} }

func (*UACSpecialBitsParser) Name() string         { return UACSpecialBitsParserName }
func (*UACSpecialBitsParser) ArtifactType() string { return model.ArtifactLinuxLiveResponse }

// Detect matches UAC triage paths ending in system/suid.txt, system/sgid.txt,
// or system/getcap.txt.
func (*UACSpecialBitsParser) Detect(relPath string) bool {
	return classifySpecialBitsKind(relPath) != ""
}

// ConfirmContent verifies the file is valid UTF-8 text containing at least one
// absolute Unix path entry.
func (*UACSpecialBitsParser) ConfirmContent(header []byte) bool {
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
	for _, rawLine := range strings.Split(string(body), "\n") {
		if _, ok := extractSpecialBitPath(rawLine); ok {
			return true
		}
	}
	return false
}

func classifySpecialBitsKind(relPath string) string {
	p := "/" + strings.TrimLeft(strings.ToLower(strings.ReplaceAll(relPath, `\`, "/")), "/")
	switch {
	case strings.HasSuffix(p, "/system/suid.txt"):
		return "suid"
	case strings.HasSuffix(p, "/system/sgid.txt"):
		return "sgid"
	case strings.HasSuffix(p, "/system/getcap.txt"):
		return "getcap"
	default:
		return ""
	}
}

// Parse parses a UAC system/suid.txt or system/sgid.txt file without context.
func (p *UACSpecialBitsParser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a UAC system/suid.txt or system/sgid.txt file using
// EvidencePath (when provided) to determine SUID vs SGID classification.
func (p *UACSpecialBitsParser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	sourcePath := strings.ReplaceAll(strings.TrimSpace(ctx.EvidencePath), `\`, "/")
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}
	kind := classifySpecialBitsKind(sourcePath)
	if kind == "" {
		kind = classifySpecialBitsKind(absPath)
	}
	if kind == "" {
		return parsers.ParseResult{}, fmt.Errorf("uacspecialbits: unrecognized path %q", sourcePath)
	}
	if kind == "getcap" {
		return parseUACGetcapFile(absPath, sourcePath)
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxSpecialBitsFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("uacspecialbits: file exceeds %d bytes", maxSpecialBitsFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	evType := EventLinuxSUIDBinary
	if kind == "sgid" {
		evType = EventLinuxSGIDBinary
	}

	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	br := bufio.NewReaderSize(f, 32<<10)
	lineNo := 0

	const claimNote = "UAC special-bits inventory records binaries with SUID/SGID permissions at acquisition time, not installation or execution timestamps."

	for {
		rawLine, readErr := br.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			cov.RecordsFailed++
			out.Coverage = cov
			return out, readErr
		}
		if rawLine == "" && readErr == io.EOF {
			break
		}
		lineNo++
		line := strings.TrimRight(rawLine, "\r\n")
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if readErr == io.EOF {
				break
			}
			continue
		}

		cov.RecordsRead++
		binPath, ok := extractSpecialBitPath(trimmed)
		if !ok {
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}
		if len(out.Events) >= maxSpecialBitsEvents {
			cov.LimitReached = true
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}

		nonStandard := !isStandardSpecialBitBinary(binPath)
		extra := map[string]string{
			"special_bit":     kind,
			"source_path":     sourcePath,
			"line_number":     strconv.Itoa(lineNo),
			"timestamp_known": "false",
			"timestamp_basis": claimNote,
		}
		if kind == "suid" {
			extra["is_suid"] = "true"
		} else {
			extra["is_sgid"] = "true"
		}
		if nonStandard {
			extra["non_standard_special_bit"] = "true"
			extra["anti_forensic_flag"] = "suspicious_suid"
			if kind == "suid" {
				extra["suspicious_suid"] = "true"
			} else {
				extra["suspicious_sgid"] = "true"
			}
		}

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       evType,
			ProcessName:     path.Base(binPath),
			ProcessPath:     clip(binPath, maxFieldLen),
			FilePath:        clip(binPath, maxFieldLen),
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          UACSpecialBitsParserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}

		rawJSON, _ := json.Marshal(map[string]any{
			"source_path":  sourcePath,
			"line_number":  lineNo,
			"special_bit":  kind,
			"binary_path":  binPath,
			"non_standard": nonStandard,
			"raw_line":     clip(trimmed, 4096),
		})

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(rawJSON),
		})
		cov.Mapped++
		cov.Undated++

		if readErr == io.EOF {
			break
		}
	}

	out.Coverage = cov
	return out, nil
}

// extractSpecialBitPath extracts an absolute Unix binary path from either
// plain find output ("/usr/bin/sudo") or ls -l / find -ls output
// ("-rwsr-xr-x 1 root root 232416 Jan 1 00:00 /usr/bin/sudo").
func extractSpecialBitPath(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false
	}
	// Ignore find stderr messages like "find: '/proc/...': Permission denied".
	if strings.HasPrefix(trimmed, "find:") {
		return "", false
	}

	candidate := ""
	if strings.HasPrefix(trimmed, "/") {
		candidate = trimmed
	} else if idx := strings.Index(trimmed, " /"); idx > 0 {
		// Only accept ls -l / find -ls lines that start with mode or inode digits.
		first := trimmed[0]
		if first == '-' || first == 'l' || first == 'd' || (first >= '0' && first <= '9') {
			candidate = strings.TrimSpace(trimmed[idx+1:])
		}
	}
	if candidate == "" || !strings.HasPrefix(candidate, "/") {
		return "", false
	}
	if arrow := strings.Index(candidate, " -> "); arrow > 0 {
		candidate = strings.TrimSpace(candidate[:arrow])
	}
	candidate = strings.ReplaceAll(candidate, `\`, "/")
	if candidate == "/" {
		return "", false
	}
	return candidate, true
}

func isStandardSpecialBitBinary(binPath string) bool {
	norm := "/" + strings.TrimLeft(strings.ReplaceAll(binPath, `\`, "/"), "/")
	lp := strings.ToLower(norm)
	if strings.HasPrefix(lp, "/snap/core") {
		return true
	}
	if lp == "/usr/libexec/polkit-agent-helper-1" ||
		strings.HasPrefix(lp, "/usr/lib/policykit-1/") ||
		strings.HasPrefix(lp, "/usr/lib/polkit-1/") {
		return true
	}
	if !hasAnyPrefix(lp, standardSystemBinPrefixes) {
		return false
	}
	base := strings.ToLower(path.Base(norm))
	if strings.HasPrefix(base, "camel-lock-helper-") {
		return true
	}
	return standardUbuntuSpecialBitBinaries[base]
}
