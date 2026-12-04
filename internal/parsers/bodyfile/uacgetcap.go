package bodyfile

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// EventLinuxFileCapability is emitted for each binary listed in UAC
	// system/getcap.txt with POSIX file capabilities.
	EventLinuxFileCapability = "linux_file_capability"
)

var (
	// dangerousLinuxCapabilities lists high-risk POSIX capabilities that enable
	// local privilege escalation, arbitrary file read/write, process injection,
	// or kernel module loading.
	dangerousLinuxCapabilities = map[string]bool{
		"cap_setuid":          true,
		"cap_setgid":          true,
		"cap_dac_override":    true,
		"cap_dac_read_search": true,
		"cap_sys_admin":       true,
		"cap_sys_ptrace":      true,
		"cap_sys_module":      true,
	}

	// capabilityGTFOBins lists standard Linux utilities and interpreters that
	// can directly abuse POSIX file capabilities for privilege escalation.
	capabilityGTFOBins = map[string]bool{
		"gdb":       true,
		"python":    true,
		"python2":   true,
		"python3":   true,
		"perl":      true,
		"ruby":      true,
		"php":       true,
		"node":      true,
		"lua":       true,
		"vim":       true,
		"vim.basic": true,
		"vim.tiny":  true,
		"nvim":      true,
		"rvim":      true,
		"rview":     true,
		"view":      true,
		"nano":      true,
		"tar":       true,
		"find":      true,
		"awk":       true,
		"gawk":      true,
		"mawk":      true,
		"nawk":      true,
		"env":       true,
		"bash":      true,
		"sh":        true,
		"dash":      true,
		"zsh":       true,
		"ksh":       true,
		"csh":       true,
		"busybox":   true,
		"tclsh":     true,
		"wish":      true,
		"less":      true,
		"more":      true,
		"cp":        true,
		"mv":        true,
		"dd":        true,
		"cat":       true,
		"head":      true,
		"tail":      true,
		"sed":       true,
		"openssl":   true,
		"socat":     true,
		"nc":        true,
		"ncat":      true,
		"netcat":    true,
		"rsync":     true,
		"scp":       true,
		"ssh":       true,
		"curl":      true,
		"wget":      true,
		"strace":    true,
		"ltrace":    true,
		"capsh":     true,
		"chroot":    true,
		"docker":    true,
		"mount":     true,
		"umount":    true,
		"git":       true,
		"gcc":       true,
		"cc":        true,
		"make":      true,
		"java":      true,
		"nice":      true,
		"nohup":     true,
		"ionice":    true,
		"taskset":   true,
		"timeout":   true,
		"watch":     true,
		"xargs":     true,
		"zip":       true,
		"unzip":     true,
		"gzip":      true,
		"bzip2":     true,
		"xz":        true,
		"7z":        true,
		"base64":    true,
		"xxd":       true,
		"od":        true,
		"sqlite3":   true,
		"jq":        true,
	}

	capClauseRe = regexp.MustCompile(`(?i)^([a-z0-9_,]+)?([=+-])([eip]+)$`)
)

func parseUACGetcapFile(absPath, sourcePath string) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxSpecialBitsFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("uacspecialbits: getcap file exceeds %d bytes", maxSpecialBitsFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	br := bufio.NewReaderSize(f, 32<<10)
	lineNo := 0

	const claimNote = "UAC getcap inventory records POSIX file capabilities at acquisition time, not when capabilities were assigned or exercised."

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
		binPath, capSpec, capNames, allCaps, ok := parseGetcapLine(trimmed)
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

		dangerous := collectDangerousCaps(capNames, allCaps)
		hasDangerous := len(dangerous) > 0
		gtfo := isCapabilityGTFOBin(binPath)

		extra := map[string]string{
			"file_path":         clip(binPath, maxFieldLen),
			"capabilities":      clip(capSpec, maxFieldLen),
			"has_dangerous_cap": strconv.FormatBool(hasDangerous),
			"is_gtfobin":        strconv.FormatBool(gtfo),
			"source_path":       sourcePath,
			"line_number":       strconv.Itoa(lineNo),
			"timestamp_known":   "false",
			"timestamp_basis":   claimNote,
		}
		if len(capNames) > 0 {
			extra["capability_names"] = strings.Join(capNames, ",")
		} else if allCaps {
			extra["capability_names"] = "all"
		}
		if hasDangerous {
			extra["dangerous_caps"] = strings.Join(dangerous, ",")
		}

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       EventLinuxFileCapability,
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
			"source_path":       sourcePath,
			"line_number":       lineNo,
			"file_path":         binPath,
			"capabilities":      capSpec,
			"capability_names":  capNames,
			"has_dangerous_cap": hasDangerous,
			"dangerous_caps":    dangerous,
			"is_gtfobin":        gtfo,
			"raw_line":          clip(trimmed, 4096),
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

// parseGetcapLine parses both modern libcap (>=2.41) and legacy libcap (<2.41)
// getcap output formats:
//   - "/usr/bin/gdb cap_setgid,cap_setuid=ep"
//   - "/usr/bin/python3 = cap_setuid+ep"
//   - "/usr/bin/perl = cap_setuid+ep cap_dac_read_search+ep"
//   - "/usr/bin/node =ep"
func parseGetcapLine(line string) (binPath, capSpec string, capNames []string, allCaps bool, ok bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "/") {
		return "", "", nil, false, false
	}

	var pathPart, capPart string
	if idx := strings.Index(trimmed, " = "); idx > 0 {
		pathPart = strings.TrimSpace(trimmed[:idx])
		capPart = strings.TrimSpace(trimmed[idx+3:])
	} else {
		// Walk whitespace-separated tokens from the right to collect capability clauses
		// so paths containing spaces are preserved cleanly.
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			return "", "", nil, false, false
		}
		capStart := len(fields)
		for i := len(fields) - 1; i >= 1; i-- {
			if isCapabilityClause(fields[i]) {
				capStart = i
			} else {
				break
			}
		}
		if capStart == len(fields) {
			return "", "", nil, false, false
		}
		capPart = strings.Join(fields[capStart:], " ")
		// Recover original path substring before the first capability clause.
		if cut := strings.LastIndex(trimmed, fields[capStart]); cut > 0 {
			pathPart = strings.TrimSpace(trimmed[:cut])
		} else {
			pathPart = strings.Join(fields[:capStart], " ")
		}
	}

	if pathPart == "" || !strings.HasPrefix(pathPart, "/") || pathPart == "/" || capPart == "" {
		return "", "", nil, false, false
	}

	// Parse individual capability clauses.
	seen := map[string]bool{}
	validClauses := 0
	for _, tok := range strings.Fields(capPart) {
		m := capClauseRe.FindStringSubmatch(tok)
		if m == nil {
			continue
		}
		validClauses++
		namesPart := strings.ToLower(m[1])
		op := m[2]
		if namesPart == "" || namesPart == "all" {
			if op == "=" || op == "+" {
				allCaps = true
			}
			continue
		}
		for _, rawName := range strings.Split(namesPart, ",") {
			name := strings.TrimSpace(rawName)
			if name == "" {
				continue
			}
			if name == "all" {
				if op == "=" || op == "+" {
					allCaps = true
				}
				continue
			}
			if !strings.HasPrefix(name, "cap_") {
				name = "cap_" + name
			}
			if !seen[name] {
				seen[name] = true
				capNames = append(capNames, name)
			}
		}
	}
	if validClauses == 0 {
		return "", "", nil, false, false
	}

	sort.Strings(capNames)
	pathPart = strings.ReplaceAll(pathPart, `\`, "/")
	return pathPart, capPart, capNames, allCaps, true
}

func isCapabilityClause(tok string) bool {
	return capClauseRe.MatchString(strings.TrimSpace(tok))
}

func collectDangerousCaps(capNames []string, allCaps bool) []string {
	if allCaps {
		return []string{"all"}
	}
	var out []string
	for _, c := range capNames {
		if dangerousLinuxCapabilities[c] {
			out = append(out, c)
		}
	}
	return out
}

func isCapabilityGTFOBin(binPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(binPath, `\`, "/")))
	if capabilityGTFOBins[base] {
		return true
	}
	for _, pref := range []string{"python3.", "python2.", "perl5.", "ruby", "php7.", "php8.", "lua5."} {
		if strings.HasPrefix(base, pref) {
			return true
		}
	}
	return false
}
