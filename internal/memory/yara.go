package memory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Environment variables configuring optional custom YARA rules for Volatility's
// windows.vadyarascan.VadYaraScan plugin.
const (
	EnvYARARules    = "TRACEFALL_YARA_RULES"
	EnvYARARulesDir = "TRACEFALL_YARA_RULES_DIR"
)

// Hard bounds on custom YARA rule loading so an analyst-supplied directory can
// never exhaust memory or cause unbounded Volatility rule compilation.
const (
	MaxCustomYARAFiles = 32
	MaxCustomYARABytes = 2 << 20 // 2 MiB total across all loaded rule files
	maxCustomYARADepth = 4
)

// YARARuleFile is one validated YARA rule source file loaded from disk.
type YARARuleFile struct {
	Path    string
	Name    string
	Content string
	Size    int64
}

// YARARuleSet is the bounded collection of custom YARA files loaded by
// LoadCustomYARAFiles.
type YARARuleSet struct {
	Files      []YARARuleFile
	TotalBytes int64
	Truncated  bool
	Notes      []string
}

// Combined concatenates all loaded rule files into a single YARA source
// document suitable for passing to Volatility's --yara-file argument.
func (rs YARARuleSet) Combined() string {
	if len(rs.Files) == 0 {
		return ""
	}
	var b strings.Builder
	for i, f := range rs.Files {
		if i > 0 {
			b.WriteString("\n\n")
		}
		fmt.Fprintf(&b, "// source: %s\n", f.Name)
		b.WriteString(strings.TrimSpace(f.Content))
		b.WriteByte('\n')
	}
	return b.String()
}

// ConfiguredYARARulesPath returns the configured YARA rules file or directory
// from TRACEFALL_YARA_RULES or TRACEFALL_YARA_RULES_DIR (empty when unset).
func ConfiguredYARARulesPath() string {
	if v := strings.TrimSpace(os.Getenv(EnvYARARules)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(EnvYARARulesDir))
}

func isYARAExt(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yar" || ext == ".yara"
}

// LoadCustomYARAFiles loads .yar/.yara files from dir (which may also be a
// single .yar/.yara file), strictly bounded to MaxCustomYARAFiles (32 files)
// and MaxCustomYARABytes (2 MiB total). Symlinks, binary files containing NUL
// bytes, and files without a YARA rule declaration are skipped and recorded in
// Notes.
func LoadCustomYARAFiles(dir string) (YARARuleSet, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return YARARuleSet{}, nil
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return YARARuleSet{}, fmt.Errorf("yara rules path %q: %w", dir, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return YARARuleSet{}, fmt.Errorf("yara rules path %q: symlinks are not allowed", dir)
	}

	var candidates []string
	var rs YARARuleSet
	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return YARARuleSet{}, fmt.Errorf("yara rules path %q: not a regular file or directory", dir)
		}
		if !isYARAExt(dir) {
			return YARARuleSet{}, fmt.Errorf("yara rules path %q: expected .yar or .yara file", dir)
		}
		candidates = []string{dir}
	} else {
		cleanRoot := filepath.Clean(dir)
		walkErr := filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				rs.Notes = append(rs.Notes, fmt.Sprintf("skipped unreadable path %s: %v", filepath.Base(path), werr))
				return nil
			}
			if path == cleanRoot {
				return nil
			}
			// Never follow symlinks inside the rules tree.
			if d.Type()&os.ModeSymlink != 0 {
				rs.Notes = append(rs.Notes, fmt.Sprintf("skipped symlink %s", filepath.Base(path)))
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			rel, relErr := filepath.Rel(cleanRoot, path)
			if relErr != nil {
				return nil
			}
			depth := strings.Count(rel, string(os.PathSeparator)) + 1
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") || depth > maxCustomYARADepth {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || !isYARAExt(d.Name()) {
				return nil
			}
			candidates = append(candidates, path)
			return nil
		})
		if walkErr != nil {
			return YARARuleSet{}, fmt.Errorf("walking yara rules directory %q: %w", dir, walkErr)
		}
		sort.Strings(candidates)
	}

	for _, p := range candidates {
		if len(rs.Files) >= MaxCustomYARAFiles {
			rs.Truncated = true
			rs.Notes = append(rs.Notes, fmt.Sprintf("file cap reached (%d files); remaining YARA files were skipped", MaxCustomYARAFiles))
			break
		}
		info, err := os.Lstat(p)
		if err != nil {
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped %s: %v", filepath.Base(p), err))
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		remaining := MaxCustomYARABytes - rs.TotalBytes
		if remaining <= 0 {
			rs.Truncated = true
			rs.Notes = append(rs.Notes, fmt.Sprintf("byte cap reached (%d bytes); remaining YARA files were skipped", MaxCustomYARABytes))
			break
		}
		if info.Size() > remaining {
			rs.Truncated = true
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped %s (%d bytes): would exceed %d-byte total YARA cap", filepath.Base(p), info.Size(), MaxCustomYARABytes))
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped %s: %v", filepath.Base(p), err))
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, remaining+1))
		_ = f.Close()
		if readErr != nil {
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped %s: %v", filepath.Base(p), readErr))
			continue
		}
		if int64(len(raw)) > remaining {
			rs.Truncated = true
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped %s: exceeded %d-byte total YARA cap while reading", filepath.Base(p), MaxCustomYARABytes))
			continue
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped empty YARA file %s", filepath.Base(p)))
			continue
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped binary file %s (contains NUL bytes)", filepath.Base(p)))
			continue
		}
		content := string(raw)
		if !containsYARARuleHeader(content) {
			rs.Notes = append(rs.Notes, fmt.Sprintf("skipped %s: no YARA rule declaration found", filepath.Base(p)))
			continue
		}
		rs.Files = append(rs.Files, YARARuleFile{
			Path:    p,
			Name:    filepath.Base(p),
			Content: content,
			Size:    int64(len(raw)),
		})
		rs.TotalBytes += int64(len(raw))
	}
	return rs, nil
}

func containsYARARuleHeader(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		if strings.HasPrefix(trimmed, "rule ") ||
			strings.HasPrefix(trimmed, "private rule ") ||
			strings.HasPrefix(trimmed, "global rule ") ||
			strings.HasPrefix(trimmed, "global private rule ") ||
			strings.HasPrefix(trimmed, "private global rule ") {
			return true
		}
	}
	return false
}

// prepareVolatilityYARAFile writes the active YARA rules bundle into cacheDir
// so Volatility's sandboxed VadYaraScan plugin can read it via --yara-file.
// Returns ("", 0, nil) when no YARA rules are configured.
func prepareVolatilityYARAFile(cacheDir string) (string, int, error) {
	cfgPath := ConfiguredYARARulesPath()
	if cfgPath == "" {
		return "", 0, nil
	}
	if cacheDir == "" {
		return "", 0, errors.New("yara: empty cache directory")
	}
	var combined string
	var count int
	if strings.EqualFold(cfgPath, "builtin") {
		combined = BuiltInYARARules()
		count = 1
	} else {
		rs, err := LoadCustomYARAFiles(cfgPath)
		if err != nil {
			return "", 0, err
		}
		if len(rs.Files) == 0 {
			return "", 0, fmt.Errorf("yara: no valid .yar/.yara rule files loaded from %q", cfgPath)
		}
		combined = rs.Combined()
		count = len(rs.Files)
	}
	outPath := filepath.Join(cacheDir, "tracefall_yara_rules.yar")
	if err := os.WriteFile(outPath, []byte(combined), 0o600); err != nil {
		return "", 0, fmt.Errorf("yara: writing combined rules file: %w", err)
	}
	return outPath, count, nil
}

// BuiltInYARARules returns conservative, multi-token standard YARA rules for
// high-signal, low-false-positive threats commonly observed in memory images.
func BuiltInYARARules() string {
	return builtInYARARulesText
}

const builtInYARARulesText = `// Tracefall built-in high-signal, low-false-positive memory YARA rules.
// Every rule requires multiple corroborating markers to avoid benign matches.

rule mimikatz_sekurlsa_markers {
    meta:
        description = "Mimikatz sekurlsa / gentilkiwi credential dumper markers"
        severity = "high"
        category = "credential_access"
        claim_scope = "memory_byte_signature_presence"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "gentilkiwi" ascii wide nocase
        $s3 = "mimilib.dll" ascii wide nocase
        $s4 = "dpapi::chrome" ascii wide nocase
        $s5 = "lsadump::dcsync" ascii wide nocase
        $s6 = "benjamin@gentilkiwi.com" ascii wide nocase
    condition:
        2 of them
}

rule cobalt_strike_beacon_markers {
    meta:
        description = "Cobalt Strike Beacon reflective loader and named pipe markers"
        severity = "high"
        category = "c2_implant"
        claim_scope = "memory_byte_signature_presence"
    strings:
        $s1 = "ReflectiveLoader" ascii
        $s2 = "%s as %s\\%s: %d" ascii
        $s3 = "beacon.dll" ascii wide nocase
        $s4 = "beacon.x64.dll" ascii wide nocase
        $s5 = "IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:%u/')" ascii
        $s6 = "\\\\.\\pipe\\MSSE-%d-server" ascii wide
    condition:
        2 of them
}

rule sliver_implant_markers {
    meta:
        description = "Sliver C2 Go implant package and protobuf markers"
        severity = "high"
        category = "c2_implant"
        claim_scope = "memory_byte_signature_presence"
    strings:
        $s1 = "github.com/bishopfox/sliver/implant/sliver" ascii
        $s2 = "sliverpb.Envelope" ascii
        $s3 = "sliver/transports/mtls" ascii
        $s4 = "sliver/handlers" ascii
    condition:
        2 of them
}

rule softether_cascade_config_markers {
    meta:
        description = "SoftEther VPN Server/Bridge cascade configuration markers in memory"
        severity = "medium"
        category = "tunneling"
        claim_scope = "memory_byte_signature_presence"
    strings:
        $s1 = "declare CascadeList" ascii
        $s2 = "declare VirtualHUB" ascii
        $s3 = "bool UseSecureNAT" ascii
        $s4 = "declare ListenerList" ascii
    condition:
        2 of them
}

rule meterpreter_reflective_loader {
    meta:
        description = "Metasploit Meterpreter reflective DLL and stdapi markers"
        severity = "high"
        category = "c2_implant"
        claim_scope = "memory_byte_signature_presence"
    strings:
        $s1 = "metsrv.x64.dll" ascii wide nocase
        $s2 = "metsrv.dll" ascii wide nocase
        $s3 = "ext_server_stdapi.x64.dll" ascii wide nocase
        $s4 = "ext_server_priv.x64.dll" ascii wide nocase
        $s5 = "ReflectiveLoader" ascii
        $s6 = "stdapi_sys_process_execute" ascii
    condition:
        2 of them
}

rule rubeus_kerberos_tool {
    meta:
        description = "Rubeus Kerberos abuse tool markers"
        severity = "high"
        category = "credential_access"
        claim_scope = "memory_byte_signature_presence"
    strings:
        $s1 = "Rubeus.exe" ascii wide
        $s2 = "Rubeus.Commands" ascii wide
        $s3 = "kerberoast" ascii wide nocase
        $s4 = "asreproast" ascii wide nocase
        $s5 = "asktgt" ascii wide nocase
        $s6 = "s4u2self" ascii wide nocase
    condition:
        ($s1 or $s2) and 1 of ($s3, $s4, $s5, $s6)
}
`
