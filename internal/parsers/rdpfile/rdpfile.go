// Package rdpfile parses Windows Remote Desktop Connection (.rdp / Default.rdp)
// profile files.
//
// Windows mstsc.exe stores the user's most recent outbound RDP client settings
// in Documents\Default.rdp (typically UTF-16LE with BOM) and allows saving
// named connection profiles (*.rdp). Each line has the documented format
// "setting:type:value" (e.g. "full address:s:10.0.0.15", "desktopwidth:i:1920",
// "desktopheight:i:1080", "username:s:DOMAIN\\admin").
//
// A .rdp profile records client-side configuration and target parameters; it is
// not proof of server-side authentication success, and carries no internal
// connection timestamp.
package rdpfile

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName   = "rdpfile@1"
	maxFileBytes = 256 << 10 // 256 KiB
	maxLines     = 1024
)

// ErrNotRDPProfile means the file does not contain valid .rdp key:type:value settings.
var ErrNotRDPProfile = errors.New("rdpfile: not a Windows RDP connection profile")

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
func (Parser) ArtifactType() string { return model.ArtifactRDPProfile }

// Detect matches *.rdp files (including Default.rdp).
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return strings.HasSuffix(base, ".rdp") && len(base) > len(".rdp")
}

// ConfirmContent verifies that the file contains at least one valid RDP
// setting line ("key:s:...", "key:i:...", or "key:b:...").
func (Parser) ConfirmContent(header []byte) bool {
	text, ok := decodeRDPText(header)
	if !ok {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		if k, _, _, valid := parseRDPLine(line); valid && knownRDPKey(k) {
			return true
		}
	}
	return false
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(data) > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("rdpfile: file exceeds %d byte limit", maxFileBytes)
	}
	text, ok := decodeRDPText(data)
	if !ok {
		return parsers.ParseResult{}, ErrNotRDPProfile
	}

	settings := map[string]string{}
	knownCount := 0
	lines := strings.Split(text, "\n")
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	for _, line := range lines {
		k, _, v, valid := parseRDPLine(line)
		if !valid {
			continue
		}
		if knownRDPKey(k) {
			knownCount++
		}
		if _, dup := settings[k]; !dup {
			settings[k] = v
		}
	}
	if knownCount == 0 {
		return parsers.ParseResult{}, ErrNotRDPProfile
	}

	sourceName := filepath.Base(absPath)
	profileOwner := normalize.UserFromEvidencePath(ctx.EvidencePath)
	fullAddr := firstNonEmpty(settings["full address"], settings["alternate full address"])
	savedUser := settings["username"]
	domain := settings["domain"]

	extra := map[string]string{
		"source_file":      sourceName,
		"timestamp_known":  "false",
		"evidence_meaning": "Saved Windows Remote Desktop Connection (.rdp) profile recording outbound RDP target, display resolution, and redirection settings. Reflects client-side configuration rather than server-side logon proof.",
	}
	if profileOwner != "" {
		extra["profile_owner"] = profileOwner
	}
	if fullAddr != "" {
		extra["full_address"] = fullAddr
	}
	if alt := settings["alternate full address"]; alt != "" && alt != fullAddr {
		extra["alternate_full_address"] = alt
	}
	if savedUser != "" {
		extra["saved_username"] = savedUser
	}
	if domain != "" {
		extra["domain"] = domain
	}
	w, h := settings["desktopwidth"], settings["desktopheight"]
	if w != "" {
		extra["desktop_width"] = w
	}
	if h != "" {
		extra["desktop_height"] = h
	}
	if w != "" && h != "" {
		extra["resolution"] = w + "x" + h
	}
	for src, dst := range map[string]string{
		"screen mode id":                 "screen_mode_id",
		"gatewayhostname":                "gateway_hostname",
		"redirectdrives":                 "redirect_drives",
		"drivestoredirect":               "drives_to_redirect",
		"redirectclipboard":              "redirect_clipboard",
		"prompt for credentials":         "prompt_for_credentials",
		"authentication level":           "authentication_level",
		"negotiate security layer":       "negotiate_security_layer",
		"administrative session":         "administrative_session",
		"remoteapplicationprogram":       "remote_application_program",
		"alternate shell":                "alternate_shell",
		"enablecredsspsupport":           "enable_credssp_support",
		"session bpp":                    "session_bpp",
	} {
		if v := settings[src]; v != "" {
			extra[dst] = v
		}
	}

	user := savedUser
	if user == "" {
		user = profileOwner
	}
	filePath := sourceName
	if ctx.EvidencePath != "" {
		filePath = ctx.EvidencePath
	}
	ref := "rdpfile:" + sourceName
	ev := model.Event{
		EventType:       model.EventRDPConnectionProfile,
		User:            user,
		FilePath:        filePath,
		NetworkDest:     fullAddr,
		ArtifactType:    model.ArtifactRDPProfile,
		Parser:          parserName,
		Confidence:      0.9,
		SourceReference: ref,
		Extra:           extra,
	}

	// Build deterministic raw JSON (excluding binary signature blobs like signature:s: / signscope:s: length overflow).
	keys := make([]string, 0, len(settings))
	for k := range settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rawSettings := make(map[string]string, len(keys))
	for _, k := range keys {
		v := settings[k]
		if len(v) > 512 {
			v = v[:512]
		}
		rawSettings[k] = v
	}
	rawJSON, _ := json.Marshal(map[string]any{
		"source_file":   sourceName,
		"profile_owner": profileOwner,
		"settings":      rawSettings,
	})
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw:    []model.RawEvidence{{SourceReference: ref, Raw: string(rawJSON)}},
	}, nil
}

func decodeRDPText(b []byte) (string, bool) {
	if len(b) < 6 {
		return "", false
	}
	// UTF-16LE BOM
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return decodeUTF16LE(b[2:]), true
	}
	// UTF-16BE BOM
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return decodeUTF16BE(b[2:]), true
	}
	// UTF-8 BOM
	if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		b = b[3:]
	}
	// BOM-less UTF-16LE heuristic: alternating ASCII/NUL in prefix
	if len(b) >= 8 && b[0] >= 0x20 && b[0] <= 0x7E && b[1] == 0x00 && b[2] >= 0x20 && b[2] <= 0x7E && b[3] == 0x00 {
		return decodeUTF16LE(b), true
	}
	if !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

func decodeUTF16LE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v == 0 {
			continue
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func decodeUTF16BE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.BigEndian.Uint16(b[i:])
		if v == 0 {
			continue
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func parseRDPLine(line string) (key, typ, val string, ok bool) {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return "", "", "", false
	}
	i1 := strings.IndexByte(line, ':')
	if i1 <= 0 || i1+2 >= len(line) {
		return "", "", "", false
	}
	rest := line[i1+1:]
	i2 := strings.IndexByte(rest, ':')
	if i2 != 1 {
		return "", "", "", false
	}
	typ = strings.ToLower(rest[:1])
	if typ != "s" && typ != "i" && typ != "b" {
		return "", "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(line[:i1]))
	val = strings.TrimSpace(rest[2:])
	return key, typ, val, key != ""
}

func knownRDPKey(k string) bool {
	switch k {
	case "full address", "alternate full address", "desktopwidth", "desktopheight",
		"screen mode id", "session bpp", "username", "domain", "gatewayhostname",
		"redirectdrives", "redirectclipboard", "drivestoredirect", "authentication level",
		"negotiate security layer", "prompt for credentials", "audiomode",
		"compression", "bitmapcachepersistenable", "winposstr", "use multimon":
		return true
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
