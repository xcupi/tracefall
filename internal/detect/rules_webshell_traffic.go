package detect

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// webshellConfirmedTrafficAndC2Rule correlates statically identified
// server-side webshell files (EventWebShellFile) with network/access-log HTTP
// requests (EventWebRequest) targeting those exact scripts. When the webshell
// implements a Weevely-family XOR+zlib+Base64 codec and its key/delimiters are
// recovered during static deobfuscation, it safely decrypts captured HTTP
// request/response bodies to surface attacker commands and exfiltrated output.
type webshellConfirmedTrafficAndC2Rule struct{}

func (webshellConfirmedTrafficAndC2Rule) ID() string {
	return "webshell-confirmed-traffic-and-c2"
}

func (webshellConfirmedTrafficAndC2Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebShellFile, model.EventWebRequest}}
}

var (
	webshellServerScriptExts = map[string]bool{
		".php": true, ".php5": true, ".php7": true, ".phtml": true,
		".asp": true, ".aspx": true, ".ashx": true, ".asmx": true,
		".jsp": true, ".jspx": true, ".cfm": true, ".cgi": true,
		".pl": true, ".py": true,
	}
	webshellGenericBasenames = map[string]bool{
		"index.php": true, "default.aspx": true, "default.asp": true,
		"index.jsp": true, "login.php": true, "config.php": true,
		"wp-config.php": true, "wp-login.php": true, "xmlrpc.php": true,
		"functions.php": true,
	}
	reWeevelyKey    = regexp.MustCompile(`\$k\s*=\s*["']([0-9a-fA-F]{4,32})["']`)
	reWeevelyHeader = regexp.MustCompile(`\$kh\s*=\s*["']([0-9a-fA-F]{6,32})["']`)
	reWeevelyFooter = regexp.MustCompile(`\$kf\s*=\s*["']([0-9a-fA-F]{6,32})["']`)
)

type weevelyCodec struct {
	key    []byte
	header string
	footer string
}

func extractWeevelyCodec(decoded string) *weevelyCodec {
	if decoded == "" {
		return nil
	}
	lower := strings.ToLower(decoded)
	if !strings.Contains(lower, "gzuncompress") || !strings.Contains(lower, "base64_decode") {
		return nil
	}
	mk := reWeevelyKey.FindStringSubmatch(decoded)
	mh := reWeevelyHeader.FindStringSubmatch(decoded)
	mf := reWeevelyFooter.FindStringSubmatch(decoded)
	if len(mk) < 2 || len(mh) < 2 || len(mf) < 2 {
		return nil
	}
	return &weevelyCodec{
		key:    []byte(mk[1]),
		header: mh[1],
		footer: mf[1],
	}
}

func (w *weevelyCodec) decodePayload(body string) string {
	if w == nil || body == "" {
		return ""
	}
	start := strings.Index(body, w.header)
	if start < 0 {
		return ""
	}
	rest := body[start+len(w.header):]
	end := strings.LastIndex(rest, w.footer)
	if end <= 0 {
		return ""
	}
	rawB64 := rest[:end]
	var cleanB64 strings.Builder
	cleanB64.Grow(len(rawB64))
	for i := 0; i < len(rawB64); i++ {
		c := rawB64[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			cleanB64.WriteByte(c)
		}
	}
	b64Str := cleanB64.String()
	if rem := len(b64Str) % 4; rem != 0 {
		b64Str += strings.Repeat("=", 4-rem)
	}
	enc, err := base64.StdEncoding.DecodeString(b64Str)
	if err != nil || len(enc) < 4 {
		return ""
	}
	xored := make([]byte, len(enc))
	for i, b := range enc {
		xored[i] = b ^ w.key[i%len(w.key)]
	}
	zr, err := zlib.NewReader(bytes.NewReader(xored))
	if err != nil {
		return ""
	}
	defer zr.Close()
	const maxDecompressed = 64 << 10
	plain, err := io.ReadAll(io.LimitReader(zr, maxDecompressed))
	if err != nil && len(plain) == 0 {
		return ""
	}
	return sanitizeWebshellDecodedPreview(plain, 240)
}

func sanitizeWebshellDecodedPreview(b []byte, limit int) string {
	if len(b) == 0 || limit <= 0 {
		return ""
	}
	var out strings.Builder
	out.Grow(min(len(b), limit))
	printable := 0
	total := 0
	for len(b) > 0 && out.Len() < limit {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			total++
			b = b[1:]
			continue
		}
		total++
		if r == '\r' || r == '\n' {
			printable++
			out.WriteByte(' ')
		} else if r == '\t' || (r >= 0x20 && r != 0x7f && unicode.IsPrint(r)) {
			printable++
			if out.Len()+size > limit {
				break
			}
			out.WriteRune(r)
		}
		b = b[size:]
	}
	if total == 0 || printable*100 < total*70 {
		return ""
	}
	return strings.TrimSpace(out.String())
}

type indexedWebshell struct {
	event     model.Event
	normPath  string
	baseLower string
	generic   bool
	codec     *weevelyCodec
}

func normalizeWebPath(p string) string {
	p = strings.TrimSpace(p)
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.ToLower(p)
	return p
}

func (r webshellConfirmedTrafficAndC2Rule) Evaluate(events []model.Event) []model.Finding {
	wsEvents := byType(events, model.EventWebShellFile)
	reqEvents := byType(events, model.EventWebRequest)
	if len(wsEvents) == 0 || len(reqEvents) == 0 {
		return nil
	}

	var shells []indexedWebshell
	seenShell := map[string]bool{}
	for _, ws := range wsEvents {
		if isBrowserCacheOrPackagedFrontendPath(ws.FilePath) {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(ws.Extra["script_kind"]))
		if strings.Contains(kind, "html_smuggling") {
			continue
		}
		rawPath := firstNonEmptyString(ws.Extra["rel_path"], ws.FilePath)
		norm := normalizeWebPath(rawPath)
		base := strings.ToLower(path.Base(norm))
		ext := strings.ToLower(path.Ext(base))
		if !webshellServerScriptExts[ext] {
			continue
		}
		if seenShell[norm] {
			continue
		}
		seenShell[norm] = true
		shells = append(shells, indexedWebshell{
			event:     ws,
			normPath:  strings.TrimPrefix(norm, "/"),
			baseLower: base,
			generic:   webshellGenericBasenames[base],
			codec:     extractWeevelyCodec(ws.Extra["decoded_preview"]),
		})
	}
	if len(shells) == 0 {
		return nil
	}

	type corrKey struct {
		shellPath string
		src       string
	}
	type corrGroup struct {
		shell indexedWebshell
		reqs  []model.Event
	}
	groups := map[corrKey]*corrGroup{}

	for _, req := range reqEvents {
		uri := firstNonEmptyString(req.Extra["uri"], req.Extra["http_uri"])
		reqPath := normalizeWebPath(uri)
		if reqPath == "" {
			continue
		}
		reqTrim := strings.TrimPrefix(reqPath, "/")
		reqBase := strings.ToLower(path.Base(reqPath))

		for _, sh := range shells {
			matched := false
			if sh.normPath != "" && (reqTrim == sh.normPath || strings.HasSuffix(reqPath, "/"+sh.normPath)) {
				matched = true
			} else if !sh.generic && reqBase == sh.baseLower {
				matched = true
			}
			if !matched {
				continue
			}
			k := corrKey{shellPath: sh.normPath, src: req.NetworkSource}
			g := groups[k]
			if g == nil {
				g = &corrGroup{shell: sh}
				groups[k] = g
			}
			g.reqs = append(g.reqs, req)
			break
		}
	}
	if len(groups) == 0 {
		return nil
	}

	keys := make([]corrKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].shellPath != keys[j].shellPath {
			return keys[i].shellPath < keys[j].shellPath
		}
		return keys[i].src < keys[j].src
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.reqs, func(i, j int) bool {
			if !g.reqs[i].Timestamp.Equal(g.reqs[j].Timestamp) {
				return g.reqs[i].Timestamp.Before(g.reqs[j].Timestamp)
			}
			return g.reqs[i].ID < g.reqs[j].ID
		})

		var decodedCmds []string
		var decodedOutputs []string
		seenCmd := map[string]bool{}
		seenOut := map[string]bool{}
		methods := map[string]int{}
		statuses := map[string]int{}
		for _, req := range g.reqs {
			if m := strings.ToUpper(strings.TrimSpace(req.Extra["method"])); m != "" {
				methods[m]++
			}
			if st := strings.TrimSpace(req.Extra["status"]); st != "" {
				statuses[st]++
			}
			if g.shell.codec != nil {
				reqBody := firstNonEmptyString(req.Extra["http_request_body"], req.Extra["req_body_preview"])
				if cmd := g.shell.codec.decodePayload(reqBody); cmd != "" {
					red := truncate(cmdsem.Redact(cmd), 160)
					if !seenCmd[red] && len(decodedCmds) < 6 {
						seenCmd[red] = true
						decodedCmds = append(decodedCmds, red)
					}
				}
				respBody := firstNonEmptyString(req.Extra["http_response_body"], req.Extra["body_preview"])
				if resp := g.shell.codec.decodePayload(respBody); resp != "" {
					red := truncate(cmdsem.Redact(resp), 160)
					if !seenOut[red] && len(decodedOutputs) < 4 {
						seenOut[red] = true
						decodedOutputs = append(decodedOutputs, red)
					}
				}
			}
		}

		cited := make([]model.Event, 0, 1+len(g.reqs))
		cited = append(cited, g.shell.event)
		cited = append(cited, capEvents(g.reqs)...)

		sampleURI := firstNonEmptyString(g.reqs[0].Extra["uri"], g.reqs[0].Extra["http_uri"])
		title := fmt.Sprintf("Confirmed active webshell traffic to %s from %s (%d requests)", orDash(g.shell.normPath), orDash(k.src), len(g.reqs))
		desc := fmt.Sprintf(
			"Source %s sent %d HTTP request(s) (%s) to %s (%s), matching statically confirmed webshell %s (indicators: %s). HTTP statuses: %s.",
			orDash(k.src), len(g.reqs), formatCountMap(methods), orDash(sampleURI), formatEventsSpan(g.reqs),
			orDash(g.shell.normPath), orDash(g.shell.event.Extra["indicators"]), formatCountMap(statuses),
		)
		if len(decodedCmds) > 0 {
			desc += fmt.Sprintf(" Decrypted webshell C2 commands (%d): %s.", len(decodedCmds), strings.Join(decodedCmds, " | "))
		}
		if len(decodedOutputs) > 0 {
			desc += fmt.Sprintf(" Decrypted response excerpts: %s.", strings.Join(decodedOutputs, " | "))
		}

		out = append(out, newFinding(
			g.shell.event.CaseID,
			r.ID(),
			title,
			model.SeverityCritical,
			model.ConfidenceHigh,
			desc,
			[]string{"T1505.003", "T1059"},
			cited,
		))
	}
	return out
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func formatCountMap(m map[string]int) string {
	if len(m) == 0 {
		return "(unknown)"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}
