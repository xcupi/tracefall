package detect

import (
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// browserDownloadOffensiveTool detects browser downloads whose filename or URL
// basename matches a high-confidence offensive security or post-exploitation
// tool on exact token boundaries. Works uniformly across Windows and Linux
// browser download artifacts (Chrome, Edge, Firefox).
type browserDownloadOffensiveTool struct{}

func (browserDownloadOffensiveTool) ID() string { return "browser-download-offensive-tool" }

func (browserDownloadOffensiveTool) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventBrowserDownload}}
}

type offensiveToolSpec struct {
	name       string
	category   string
	severity   string
	techniques []string
	allowAny   bool
}

// offensiveToolSpecs is ordered with high-severity credential/C2 frameworks
// first so a single archive naming two tools deterministically selects the
// highest-severity match.
var offensiveToolSpecs = []offensiveToolSpec{
	{name: "mimikatz", category: "credential-dumping tool", severity: model.SeverityHigh, techniques: []string{"T1105", "T1003"}},
	{name: "rubeus", category: "Kerberos credential-abuse tool", severity: model.SeverityHigh, techniques: []string{"T1105", "T1003"}},
	{name: "lazagne", category: "credential-recovery tool", severity: model.SeverityHigh, techniques: []string{"T1105", "T1003"}},
	{name: "cobaltstrike", category: "command-and-control framework", severity: model.SeverityHigh, techniques: []string{"T1105"}},
	{name: "sliver", category: "command-and-control framework", severity: model.SeverityHigh, techniques: []string{"T1105"}},
	{name: "certipy", category: "AD CS credential-abuse tool", severity: model.SeverityHigh, techniques: []string{"T1105", "T1003"}},
	{name: "sharphound", category: "Active Directory reconnaissance tool", severity: model.SeverityMedium, techniques: []string{"T1105"}},
	{name: "bloodhound", category: "Active Directory reconnaissance tool", severity: model.SeverityMedium, techniques: []string{"T1105"}},
	{name: "chisel", category: "tunneling utility", severity: model.SeverityMedium, techniques: []string{"T1105"}},
	{name: "ligolo", category: "tunneling utility", severity: model.SeverityMedium, techniques: []string{"T1105"}},
	{name: "procdump", category: "process memory dump utility", severity: model.SeverityMedium, techniques: []string{"T1105", "T1003"}},
	{name: "linpeas", category: "Linux privilege-escalation reconnaissance script", severity: model.SeverityMedium, techniques: []string{"T1105"}},
	{name: "winpeas", category: "Windows privilege-escalation reconnaissance tool", severity: model.SeverityMedium, techniques: []string{"T1105"}, allowAny: true},
	{name: "pspy", category: "Linux process-monitoring reconnaissance tool", severity: model.SeverityMedium, techniques: []string{"T1105"}},
	{name: "impacket", category: "dual-use network protocol and post-exploitation toolkit", severity: model.SeverityMedium, techniques: []string{"T1105"}},
	{name: "responder", category: "network credential-capture tool", severity: model.SeverityMedium, techniques: []string{"T1105", "T1003"}},
	{name: "krbrelayx", category: "Kerberos relay and credential tool", severity: model.SeverityMedium, techniques: []string{"T1105", "T1003"}},
}

var offensiveToolArchSuffixes = map[string]bool{
	"32":    true,
	"64":    true,
	"32s":   true,
	"64s":   true,
	"64a":   true,
	"x64":   true,
	"x86":   true,
	"amd64": true,
	"arm64": true,
}

type offensiveDownloadGroup struct {
	spec      offensiveToolSpec
	host      string
	events    []model.Event
	fileNames map[string]bool
}

func (r browserDownloadOffensiveTool) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*offensiveDownloadGroup{}
	var order []string

	for _, e := range byType(events, model.EventBrowserDownload) {
		spec, matchedName, ok := matchOffensiveDownload(e)
		if !ok {
			continue
		}
		normHost := strings.ToUpper(strings.TrimSpace(e.Host))
		key := strings.Join([]string{e.CaseID, normHost, spec.name}, "\x00")
		g := groups[key]
		if g == nil {
			g = &offensiveDownloadGroup{
				spec:      spec,
				host:      strings.TrimSpace(e.Host),
				fileNames: map[string]bool{},
			}
			groups[key] = g
			order = append(order, key)
		}
		if g.host == "" && strings.TrimSpace(e.Host) != "" {
			g.host = strings.TrimSpace(e.Host)
		}
		g.events = append(g.events, e)
		if matchedName != "" {
			g.fileNames[matchedName] = true
		}
	}

	sort.Strings(order)

	var out []model.Finding
	for _, key := range order {
		g := groups[key]
		sort.Slice(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})

		names := make([]string, 0, len(g.fileNames))
		for n := range g.fileNames {
			names = append(names, truncate(n, 120))
		}
		sort.Strings(names)
		if len(names) > 5 {
			names = names[:5]
		}

		first := g.events[0]
		hostLabel := orDash(g.host)
		title := fmt.Sprintf("Offensive tool downloaded by browser: %s", g.spec.name)
		desc := fmt.Sprintf(
			"Browser download history on host %s (user %s) recorded %d download(s) matching %s (%s): %s. "+
				"The file was downloaded by browser; this record does not by itself prove that the file was opened, executed, or used maliciously. "+
				"Corroborate with execution artifacts such as Prefetch, Amcache, shell history, or process-creation logs.",
			hostLabel, orDash(first.User), len(g.events), g.spec.name, g.spec.category, strings.Join(names, ", "))

		techs := append([]string(nil), g.spec.techniques...)
		out = append(out, newFinding(
			first.CaseID, r.ID(), title, g.spec.severity, model.ConfidenceMedium, desc, techs, g.events,
		))
	}
	return out
}

func matchOffensiveDownload(e model.Event) (offensiveToolSpec, string, bool) {
	candidates := downloadFilenameCandidates(e)
	for _, spec := range offensiveToolSpecs {
		for _, name := range candidates {
			if filenameMatchesOffensiveTool(name, spec) {
				return spec, name, true
			}
		}
	}
	return offensiveToolSpec{}, "", false
}

func downloadFilenameCandidates(e model.Event) []string {
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		name := strings.TrimSpace(raw)
		if name == "" || name == "." || name == "/" {
			return
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	add(crossOSBaseName(e.FilePath))
	if e.Extra != nil {
		add(crossOSBaseName(e.Extra["file_name"]))
		add(crossOSBaseName(e.Extra["download_target_path"]))
		add(urlBasename(e.Extra["url"]))
	}
	return out
}

func crossOSBaseName(raw string) string {
	s := strings.TrimSpace(strings.Trim(raw, `"`))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return ""
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

func urlBasename(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var p string
	if u, err := url.Parse(s); err == nil && u.Path != "" {
		p = u.Path
	} else {
		p = s
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i]
		}
	}
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	base := path.Base(p)
	if base == "." || base == "/" {
		return ""
	}
	return strings.TrimSpace(base)
}

func filenameMatchesOffensiveTool(name string, spec offensiveToolSpec) bool {
	tokens := filenameTokens(name)
	for _, tok := range tokens {
		if tok == spec.name {
			return true
		}
		if strings.HasPrefix(tok, spec.name) {
			suffix := tok[len(spec.name):]
			if offensiveToolArchSuffixes[suffix] || (spec.allowAny && suffix == "any") {
				return true
			}
		}
	}
	return false
}

// filenameTokens splits a filename into lowercase ASCII alphanumeric tokens so
// matches respect exact token boundaries (delimiters such as '.', '-', '_',
// spaces, parentheses, etc.).
func filenameTokens(name string) []string {
	lower := strings.ToLower(name)
	var tokens []string
	start := -1
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlnum {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			tokens = append(tokens, lower[start:i])
			start = -1
		}
	}
	if start >= 0 {
		tokens = append(tokens, lower[start:])
	}
	return tokens
}
