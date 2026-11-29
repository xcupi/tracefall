package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// edrContainmentActivity recognises an EDR/MDR responder acting on the host
// through PowerShell, not an attacker. Two shapes are recognised:
//
//   - CrowdStrike Falcon Complete "NEST" containment: the "### FALCON NEST ###"
//     banner, a $MalFiles quoted path list, and the FalconComplete folder or
//     its .zip.AES archive. The script moves every listed path into
//     <SystemDrive>\FalconComplete\<yyyyMMdd>[_N].zip.AES and removes the
//     originals. The list is the responder's own selection of files it
//     judged malicious, which makes it a strong investigative lead -- it is
//     not proof that each file existed, what it held, or who put it there.
//   - CrowdStrike Real Time Response (RTR): the Add-Type helper every RTR
//     script compiles, "namespace CrowdstrikeRealtimeResponse".
//
// The script arrives in several 4104 records and the $MalFiles list is cut
// between them, so the rule works on ReassembleScriptBlocks output, never on
// a single fragment. Findings are grouped per host and UTC day; target paths
// are unioned across that day's blocks exactly as written (no case folding
// or path normalisation -- a responder's "C:\w" and "C:\w\" stay two
// entries, as written).
type edrContainmentActivity struct{}

const edrRuleID = "edr-containment-activity"

func (edrContainmentActivity) ID() string { return edrRuleID }

func (edrContainmentActivity) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventPowerShellScript}}
}

var (
	nestBannerRe = regexp.MustCompile(`###\s*FALCON NEST\s*###`)
	malFilesRe   = regexp.MustCompile(`(?i)\$MalFiles\s*=\s*`)
	fcFolderRe   = regexp.MustCompile(`(?im)^\s*\$FCFolder\s*=\s*(.+?)\s*$`)
	nestNameRe   = regexp.MustCompile(`(?im)^\s*\$NestName\s*=\s*["']([^"'\r\n]*)["']\s*$`)
	fcRefRe      = regexp.MustCompile(`(?i)\\FalconComplete\\`)
	zipAESRe     = regexp.MustCompile(`(?i)\.zip\.AES\b`)
	// The C# helper every RTR script compiles, or 4103's record of the
	// Add-Type -Namespace parameter binding.
	rtrNSRe  = regexp.MustCompile(`\bnamespace\s+CrowdstrikeRealtimeResponse\b|name="Namespace";\s*value="CrowdstrikeRealtimeResponse"`)
	envVarRe = regexp.MustCompile(`(?i)^\$Env:([A-Za-z0-9_]+)$`)
)

// maxListedTargets bounds the description. Beyond it the finding says how
// many more there were rather than silently dropping them.
const maxListedTargets = 500

// targetsHeader opens the machine-readable target list in the description;
// ContainmentTargets reads it back.
const targetsHeader = "Responder target list ($MalFiles, as written):"

// parseMalFiles reads the PowerShell quoted-string list assigned to
// $MalFiles: "a","b" or @( 'a', "b" ). It stops at the first token that is
// not a quoted string followed by a comma. truncated reports that a string
// was still open at the end of the text (the list ran past this text).
func parseMalFiles(text string) (paths []string, truncated bool) {
	loc := malFilesRe.FindStringIndex(text)
	if loc == nil {
		return nil, false
	}
	// "$MalFilesCount =" must not match: the identifier must end at "$MalFiles".
	name := strings.TrimRight(text[loc[0]:loc[1]], " \t=")
	if len(name) != len("$MalFiles") {
		return nil, false
	}
	s := text[loc[1]:]
	i := 0
	skipWS := func(nl bool) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || (nl && (s[i] == '\r' || s[i] == '\n'))) {
			i++
		}
	}
	skipWS(false)
	paren := false
	if strings.HasPrefix(s[i:], "@(") {
		paren = true
		i += 2
		skipWS(true)
	}
	for i < len(s) {
		q := s[i]
		if q != '"' && q != '\'' {
			break
		}
		i++
		var b strings.Builder
		closed := false
		for i < len(s) {
			c := s[i]
			if q == '"' && c == '`' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			if c == q {
				if i+1 < len(s) && s[i+1] == q { // doubled quote escapes itself
					b.WriteByte(q)
					i += 2
					continue
				}
				i++
				closed = true
				break
			}
			b.WriteByte(c)
			i++
		}
		if !closed {
			return paths, true
		}
		if v := b.String(); v != "" {
			paths = append(paths, v)
		}
		skipWS(paren)
		if i < len(s) && s[i] == ',' {
			i++
			skipWS(true)
			continue
		}
		break
	}
	return paths, false
}

// renderPSConcat turns `$Env:SystemDrive + "\FalconComplete\"` into
// `%SystemDrive%\FalconComplete\`. Unknown variables stay as written.
func renderPSConcat(expr string) string {
	var out strings.Builder
	for _, tok := range strings.Split(expr, "+") {
		tok = strings.TrimSpace(tok)
		if len(tok) >= 2 && (tok[0] == '"' || tok[0] == '\'') && tok[len(tok)-1] == tok[0] {
			out.WriteString(tok[1 : len(tok)-1])
		} else if m := envVarRe.FindStringSubmatch(tok); m != nil {
			out.WriteString("%" + m[1] + "%")
		} else {
			out.WriteString(tok)
		}
	}
	return out.String()
}

type nestSignals struct {
	banner, fcRef, zipAES, rtr bool
	targets                    []string
	listTruncated              bool
	container                  string
}

func analyzeResponderText(text string) nestSignals {
	var s nestSignals
	s.banner = nestBannerRe.MatchString(text)
	s.rtr = rtrNSRe.MatchString(text)
	if !s.banner {
		return s
	}
	s.fcRef = fcRefRe.MatchString(text)
	s.zipAES = zipAESRe.MatchString(text)
	s.targets, s.listTruncated = parseMalFiles(text)
	if m := fcFolderRe.FindStringSubmatch(text); m != nil {
		folder := renderPSConcat(m[1])
		nest := "<yyyyMMdd>"
		if n := nestNameRe.FindStringSubmatch(text); n != nil && n[1] != "" {
			nest = n[1]
		}
		s.container = folder + nest
		if s.zipAES {
			s.container += "[_N].zip.AES"
		}
	}
	return s
}

type responderBlock struct {
	block ReassembledScriptBlock
	sig   nestSignals
}

func (r edrContainmentActivity) Evaluate(events []model.Event) []model.Finding {
	type dayGroup struct {
		host, day string
		nest      []responderBlock
		banner    []responderBlock
		rtr       []responderBlock
	}
	groups := map[string]*dayGroup{}
	var order []string
	get := func(b ReassembledScriptBlock) *dayGroup {
		day := "undated"
		if !b.FirstSeen.IsZero() {
			day = b.FirstSeen.UTC().Format("2006-01-02")
		}
		k := strings.ToUpper(b.Host) + "\x00" + day
		g := groups[k]
		if g == nil {
			g = &dayGroup{host: b.Host, day: day}
			groups[k] = g
			order = append(order, k)
		}
		return g
	}
	for _, b := range ReassembleScriptBlocks(events) {
		sig := analyzeResponderText(b.Text)
		rb := responderBlock{block: b, sig: sig}
		switch {
		case sig.banner && len(sig.targets) > 0 && (sig.fcRef || sig.zipAES):
			g := get(b)
			g.nest = append(g.nest, rb)
		case sig.banner:
			g := get(b)
			g.banner = append(g.banner, rb)
		}
		if sig.rtr {
			g := get(b)
			g.rtr = append(g.rtr, rb)
		}
	}

	// 4103 module logging has no ScriptBlockId; each record stands alone.
	// Only the RTR signature is read from it: NEST containment needs the
	// whole script, which 4103 does not carry.
	for _, e := range events {
		if e.EventType != model.EventPowerShellScript || e.Extra["log_type"] != "module_logging" || !rtrNSRe.MatchString(e.CommandLine) {
			continue
		}
		b := ReassembledScriptBlock{Host: e.Host, Status: moduleLoggingStatus, Events: []model.Event{e},
			Parts:     []ScriptBlockPart{{Number: 1, EventID: e.ID, RecordID: e.Extra["evtx_record_id"], Timestamp: e.Timestamp}},
			FirstSeen: e.Timestamp, LastSeen: e.Timestamp}
		g := get(b)
		g.rtr = append(g.rtr, responderBlock{block: b, sig: nestSignals{rtr: true}})
	}

	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		if len(g.nest) > 0 {
			out = append(out, r.nestFinding(g.host, g.day, g.nest))
		} else if len(g.banner) > 0 {
			out = append(out, r.bannerNote(g.host, g.banner))
		}
		if len(g.rtr) > 0 {
			out = append(out, r.rtrNote(g.host, g.rtr))
		}
	}
	return out
}

func blockEvents(bs []responderBlock) []model.Event {
	var evs []model.Event
	for _, b := range bs {
		evs = append(evs, b.block.Events...)
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Timestamp.Before(evs[j].Timestamp) })
	return evs
}

func joinInts(ns []int) string {
	s := make([]string, len(ns))
	for i, n := range ns {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, ",")
}

// moduleLoggingStatus marks a single 4103 module-logging record wrapped
// for description; it is not a script block.
const moduleLoggingStatus = "module_logging_record"

func describeBlock(b ReassembledScriptBlock) string {
	if b.Status == moduleLoggingStatus && len(b.Parts) == 1 {
		return fmt.Sprintf("4103 module-logging record at %s, evtx_record_id %s", fmtTime(b.FirstSeen), orDash(b.Parts[0].RecordID))
	}
	recs := make([]string, len(b.Parts))
	for i, p := range b.Parts {
		recs[i] = fmt.Sprintf("%d:%s", p.Number, orDash(p.RecordID))
	}
	line := fmt.Sprintf("ScriptBlockId %s at %s, %s", b.ScriptBlockID, fmtTime(b.FirstSeen), b.Status)
	if b.Total > 0 {
		line += fmt.Sprintf(" (%d of %d parts)", len(b.Parts), b.Total)
	} else {
		line += fmt.Sprintf(" (%d parts, MessageTotal not recorded)", len(b.Parts))
	}
	if len(b.Missing) > 0 {
		line += ", missing parts " + joinInts(b.Missing)
	}
	return line + "; part:evtx_record_id " + strings.Join(recs, " ")
}

func (r edrContainmentActivity) nestFinding(host, day string, bs []responderBlock) model.Finding {
	var targets []string
	seen := map[string]bool{}
	containers := map[string]bool{}
	var containerList []string
	allComplete, anyTruncated := true, false
	for _, b := range bs {
		if !b.block.Complete {
			allComplete = false
		}
		if b.sig.listTruncated {
			anyTruncated = true
		}
		for _, t := range b.sig.targets {
			if !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
		if c := b.sig.container; c != "" && !containers[c] {
			containers[c] = true
			containerList = append(containerList, c)
		}
	}
	evs := blockEvents(bs)
	first, last := timeRange(evs)
	confidence := model.ConfidenceHigh
	if !allComplete {
		confidence = model.ConfidenceMedium
	}

	var d strings.Builder
	fmt.Fprintf(&d, "EDR/MDR responder containment activity (CrowdStrike Falcon Complete \"FALCON NEST\" zip-and-encrypt script) on %s, %s to %s. ", orDash(host), fmtTime(first), fmtTime(last))
	d.WriteString("This is responder activity, not attacker activity: the responder's script moves each listed path into an encrypted archive and deletes the original. ")
	d.WriteString("The listed paths are files the responder targeted as malicious -- strong investigative leads, not proof that each file existed at that time or of what it contained.\n")
	if len(containerList) > 0 {
		fmt.Fprintf(&d, "Container: %s\n", strings.Join(containerList, "; "))
	} else {
		d.WriteString("Container: FalconComplete folder referenced; exact name not recovered from the script text.\n")
	}
	fmt.Fprintf(&d, "Script blocks (%d, reassembled from 4104 parts):\n", len(bs))
	for _, b := range bs {
		d.WriteString("  * " + describeBlock(b.block) + "\n")
	}
	if !allComplete {
		d.WriteString("At least one script block is partial or its MessageTotal was not recorded; only contiguous parts from 1 were joined.\n")
	}
	if anyTruncated {
		d.WriteString("A $MalFiles list ran past the available text: the target list may be truncated and its last cut-off entry is not reported.\n")
	}
	fmt.Fprintf(&d, "%d unique target paths. %s\n", len(targets), targetsHeader)
	for i, t := range targets {
		if i == maxListedTargets {
			fmt.Fprintf(&d, "  (+%d more not listed)\n", len(targets)-maxListedTargets)
			break
		}
		d.WriteString("  - " + strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(t) + "\n")
	}

	title := fmt.Sprintf("Responder containment (Falcon Complete NEST) on %s: %d target paths", orDash(host), len(targets))
	return newFinding("", edrRuleID, title, model.SeverityMedium, confidence, strings.TrimRight(d.String(), "\n"), []string{}, evs)
}

func (r edrContainmentActivity) bannerNote(host string, bs []responderBlock) model.Finding {
	evs := blockEvents(bs)
	first, _ := timeRange(evs)
	var d strings.Builder
	fmt.Fprintf(&d, "Script text on %s at %s carries the \"### FALCON NEST ###\" banner but no $MalFiles target list together with a FalconComplete folder or .zip.AES archive. ", orDash(host), fmtTime(first))
	d.WriteString("Banner text alone is easy to copy and is not treated as responder containment; this is a low-confidence note for the analyst to check against the responder's records.\n")
	for _, b := range bs {
		d.WriteString("  * " + describeBlock(b.block) + "\n")
	}
	return newFinding("", edrRuleID, "Falcon NEST banner without a target list on "+orDash(host), model.SeverityLow, model.ConfidenceLow, strings.TrimRight(d.String(), "\n"), []string{}, evs)
}

func (r edrContainmentActivity) rtrNote(host string, bs []responderBlock) model.Finding {
	evs := blockEvents(bs)
	first, last := timeRange(evs)
	var d strings.Builder
	fmt.Fprintf(&d, "CrowdStrike Real Time Response (RTR) helper code (namespace CrowdstrikeRealtimeResponse) ran in PowerShell on %s, %s to %s. ", orDash(host), fmtTime(first), fmtTime(last))
	d.WriteString("This is EDR responder session activity, not attacker activity; it shows when a responder was interacting with the host. Correlate with the responder's own action log.\n")
	for _, b := range bs {
		d.WriteString("  * " + describeBlock(b.block) + "\n")
	}
	return newFinding("", edrRuleID, fmt.Sprintf("CrowdStrike Real Time Response activity on %s (%d records)", orDash(host), len(bs)), model.SeverityLow, model.ConfidenceMedium, strings.TrimRight(d.String(), "\n"), []string{}, evs)
}

// ContainmentTargets returns the responder target paths listed in an
// edr-containment-activity finding, in the order written. Other findings,
// notes and RTR findings return nil.
func ContainmentTargets(f model.Finding) []string {
	if f.RuleID != edrRuleID {
		return nil
	}
	i := strings.Index(f.Description, targetsHeader)
	if i < 0 {
		return nil
	}
	var out []string
	for _, line := range strings.Split(f.Description[i+len(targetsHeader):], "\n") {
		if strings.HasPrefix(line, "  - ") {
			out = append(out, strings.TrimPrefix(line, "  - "))
		}
	}
	return out
}

func init() {
	ruleDocs[edrRuleID] = RuleDoc{
		Title:          "EDR/MDR responder containment or session activity",
		Detects:        "Reassembled PowerShell script blocks carrying a CrowdStrike Falcon Complete NEST containment script (banner, $MalFiles list and FalconComplete .zip.AES archive) or CrowdStrike Real Time Response helper code.",
		BaseSeverity:   model.SeverityLow,
		BaseConfidence: model.ConfidenceLow,
		MaxSeverity:    model.SeverityMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Medium severity when the NEST banner, a non-empty $MalFiles list and the FalconComplete folder or .zip.AES archive appear together in one reassembled block.",
			"High confidence when every such block is complete (all parts 1..MessageTotal present); medium when any is partial or MessageTotal was not recorded.",
		},
		Basis:      "Responder activity, not attacker activity. The $MalFiles list is the responder's selection of files judged malicious: a strong lead into what the intrusion left behind, not proof each file existed or what it contained. Banner text alone is trivially copied and yields only a low/low note; RTR helper code shows a responder session and is low severity.",
		Techniques: []string{},
	}
}
