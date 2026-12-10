package detect

import (
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

// Wave 9 (Track 9C) network DFIR detection rules covering:
//  1. Low-volume chunked / Base32 / hex NXDOMAIN DNS secret exfiltration.

func dfirGapWave9NetRules() []Rule {
	return []Rule{
		networkDNSLowVolumeChunkedExfilRule{},
	}
}

// ---------- Rule: network-dns-low-volume-chunked-exfil ----------

type networkDNSLowVolumeChunkedExfilRule struct{}

func (networkDNSLowVolumeChunkedExfilRule) ID() string {
	return "network-dns-low-volume-chunked-exfil"
}

func (networkDNSLowVolumeChunkedExfilRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDNSQuery}}
}

var wave9SkipDNSSuffixes = []string{
	".arpa", ".local", ".internal", ".localdomain",
	"amazonaws.com", "cloudfront.net",
	"akamai.net", "akamai.com", "akamaiedge.net", "akadns.net",
	"akamaized.net", "akamaitechnologies.com", "akamaihd.net",
	"fastly.net",
	"googleapis.com", "google.com", "gstatic.com", "googleusercontent.com",
	"microsoft.com", "windowsupdate.com", "azureedge.net", "office.com", "office365.com",
	"apple.com", "icloud.com",
	"cloudflare.com", "cloudflare-dns.com",
	"github.com", "githubusercontent.com",
}

var wave9SkipServiceLabels = map[string]bool{
	"_dmarc":          true,
	"_domainkey":      true,
	"_srv":            true,
	"_tcp":            true,
	"_udp":            true,
	"_acme-challenge": true,
	"_spf":            true,
	"_ldap":           true,
	"_kerberos":       true,
	"_gc":             true,
	"_msdcs":          true,
}

var wave9TwoPartCCSLDs = map[string]bool{
	"co": true, "com": true, "org": true, "net": true, "gov": true,
	"edu": true, "ac": true, "mil": true, "or": true, "ne": true,
	"go": true, "gr": true, "ed": true, "sch": true, "plc": true,
	"ltd": true, "nom": true, "gob": true,
}

var wave9ChunkPrefixes = map[string]bool{
	"c": true, "p": true, "s": true, "d": true, "f": true, "i": true,
	"k": true, "m": true, "n": true, "q": true, "r": true, "t": true, "x": true,
	"ch": true, "ck": true, "id": true, "pk": true, "pt": true, "sq": true,
	"chunk": true, "part": true, "seq": true, "seg": true, "pkt": true,
	"frag": true, "blk": true, "block": true, "idx": true, "msg": true,
}

func wave9SplitDNSBaseAndSub(q string) (base, sub string) {
	q = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q)), ".")
	labels := strings.Split(q, ".")
	if len(labels) < 2 {
		return q, ""
	}
	baseLen := 2
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 && wave9TwoPartCCSLDs[labels[len(labels)-2]] {
		baseLen = 3
	}
	if len(labels) <= baseLen {
		return q, ""
	}
	return strings.Join(labels[len(labels)-baseLen:], "."), strings.Join(labels[:len(labels)-baseLen], ".")
}

func wave9ShouldSkipDNS(q, base string) bool {
	q = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q)), ".")
	if q == "" || !strings.Contains(q, ".") {
		return true
	}
	for _, lbl := range strings.Split(q, ".") {
		if wave9SkipServiceLabels[lbl] {
			return true
		}
	}
	if strings.Contains(base, "akamai") {
		return true
	}
	for _, suf := range wave9SkipDNSSuffixes {
		if strings.HasPrefix(suf, ".") {
			if strings.HasSuffix(q, suf) {
				return true
			}
		} else {
			if q == suf || strings.HasSuffix(q, "."+suf) || base == suf {
				return true
			}
		}
	}
	return false
}

func wave9IsDNSNXDOMAIN(e model.Event) bool {
	if strings.EqualFold(strings.TrimSpace(e.Extra["rcode_name"]), "NXDOMAIN") {
		return true
	}
	rc := strings.TrimSpace(e.Extra["rcode"])
	if rc == "3" || strings.EqualFold(rc, "NXDOMAIN") {
		return true
	}
	if strings.TrimSpace(e.Extra["query_status"]) == "9003" {
		return true
	}
	return false
}

func wave9IsUUIDLabel(s string) bool {
	if len(s) != 36 {
		return false
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !wave9IsHexChar(s[i]) {
			return false
		}
	}
	return true
}

// wave9IsHyphenatedHostSlug rejects standard multi-token hyphenated hostnames
// such as "web-prod-east-01-canary" or "customer-portal-analytics".
func wave9IsHyphenatedHostSlug(s string) bool {
	if !strings.ContainsRune(s, '-') {
		return false
	}
	if strings.ContainsRune(s, '_') {
		return false
	}
	parts := strings.Split(s, "-")
	if len(parts) < 2 {
		return false
	}
	maxPart := 0
	for _, p := range parts {
		if p == "" {
			return false
		}
		if len(p) > maxPart {
			maxPart = len(p)
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return false
			}
		}
	}
	return maxPart <= 14
}

func wave9IsHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func wave9IsPureHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !wave9IsHexChar(s[i]) {
			return false
		}
	}
	return true
}

func wave9IsPureBase32(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')) {
			return false
		}
	}
	return true
}

func wave9IsPureBase36OrBase64URL(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func wave9HasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func wave9HasAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func wave9PrintableASCIIRatioOK(raw []byte) bool {
	if len(raw) < 8 {
		return false
	}
	printable := 0
	visible := 0
	for _, b := range raw {
		if b == 0 {
			return false
		}
		if (b >= 0x20 && b <= 0x7e) || b == '\t' || b == '\r' || b == '\n' {
			printable++
			if b > 0x20 {
				visible++
			}
		}
	}
	return visible >= 6 && printable*100 >= len(raw)*75
}

func wave9TryDecodeHexPrintable(s string) (int, bool) {
	if len(s) < 20 || len(s)%2 != 0 || !wave9IsPureHex(s) {
		return 0, false
	}
	raw, err := hex.DecodeString(s)
	if err != nil || !wave9PrintableASCIIRatioOK(raw) {
		return 0, false
	}
	return len(raw), true
}

func wave9TryDecodeBase32Printable(s string) (int, bool) {
	if len(s) < 20 || !wave9IsPureBase32(s) {
		return 0, false
	}
	upper := strings.ToUpper(s)
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	// Valid unpadded RFC 4648 Base32 lengths mod 8 are 0, 2, 4, 5, 7.
	// Arbitrary chunk slicing (e.g., 30-char chunks where 30%8==6) leaves 1
	// trailing symbol whose remaining bits live in the next chunk; trim 1 char
	// for remainder 1/3/6 so per-label inspection still decodes cleanly.
	switch len(upper) % 8 {
	case 1, 3, 6:
		upper = upper[:len(upper)-1]
	}
	if len(upper) < 16 {
		return 0, false
	}
	raw, err := enc.DecodeString(upper)
	if err != nil || !wave9PrintableASCIIRatioOK(raw) {
		return 0, false
	}
	return len(raw), true
}

func wave9ParseChunkIndexLabel(lbl string) (prefix string, idx int, ok bool) {
	lbl = strings.ToLower(strings.TrimSpace(lbl))
	if lbl == "" || len(lbl) > 10 {
		return "", 0, false
	}
	// Pure numeric chunk label: "0", "1", "01", ...
	if lbl[0] >= '0' && lbl[0] <= '9' {
		if len(lbl) > 4 {
			return "", 0, false
		}
		for i := 0; i < len(lbl); i++ {
			if lbl[i] < '0' || lbl[i] > '9' {
				return "", 0, false
			}
		}
		n, err := strconv.Atoi(lbl)
		if err != nil {
			return "", 0, false
		}
		return "", n, true
	}
	// Split alphabetic prefix, optional '-' or '_', and 1..4 trailing digits.
	i := 0
	for i < len(lbl) && lbl[i] >= 'a' && lbl[i] <= 'z' {
		i++
	}
	if i == 0 || i == len(lbl) {
		return "", 0, false
	}
	pfx := lbl[:i]
	if !wave9ChunkPrefixes[pfx] {
		return "", 0, false
	}
	rest := lbl[i:]
	if rest[0] == '-' || rest[0] == '_' {
		rest = rest[1:]
	}
	if len(rest) == 0 || len(rest) > 4 {
		return "", 0, false
	}
	for j := 0; j < len(rest); j++ {
		if rest[j] < '0' || rest[j] > '9' {
			return "", 0, false
		}
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return "", 0, false
	}
	return pfx, n, true
}

type wave9EncodedLabelHit struct {
	label        string
	encoding     string
	decodedBytes int
}

func wave9ClassifyEncodedLabel(lbl string, hasSiblingChunk bool) (wave9EncodedLabelHit, bool) {
	if len(lbl) < 20 {
		return wave9EncodedLabelHit{}, false
	}
	if wave9IsUUIDLabel(lbl) || wave9IsHyphenatedHostSlug(lbl) {
		return wave9EncodedLabelHit{}, false
	}
	ent := shannonEntropy(lbl)
	isHex := wave9IsPureHex(lbl)
	isB32 := wave9IsPureBase32(lbl)
	isB64 := wave9IsPureBase36OrBase64URL(lbl)
	if !isHex && !isB32 && !isB64 {
		return wave9EncodedLabelHit{}, false
	}

	hexDecBytes, hexDecOK := wave9TryDecodeHexPrintable(lbl)
	b32DecBytes, b32DecOK := wave9TryDecodeBase32Printable(lbl)

	// Allow pure hex encoding of printable ASCII down to entropy 2.8 (ASCII hex
	// concentrates high nibbles in 3/6/7) provided it mixes digits and hex letters
	// and cleanly decodes to >= 75% printable ASCII.
	if ent < 3.4 {
		if isHex && ent >= 2.8 && hexDecOK && wave9HasDigit(lbl) && wave9HasAlpha(lbl) {
			return wave9EncodedLabelHit{label: lbl, encoding: "hex", decodedBytes: hexDecBytes}, true
		}
		return wave9EncodedLabelHit{}, false
	}

	// Guard against long all-alpha concatenated English hostnames (zero digits,
	// no underscore, no printable Base32 decode, and no sibling chunk index).
	if !wave9HasDigit(lbl) && !strings.ContainsRune(lbl, '_') && !b32DecOK && !hasSiblingChunk {
		return wave9EncodedLabelHit{}, false
	}

	switch {
	case isHex && wave9HasDigit(lbl) && wave9HasAlpha(lbl):
		return wave9EncodedLabelHit{label: lbl, encoding: "hex", decodedBytes: hexDecBytes}, true
	case isB32:
		return wave9EncodedLabelHit{label: lbl, encoding: "base32", decodedBytes: b32DecBytes}, true
	case isHex:
		return wave9EncodedLabelHit{label: lbl, encoding: "hex", decodedBytes: hexDecBytes}, true
	default:
		return wave9EncodedLabelHit{label: lbl, encoding: "base36/base64url", decodedBytes: 0}, true
	}
}

func (r networkDNSLowVolumeChunkedExfilRule) Evaluate(events []model.Event) []model.Finding {
	type chunkEntry struct {
		label    string
		encoding string
	}
	type exfilGroup struct {
		caseID          string
		src             string
		base            string
		encodedEvents   []model.Event
		distinctSubs    map[string]bool
		distinctLabels  map[string]bool
		encodings       map[string]bool
		nxEncodedCount  int
		decodedLabels   map[string]int
		chunksByPrefix  map[string]map[int]chunkEntry
	}

	groups := make(map[string]*exfilGroup)
	var keys []string

	for _, e := range byType(events, model.EventDNSQuery) {
		q := strings.TrimSpace(e.Extra["dns_query"])
		if q == "" {
			q = strings.TrimSpace(e.Extra["query_name"])
		}
		if q == "" {
			q = strings.TrimSpace(e.NetworkDest)
		}
		qNorm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q)), ".")
		base, sub := wave9SplitDNSBaseAndSub(qNorm)
		if sub == "" || wave9ShouldSkipDNS(qNorm, base) {
			continue
		}

		subLabels := strings.Split(sub, ".")
		// Check whether any sibling label carries a chunk/sequence index.
		hasChunk := false
		chunkPfx := ""
		chunkIdx := 0
		chunkLblIdx := -1
		for i, lbl := range subLabels {
			if len(lbl) < 20 {
				if pfx, idx, ok := wave9ParseChunkIndexLabel(lbl); ok {
					hasChunk = true
					chunkPfx = pfx
					chunkIdx = idx
					chunkLblIdx = i
					break
				}
			}
		}

		// Inspect subdomain labels for suspicious encoded payloads.
		var bestHit wave9EncodedLabelHit
		matched := false
		for i, lbl := range subLabels {
			if i == chunkLblIdx {
				continue
			}
			if hit, ok := wave9ClassifyEncodedLabel(lbl, hasChunk); ok {
				if !matched || len(hit.label) > len(bestHit.label) || (bestHit.decodedBytes == 0 && hit.decodedBytes > 0) {
					bestHit = hit
					matched = true
				}
			}
		}
		if !matched {
			continue
		}

		src := strings.TrimSpace(e.NetworkSource)
		if src == "" {
			src = strings.TrimSpace(e.Host)
		}
		src = orDash(src)

		gk := e.CaseID + "|" + src + "|" + base
		g := groups[gk]
		if g == nil {
			g = &exfilGroup{
				caseID:         e.CaseID,
				src:            src,
				base:           base,
				distinctSubs:   make(map[string]bool),
				distinctLabels: make(map[string]bool),
				encodings:      make(map[string]bool),
				decodedLabels:  make(map[string]int),
				chunksByPrefix: make(map[string]map[int]chunkEntry),
			}
			groups[gk] = g
			keys = append(keys, gk)
		}
		g.encodedEvents = append(g.encodedEvents, e)
		g.distinctSubs[sub] = true
		g.distinctLabels[bestHit.label] = true
		g.encodings[bestHit.encoding] = true
		if wave9IsDNSNXDOMAIN(e) {
			g.nxEncodedCount++
		}
		if bestHit.decodedBytes > 0 {
			g.decodedLabels[bestHit.label] = bestHit.decodedBytes
		}
		if hasChunk {
			if g.chunksByPrefix[chunkPfx] == nil {
				g.chunksByPrefix[chunkPfx] = make(map[int]chunkEntry)
			}
			g.chunksByPrefix[chunkPfx][chunkIdx] = chunkEntry{label: bestHit.label, encoding: bestHit.encoding}
		}
	}

	sort.Strings(keys)
	var findings []model.Finding

	for _, k := range keys {
		g := groups[k]
		if len(g.distinctSubs) < 2 {
			continue
		}

		// Evaluate sequential chunk prefixes and reassembled Base32/hex decoding.
		hasSequentialChunks := false
		var seqPrefixes []string
		reassembledDecodedBytes := 0
		chunkPrefixes := make([]string, 0, len(g.chunksByPrefix))
		for pfx := range g.chunksByPrefix {
			chunkPrefixes = append(chunkPrefixes, pfx)
		}
		sort.Strings(chunkPrefixes)
		for _, pfx := range chunkPrefixes {
			byIdx := g.chunksByPrefix[pfx]
			if len(byIdx) < 2 {
				continue
			}
			indices := make([]int, 0, len(byIdx))
			uniqChunkLabels := make(map[string]bool, len(byIdx))
			for idx, entry := range byIdx {
				indices = append(indices, idx)
				uniqChunkLabels[entry.label] = true
			}
			if len(uniqChunkLabels) < 2 {
				continue
			}
			sort.Ints(indices)
			sequential := false
			for i := 1; i < len(indices); i++ {
				if indices[i]-indices[i-1] <= 2 {
					sequential = true
					break
				}
			}
			if !sequential {
				continue
			}
			hasSequentialChunks = true
			displayPfx := pfx
			if displayPfx == "" {
				displayPfx = "<numeric>"
			}
			seqPrefixes = append(seqPrefixes, fmt.Sprintf("%s%d..%s%d", displayPfx, indices[0], displayPfx, indices[len(indices)-1]))

			// Reassemble chunk labels in index order and check printable Base32/hex decode.
			var sb strings.Builder
			for _, idx := range indices {
				sb.WriteString(byIdx[idx].label)
			}
			joined := sb.String()
			if n, ok := wave9TryDecodeBase32Printable(joined); ok && n > reassembledDecodedBytes {
				reassembledDecodedBytes = n
			} else if n, ok := wave9TryDecodeHexPrintable(joined); ok && n > reassembledDecodedBytes {
				reassembledDecodedBytes = n
			}
		}

		totalDecodedBytes := reassembledDecodedBytes
		if totalDecodedBytes == 0 && len(g.decodedLabels) > 0 {
			for _, n := range g.decodedLabels {
				totalDecodedBytes += n
			}
		}
		hasPrintableDecode := reassembledDecodedBytes > 0 || len(g.decodedLabels) >= 2

		nxRate80 := len(g.encodedEvents) > 0 && g.nxEncodedCount*100 >= len(g.encodedEvents)*80
		is100NX := len(g.encodedEvents) > 0 && g.nxEncodedCount == len(g.encodedEvents)

		if !nxRate80 && !hasSequentialChunks && !hasPrintableDecode {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if (hasSequentialChunks && hasPrintableDecode) || is100NX {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		encs := sortedKeys(g.encodings)
		var reasons []string
		reasons = append(reasons, fmt.Sprintf("%d distinct encoded subdomain(s) (%s)", len(g.distinctSubs), strings.Join(encs, "/")))
		if g.nxEncodedCount > 0 {
			pct := (g.nxEncodedCount * 100) / len(g.encodedEvents)
			reasons = append(reasons, fmt.Sprintf("%d/%d (%d%%) returned NXDOMAIN", g.nxEncodedCount, len(g.encodedEvents), pct))
		}
		if hasSequentialChunks {
			reasons = append(reasons, fmt.Sprintf("sequential chunk labels [%s]", strings.Join(seqPrefixes, ", ")))
		}
		if hasPrintableDecode {
			if hasSequentialChunks {
				reasons = append(reasons, fmt.Sprintf("Base32/hex chunked labels decode to printable ASCII (%d bytes)", totalDecodedBytes))
			} else {
				reasons = append(reasons, fmt.Sprintf("Base32/hex encoded labels decode to printable ASCII (%d bytes)", totalDecodedBytes))
			}
		}

		title := fmt.Sprintf("Low-volume chunked DNS exfiltration to %s from %s (%d encoded subdomains)", g.base, g.src, len(g.distinctSubs))
		desc := fmt.Sprintf(
			"Host %s issued %d suspicious encoded DNS queries under base domain %q (%s). "+
				"Low-volume Base32/hex or chunk-indexed subdomains returning NXDOMAIN are a classic indicator of targeted secret, key, or token exfiltration over DNS (T1048.003 / T1071.004).",
			g.src, len(g.encodedEvents), g.base, strings.Join(reasons, "; "),
		)
		findings = append(findings, newFinding(
			g.caseID, r.ID(), title, sev, conf, desc,
			[]string{"T1048.003", "T1071.004"}, capEvents(g.encodedEvents),
		))
	}

	return findings
}
