package narrative

import (
	"strings"
	"unicode"

	"tracefall/internal/model"
)

// NoAdditionalInsightSentinel is the exact response a language model is
// instructed to return when deterministic findings already describe the
// evidence and it has no net-new analytical insight to add.
const NoAdditionalInsightSentinel = "NO_ADDITIONAL_INSIGHT"

const (
	// ReasonNoAdditionalInsight indicates the model abstained via the sentinel
	// or every validated sentence was a redundant restatement of existing findings.
	ReasonNoAdditionalInsight = "no_additional_insight"
	// ReasonRedundantRestatement indicates a single-finding sentence merely
	// repeated or paraphrased deterministic finding text without new insight.
	ReasonRedundantRestatement = "redundant_restatement"

	redundantOverlapThreshold = 0.72
	minContainmentTokens      = 5
)

// ValueAddResult summarizes the value-add insight gate applied after
// mechanical citation, token, and number validation.
type ValueAddResult struct {
	Kept                []Sentence
	Dropped             int
	Reasons             map[string]int
	NoAdditionalInsight bool
	Usable              bool
}

// IsNoAdditionalInsightSentinel reports whether the model explicitly returned
// the NO_ADDITIONAL_INSIGHT sentinel (case-insensitive, trimmed).
func IsNoAdditionalInsightSentinel(rawResponse string) bool {
	trimmed := strings.TrimSpace(rawResponse)
	if trimmed == "" {
		return false
	}
	// Accept a single line optionally prefixed by a review claim kind
	// (e.g., "unclassified | NO_ADDITIONAL_INSIGHT") or wrapped in backticks.
	if !strings.ContainsAny(trimmed, "\r\n") {
		if _, rest, ok := strings.Cut(trimmed, "|"); ok {
			trimmed = strings.TrimSpace(rest)
		}
	}
	trimmed = strings.Trim(trimmed, "`\"'.! \t\r\n")
	return strings.EqualFold(trimmed, NoAdditionalInsightSentinel)
}

// EvaluateValueAdd filters mechanically validated sentences so that LLM output
// is kept only when it adds genuine forensic insight beyond Tracefall's
// deterministic findings (cross-finding synthesis, timeline coherence,
// investigative gaps, alternative hypotheses, or concrete next steps).
func EvaluateValueAdd(rawResponse string, accepted []Sentence, findings []model.Finding) ValueAddResult {
	if IsNoAdditionalInsightSentinel(rawResponse) {
		return ValueAddResult{
			NoAdditionalInsight: true,
			Usable:              false,
			Reasons:             map[string]int{ReasonNoAdditionalInsight: 1},
		}
	}
	byID := make(map[string]model.Finding, len(findings))
	for _, f := range findings {
		byID[f.ID] = f
	}

	res := ValueAddResult{Reasons: map[string]int{}}
	for _, s := range accepted {
		if isRedundantRestatement(s, byID) {
			res.Dropped++
			res.Reasons[ReasonRedundantRestatement]++
			continue
		}
		res.Kept = append(res.Kept, s)
	}
	if len(res.Kept) == 0 && len(accepted) > 0 {
		res.NoAdditionalInsight = true
		res.Usable = false
		res.Reasons[ReasonNoAdditionalInsight] = 1
		return res
	}
	res.Usable = len(res.Kept) > 0
	if len(res.Reasons) == 0 {
		res.Reasons = nil
	}
	return res
}

func isRedundantRestatement(s Sentence, byID map[string]model.Finding) bool {
	// Review claim kinds that explicitly express gaps, hypotheses, conflicts,
	// or next checks represent analytical commentary rather than pure restatement.
	switch s.Kind {
	case "gap", "hypothesis", "possible_conflict", "next_check":
		return false
	}

	var findingIDs []string
	seenFinding := map[string]bool{}
	hasNonFinding := false
	for _, c := range s.Cites {
		if c.Kind == "finding" {
			if !seenFinding[c.ID] {
				seenFinding[c.ID] = true
				findingIDs = append(findingIDs, c.ID)
			}
		} else {
			hasNonFinding = true
		}
	}
	// Only evaluate single-finding sentences without cross-finding, event,
	// correlation, coverage, or enrichment synthesis.
	if hasNonFinding || len(findingIDs) != 1 {
		return false
	}
	f, ok := byID[findingIDs[0]]
	if !ok {
		return false
	}
	if hasAnalyticalCue(s.Text) {
		return false
	}

	sentSet := contentWords(s.Text)
	if len(sentSet) == 0 {
		return false
	}
	titleSet := contentWords(f.Title)
	descSet := contentWords(f.Description)
	combinedSet := unionWordSets(titleSet, descSet)
	if len(combinedSet) == 0 {
		return false
	}

	if jaccardWords(sentSet, titleSet) >= redundantOverlapThreshold {
		return true
	}
	if jaccardWords(sentSet, descSet) >= redundantOverlapThreshold {
		return true
	}
	if jaccardWords(sentSet, combinedSet) >= redundantOverlapThreshold {
		return true
	}
	if len(sentSet) >= minContainmentTokens && containmentWords(sentSet, combinedSet) >= redundantOverlapThreshold {
		return true
	}
	return false
}

var analyticalCues = []string{
	"hypothesis", "hypotheses", "benign", "malicious", "false positive",
	"legitimate", "authorized", "unauthorized", "alternative", "consistent with",
	"inconsistent", "could indicate", "may indicate", "suggests", "plausible",
	"whether", "chain", "sequence", "preceded", "followed by", "subsequent",
	"prior to", "correlat", "pivot", "lateral", "persistence", "staging",
	"exfiltration", "escalation", "initial access", "timeline", "coherence",
	"across", "gap", "blind spot", "missing", "absent", "unrecorded",
	"not recorded", "not observed", "unverified", "inconclusive", "uncertain",
	"caveat", "insufficient", "limited visibility", "cannot confirm",
	"cannot determine", "does not establish", "without", "next step",
	"verify", "confirm", "inspect", "check", "review", "corroborate",
	"investigate", "preserve", "collect", "acquire", "audit", "compare",
	"examine", "warrant", "recommend", "follow-up", "follow up",
}

func hasAnalyticalCue(text string) bool {
	lower := strings.ToLower(text)
	for _, cue := range analyticalCues {
		if strings.Contains(lower, cue) {
			return true
		}
	}
	return false
}

var stopWords = map[string]bool{
	"a": true, "an": true, "and": true, "are": true, "as": true, "at": true,
	"be": true, "been": true, "by": true, "for": true, "from": true, "had": true,
	"has": true, "have": true, "in": true, "into": true, "is": true, "it": true,
	"its": true, "of": true, "on": true, "onto": true, "or": true, "that": true,
	"the": true, "their": true, "these": true, "this": true, "those": true,
	"to": true, "via": true, "was": true, "were": true, "with": true,
}

func contentWords(s string) map[string]bool {
	out := map[string]bool{}
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
		switch r {
		case '.', '_', '-', ':':
			return false
		default:
			return true
		}
	})
	for _, w := range fields {
		w = strings.Trim(w, "._-:")
		if len(w) <= 1 || stopWords[w] {
			continue
		}
		out[w] = true
	}
	return out
}

func unionWordSets(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool, len(a)+len(b))
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

func jaccardWords(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func containmentWords(sent, ref map[string]bool) float64 {
	if len(sent) == 0 || len(ref) == 0 {
		return 0
	}
	inter := 0
	for k := range sent {
		if ref[k] {
			inter++
		}
	}
	return float64(inter) / float64(len(sent))
}
