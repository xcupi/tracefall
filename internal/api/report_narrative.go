package api

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/narrative"
	"tracefall/internal/report"
)

// reportNarrative assembles Appendix E from the latest stored draft. It sends
// nothing: a report never causes a request to a model.
//
// Citations are shown with the report's own finding numbers (F-003) so that
// the reader can go straight to the finding.
func (s *Service) reportNarrative(caseID string, findings []report.Finding, current []model.Finding) (report.Narrative, error) {
	n, ok, err := s.store.LatestNarrative(caseID)
	if err != nil {
		return report.Narrative{}, err
	}
	if !ok {
		return report.Narrative{}, nil
	}
	v := viewOf(n, current)
	out := report.Narrative{Requested: true, RequestedAt: n.CreatedAt.UTC().Format(time.RFC3339), Destination: n.Destination, Local: n.Local, Model: n.Model,
		Rejected: n.Rejected, PayloadSHA256: n.PayloadSHA256, PromptTokens: n.PromptTokens, CompletionTokens: n.CompletionTokens, Stale: v.Stale}
	if n.Status == model.NarrativeNoAdditionalInsight {
		out.NoAdditionalInsight = true
		out.Error = oneLine(n.Error)
		return out, nil
	}
	if n.Status != model.NarrativeOK {
		out.Error = oneLine(n.Error)
	}
	num := make(map[string]string, len(findings))
	for _, f := range findings {
		num[f.ID] = f.Number
	}
	for _, sn := range v.Sentences {
		var cites []string
		for _, c := range sn.Cites {
			switch c.Kind {
			case "finding":
				if lbl, ok := num[c.ID]; ok {
					cites = append(cites, lbl)
				} else {
					cites = append(cites, "finding "+c.ID)
				}
			default:
				cites = append(cites, "event "+c.ID)
			}
		}
		out.Sentences = append(out.Sentences, report.NarrativeSentence{Text: oneLineKeep(sn.Text), Cites: strings.Join(cites, "; ")})
	}
	out.Usable = len(out.Sentences) > 0
	reasons := make([]string, 0, len(v.Reasons))
	for r := range v.Reasons {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		out.Reasons = append(out.Reasons, report.KV{Key: r, Value: fmt.Sprint(v.Reasons[r])})
	}
	return out, nil
}

// oneLineKeep flattens whitespace without shortening: a draft sentence is
// shown whole.
func oneLineKeep(s string) string { return strings.Join(strings.Fields(s), " ") }

// reportCaseReview assembles Appendix F from the latest stored Additional AI
// Case Review. It sends nothing: a report never triggers a model request.
//
// Appendix F is marked Usable ONLY when the stored review succeeded with at
// least one validated sentence and did NOT return NoAdditionalInsight; otherwise
// render.go omits Appendix F completely.
func (s *Service) reportCaseReview(caseID string, findings []report.Finding, correlations []report.Correlation) (report.CaseReview, error) {
	r, ok, err := s.store.LatestCaseReview(caseID)
	if err != nil {
		return report.CaseReview{}, err
	}
	if !ok {
		return report.CaseReview{}, nil
	}
	n := r.Narrative
	out := report.CaseReview{
		Requested:            true,
		RequestedAt:          n.CreatedAt.UTC().Format(time.RFC3339),
		Destination:          n.Destination,
		Local:                n.Local,
		Model:                n.Model,
		Rejected:             n.Rejected,
		PayloadSHA256:        n.PayloadSHA256,
		PromptTokens:         n.PromptTokens,
		CompletionTokens:     n.CompletionTokens,
		Scope:                r.Coverage.Scope,
		EventsIncluded:       r.Coverage.EventsIncluded,
		EventsTotal:          r.Coverage.EventsTotal,
		FindingsIncluded:     r.Coverage.FindingsIncluded,
		CorrelationsIncluded: r.Coverage.CorrelationsIncluded,
	}
	if fp, _, fpErr := s.store.LegacyReviewFingerprint(s.opCtx(), caseID); fpErr == nil && fp != "" && r.Fingerprint != "" {
		out.Stale = r.Fingerprint != fp
	}
	if n.Status == model.NarrativeNoAdditionalInsight {
		out.NoAdditionalInsight = true
		out.Error = oneLine(n.Error)
		return out, nil
	}
	if n.Status != model.NarrativeOK {
		out.Error = oneLine(n.Error)
		return out, nil
	}

	var sentences []narrative.Sentence
	_ = json.Unmarshal([]byte(n.SentencesJSON), &sentences)
	var reasonsMap map[string]int
	if n.ReasonsJSON != "" {
		_ = json.Unmarshal([]byte(n.ReasonsJSON), &reasonsMap)
	}

	findNum := make(map[string]string, len(findings))
	for _, f := range findings {
		findNum[f.ID] = f.Number
	}
	corrNum := make(map[string]string, len(correlations))
	for _, c := range correlations {
		corrNum[c.ID] = c.Number
	}

	for _, sn := range sentences {
		var cites []string
		for _, c := range sn.Cites {
			switch c.Kind {
			case "finding":
				if lbl, ok := findNum[c.ID]; ok {
					cites = append(cites, lbl)
				} else {
					cites = append(cites, "finding "+c.ID)
				}
			case "correlation":
				if lbl, ok := corrNum[c.ID]; ok {
					cites = append(cites, lbl)
				} else {
					cites = append(cites, "correlation "+c.ID)
				}
			case "coverage":
				cites = append(cites, "coverage "+c.ID)
			case "enrichment":
				cites = append(cites, "enrichment "+c.ID)
			default:
				cites = append(cites, "event "+c.ID)
			}
		}
		out.Sentences = append(out.Sentences, report.CaseReviewSentence{
			Kind:  oneLineKeep(sn.Kind),
			Text:  oneLineKeep(sn.Text),
			Cites: strings.Join(cites, "; "),
		})
	}
	out.Usable = len(out.Sentences) > 0 && !out.NoAdditionalInsight

	reasonKeys := make([]string, 0, len(reasonsMap))
	for k := range reasonsMap {
		reasonKeys = append(reasonKeys, k)
	}
	sort.Strings(reasonKeys)
	for _, k := range reasonKeys {
		out.Reasons = append(out.Reasons, report.KV{Key: k, Value: fmt.Sprint(reasonsMap[k])})
	}
	return out, nil
}
