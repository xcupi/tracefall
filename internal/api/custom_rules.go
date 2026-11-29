package api

import (
	"sort"
	"strings"

	"tracefall/internal/detect"
	"tracefall/internal/model"
	"tracefall/internal/report"
)

// SetCustomRules configures operator-supplied declarative detection rules to
// run alongside Tracefall's built-in rules during AnalyzeCase. Call it once at
// startup before serving requests.
func (s *Service) SetCustomRules(rules []detect.Rule) {
	if len(rules) == 0 {
		s.customRules = nil
		return
	}
	cp := make([]detect.Rule, len(rules))
	copy(cp, rules)
	s.customRules = cp
}

// CustomRules returns a defensive copy of the configured custom detection rules.
func (s *Service) CustomRules() []detect.Rule {
	if len(s.customRules) == 0 {
		return nil
	}
	cp := make([]detect.Rule, len(s.customRules))
	copy(cp, s.customRules)
	return cp
}

func (s *Service) ruleCatalog() []detect.RuleDoc {
	return detect.CatalogWithExtraRules(s.customRules)
}

func (s *Service) ruleDocFor(ruleID string) (detect.RuleDoc, bool) {
	return detect.DocForWithExtraRules(ruleID, s.customRules)
}

func reportRulesWithCatalog(fs []model.Finding, fired map[string]int, catalog []detect.RuleDoc) []report.RuleInfo {
	docs := make(map[string]detect.RuleDoc, len(catalog))
	for _, rd := range catalog {
		docs[rd.ID] = rd
	}
	ids := make([]string, 0, len(fired))
	for id := range fired {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]report.RuleInfo, 0, len(ids))
	for _, id := range ids {
		ri := report.RuleInfo{ID: id, Title: id, Fired: fired[id]}
		if rd, ok := docs[id]; ok {
			ri.Title, ri.Source, ri.Detects, ri.Basis = rd.Title, rd.Source, rd.Detects, rd.Basis
			ri.Base, ri.Max = rd.BaseSeverity, rd.MaxSeverity
			ri.TechList = strings.Join(rd.Techniques, ", ")
		} else {
			ri.Detects = "This build no longer defines this rule; the finding was produced by an earlier version."
		}
		out = append(out, ri)
	}
	return out
}
