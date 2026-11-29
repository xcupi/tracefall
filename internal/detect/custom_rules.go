package detect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"tracefall/internal/model"
)

const (
	// MaxCustomRuleFileBytes bounds the size of any single custom rule or rule
	// pack file loaded from disk (2 MiB).
	MaxCustomRuleFileBytes = 2 << 20
	// MaxCustomRulesPerDir bounds the total number of custom rules loaded from
	// a directory or pack so rule evaluation stays bounded.
	MaxCustomRulesPerDir = 500
	// MaxCustomRegexPatternLen bounds individual regex patterns in custom rules.
	// Patterns are compiled once at load time with Go's linear-time RE2 engine.
	MaxCustomRegexPatternLen = 512
)

var (
	customRuleIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,80}$`)
	attackTechniqueRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
)

// RuleDocProvider is optionally implemented by detection rules that supply
// their own RuleDoc metadata (such as custom declarative rules).
type RuleDocProvider interface {
	RuleDoc() RuleDoc
}

// StringList accepts either a single scalar (string, number, bool) or a list
// of scalars in JSON/YAML rule definitions.
type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '[' {
		var raw []json.RawMessage
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return fmt.Errorf("expected string or list of strings: %w", err)
		}
		out := make([]string, 0, len(raw))
		for i, item := range raw {
			v, err := decodeScalarString(item)
			if err != nil {
				return fmt.Errorf("item %d: %w", i, err)
			}
			out = append(out, v)
		}
		*s = out
		return nil
	}
	v, err := decodeScalarString(trimmed)
	if err != nil {
		return fmt.Errorf("expected string or list of strings: %w", err)
	}
	*s = []string{v}
	return nil
}

func decodeScalarString(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", errors.New("null value is not allowed in match/exclude list")
	}
	switch trimmed[0] {
	case '"':
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return "", err
		}
		return str, nil
	case '{', '[':
		return "", errors.New("nested object or array is not allowed in match/exclude list")
	default:
		var b bool
		if err := json.Unmarshal(trimmed, &b); err == nil {
			return strconv.FormatBool(b), nil
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var num json.Number
		if err := dec.Decode(&num); err == nil {
			return num.String(), nil
		}
		return "", fmt.Errorf("unsupported scalar %q", string(trimmed))
	}
}

// CustomRuleSpec is the declarative JSON/YAML schema for a custom detection rule.
type CustomRuleSpec struct {
	ID               string                `json:"id"`
	Title            string                `json:"title"`
	Description      string                `json:"description"`
	Basis            string                `json:"basis,omitempty"`
	Severity         string                `json:"severity"`
	Confidence       string                `json:"confidence"`
	AttackTechniques []string              `json:"attack_techniques,omitempty"`
	EventTypes       []string              `json:"event_types,omitempty"`
	ArtifactTypes    []string              `json:"artifact_types,omitempty"`
	AllEvents        bool                  `json:"all_events,omitempty"`
	Threshold        *int                  `json:"threshold,omitempty"`
	Match            map[string]StringList `json:"match"`
	Exclude          map[string]StringList `json:"exclude,omitempty"`
}

type customRulePackEnvelope struct {
	Name        string           `json:"name,omitempty"`
	Description string           `json:"description,omitempty"`
	Version     string           `json:"version,omitempty"`
	Rules       []CustomRuleSpec `json:"rules"`
}

type matchOp int

const (
	opEquals matchOp = iota
	opContains
	opStartsWith
	opEndsWith
	opRegex
)

type compiledClause struct {
	rawKey        string
	field         string
	extraKey      string
	op            matchOp
	caseSensitive bool
	values        []string // original (or lowercased when !caseSensitive)
	regexes       []*regexp.Regexp
}

// CustomRule is a validated, precompiled declarative detection rule that
// implements Rule, Inputs() model.EventFilter, and RuleDocProvider.
type CustomRule struct {
	spec            CustomRuleSpec
	eventTypes      []string
	artifactTypes   []string
	eventTypeSet    map[string]bool
	artifactTypeSet map[string]bool
	allEvents       bool
	threshold       int
	matchClauses    []compiledClause
	excludeClauses  []compiledClause
}

func (r *CustomRule) ID() string { return r.spec.ID }

// Inputs declares the exact event and artifact types this rule reads so the
// SQLite store can push filtering down to its composite indexes.
func (r *CustomRule) Inputs() model.EventFilter {
	if r.allEvents {
		return model.EventFilter{All: true}
	}
	if len(r.eventTypes) > 0 && len(r.artifactTypes) > 0 {
		return model.EventFilter{
			Types:  append([]string(nil), r.eventTypes...),
			Within: append([]string(nil), r.artifactTypes...),
		}
	}
	if len(r.eventTypes) > 0 {
		return model.EventFilter{Types: append([]string(nil), r.eventTypes...)}
	}
	return model.EventFilter{Artifacts: append([]string(nil), r.artifactTypes...)}
}

// RuleDoc returns transparent forensic catalog metadata for reports and
// finding explanations, explicitly tagged as a custom rule.
func (r *CustomRule) RuleDoc() RuleDoc {
	basis := strings.TrimSpace(r.spec.Basis)
	if basis == "" {
		basis = "Custom declarative rule loaded from an operator-supplied rule pack. Severity and confidence are fixed by the rule definition; findings are deterministic matches against the declared criteria, not verdicts."
	} else {
		basis = "Custom declarative rule: " + basis
	}
	return RuleDoc{
		ID:             r.spec.ID,
		Title:          r.spec.Title,
		Source:         RuleSourceCustom,
		Detects:        r.spec.Description,
		BaseSeverity:   r.spec.Severity,
		BaseConfidence: r.spec.Confidence,
		MaxSeverity:    r.spec.Severity,
		MaxConfidence:  r.spec.Confidence,
		Basis:          basis,
		Techniques:     append([]string(nil), r.spec.AttackTechniques...),
	}
}

// Evaluate applies the rule deterministically across events, grouping matching
// events by host and emitting one Finding per host that meets Threshold.
func (r *CustomRule) Evaluate(events []model.Event) []model.Finding {
	byHost := make(map[string][]model.Event)
	for _, e := range events {
		if len(r.eventTypeSet) > 0 && !r.eventTypeSet[e.EventType] {
			continue
		}
		if len(r.artifactTypeSet) > 0 && !r.artifactTypeSet[e.ArtifactType] {
			continue
		}
		if !r.matchesAll(e) {
			continue
		}
		if r.matchesAnyExclude(e) {
			continue
		}
		byHost[e.Host] = append(byHost[e.Host], e)
	}
	if len(byHost) == 0 {
		return nil
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var findings []model.Finding
	for _, host := range hosts {
		group := byHost[host]
		if len(group) < r.threshold {
			continue
		}
		sort.SliceStable(group, func(i, j int) bool {
			if !group[i].Timestamp.Equal(group[j].Timestamp) {
				return group[i].Timestamp.Before(group[j].Timestamp)
			}
			return group[i].ID < group[j].ID
		})
		baseDesc := strings.TrimSpace(r.spec.Description)
		if baseDesc != "" && !strings.HasSuffix(baseDesc, ".") && !strings.HasSuffix(baseDesc, "!") && !strings.HasSuffix(baseDesc, "?") {
			baseDesc += "."
		}
		var desc string
		if host != "" {
			desc = fmt.Sprintf("%s Observed %d matching event(s) on host %s (custom rule %s).", baseDesc, len(group), host, r.spec.ID)
		} else {
			desc = fmt.Sprintf("%s Observed %d matching event(s) (custom rule %s).", baseDesc, len(group), r.spec.ID)
		}
		techs := append([]string(nil), r.spec.AttackTechniques...)
		findings = append(findings, newFinding(
			group[0].CaseID,
			r.spec.ID,
			r.spec.Title,
			r.spec.Severity,
			r.spec.Confidence,
			desc,
			techs,
			group,
		))
	}
	return findings
}

func (r *CustomRule) matchesAll(e model.Event) bool {
	for i := range r.matchClauses {
		if !r.matchClauses[i].matches(e) {
			return false
		}
	}
	return true
}

func (r *CustomRule) matchesAnyExclude(e model.Event) bool {
	for i := range r.excludeClauses {
		if r.excludeClauses[i].matches(e) {
			return true
		}
	}
	return false
}

func (c *compiledClause) matches(e model.Event) bool {
	val := extractEventField(e, c.field, c.extraKey)
	if c.op == opRegex {
		for _, re := range c.regexes {
			if re.MatchString(val) {
				return true
			}
		}
		return false
	}
	cmp := val
	if !c.caseSensitive {
		cmp = strings.ToLower(val)
	}
	for _, pat := range c.values {
		switch c.op {
		case opEquals:
			if cmp == pat {
				return true
			}
		case opContains:
			if strings.Contains(cmp, pat) {
				return true
			}
		case opStartsWith:
			if strings.HasPrefix(cmp, pat) {
				return true
			}
		case opEndsWith:
			if strings.HasSuffix(cmp, pat) {
				return true
			}
		}
	}
	return false
}

func extractEventField(e model.Event, field, extraKey string) string {
	switch field {
	case "event_type":
		return e.EventType
	case "artifact_type":
		return e.ArtifactType
	case "host":
		return e.Host
	case "user":
		return e.User
	case "process_name":
		return e.ProcessName
	case "process_path":
		return e.ProcessPath
	case "parent_process":
		return e.ParentProcessName
	case "parent_process_path":
		return e.ParentProcessPath
	case "command_line":
		return e.CommandLine
	case "file_path":
		return e.FilePath
	case "registry_path":
		return e.RegistryPath
	case "provider":
		return e.Provider
	case "event_id":
		if e.EventID == 0 {
			return ""
		}
		return strconv.Itoa(e.EventID)
	case "source_ip":
		return e.NetworkSource
	case "dest_ip":
		return e.NetworkDest
	case "dest_port":
		if e.NetworkDestPort == 0 {
			return ""
		}
		return strconv.Itoa(e.NetworkDestPort)
	case "source_port":
		if e.Extra == nil {
			return ""
		}
		return e.Extra["source_port"]
	case "protocol":
		if e.Extra == nil {
			return ""
		}
		return e.Extra["protocol"]
	case "extra":
		if e.Extra == nil {
			return ""
		}
		return e.Extra[extraKey]
	default:
		return ""
	}
}

func builtinRuleIDSet() map[string]bool {
	m := make(map[string]bool, len(ruleDocs))
	for _, r := range All() {
		m[r.ID()] = true
	}
	for id := range ruleDocs {
		m[id] = true
	}
	return m
}

// CompileCustomRule validates and compiles a single CustomRuleSpec.
func CompileCustomRule(spec CustomRuleSpec) (*CustomRule, error) {
	return compileCustomRuleWithBuiltins(spec, builtinRuleIDSet())
}

func compileCustomRuleWithBuiltins(spec CustomRuleSpec, builtins map[string]bool) (*CustomRule, error) {
	spec.ID = strings.TrimSpace(spec.ID)
	if !customRuleIDRe.MatchString(spec.ID) {
		return nil, fmt.Errorf("invalid rule id %q: must match %s", spec.ID, customRuleIDRe.String())
	}
	if builtins[spec.ID] {
		return nil, fmt.Errorf("custom rule id %q collides with a built-in rule; built-in rules cannot be overridden", spec.ID)
	}

	spec.Title = strings.TrimSpace(spec.Title)
	if spec.Title == "" {
		return nil, fmt.Errorf("rule %q: title is required", spec.ID)
	}
	spec.Description = strings.TrimSpace(spec.Description)
	if spec.Description == "" {
		return nil, fmt.Errorf("rule %q: description is required", spec.ID)
	}
	spec.Basis = strings.TrimSpace(spec.Basis)

	spec.Severity = strings.ToLower(strings.TrimSpace(spec.Severity))
	switch spec.Severity {
	case model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow:
	default:
		return nil, fmt.Errorf("rule %q: invalid severity %q (want critical, high, medium, or low)", spec.ID, spec.Severity)
	}

	spec.Confidence = strings.ToLower(strings.TrimSpace(spec.Confidence))
	switch spec.Confidence {
	case model.ConfidenceHigh, model.ConfidenceMedium, model.ConfidenceLow:
	default:
		return nil, fmt.Errorf("rule %q: invalid confidence %q (want high, medium, or low)", spec.ID, spec.Confidence)
	}

	techs, err := validateAttackTechniques(spec.ID, spec.AttackTechniques)
	if err != nil {
		return nil, err
	}
	spec.AttackTechniques = techs

	eventTypes, eventTypeSet, err := validateNonEmptyUniqueList(spec.ID, "event_types", spec.EventTypes)
	if err != nil {
		return nil, err
	}
	artifactTypes, artifactTypeSet, err := validateNonEmptyUniqueList(spec.ID, "artifact_types", spec.ArtifactTypes)
	if err != nil {
		return nil, err
	}
	if len(eventTypes) == 0 && len(artifactTypes) == 0 && !spec.AllEvents {
		return nil, fmt.Errorf("rule %q: must specify at least one event_types or artifact_types (or set all_events: true)", spec.ID)
	}
	spec.EventTypes = eventTypes
	spec.ArtifactTypes = artifactTypes

	threshold := 1
	if spec.Threshold != nil {
		if *spec.Threshold < 1 {
			return nil, fmt.Errorf("rule %q: threshold must be >= 1, got %d", spec.ID, *spec.Threshold)
		}
		threshold = *spec.Threshold
	}

	if len(spec.Match) == 0 {
		return nil, fmt.Errorf("rule %q: match must contain at least one clause", spec.ID)
	}
	matchClauses, err := compileClauses(spec.ID, "match", spec.Match)
	if err != nil {
		return nil, err
	}
	excludeClauses, err := compileClauses(spec.ID, "exclude", spec.Exclude)
	if err != nil {
		return nil, err
	}

	return &CustomRule{
		spec:            spec,
		eventTypes:      eventTypes,
		artifactTypes:   artifactTypes,
		eventTypeSet:    eventTypeSet,
		artifactTypeSet: artifactTypeSet,
		allEvents:       spec.AllEvents,
		threshold:       threshold,
		matchClauses:    matchClauses,
		excludeClauses:  excludeClauses,
	}, nil
}

func validateAttackTechniques(ruleID string, in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		t := strings.ToUpper(strings.TrimSpace(raw))
		if !attackTechniqueRe.MatchString(t) {
			return nil, fmt.Errorf("rule %q: invalid attack_techniques entry %q (expected format T1234 or T1234.001)", ruleID, raw)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out, nil
}

func validateNonEmptyUniqueList(ruleID, fieldName string, in []string) ([]string, map[string]bool, error) {
	if len(in) == 0 {
		return nil, nil, nil
	}
	set := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			return nil, nil, fmt.Errorf("rule %q: %s contains an empty value", ruleID, fieldName)
		}
		if !set[v] {
			set[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out, set, nil
}

func compileClauses(ruleID, section string, raw map[string]StringList) ([]compiledClause, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	clauses := make([]compiledClause, 0, len(keys))
	for _, k := range keys {
		vals := raw[k]
		if len(vals) == 0 {
			return nil, fmt.Errorf("rule %q: %s clause %q must specify at least one value", ruleID, section, k)
		}
		field, extraKey, op, cs, err := parseClauseKey(k)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %s clause %q: %w", ruleID, section, k, err)
		}
		cc := compiledClause{
			rawKey:        k,
			field:         field,
			extraKey:      extraKey,
			op:            op,
			caseSensitive: cs,
		}
		if op == opRegex {
			cc.regexes = make([]*regexp.Regexp, 0, len(vals))
			for _, pat := range vals {
				if pat == "" {
					return nil, fmt.Errorf("rule %q: %s clause %q: empty regex pattern is not allowed", ruleID, section, k)
				}
				if len(pat) > MaxCustomRegexPatternLen {
					return nil, fmt.Errorf("rule %q: %s clause %q: regex pattern length %d exceeds maximum %d", ruleID, section, k, len(pat), MaxCustomRegexPatternLen)
				}
				if _, err := regexp.Compile(pat); err != nil {
					return nil, fmt.Errorf("rule %q: %s clause %q: invalid regex %q: %w", ruleID, section, k, pat, err)
				}
				compiledPat := pat
				if !cs {
					compiledPat = "(?i)(?:" + pat + ")"
				}
				re, err := regexp.Compile(compiledPat)
				if err != nil {
					return nil, fmt.Errorf("rule %q: %s clause %q: invalid regex %q: %w", ruleID, section, k, pat, err)
				}
				cc.regexes = append(cc.regexes, re)
			}
		} else {
			cc.values = make([]string, 0, len(vals))
			for _, v := range vals {
				if v == "" && op != opEquals {
					return nil, fmt.Errorf("rule %q: %s clause %q: empty pattern is not allowed for this operator", ruleID, section, k)
				}
				if !cs {
					v = strings.ToLower(v)
				}
				cc.values = append(cc.values, v)
			}
		}
		clauses = append(clauses, cc)
	}
	return clauses, nil
}

var supportedEventFields = map[string]bool{
	"event_type":          true,
	"artifact_type":       true,
	"host":                true,
	"user":                true,
	"process_name":        true,
	"process_path":        true,
	"parent_process":      true,
	"parent_process_path": true,
	"command_line":        true,
	"file_path":           true,
	"registry_path":       true,
	"provider":            true,
	"event_id":            true,
	"source_ip":           true,
	"dest_ip":             true,
	"dest_port":           true,
	"source_port":         true,
	"protocol":            true,
}

func parseClauseKey(key string) (field, extraKey string, op matchOp, caseSensitive bool, err error) {
	parts := strings.Split(key, "|")
	if len(parts) < 1 || len(parts) > 3 {
		return "", "", opEquals, false, fmt.Errorf("invalid clause syntax (expected field, field|op, field|cs, or field|op|cs)")
	}
	rawField := strings.TrimSpace(parts[0])
	if rawField == "" {
		return "", "", opEquals, false, errors.New("empty field name")
	}
	if strings.HasPrefix(rawField, "extra.") {
		ek := rawField[len("extra."):]
		if ek == "" {
			return "", "", opEquals, false, errors.New("extra.<key> requires a non-empty key name")
		}
		for _, r := range ek {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return "", "", opEquals, false, fmt.Errorf("invalid extra key %q", ek)
			}
		}
		field = "extra"
		extraKey = ek
	} else if supportedEventFields[rawField] {
		field = rawField
	} else {
		return "", "", opEquals, false, fmt.Errorf("unsupported field %q", rawField)
	}

	op = opEquals
	if len(parts) == 2 {
		mod := strings.ToLower(strings.TrimSpace(parts[1]))
		if mod == "cs" {
			caseSensitive = true
		} else {
			op, err = parseMatchOp(mod)
			if err != nil {
				return "", "", opEquals, false, err
			}
		}
	} else if len(parts) == 3 {
		op, err = parseMatchOp(strings.ToLower(strings.TrimSpace(parts[1])))
		if err != nil {
			return "", "", opEquals, false, err
		}
		if strings.ToLower(strings.TrimSpace(parts[2])) != "cs" {
			return "", "", opEquals, false, fmt.Errorf("unsupported modifier %q (only 'cs' is allowed as third segment)", parts[2])
		}
		caseSensitive = true
	}
	return field, extraKey, op, caseSensitive, nil
}

func parseMatchOp(s string) (matchOp, error) {
	switch s {
	case "equals":
		return opEquals, nil
	case "contains":
		return opContains, nil
	case "startswith":
		return opStartsWith, nil
	case "endswith":
		return opEndsWith, nil
	case "regex":
		return opRegex, nil
	default:
		return opEquals, fmt.Errorf("unsupported operator %q (want equals, contains, startswith, endswith, or regex)", s)
	}
}

// ParseCustomRulesJSON parses one rule or a rule pack (JSON array or
// {"rules":[...]}) from JSON bytes and validates every rule.
func ParseCustomRulesJSON(data []byte) ([]Rule, error) {
	specs, err := decodeCustomRuleSpecsJSON(data)
	if err != nil {
		return nil, err
	}
	return compileCustomRuleSpecs(specs, builtinRuleIDSet(), map[string]bool{})
}

// ParseCustomRulesYAML parses one or more YAML rule documents (including
// multi-document "---" files, "rules:" packs, or top-level lists) and
// validates every rule.
func ParseCustomRulesYAML(data []byte) ([]Rule, error) {
	specs, err := decodeCustomRuleSpecsYAML(data)
	if err != nil {
		return nil, err
	}
	return compileCustomRuleSpecs(specs, builtinRuleIDSet(), map[string]bool{})
}

func decodeCustomRuleSpecsYAML(data []byte) ([]CustomRuleSpec, error) {
	docs, err := parseYAMLSubsetDocuments(data)
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, errors.New("YAML file contains no rule definitions")
	}
	var allSpecs []CustomRuleSpec
	for i, doc := range docs {
		rawJSON, err := json.Marshal(doc)
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", i+1, err)
		}
		specs, err := decodeCustomRuleSpecsJSON(rawJSON)
		if err != nil {
			if len(docs) > 1 {
				return nil, fmt.Errorf("document %d: %w", i+1, err)
			}
			return nil, err
		}
		allSpecs = append(allSpecs, specs...)
	}
	return allSpecs, nil
}

func decodeCustomRuleSpecsJSON(data []byte) ([]CustomRuleSpec, error) {
	if len(data) > MaxCustomRuleFileBytes {
		return nil, fmt.Errorf("rule file exceeds maximum size of %d bytes", MaxCustomRuleFileBytes)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) == 0 {
		return nil, errors.New("rule file is empty")
	}
	switch trimmed[0] {
	case '[':
		var specs []CustomRuleSpec
		if err := decodeStrictJSON(trimmed, &specs); err != nil {
			return nil, err
		}
		return specs, nil
	case '{':
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return nil, err
		}
		if _, hasRules := probe["rules"]; hasRules {
			var env customRulePackEnvelope
			if err := decodeStrictJSON(trimmed, &env); err != nil {
				return nil, err
			}
			return env.Rules, nil
		}
		var spec CustomRuleSpec
		if err := decodeStrictJSON(trimmed, &spec); err != nil {
			return nil, err
		}
		return []CustomRuleSpec{spec}, nil
	default:
		return nil, errors.New("expected a rule object, rule array, or {\"rules\": [...]} pack")
	}
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject trailing garbage after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON content")
		}
		return err
	}
	return nil
}

func compileCustomRuleSpecs(specs []CustomRuleSpec, builtins, seen map[string]bool) ([]Rule, error) {
	if len(seen)+len(specs) > MaxCustomRulesPerDir {
		return nil, fmt.Errorf("total custom rules (%d) exceeds maximum of %d", len(seen)+len(specs), MaxCustomRulesPerDir)
	}
	out := make([]Rule, 0, len(specs))
	for _, spec := range specs {
		r, err := compileCustomRuleWithBuiltins(spec, builtins)
		if err != nil {
			return nil, err
		}
		if seen[r.ID()] {
			return nil, fmt.Errorf("duplicate custom rule id %q", r.ID())
		}
		seen[r.ID()] = true
		out = append(out, r)
	}
	return out, nil
}

// LoadCustomRulesFile loads and validates custom rules from a single .json,
// .yaml, or .yml file.
func LoadCustomRulesFile(path string) ([]Rule, error) {
	return loadCustomRulesFile(path, builtinRuleIDSet(), map[string]bool{})
}

func loadCustomRulesFile(path string, builtins, seen map[string]bool) ([]Rule, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".json" && ext != ".yaml" && ext != ".yml" {
		return nil, fmt.Errorf("%s: unsupported custom rule extension %q (want .json, .yaml, or .yml)", path, ext)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s: is a directory, not a rule file", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if info.Size() > MaxCustomRuleFileBytes {
		return nil, fmt.Errorf("%s: file size %d exceeds maximum %d bytes", path, info.Size(), MaxCustomRuleFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxCustomRuleFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(data) > MaxCustomRuleFileBytes {
		return nil, fmt.Errorf("%s: file size exceeds maximum %d bytes", path, MaxCustomRuleFileBytes)
	}

	var specs []CustomRuleSpec
	if ext == ".json" {
		specs, err = decodeCustomRuleSpecsJSON(data)
	} else {
		specs, err = decodeCustomRuleSpecsYAML(data)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	rules, err := compileCustomRuleSpecs(specs, builtins, seen)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rules, nil
}

// LoadCustomRulesDir walks dir in deterministic lexical order, loading and
// validating all .json, .yaml, and .yml rule files. Non-rule files (such as
// README.md) and hidden dotfiles/directories are skipped. Any invalid rule
// file, ID collision with built-in or other custom rules, or limit violation
// fails fast with a clear error.
func LoadCustomRulesDir(dir string) ([]Rule, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("custom rules directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("custom rules path %q is not a directory", dir)
	}

	builtins := builtinRuleIDSet()
	seen := make(map[string]bool)
	var all []Rule

	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != dir && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".json" && ext != ".yaml" && ext != ".yml" {
			return nil
		}
		rules, lerr := loadCustomRulesFile(path, builtins, seen)
		if lerr != nil {
			return lerr
		}
		all = append(all, rules...)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return all, nil
}

// RunFromWithExtraRules evaluates all built-in rules plus extra custom rules
// against src, preserving full SQL EventFilter pushdown and StableID
// determinism. Built-in rules cannot be shadowed or duplicated by extra rules.
func RunFromWithExtraRules(caseID string, src model.EventSource, extra []Rule) ([]model.Finding, error) {
	if len(extra) == 0 {
		return RunFrom(caseID, src)
	}
	builtins := builtinRuleIDSet()
	seen := make(map[string]bool, len(extra))
	for i, r := range extra {
		if r == nil {
			return nil, fmt.Errorf("extra rule at index %d is nil", i)
		}
		id := r.ID()
		if id == "" {
			return nil, fmt.Errorf("extra rule at index %d has empty ID", i)
		}
		if builtins[id] {
			return nil, fmt.Errorf("custom rule id %q collides with a built-in rule; built-in rules cannot be overridden", id)
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate custom rule id %q", id)
		}
		seen[id] = true
	}
	base := All()
	combined := make([]Rule, 0, len(base)+len(extra))
	combined = append(combined, base...)
	combined = append(combined, extra...)
	return runFromRules(caseID, src, combined)
}

// RunWithExtraRules evaluates all built-in rules plus extra custom rules over
// an in-memory event slice.
func RunWithExtraRules(caseID string, events []model.Event, extra []Rule) ([]model.Finding, error) {
	return RunFromWithExtraRules(caseID, newIndexedSliceSource(events), extra)
}

// CatalogWithExtraRules returns the complete deterministic rule catalog
// combining all built-in rules and any loaded custom rules, sorted by rule ID.
func CatalogWithExtraRules(extra []Rule) []RuleDoc {
	out := Catalog()
	if len(extra) == 0 {
		return out
	}
	for _, r := range extra {
		if r == nil {
			continue
		}
		var doc RuleDoc
		if p, ok := r.(RuleDocProvider); ok {
			doc = p.RuleDoc()
		} else {
			doc = RuleDoc{
				ID:     r.ID(),
				Title:  r.ID(),
				Source: RuleSourceCustom,
			}
		}
		if doc.ID == "" {
			doc.ID = r.ID()
		}
		if doc.Source == "" {
			doc.Source = RuleSourceCustom
		}
		out = append(out, doc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DocForWithExtraRules resolves rule documentation across built-in rules and
// any loaded custom rules.
func DocForWithExtraRules(ruleID string, extra []Rule) (RuleDoc, bool) {
	if doc, ok := DocFor(ruleID); ok {
		return doc, true
	}
	for _, r := range extra {
		if r == nil || r.ID() != ruleID {
			continue
		}
		if p, ok := r.(RuleDocProvider); ok {
			doc := p.RuleDoc()
			if doc.ID == "" {
				doc.ID = ruleID
			}
			if doc.Source == "" {
				doc.Source = RuleSourceCustom
			}
			return doc, true
		}
		return RuleDoc{ID: ruleID, Title: ruleID, Source: RuleSourceCustom}, true
	}
	return RuleDoc{}, false
}
