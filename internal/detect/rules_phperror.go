package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func phpErrorRules() []Rule {
	return []Rule{
		phpBackendSQLInjection{},
	}
}

type phpBackendSQLInjection struct{}

func (phpBackendSQLInjection) ID() string { return "php-backend-sql-injection" }

func (phpBackendSQLInjection) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventPHPError}}
}

var phpSQLiPatterns = []string{
	"union all select",
	"union select",
	"into outfile",
	"into dumpfile",
	"load_file(",
	"information_schema",
	"benchmark(",
	"sleep(",
}

func (r phpBackendSQLInjection) Evaluate(events []model.Event) []model.Finding {
	type bucket struct {
		host       string
		events     []model.Event
		timestamps []string
		seenTS     map[string]bool
		logFiles   []string
		seenLog    map[string]bool
	}
	buckets := map[string]*bucket{}

	for _, e := range byType(events, model.EventPHPError) {
		if e.Extra["php_level"] != "database_error" && e.Extra["sql_query"] == "" {
			continue
		}
		hay := strings.ToLower(e.Extra["sql_query"] + "\n" + e.Extra["message"])
		matched := false
		for _, pat := range phpSQLiPatterns {
			if strings.Contains(hay, pat) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(e.Host))
		b := buckets[host]
		if b == nil {
			b = &bucket{host: e.Host, seenTS: map[string]bool{}, seenLog: map[string]bool{}}
			buckets[host] = b
		}
		b.events = append(b.events, e)
		if lf := e.Extra["log_file"]; lf != "" && !b.seenLog[lf] {
			b.seenLog[lf] = true
			b.logFiles = append(b.logFiles, lf)
		}
		if tsList := e.Extra["decoded_hex_timestamps"]; tsList != "" {
			for _, ts := range strings.Split(tsList, ",") {
				ts = strings.TrimSpace(ts)
				if ts != "" && !b.seenTS[ts] {
					b.seenTS[ts] = true
					b.timestamps = append(b.timestamps, ts)
				}
			}
		}
	}

	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		b := buckets[k]
		title := fmt.Sprintf("SQL injection query captured in backend PHP/WordPress error log (%d occurrence(s))", len(b.events))
		desc := fmt.Sprintf("Backend PHP/WordPress error log (%s) recorded %d database error(s) containing SQL injection syntax (such as UNION SELECT or file/sleep primitives).",
			strings.Join(b.logFiles, ", "), len(b.events))
		if len(b.timestamps) > 0 {
			desc += fmt.Sprintf(" Hex-encoded SQL literals decoded timestamp value(s): %s.", strings.Join(b.timestamps, ", "))
		}
		out = append(out, newFinding(
			b.events[0].CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1190"}, b.events,
		))
	}
	sortFindingsDeterministic(out)
	return out
}
