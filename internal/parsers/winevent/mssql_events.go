package winevent

import (
	"encoding/json"
	"regexp"
	"strings"
	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers/mssql"
)

var mssqlDataClientRe = regexp.MustCompile(`(?i)\[CLIENT:\s*([^\]\s]+)\s*\]`)

// normalizeMSSQLEvent is provider/channel gated: these IDs are not global.
// Positional insertion strings are retained without guessing their semantics.
func normalizeMSSQLEvent(e *model.Event, in Input) (bool, bool) {
	p := strings.ToLower(in.Provider)
	auditProv := p == "mssqlserver$audit" || (strings.HasPrefix(p, "mssql$") && strings.HasSuffix(p, "$audit") && len(p) > 12)
	engine := p == "mssqlserver" || (strings.HasPrefix(p, "mssql$") && len(p) > 6 && !auditProv)
	agent := p == "sqlserveragent" || strings.HasPrefix(p, "sqlagent$") && len(p) > 9
	if !engine && !agent && !auditProv {
		return false, false
	}

	// SQL Server Audit (Event ID 33205) can be written to either the Windows
	// Security log or Application log (Microsoft Learn: Write SQL Server Audit
	// Events to the Security Log).
	if (engine || auditProv) && in.EventID == 33205 {
		if !strings.EqualFold(in.Channel, "Security") && !strings.EqualFold(in.Channel, "Application") {
			return true, false
		}
		return true, normalizeMSSQLAudit33205(e, in)
	}

	if !strings.EqualFold(in.Channel, "Application") {
		return true, false
	}
	if in.Description != "" {
		e.Extra["rendered_description"] = cmdsem.Redact(in.Description)
	}
	e.EventType = model.EventSQLMessage
	if agent {
		e.EventType = model.EventSQLAgentMessage
	}
	instance := "MSSQLSERVER"
	if i := strings.IndexByte(in.Provider, '$'); i >= 0 {
		instance = in.Provider[i+1:]
	}
	e.Extra["instance"] = instance
	e.Extra["instance_basis"] = "Application event provider"
	for k, v := range in.Data {
		e.Extra["sql_data."+k] = v
	}
	data, _ := json.Marshal(in.Data)
	e.Extra["sql_record_data"] = string(data)
	if message := in.Data["Message"]; message != "" {
		mssql.ApplyMessage(e, message)
	}
	if engine && in.EventID == 18456 {
		e.EventType = model.EventSQLLoginFailed
		e.Extra["outcome"] = "failed"
		e.Extra["error_number"] = "18456"
	}
	// Named values only; insertion-string order differs by SQL message/version.
	for _, pair := range [][2]string{{"LoginName", "login"}, {"ClientIP", "client"}, {"DatabaseName", "database"}, {"ErrorNumber", "error_number"}, {"Severity", "severity"}, {"State", "state"}} {
		if v := in.Data[pair[0]]; v != "" {
			e.Extra[pair[1]] = v
		}
	}
	// Real Windows Application.evtx for MSSQLSERVER stores Event 18456
	// unnamed positional data into Data1 as:
	//   "<login>,  Reason: ...,  [CLIENT: <addr>]"
	if engine && in.EventID == 18456 {
		if d1 := in.Data["Data1"]; d1 != "" {
			if e.Extra["client"] == "" {
				if m := mssqlDataClientRe.FindStringSubmatch(d1); m != nil {
					e.Extra["client"] = m[1]
				}
			}
			if e.Extra["login"] == "" {
				if comma := strings.IndexByte(d1, ','); comma > 0 {
					rest := strings.TrimSpace(d1[comma+1:])
					if strings.HasPrefix(strings.ToLower(rest), "reason:") {
						if login := strings.TrimSpace(d1[:comma]); login != "" {
							e.Extra["login"] = login
						}
					}
				}
			}
		}
	}
	if e.Extra["login"] != "" {
		e.User = e.Extra["login"]
	}
	if e.Extra["client"] != "" {
		e.NetworkSource = e.Extra["client"]
	}
	return true, true
}

// normalizeMSSQLAudit33205 normalizes SQL Server Audit Event ID 33205 written
// to the Windows Security or Application event log.
func normalizeMSSQLAudit33205(e *model.Event, in Input) bool {
	body := in.Data["Data1"]
	if body == "" {
		body = in.Data["Message"]
	}
	if body == "" {
		body = in.Description
	}
	if strings.TrimSpace(body) == "" {
		return false
	}

	e.EventType = model.EventMSSQLAudit
	if in.Description != "" {
		e.Extra["rendered_description"] = cmdsem.Redact(in.Description)
	}
	instance := "MSSQLSERVER"
	provTrim := in.Provider
	if strings.HasSuffix(strings.ToLower(provTrim), "$audit") {
		provTrim = provTrim[:len(provTrim)-6]
	}
	if i := strings.IndexByte(provTrim, '$'); i >= 0 && i+1 < len(provTrim) {
		instance = provTrim[i+1:]
	}
	e.Extra["instance"] = instance
	e.Extra["sql_instance"] = instance
	e.Extra["instance_basis"] = in.Channel + " event 33205"

	kv := parseSQLAudit33205Body(body)
	set := func(dst, src string) {
		if v := strings.TrimSpace(kv[src]); v != "" {
			e.Extra[dst] = v
		}
	}
	set("sql_action", "action_id")
	set("sql_succeeded", "succeeded")
	set("login", "server_principal_name")
	if e.Extra["login"] == "" {
		set("login", "session_server_principal_name")
	}
	if inst := strings.TrimSpace(kv["server_instance_name"]); inst != "" {
		e.Extra["instance"] = inst
		e.Extra["sql_instance"] = inst
	}
	set("database", "database_name")
	set("sql_object", "object_name")
	set("sql_schema", "schema_name")
	set("application_name", "application_name")
	set("sql_client_ip", "client_ip")
	set("client", "client_ip")
	if stmt := strings.TrimSpace(kv["statement"]); stmt != "" {
		e.Extra["sql_statement"] = cmdsem.Redact(stmt)
	}
	if strings.EqualFold(e.Extra["sql_succeeded"], "false") {
		e.Extra["outcome"] = "failed"
	} else if strings.EqualFold(e.Extra["sql_succeeded"], "true") {
		e.Extra["outcome"] = "succeeded"
	}
	if e.Extra["login"] != "" {
		e.User = e.Extra["login"]
	}
	if ip := e.Extra["client"]; ip != "" && !strings.EqualFold(ip, "local machine") && !strings.EqualFold(ip, "unknown") {
		e.NetworkSource = ip
	}
	return true
}

func parseSQLAudit33205Body(body string) map[string]string {
	out := make(map[string]string)
	var curKey string
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, ":"); ok && isSQLAuditFieldName(k) {
			curKey = strings.ToLower(strings.TrimSpace(k))
			out[curKey] = strings.TrimSpace(v)
			continue
		}
		// Multiline statement continuation
		if curKey == "statement" {
			if out[curKey] != "" {
				out[curKey] += "\n" + trimmed
			} else {
				out[curKey] = trimmed
			}
		}
	}
	return out
}

func isSQLAuditFieldName(k string) bool {
	k = strings.ToLower(strings.TrimSpace(k))
	if k == "" || len(k) > 48 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}
