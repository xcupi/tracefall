package mssqlxe

import (
	"encoding/xml"
	"io"
	"regexp"
	"strings"

	"tracefall/internal/model"
)

const maxBlockedInputBufBytes = 4096

var suspiciousInputBufRe = regexp.MustCompile(`(?i)\b(?:sp_oacreate|sp_oamethod|sp_oasetproperty|sp_oagetproperty|xp_cmdshell|openrowset|opendatasource|sp_executesql|bulk\s+insert|curl|powershell|pwsh|cmd(?:\.exe)?|sqlcmd|certutil|bitsadmin|wscript\.shell|mshta|regsvr32|rundll32|sp_configure|xp_regwrite|xp_dirtree|sp_addsrvrolemember)\b`)

type blockedProcessInfo struct {
	SPID          string
	LoginName     string
	Hostname      string
	ClientApp     string
	HostPID       string
	CurrentDBName string
	InputBuf      string
}

func extractBlockedProcessesFromFields(f map[string]string) []blockedProcessInfo {
	var all []blockedProcessInfo
	seen := make(map[string]struct{})
	for _, key := range []string{"data", "blocked_process", "xml_report"} {
		blob := f[key]
		if blob == "" {
			continue
		}
		for _, p := range extractBlockedProcesses(blob) {
			dedupKey := p.SPID + "\x00" + strings.ToLower(p.LoginName) + "\x00" + strings.ToLower(p.Hostname) + "\x00" + p.InputBuf
			if _, ok := seen[dedupKey]; ok {
				continue
			}
			seen[dedupKey] = struct{}{}
			all = append(all, p)
		}
	}
	return all
}

func extractBlockedProcesses(xmlBlob string) []blockedProcessInfo {
	low := strings.ToLower(xmlBlob)
	if !strings.Contains(low, "<blocked-process-report") &&
		!(strings.Contains(low, "<process ") && strings.Contains(low, "<inputbuf")) {
		return nil
	}

	dec := xml.NewDecoder(strings.NewReader("<tfroot>" + xmlBlob + "</tfroot>"))
	dec.Strict = false

	var out []blockedProcessInfo
	seen := make(map[string]struct{})

	inProcess := false
	processDepth := 0
	inInputBuf := false
	var cur blockedProcessInfo
	var inputBuf strings.Builder

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if name == "process" && !inProcess {
				inProcess = true
				processDepth = 1
				inInputBuf = false
				cur = blockedProcessInfo{}
				inputBuf.Reset()
				for _, attr := range t.Attr {
					v := strings.TrimSpace(attr.Value)
					switch strings.ToLower(attr.Name.Local) {
					case "spid":
						cur.SPID = v
					case "loginname":
						cur.LoginName = v
					case "hostname":
						cur.Hostname = v
					case "clientapp":
						cur.ClientApp = v
					case "hostpid":
						cur.HostPID = v
					case "currentdbname":
						cur.CurrentDBName = v
					}
				}
			} else if inProcess {
				processDepth++
				if name == "inputbuf" {
					inInputBuf = true
				}
			}
		case xml.CharData:
			if inProcess && inInputBuf {
				if inputBuf.Len() < maxBlockedInputBufBytes {
					remaining := maxBlockedInputBufBytes - inputBuf.Len()
					if len(t) > remaining {
						inputBuf.Write(t[:remaining])
					} else {
						inputBuf.Write(t)
					}
				}
			}
		case xml.EndElement:
			if inProcess {
				name := strings.ToLower(t.Name.Local)
				if name == "inputbuf" {
					inInputBuf = false
				}
				processDepth--
				if processDepth <= 0 {
					inProcess = false
					inInputBuf = false
					buf := strings.TrimSpace(inputBuf.String())
					if buf != "" && suspiciousInputBufRe.MatchString(buf) {
						cur.InputBuf = buf
						key := cur.SPID + "\x00" + strings.ToLower(cur.LoginName) + "\x00" + strings.ToLower(cur.Hostname) + "\x00" + cur.InputBuf
						if _, dup := seen[key]; !dup {
							seen[key] = struct{}{}
							out = append(out, cur)
						}
					}
				}
			}
		}
	}
	return out
}

func applyBlockedProcess(e *model.Event, p blockedProcessInfo) {
	if p.InputBuf != "" {
		e.CommandLine = p.InputBuf
		e.Extra["sql_blocked_inputbuf"] = p.InputBuf
	}
	if p.LoginName != "" {
		e.User = p.LoginName
	}
	if p.Hostname != "" {
		e.Extra["sql_client_hostname"] = p.Hostname
	}
	if p.ClientApp != "" {
		e.Extra["sql_client_app"] = p.ClientApp
		if e.Extra["sql_client_application"] == "" {
			e.Extra["sql_client_application"] = p.ClientApp
		}
	}
	if p.HostPID != "" {
		e.Extra["sql_host_pid"] = p.HostPID
		if e.Extra["sql_client_pid"] == "" {
			e.Extra["sql_client_pid"] = p.HostPID
		}
	}
	if p.SPID != "" {
		e.Extra["sql_spid"] = p.SPID
		if e.Extra["sql_session_id"] == "" {
			e.Extra["sql_session_id"] = p.SPID
		}
	}
	if p.CurrentDBName != "" {
		e.Extra["sql_current_db"] = p.CurrentDBName
		if e.Extra["sql_database"] == "" {
			e.Extra["sql_database"] = p.CurrentDBName
		}
	}
}

func cloneEvent(e model.Event) model.Event {
	cp := e
	cp.Extra = make(map[string]string, len(e.Extra)+8)
	for k, v := range e.Extra {
		cp.Extra[k] = v
	}
	return cp
}
