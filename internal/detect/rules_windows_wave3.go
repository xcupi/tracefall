package detect

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/procclass"
)

func windowsWave3Rules() []Rule {
	return []Rule{
		bitsQmGRSuspiciousJobRule{},
	}
}

// ---------- Rule: bits-qmgr-suspicious-job ----------

type bitsQmGRSuspiciousJobRule struct{}

func (bitsQmGRSuspiciousJobRule) ID() string { return "bits-qmgr-suspicious-job" }

func (bitsQmGRSuspiciousJobRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventBITSTransfer}}
}

func (r bitsQmGRSuspiciousJobRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventBITSTransfer) {
		if e.ArtifactType != model.ArtifactWindowsBITSQmgr {
			continue
		}

		notifyCmd := strings.TrimSpace(e.Extra["notify_cmdline"])
		notifyParams := strings.TrimSpace(e.Extra["notify_params"])
		remoteURL := strings.TrimSpace(firstNonEmpty(e.Extra["remote_url"], e.NetworkDest))
		localPath := strings.TrimSpace(firstNonEmpty(e.Extra["local_path"], e.FilePath))
		jobName := firstNonEmpty(e.Extra["job_name"], e.Extra["job_id"])

		// 1. BITS NotifyCmdLine persistence (MITRE T1197) — highest-signal indicator.
		if notifyCmd != "" {
			fullCmd := notifyCmd
			if notifyParams != "" {
				fullCmd = notifyCmd + " " + notifyParams
			}
			title := fmt.Sprintf("BITS queue NotifyCmdLine persistence configured (%s)", orDash(jobName))
			desc := fmt.Sprintf(
				"BITS queue database (%s) contains job %q (owner SID: %s) configured with NotifyCmdLine=%q (URL: %s, local path: %s). "+
					"Registering a notification command on a BITS job executes arbitrary programs automatically upon transfer completion or error (MITRE T1197).",
				orDash(e.Extra["qmgr_source_file"]), orDash(jobName), orDash(e.Extra["owner_sid"]),
				fullCmd, orDash(remoteURL), orDash(localPath))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1197", "T1059"}, []model.Event{e}))
			continue
		}

		// 2. Suspicious download from raw IP, non-standard port, or staging executable/script.
		if remoteURL == "" {
			continue
		}
		u, err := url.Parse(remoteURL)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if isBenignBITSHost(host) {
			continue
		}

		var reasons []string
		high := false
		if ip := net.ParseIP(host); ip != nil {
			reasons = append(reasons, "downloads directly from raw IP "+host)
			high = true
		}
		if p := u.Port(); p != "" && p != "80" && p != "443" {
			reasons = append(reasons, "uses non-standard HTTP port "+p)
		}
		urlExt := pathExtLower(u.Path)
		localExt := pathExtLower(localPath)
		if bitsSuspiciousExts[urlExt] || bitsSuspiciousExts[localExt] {
			ext := urlExt
			if ext == "" {
				ext = localExt
			}
			reasons = append(reasons, "stages "+ext+" payload")
			if bitsExecHighConfExts[urlExt] || bitsExecHighConfExts[localExt] {
				high = true
			}
		}
		if procclass.HasSuspiciousPath(localPath) {
			reasons = append(reasons, "writes to user-writable staging path")
			high = true
		}
		if len(reasons) == 0 {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if high {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Suspicious BITS queue download in %s (%s)", orDash(e.Extra["qmgr_source_file"]), host)
		desc := fmt.Sprintf(
			"BITS queue database (%s) recorded transfer job %q (owner SID: %s) fetching %q to %q (%s).",
			orDash(e.Extra["qmgr_source_file"]), orDash(jobName), orDash(e.Extra["owner_sid"]),
			remoteURL, orDash(localPath), strings.Join(reasons, "; "))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf,
			desc, []string{"T1197", "T1105"}, []model.Event{e}))
	}
	return findings
}
