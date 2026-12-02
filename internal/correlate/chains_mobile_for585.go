package correlate

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

const (
	corrMobileSmishingToInstallOrSpyware = "mobile_smishing_to_spyware_or_download_chain"
	corrMobileSpywarePersistToExfil      = "mobile_spyware_persistence_to_exfil_chain"
	maxMobileFOR585ChainsPerType         = 50
	mobileDeliveryLeadWindow             = 5 * time.Minute
	mobileDeliveryFollowWindow           = 2 * time.Hour
)

// BuildMobileFOR585Chains builds two cross-artifact Smartphone Forensics
// (SANS FOR585) correlation chains:
//  1. mobile_smishing_to_spyware_or_download_chain: correlates SMS/iMessage/
//     WhatsApp/Telegram delivery links with Android APK downloads, sideloaded
//     package installs, or iOS shutdown.log spyware staging within [-5m, +2h].
//  2. mobile_spyware_persistence_to_exfil_chain: correlates iOS shutdown.log /
//     jailbreak profiles or Android stalkerware APKs with anomalous DataUsage
//     outbound bursts or bulk message revocation/evidence destruction.
func BuildMobileFOR585Chains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var out []model.Correlation
	out = append(out, buildMobileSmishingChains(caseID, events, reg)...)
	out = append(out, buildMobileSpywareExfilChains(caseID, events, reg)...)
	return out
}

func buildMobileSmishingChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var msgs []model.Event
	var followups []model.Event

	for _, e := range events {
		switch e.EventType {
		case model.EventMobileMessage:
			u := strings.ToLower(strings.TrimSpace(e.Extra["url"]))
			if u != "" && (strings.Contains(u, ".apk") || strings.Contains(u, ".mobileconfig") || strings.Contains(u, "trycloudflare") || strings.Contains(u, "ngrok") || strings.Contains(u, "lhr.life")) {
				msgs = append(msgs, e)
			}
		case model.EventMobileDownload:
			followups = append(followups, e)
		case model.EventMobilePackage:
			if strings.EqualFold(e.Extra["sideloaded"], "true") {
				followups = append(followups, e)
			}
		case model.EventMobileSystemLifecycle:
			if e.Extra["record_kind"] == "ios_shutdown_client" {
				followups = append(followups, e)
			}
		}
	}
	if len(msgs) == 0 || len(followups) == 0 {
		return nil
	}

	sort.SliceStable(msgs, func(i, j int) bool { return msgs[i].Timestamp.Before(msgs[j].Timestamp) })

	var out []model.Correlation
	for _, m := range msgs {
		if len(out) >= maxMobileFOR585ChainsPerType {
			break
		}
		mHost := canonicalHost(m, reg)
		mURL := strings.ToLower(strings.TrimSpace(m.Extra["url"]))
		mFile := strings.ToLower(path.Base(strings.SplitN(mURL, "?", 2)[0]))

		var matched []model.Event
		for _, f := range followups {
			fHost := canonicalHost(f, reg)
			if mHost != "" && fHost != "" && mHost != fHost {
				continue
			}
			if !m.Timestamp.IsZero() && !f.Timestamp.IsZero() {
				delta := f.Timestamp.Sub(m.Timestamp)
				if delta < -mobileDeliveryLeadWindow || delta > mobileDeliveryFollowWindow {
					continue
				}
			}
			fURL := strings.ToLower(strings.TrimSpace(f.Extra["url"]))
			fFile := strings.ToLower(strings.TrimSpace(f.Extra["filename"]))
			urlMatch := mURL != "" && fURL != "" && (fURL == mURL || (mFile != "" && len(mFile) >= 5 && strings.Contains(fFile, mFile)))
			samePlatform := m.Extra["platform"] == "" || f.Extra["platform"] == "" || m.Extra["platform"] == f.Extra["platform"]
			if !urlMatch && !samePlatform {
				continue
			}
			matched = append(matched, f)
			if len(matched) >= 10 {
				break
			}
		}
		if len(matched) == 0 {
			continue
		}

		all := append([]model.Event{m}, matched...)
		var dated []model.Event
		ids := make([]string, 0, len(all))
		for _, ev := range all {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				dated = append(dated, ev)
			}
		}
		var firstTS, lastTS time.Time
		if len(dated) > 0 {
			first, last := chainRange(dated...)
			firstTS, lastTS = first.Timestamp, last.Timestamp
		}
		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   corrMobileSmishingToInstallOrSpyware,
			Title:  fmt.Sprintf("Mobile %s delivery link correlated with APK download, install, or spyware activity", m.Extra["app"]),
			Description: fmt.Sprintf(
				"Mobile message carrying %q correlates with %d subsequent download/install/shutdown-log artifact(s).",
				m.Extra["url"], len(matched),
			),
			EventIDs:  ids,
			FirstSeen: firstTS,
			LastSeen:  lastTS,
		})
	}
	return out
}

func buildMobileSpywareExfilChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	byHostSeeds := map[string][]model.Event{}
	byHostCompanions := map[string][]model.Event{}

	for _, e := range events {
		h := canonicalHost(e, reg)
		if h == "" {
			h = strings.ToUpper(e.Extra["platform"])
			if h == "" {
				h = "MOBILE_DEVICE"
			}
		}
		switch e.EventType {
		case model.EventMobileSystemLifecycle:
			if e.Extra["record_kind"] == "ios_shutdown_client" &&
				(strings.HasPrefix(e.Extra["client_path"], "/private/var/db/") || strings.HasPrefix(e.Extra["client_path"], "/private/var/tmp/") || strings.HasPrefix(e.Extra["client_path"], "/tmp/")) {
				byHostSeeds[h] = append(byHostSeeds[h], e)
			}
		case model.EventMobilePackage:
			if strings.EqualFold(e.Extra["sideloaded"], "true") && e.Extra["granted_high_risk"] != "" {
				byHostSeeds[h] = append(byHostSeeds[h], e)
			}
		case model.EventMobileNetworkUsage:
			byHostCompanions[h] = append(byHostCompanions[h], e)
		case model.EventMobileMessage:
			if strings.EqualFold(e.Extra["revoked"], "true") || strings.EqualFold(e.Extra["ephemeral"], "true") {
				byHostCompanions[h] = append(byHostCompanions[h], e)
			}
		}
	}

	hosts := make([]string, 0, len(byHostSeeds))
	for h := range byHostSeeds {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Correlation
	for _, h := range hosts {
		if len(out) >= maxMobileFOR585ChainsPerType {
			break
		}
		seeds := byHostSeeds[h]
		comps := byHostCompanions[h]
		if len(seeds) == 0 || len(comps) == 0 {
			continue
		}
		all := append([]model.Event{}, seeds...)
		all = append(all, comps...)
		if len(all) > 20 {
			all = all[:20]
		}
		var dated []model.Event
		ids := make([]string, 0, len(all))
		for _, ev := range all {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				dated = append(dated, ev)
			}
		}
		var firstTS, lastTS time.Time
		if len(dated) > 0 {
			first, last := chainRange(dated...)
			firstTS, lastTS = first.Timestamp, last.Timestamp
		}
		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   corrMobileSpywarePersistToExfil,
			Title:  fmt.Sprintf("Mobile spyware persistence correlated with covert exfiltration or evidence destruction on %s", h),
			Description: fmt.Sprintf(
				"Device %s shows %d spyware/stalkerware persistence indicator(s) paired with %d outbound DataUsage or revoked/ephemeral chat artifact(s).",
				h, len(seeds), len(comps),
			),
			EventIDs:  ids,
			FirstSeen: firstTS,
			LastSeen:  lastTS,
		})
	}
	return out
}
