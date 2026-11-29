package correlate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"tracefall/internal/model"
)

const (
	maxNetworkEntityEventIDs     = 25
	maxNetworkEntityCorrelations = 200
)

// entityMinArtifactTypes is the minimum number of distinct artifact types
// an executable must appear in before it's surfaced as an entity
// correlation -- a name appearing in only one artifact (e.g. just a
// single process-create event) isn't a cross-artifact linkage, it's just
// an event, and is already visible on the timeline.
const entityMinArtifactTypes = 2

// BuildEntityCorrelations groups events that reference the same
// executable (by normalized process name) on the same host across two or
// more distinct artifact types -- e.g. a binary that shows up in a
// process-create event, a Prefetch execution record, and a registry Run
// key. This traces one entity's footprint across independent evidence
// sources, which is exactly the kind of cross-artifact corroboration that
// turns a single weak indicator into a well-supported one.
func BuildEntityCorrelations(caseID string, refs []model.EventRef) []model.Correlation {
	// An event without a host belongs to no known machine, so it is scoped to
	// its acquisition: two acquisitions that both lack a host are not one
	// machine. Without a host and without an acquisition nothing scopes it,
	// and it is not correlated.
	type key struct{ host, unknownIn, entity string }
	groups := map[key][]model.EventRef{}

	for _, e := range refs {
		entity := e.ProcessName
		if entity == "" {
			continue
		}
		k := key{host: e.Host, entity: entity}
		if e.Host == "" {
			if e.CollectionID == "" {
				continue
			}
			k.unknownIn = e.CollectionID
		}
		groups[k] = append(groups[k], e)
	}

	// Deterministic iteration order.
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		if keys[i].unknownIn != keys[j].unknownIn {
			return keys[i].unknownIn < keys[j].unknownIn
		}
		return keys[i].entity < keys[j].entity
	})

	var out []model.Correlation
	for _, k := range keys {
		group := groups[k]
		artifacts := map[string]bool{}
		for _, e := range group {
			artifacts[e.ArtifactType] = true
		}
		if len(artifacts) < entityMinArtifactTypes {
			continue
		}
		// Dated events first in time order; undated ones last, in id order.
		sort.Slice(group, func(i, j int) bool {
			di, dj := !group[i].Timestamp.IsZero(), !group[j].Timestamp.IsZero()
			switch {
			case di != dj:
				return di
			case di && !group[i].Timestamp.Equal(group[j].Timestamp):
				return group[i].Timestamp.Before(group[j].Timestamp)
			}
			return group[i].ID < group[j].ID
		})

		ids := make([]string, len(group))
		for i, e := range group {
			ids[i] = e.ID
		}
		var first, last time.Time
		undated := 0
		for _, e := range group {
			if e.Timestamp.IsZero() {
				undated++
				continue
			}
			if first.IsZero() {
				first = e.Timestamp
			}
			last = e.Timestamp
		}
		window := "time not recorded"
		if !first.IsZero() {
			window = "between " + first.Format(rfc3339) + " and " + last.Format(rfc3339)
			if undated > 0 {
				window += fmt.Sprintf(" (%d event(s) with no recorded time)", undated)
			}
		}
		where := "host " + k.host
		if k.host == "" {
			where = "a host not recorded (one acquisition)"
		}
		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   model.CorrelationEntity,
			Title:  fmt.Sprintf("%s observed across %d artifact types", k.entity, len(artifacts)),
			Description: fmt.Sprintf(
				"%q was referenced by %d events spanning %d distinct artifact types on %s, %s. "+
					"Corroboration across independent artifact sources raises confidence beyond any single event.",
				k.entity, len(group), len(artifacts), where, window),
			EventIDs:  ids,
			FirstSeen: first,
			LastSeen:  last,
		})
	}
	return out
}

const rfc3339 = "2006-01-02T15:04:05Z07:00"

// BuildNetworkEntityCorrelations groups events across the entire case that
// reference the same globally routable public IP address (in NetworkSource or
// NetworkDest) across two or more distinct artifact types -- for example, a
// remote address appearing in both a packet capture and an endpoint log
// (EVTX, web access log, FileZilla log). Unlike host-scoped process entity
// correlations, network captures frequently lack endpoint host attribution, so
// grouping is case-wide and restricted strictly to public IP addresses.
func BuildNetworkEntityCorrelations(caseID string, refs []model.EventRef) []model.Correlation {
	byIP := map[string][]model.EventRef{}
	seenEvent := map[string]map[string]bool{}

	add := func(ip string, r model.EventRef) {
		if r.ID == "" {
			return
		}
		se := seenEvent[ip]
		if se == nil {
			se = map[string]bool{}
			seenEvent[ip] = se
		}
		if se[r.ID] {
			return
		}
		se[r.ID] = true
		byIP[ip] = append(byIP[ip], r)
	}

	for _, r := range refs {
		if ip, ok := parsePublicIP(r.NetworkSource); ok {
			add(ip, r)
		}
		if ip, ok := parsePublicIP(r.NetworkDest); ok {
			add(ip, r)
		}
	}

	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	var out []model.Correlation
	for _, ip := range ips {
		if len(out) >= maxNetworkEntityCorrelations {
			break
		}
		group := byIP[ip]
		artifacts := map[string]bool{}
		collections := map[string]bool{}
		for _, r := range group {
			if r.ArtifactType != "" {
				artifacts[r.ArtifactType] = true
			}
			if r.CollectionID != "" {
				collections[r.CollectionID] = true
			}
		}
		if len(artifacts) < entityMinArtifactTypes {
			continue
		}

		// Dated events first in time order; undated ones last, in id order.
		sort.Slice(group, func(i, j int) bool {
			di, dj := !group[i].Timestamp.IsZero(), !group[j].Timestamp.IsZero()
			switch {
			case di != dj:
				return di
			case di && !group[i].Timestamp.Equal(group[j].Timestamp):
				return group[i].Timestamp.Before(group[j].Timestamp)
			}
			return group[i].ID < group[j].ID
		})

		var first, last time.Time
		undated := 0
		for _, r := range group {
			if r.Timestamp.IsZero() {
				undated++
				continue
			}
			if first.IsZero() {
				first = r.Timestamp
			}
			last = r.Timestamp
		}
		window := "time not recorded"
		if !first.IsZero() {
			window = "between " + first.Format(rfc3339) + " and " + last.Format(rfc3339)
			if undated > 0 {
				window += fmt.Sprintf(" (%d event(s) with no recorded time)", undated)
			}
		}

		artifactList := make([]string, 0, len(artifacts))
		for a := range artifacts {
			artifactList = append(artifactList, a)
		}
		sort.Strings(artifactList)

		ids := selectRepresentativeEventIDs(group, maxNetworkEntityEventIDs)

		collCount := len(collections)
		collText := fmt.Sprintf("%d collection(s)", collCount)
		if collCount == 0 {
			collText = "unassigned collections"
		}

		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   model.CorrelationEntity,
			Title:  fmt.Sprintf("External IP %s observed across %d artifact types", ip, len(artifactList)),
			Description: fmt.Sprintf(
				"External IP %s appeared in %d events spanning %d distinct artifact types (%s) across %s, %s. "+
					"Corroboration across independent artifact sources links network and host observations without asserting causality.",
				ip, len(group), len(artifactList), strings.Join(artifactList, ", "), collText, window),
			EventIDs:  ids,
			FirstSeen: first,
			LastSeen:  last,
		})
	}
	return out
}

// selectRepresentativeEventIDs returns up to limit event IDs from a sorted
// group while ensuring the earliest event, the latest event, and at least one
// event from every distinct artifact type are represented.
func selectRepresentativeEventIDs(group []model.EventRef, limit int) []string {
	if len(group) <= limit {
		ids := make([]string, len(group))
		for i, r := range group {
			ids[i] = r.ID
		}
		return ids
	}
	picked := make([]bool, len(group))
	count := 0
	pick := func(idx int) {
		if idx < 0 || idx >= len(group) || picked[idx] || count >= limit {
			return
		}
		picked[idx] = true
		count++
	}
	// Always include earliest and latest.
	pick(0)
	pick(len(group) - 1)
	// Include at least one representative event per distinct artifact type.
	seenArtifact := map[string]bool{}
	for i, r := range group {
		if r.ArtifactType == "" || seenArtifact[r.ArtifactType] {
			continue
		}
		seenArtifact[r.ArtifactType] = true
		pick(i)
	}
	// Fill remaining slots chronologically.
	for i := 0; i < len(group) && count < limit; i++ {
		pick(i)
	}
	ids := make([]string, 0, count)
	for i, r := range group {
		if picked[i] {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

// parsePublicIP parses raw as a globally routable public IP address, unmapping
// IPv4-in-IPv6 forms and excluding private, loopback, link-local, multicast,
// unspecified, CGNAT (100.64.0.0/10), 0.0.0.0/8, and broadcast addresses.
func parsePublicIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return "", false
	}
	if addr.Is4() {
		b := addr.As4()
		// Exclude 0.0.0.0/8 ("this host" network).
		if b[0] == 0 {
			return "", false
		}
		// Exclude 100.64.0.0/10 (RFC 6598 Shared Address Space / CGNAT).
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return "", false
		}
		// Exclude limited broadcast 255.255.255.255.
		if b == [4]byte{255, 255, 255, 255} {
			return "", false
		}
	}
	return addr.String(), true
}
