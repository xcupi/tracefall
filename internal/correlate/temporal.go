package correlate

import (
	"fmt"
	"sort"
	"time"

	"tracefall/internal/model"
)

// temporalGap is the quiet period that ends one activity burst and starts
// the next. temporalMinEvents/temporalMinArtifacts are the minimum size
// for a burst to be worth surfacing as a correlation -- a single event or
// a run of identical routine events isn't a meaningful cluster.
// temporalMaxEventIDs and temporalMaxClusters cap burst fan-out so massive
// high-volume captures cannot produce multi-megabyte correlation rows or
// thousands of low-signal clusters.
const (
	temporalGap          = 10 * time.Minute
	temporalMinEvents    = 3
	temporalMinArtifacts = 2
	temporalMaxEventIDs  = 500
	temporalMaxClusters  = 100
)

// BuildTemporalClusters groups each host's events into bursts of activity
// separated by gaps greater than temporalGap, and emits one correlation
// per burst that spans multiple artifact types -- a simple, explainable
// heuristic for "these events likely belong to the same episode of
// activity" without asserting any causal relationship between them.
//
// Bulk filesystem metadata artifacts ($MFT, $UsnJrnl, $LogFile) are excluded
// because routine OS file churn produces tens of thousands of unattributed
// timestamps that drown genuine multi-artifact behavioral bursts.
func BuildTemporalClusters(caseID string, refs []model.EventRef) []model.Correlation {
	byHost := map[string][]model.EventRef{}
	for _, e := range refs {
		if e.Timestamp.IsZero() || model.IsNtfsArtifact(e.ArtifactType) {
			continue // Undated observations and bulk NTFS churn do not form behavioral bursts.
		}
		byHost[e.Host] = append(byHost[e.Host], e)
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	type candidate struct {
		corr           model.Correlation
		hasHost        bool
		artifactCount  int
		observedEvents int
	}
	var cands []candidate
	for _, host := range hosts {
		hostEvents := byHost[host]
		sort.Slice(hostEvents, func(i, j int) bool {
			if !hostEvents[i].Timestamp.Equal(hostEvents[j].Timestamp) {
				return hostEvents[i].Timestamp.Before(hostEvents[j].Timestamp)
			}
			return hostEvents[i].ID < hostEvents[j].ID
		})

		var cluster []model.EventRef
		flush := func() {
			if len(cluster) < temporalMinEvents {
				cluster = nil
				return
			}
			artifacts := map[string]bool{}
			for _, e := range cluster {
				artifacts[e.ArtifactType] = true
			}
			if len(artifacts) < temporalMinArtifacts {
				cluster = nil
				return
			}
			observed := len(cluster)
			kept := cluster
			capNote := ""
			if len(kept) > temporalMaxEventIDs {
				kept = kept[:temporalMaxEventIDs]
				capNote = fmt.Sprintf(" (bounded to first %d of %d observed events)", len(kept), observed)
			}
			first, last := kept[0], kept[len(kept)-1]
			ids := make([]string, len(kept))
			for i, e := range kept {
				ids[i] = e.ID
			}
			title := fmt.Sprintf("Activity burst on %s (%d events)", host, len(kept))
			where := "on host " + host
			if host == "" {
				title = fmt.Sprintf("Activity burst (host not recorded, %d events)", len(kept))
				where = "on a host not recorded"
			}
			cands = append(cands, candidate{
				corr: model.Correlation{
					CaseID: caseID,
					Type:   model.CorrelationTemporal,
					Title:  title,
					Description: fmt.Sprintf(
						"%d events across %d artifact type(s) occurred %s over %s, between %s and %s; consecutive events are separated by no more than %s%s.",
						len(kept), len(artifacts), where, last.Timestamp.Sub(first.Timestamp), first.Timestamp.Format(time.RFC3339), last.Timestamp.Format(time.RFC3339), temporalGap, capNote),
					EventIDs:  ids,
					FirstSeen: first.Timestamp,
					LastSeen:  last.Timestamp,
				},
				hasHost:        host != "",
				artifactCount:  len(artifacts),
				observedEvents: observed,
			})
			cluster = nil
		}

		for i, e := range hostEvents {
			if i > 0 && e.Timestamp.Sub(hostEvents[i-1].Timestamp) > temporalGap {
				flush()
			}
			cluster = append(cluster, e)
		}
		flush()
	}

	if len(cands) > temporalMaxClusters {
		sort.SliceStable(cands, func(i, j int) bool {
			if cands[i].hasHost != cands[j].hasHost {
				return cands[i].hasHost
			}
			if cands[i].artifactCount != cands[j].artifactCount {
				return cands[i].artifactCount > cands[j].artifactCount
			}
			if cands[i].observedEvents != cands[j].observedEvents {
				return cands[i].observedEvents > cands[j].observedEvents
			}
			if !cands[i].corr.FirstSeen.Equal(cands[j].corr.FirstSeen) {
				return cands[i].corr.FirstSeen.Before(cands[j].corr.FirstSeen)
			}
			return cands[i].corr.Title < cands[j].corr.Title
		})
		cands = cands[:temporalMaxClusters]
		sort.SliceStable(cands, func(i, j int) bool {
			if !cands[i].corr.FirstSeen.Equal(cands[j].corr.FirstSeen) {
				return cands[i].corr.FirstSeen.Before(cands[j].corr.FirstSeen)
			}
			return cands[i].corr.Title < cands[j].corr.Title
		})
	}

	out := make([]model.Correlation, len(cands))
	for i, c := range cands {
		out[i] = c.corr
	}
	return out
}
