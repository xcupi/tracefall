package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestBuildNetworkEntityCorrelations_PublicIPAcrossArtifacts(t *testing.T) {
	base := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	refs := []model.EventRef{
		{
			ID:            "net1",
			CollectionID:  "coll-pcap",
			Host:          "",
			ArtifactType:  model.ArtifactNetworkCapture,
			Timestamp:     base,
			NetworkSource: "203.0.113.42",
			NetworkDest:   "10.0.0.5",
		},
		{
			ID:            "evtx1",
			CollectionID:  "coll-host",
			Host:          "SRV-01",
			ArtifactType:  model.ArtifactWindowsEventLog,
			Timestamp:     base.Add(2 * time.Minute),
			NetworkSource: "::ffff:203.0.113.42", // IPv4-in-IPv6 must unmap to 203.0.113.42
		},
		{
			ID:            "web1",
			CollectionID:  "coll-web",
			Host:          "WEB-01",
			ArtifactType:  model.ArtifactWebAccessLog,
			Timestamp:     base.Add(5 * time.Minute),
			NetworkSource: "203.0.113.42",
			NetworkDest:   "203.0.113.42", // same event twice should deduplicate
		},
	}

	got := BuildNetworkEntityCorrelations("case1", refs)
	if len(got) != 1 {
		t.Fatalf("expected 1 network entity correlation, got %d: %+v", len(got), got)
	}
	c := got[0]
	if c.Type != model.CorrelationEntity {
		t.Errorf("Type = %q, want %q", c.Type, model.CorrelationEntity)
	}
	if c.Title != "External IP 203.0.113.42 observed across 3 artifact types" {
		t.Errorf("Title = %q", c.Title)
	}
	if len(c.EventIDs) != 3 || c.EventIDs[0] != "net1" || c.EventIDs[1] != "evtx1" || c.EventIDs[2] != "web1" {
		t.Errorf("EventIDs = %v, want [net1 evtx1 web1]", c.EventIDs)
	}
	if !c.FirstSeen.Equal(base) || !c.LastSeen.Equal(base.Add(5*time.Minute)) {
		t.Errorf("window = %v..%v", c.FirstSeen, c.LastSeen)
	}
	for _, want := range []string{
		"203.0.113.42",
		"3 events",
		"3 distinct artifact types",
		"3 collection(s)",
		model.ArtifactNetworkCapture,
		model.ArtifactWebAccessLog,
		model.ArtifactWindowsEventLog,
		"between ",
	} {
		if !strings.Contains(c.Description, want) {
			t.Errorf("Description missing %q:\n%s", want, c.Description)
		}
	}
}

func TestBuildNetworkEntityCorrelations_SingleArtifactAndNonPublicSkipped(t *testing.T) {
	base := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	nonPublic := []string{
		"10.0.0.5",
		"172.16.1.10",
		"192.168.1.20",
		"127.0.0.1",
		"::1",
		"169.254.1.1",
		"fe80::1",
		"100.64.0.1",
		"100.127.255.254",
		"0.0.0.0",
		"0.1.2.3",
		"255.255.255.255",
		"224.0.0.251",
		"ff02::1",
		"fc00::1",
		"not-an-ip",
		"",
	}
	var refs []model.EventRef
	id := 0
	for _, ip := range nonPublic {
		id++
		refs = append(refs,
			model.EventRef{ID: fmt.Sprintf("a%d", id), ArtifactType: model.ArtifactNetworkCapture, Timestamp: base, NetworkSource: ip},
			model.EventRef{ID: fmt.Sprintf("b%d", id), ArtifactType: model.ArtifactWindowsEventLog, Timestamp: base.Add(time.Minute), NetworkDest: ip},
		)
	}
	// Public IP appearing in only one artifact type must also be skipped.
	refs = append(refs,
		model.EventRef{ID: "pub1", ArtifactType: model.ArtifactNetworkCapture, Timestamp: base, NetworkSource: "198.51.100.9"},
		model.EventRef{ID: "pub2", ArtifactType: model.ArtifactNetworkCapture, Timestamp: base.Add(time.Minute), NetworkDest: "198.51.100.9"},
	)

	if got := BuildNetworkEntityCorrelations("case1", refs); len(got) != 0 {
		t.Fatalf("expected 0 correlations for non-public or single-artifact IPs, got %+v", got)
	}
}

func TestBuildNetworkEntityCorrelations_EventCapSpansArtifactsAndCaseCapIsDeterministic(t *testing.T) {
	base := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	var refs []model.EventRef
	// 40 events in artifact A, then 1 late event in artifact B, then 1 latest in artifact C.
	for i := 0; i < 40; i++ {
		refs = append(refs, model.EventRef{
			ID:            fmt.Sprintf("a-%02d", i),
			CollectionID:  "c1",
			ArtifactType:  model.ArtifactNetworkCapture,
			Timestamp:     base.Add(time.Duration(i) * time.Second),
			NetworkSource: "198.51.100.77",
		})
	}
	refs = append(refs,
		model.EventRef{ID: "b-mid", CollectionID: "c2", ArtifactType: model.ArtifactWebAccessLog, Timestamp: base.Add(45 * time.Second), NetworkSource: "198.51.100.77"},
		model.EventRef{ID: "c-last", CollectionID: "c3", ArtifactType: model.ArtifactWindowsEventLog, Timestamp: base.Add(60 * time.Second), NetworkSource: "198.51.100.77"},
	)

	got := BuildNetworkEntityCorrelations("case1", refs)
	if len(got) != 1 {
		t.Fatalf("got %d correlations, want 1", len(got))
	}
	ids := got[0].EventIDs
	if len(ids) != maxNetworkEntityEventIDs {
		t.Fatalf("len(EventIDs) = %d, want %d", len(ids), maxNetworkEntityEventIDs)
	}
	has := map[string]bool{}
	for _, id := range ids {
		has[id] = true
	}
	for _, must := range []string{"a-00", "b-mid", "c-last"} {
		if !has[must] {
			t.Errorf("representative EventIDs missing %q: %v", must, ids)
		}
	}

	// Verify per-case cap of 200 correlations sorted deterministically by IP.
	var many []model.EventRef
	for i := 0; i < 250; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", 100+i/200, 1+i%200)
		many = append(many,
			model.EventRef{ID: fmt.Sprintf("n-%03d", i), ArtifactType: model.ArtifactNetworkCapture, Timestamp: base, NetworkSource: ip},
			model.EventRef{ID: fmt.Sprintf("w-%03d", i), ArtifactType: model.ArtifactWebAccessLog, Timestamp: base.Add(time.Second), NetworkSource: ip},
		)
	}
	capped := BuildNetworkEntityCorrelations("case1", many)
	if len(capped) != maxNetworkEntityCorrelations {
		t.Fatalf("len(capped) = %d, want %d", len(capped), maxNetworkEntityCorrelations)
	}
	for i := 1; i < len(capped); i++ {
		if capped[i-1].Title >= capped[i].Title {
			t.Fatalf("correlations not deterministically sorted by IP: %q >= %q", capped[i-1].Title, capped[i].Title)
		}
	}
}

func TestTemporalClusters_EmptyHostLabel(t *testing.T) {
	base := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	refs := []model.EventRef{
		{ID: "e1", Host: "", ArtifactType: model.ArtifactNetworkCapture, Timestamp: base},
		{ID: "e2", Host: "", ArtifactType: model.ArtifactWebAccessLog, Timestamp: base.Add(time.Minute)},
		{ID: "e3", Host: "", ArtifactType: model.ArtifactNetworkCapture, Timestamp: base.Add(2 * time.Minute)},
	}
	got := BuildTemporalClusters("case1", refs)
	if len(got) != 1 {
		t.Fatalf("expected 1 temporal cluster, got %+v", got)
	}
	if got[0].Title != "Activity burst (host not recorded, 3 events)" {
		t.Errorf("Title = %q, want %q", got[0].Title, "Activity burst (host not recorded, 3 events)")
	}
	if !strings.Contains(got[0].Description, "on a host not recorded") {
		t.Errorf("Description missing 'on a host not recorded': %s", got[0].Description)
	}
	if strings.Contains(got[0].Description, "on host ") {
		t.Errorf("Description still contains 'on host ': %s", got[0].Description)
	}
}
