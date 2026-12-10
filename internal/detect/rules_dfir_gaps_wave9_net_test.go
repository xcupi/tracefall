package detect

import (
	"encoding/base32"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave9Net_DNSLowVolumeChunkedBase32NXDOMAINWithDecoys(t *testing.T) {
	now := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	secret := "API_TOKEN=ghp_9xK2mP7qR4vL8nW1zB5"
	b32Full := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(secret)))
	// Split into 30-char and 23-char chunks (mimicking real chunked DNS secret exfil).
	c0 := b32Full[:30]
	c1 := b32Full[30:]

	events := []model.Event{
		// 2 chunked Base32 NXDOMAIN exfiltration queries
		{
			ID: "exfil-0", CaseID: "case-9c", Host: "ws-01", Timestamp: now,
			EventType: model.EventDNSQuery, NetworkSource: "10.10.0.15",
			NetworkDest: "c0." + c0 + ".example.org",
			Extra:       map[string]string{"dns_query": "c0." + c0 + ".example.org", "rcode": "3"},
		},
		{
			ID: "exfil-1", CaseID: "case-9c", Host: "ws-01", Timestamp: now.Add(2 * time.Second),
			EventType: model.EventDNSQuery, NetworkSource: "10.10.0.15",
			NetworkDest: "c1." + c1 + ".example.org",
			Extra:       map[string]string{"dns_query": "c1." + c1 + ".example.org", "rcode": "3"},
		},
	}

	// Blend 8 benign decoy subdomains under the same parent domain (example.org).
	decoys := []string{"www", "mail", "api", "cdn", "status", "docs", "blog", "login"}
	for i, sub := range decoys {
		q := sub + ".example.org"
		events = append(events, model.Event{
			ID: "decoy-" + sub, CaseID: "case-9c", Host: "ws-01",
			Timestamp: now.Add(time.Duration(i+3) * time.Second),
			EventType: model.EventDNSQuery, NetworkSource: "10.10.0.15",
			NetworkDest: q,
			Extra:       map[string]string{"dns_query": q, "rcode": "0"},
		})
	}

	rules := dfirGapWave9NetRules()
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule from dfirGapWave9NetRules, got %d", len(rules))
	}
	findings := rules[0].Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.RuleID != "network-dns-low-volume-chunked-exfil" {
		t.Errorf("RuleID = %q, want network-dns-low-volume-chunked-exfil", f.RuleID)
	}
	if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
		t.Errorf("Severity/Confidence = %s/%s, want high/high", f.Severity, f.Confidence)
	}
	if strings.Contains(f.Description, secret) || strings.Contains(f.Title, secret) {
		t.Errorf("finding must NOT expose raw decoded secret text: %s", f.Description)
	}
	if !strings.Contains(f.Description, "decode to printable ASCII") {
		t.Errorf("expected printable ASCII decode note in description, got: %s", f.Description)
	}
	if len(f.SupportingEvents) != 2 {
		t.Errorf("expected 2 supporting events (only the encoded queries, not decoys), got %d", len(f.SupportingEvents))
	}
}

func TestWave9Net_DNSLowVolumeHexNXDOMAIN(t *testing.T) {
	now := time.Date(2026, 12, 10, 11, 10, 0, 0, time.UTC)
	chunks := []string{
		hex.EncodeToString([]byte("db_pass=S3cr3t!12")),
		hex.EncodeToString([]byte("aws_key=AKIA99887")),
		hex.EncodeToString([]byte("ssh_pin=948271635")),
	}
	var events []model.Event
	for i, hx := range chunks {
		q := hx + ".drop.evil-exfil.co.uk"
		events = append(events, model.Event{
			ID: "hex-" + string(rune('0'+i)), CaseID: "case-9c", Host: "srv-db01",
			Timestamp: now.Add(time.Duration(i) * time.Second),
			EventType: model.EventDNSQuery, NetworkSource: "10.20.1.8",
			NetworkDest: q,
			Extra:       map[string]string{"dns_query": q, "rcode_name": "NXDOMAIN"},
		})
	}

	findings := networkDNSLowVolumeChunkedExfilRule{}.Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for 3 hex NXDOMAIN labels, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityHigh || findings[0].Confidence != model.ConfidenceHigh {
		t.Errorf("expected high/high for 100%% NXDOMAIN hex exfil, got %s/%s", findings[0].Severity, findings[0].Confidence)
	}
	if !strings.Contains(findings[0].Title, "evil-exfil.co.uk") {
		t.Errorf("expected ccTLD base domain evil-exfil.co.uk in title, got %q", findings[0].Title)
	}
}

func TestWave9Net_DNSLowVolumeBenignCDNUUIDHostSlugAndSingleTypoZeroFP(t *testing.T) {
	now := time.Date(2026, 12, 10, 11, 20, 0, 0, time.UTC)
	benignQueries := []struct {
		q     string
		rcode string
	}{
		// Benign CDN / AWS / Cloudflare / GitHub / Akamai long-hash subdomains (even with NXDOMAIN)
		{"d3f8a9c1b2e4d5f6a7b8c9d0e1f2a3.s3.amazonaws.com", "3"},
		{"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5.s3.amazonaws.com", "3"},
		{"c0.kncugusfkrpucucjl5fukwj5m5uhax.cloudfront.net", "3"},
		{"c1.zzpbfte3kqg5yvendwjq4g4vzr2345.cloudfront.net", "3"},
		{"c0.kncugusfkrpucucjl5fukwj5m5uhax.cloudflare.com", "3"},
		{"c1.zzpbfte3kqg5yvendwjq4g4vzr2345.cloudflare.com", "3"},
		{"c0.kncugusfkrpucucjl5fukwj5m5uhax.akamaiedge.net", "3"},
		{"c1.zzpbfte3kqg5yvendwjq4g4vzr2345.akamaiedge.net", "3"},
		{"c0.kncugusfkrpucucjl5fukwj5m5uhax.github.com", "3"},
		{"c1.zzpbfte3kqg5yvendwjq4g4vzr2345.github.com", "3"},
		// Reverse DNS / local / internal / DKIM / DMARC / SRV
		{"c0.kncugusfkrpucucjl5fukwj5m5uhax.in-addr.arpa", "3"},
		{"c1.zzpbfte3kqg5yvendwjq4g4vzr2345.in-addr.arpa", "3"},
		{"c0.kncugusfkrpucucjl5fukwj5m5uhax.corp.internal", "3"},
		{"c1.zzpbfte3kqg5yvendwjq4g4vzr2345.corp.internal", "3"},
		{"s1._domainkey.kncugusfkrpucucjl5fukwj5m5uhax.example.net", "3"},
		{"s2._domainkey.zzpbfte3kqg5yvendwjq4g4vzr2345.example.net", "3"},
		{"_tcp.kncugusfkrpucucjl5fukwj5m5uhax.example.net", "3"},
		{"_tcp.zzpbfte3kqg5yvendwjq4g4vzr2345.example.net", "3"},
		// UUID subdomains
		{"550e8400-e29b-41d4-a716-446655440000.telemetry.vendor.org", "3"},
		{"6ba7b810-9dad-11d1-80b4-00c04fd430c8.telemetry.vendor.org", "3"},
		// Standard hyphenated host slugs
		{"web-prod-east-01-canary.corp-apps.org", "3"},
		{"api-prod-west-02-canary.corp-apps.org", "3"},
		// Single isolated NXDOMAIN typo / encoded label (only 1 distinct subdomain -> must not alert)
		{"4a7b9c1d2e3f4a5b6c7d8e9f0a1b2c.single-typo.org", "3"},
	}

	var events []model.Event
	for i, tc := range benignQueries {
		events = append(events, model.Event{
			ID: "b-" + string(rune('a'+i)), CaseID: "case-9c", Host: "ws-02",
			Timestamp: now.Add(time.Duration(i) * time.Second),
			EventType: model.EventDNSQuery, NetworkSource: "10.10.0.22",
			NetworkDest: tc.q,
			Extra:       map[string]string{"dns_query": tc.q, "rcode": tc.rcode},
		})
	}

	findings := networkDNSLowVolumeChunkedExfilRule{}.Evaluate(events)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for benign CDN/UUID/host-slug/single-typo queries, got %d: %+v", len(findings), findings)
	}
}

func TestWave9Net_DNSLowVolumeMediumConfidencePartialNXDOMAIN(t *testing.T) {
	now := time.Date(2026, 12, 10, 11, 30, 0, 0, time.UTC)
	// 5 random high-entropy hex labels (non-printable binary payload, no chunk prefix),
	// 4/5 = 80% NXDOMAIN -> triggers Medium/Medium.
	labels := []struct {
		lbl   string
		rcode string
	}{
		{"a9f1c3e582b4d60791a3c5e789b0d2f4", "3"},
		{"b8e0d2f491a3c51680b2d4f698a1c3e5", "3"},
		{"c7d9e1038092b42579a1c3e587b0d2f4", "3"},
		{"d6c8f0127981a3346890b2d476a9c1e3", "3"},
		{"e5b7a921687092435789a1c36598b0d2", "0"},
	}
	var events []model.Event
	for i, tc := range labels {
		q := tc.lbl + ".stealth-drop.org"
		events = append(events, model.Event{
			ID: "m-" + string(rune('0'+i)), CaseID: "case-9c", Host: "ws-03",
			Timestamp: now.Add(time.Duration(i) * time.Second),
			EventType: model.EventDNSQuery, NetworkSource: "10.10.0.33",
			NetworkDest: q,
			Extra:       map[string]string{"dns_query": q, "rcode": tc.rcode},
		})
	}
	findings := networkDNSLowVolumeChunkedExfilRule{}.Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("expected 1 Medium/Medium finding for 80%% NXDOMAIN encoded labels, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityMedium || findings[0].Confidence != model.ConfidenceMedium {
		t.Errorf("Severity/Confidence = %s/%s, want medium/medium", findings[0].Severity, findings[0].Confidence)
	}
}
