package memscan

import (
	"strings"
	"testing"
)

// domainListFixture builds an image with two kinds of hostname:
//
//	0x100         one ordinary tunnelling URL, on its own
//	1 MiB + 0x100 a dense list of suffixes separated by NULs, the shape a
//	              public suffix list (or any list of TLD/suffix entries)
//	              has in memory: many dotted names inside one 512-byte window
//
// The second block is what produced the false indicators on the real image:
// "us.ngrok.io", "au.ngrok.io", "ngrok.io" and "ngrok-free.app" were ENTRIES
// in a public suffix list, not endpoints anything used, but the scanner
// recorded each as an indicator and memory-ioc-indicator raised a lead.
func domainListFixture(t *testing.T) ([]byte, []string, int64) {
	t.Helper()
	const size = 2 << 20
	const listOff = int64(1<<20 + 0x100)
	img := imageBuffer(size, 0)
	putAt(t, img, 0x100, ascii("http://abc123.lhr.life/payload"))
	entries := []string{
		"skierva.no", "fujitsu", "xihuan", "sch.jo", "press.cc", "ma.us",
		"us.ngrok.io", "au.ngrok.io", "ngrok.io", "ngrok-free.app",
		"dd-dns.de", "shibata.miyagi.jp", "edgekey.net", "oxa.cloud",
		"nahari.kochi.jp", "asahikawa.hokkaido.jp", "hokkaido.jp",
		"labeling.us-east-1.sagemaker.aws", "sagemaker.aws", "amazonaws.com",
	}
	var blob []byte
	for _, e := range entries {
		blob = append(blob, ascii(e)...)
		blob = append(blob, 0)
	}
	if len(blob) > 512 {
		t.Fatalf("the fixture list is %d bytes; it must be dense inside one 512-byte window", len(blob))
	}
	putAt(t, img, int(listOff), blob)
	return img, entries, listOff
}

func TestDenseDomainListIsMarkedAsSuch(t *testing.T) {
	img, entries, _ := domainListFixture(t)
	const size = 2 << 20
	_, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{Snapshot: snapshotTime})

	wanted := map[string]bool{}
	for _, e := range entries {
		wanted[strings.ToLower(e)] = true
	}
	type observed struct{ contextKind, context string }
	seen := map[string]observed{}
	for _, e := range evs {
		if e.EventType != EventStringIndicator || e.Extra["kind"] != kindDomain {
			continue
		}
		seen[strings.ToLower(e.Extra["indicator"])] = observed{e.Extra["context_kind"], e.Extra["context"]}
	}
	if len(seen) == 0 {
		t.Fatal("the dense list produced no domain indicator; the fixture proves nothing")
	}
	marked := 0
	for name, got := range seen {
		if !wanted[name] {
			continue
		}
		if got.contextKind != "domain_list" {
			t.Errorf("domain %q from the dense list has context_kind %q, want \"domain_list\" (context %q)",
				name, got.contextKind, got.context)
			continue
		}
		marked++
	}
	if marked < 15 {
		t.Fatalf("only %d of the %d listed domains were marked; the rule needs the whole list marked, not a few entries", marked, len(wanted))
	}

	// An isolated hostname in the same image must NOT be marked: the marker
	// says "this is an entry in a list", not "this image holds many hosts".
	for _, e := range evs {
		if e.EventType != EventStringIndicator {
			continue
		}
		if strings.Contains(e.Extra["indicator"], "lhr.life") && e.Extra["context_kind"] != "" {
			t.Errorf("an isolated hostname %q was marked context_kind=%q", e.Extra["indicator"], e.Extra["context_kind"])
		}
	}
}
