package model

import (
	"testing"
	"time"
)

func webAccessEvent(ref, ip, method, uri, status, bytes string) Event {
	return Event{
		EventType:       EventWebRequest,
		ArtifactType:    ArtifactWebAccessLog,
		FilePath:        "access.log",
		Timestamp:       time.Date(2026, 7, 31, 9, 10, 4, 0, time.UTC),
		NetworkSource:   ip,
		SourceReference: ref,
		Extra: map[string]string{
			"method": method,
			"uri":    uri,
			"status": status,
			"bytes":  bytes,
		},
	}
}

func TestDedup_WebAccessSameSecondRequestsStayDistinct(t *testing.T) {
	a := webAccessEvent("line:499", "198.51.100.10", "POST", "/wp-login.php", "200", "2525")
	b := webAccessEvent("line:500", "198.51.100.10", "POST", "/wp-login.php", "200", "2525")
	if a.ComputeDedupHash() == b.ComputeDedupHash() {
		t.Fatal("two distinct POST /wp-login.php requests in the same second collapsed into one")
	}

	c := webAccessEvent("line:499", "198.51.100.11", "POST", "/wp-login.php", "200", "2525")
	if a.ComputeDedupHash() == c.ComputeDedupHash() {
		t.Fatal("requests from different source IPs collapsed into one")
	}
}

func TestDedup_WebAccessRecollectionStillDeduplicates(t *testing.T) {
	a := webAccessEvent("line:499", "198.51.100.10", "POST", "/wp-login.php", "200", "2525")
	b := webAccessEvent("line:499", "198.51.100.10", "POST", "/wp-login.php", "200", "2525")
	b.CollectionID = "other-collection"
	b.SourceFileID = "other-file"
	if a.ComputeDedupHash() != b.ComputeDedupHash() {
		t.Fatal("re-importing the exact same web access log line failed to deduplicate")
	}
}
