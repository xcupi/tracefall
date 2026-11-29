package model

import (
	"testing"
)

func TestDedupHash_EnterpriseEventTypesKeepDistinguishingFields(t *testing.T) {
	for _, tc := range []struct {
		typ   string
		id    int
		field string
	}{
		{EventCertificateService, 4886, "request_id"},
		{EventCertificateService, 4886, "requester"},
		{EventCertificateService, 4887, "subject_name"},
		{EventCertificateService, 4887, "template"},
		{EventCertificateService, 4886, "attributes"},
		{EventCertificateService, 4888, "disposition"},
		{EventDNSServerAudit, 515, "zone_name"},
		{EventDNSServerAudit, 515, "record_name"},
		{EventDNSServerAudit, 515, "record_type"},
		{EventDNSServerAudit, 515, "record_data"},
		{EventDNSServerAudit, 541, "setting_name"},
		{EventDNSServerAudit, 541, "new_value"},
		{EventDNSServerAudit, 562, "zone_name"},
	} {
		t.Run(tc.typ+"/"+tc.field, func(t *testing.T) {
			a := g02New(tc.typ, tc.id, map[string]string{tc.field: "one"})
			b := g02New(tc.typ, tc.id, map[string]string{tc.field: "two"})
			c := g02New(tc.typ, tc.id, map[string]string{tc.field: "one"})
			if a.ComputeDedupHash() == b.ComputeDedupHash() {
				t.Error("two records differing only in this field collapse")
			}
			if a.ComputeDedupHash() != c.ComputeDedupHash() {
				t.Error("identical recollection no longer collapses")
			}
		})
	}
}
