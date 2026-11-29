package model

import (
	"testing"
	"time"
)

func TestDedupHash_WinServerExtTypesKeepDistinguishingFields(t *testing.T) {
	ts := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	mk := func(typ string, id int, extra map[string]string) Event {
		cp := map[string]string{"evtx_record_id": "100"}
		for k, v := range extra {
			cp[k] = v
		}
		return Event{
			EventType:    typ,
			Timestamp:    ts,
			Host:         "DC01",
			User:         "alice",
			ArtifactType: ArtifactWindowsEventLog,
			Provider:     "TestProvider",
			EventID:      id,
			Extra:        cp,
		}
	}

	cases := []struct {
		typ   string
		id    int
		field string
		base  map[string]string
	}{
		{EventWinRMSession, 6, "connection", nil},
		{EventWinRMSession, 6, "remote_host", nil},
		{EventWinRMSession, 91, "shell_id", nil},
		{EventWinRMSession, 91, "resource_uri", nil},
		{EventWinRMSession, 169, "auth_mechanism", nil},
		{EventFirewallChange, 2004, "rule_id", nil},
		{EventFirewallChange, 2004, "rule_name", nil},
		{EventFirewallChange, 2005, "local_ports", nil},
		{EventFirewallChange, 2006, "action", nil},
		{EventBITSTransfer, 3, "job_id", nil},
		{EventBITSTransfer, 59, "transfer_id", nil},
		{EventBITSTransfer, 59, "remote_url", nil},
		{EventBITSTransfer, 60, "local_path", nil},
		{EventDirectoryServiceAccess, 4662, "properties", nil},
		{EventDirectoryServiceAccess, 4662, "access_mask", nil},
		{EventDirectoryServiceAccess, 4662, "object_name", nil},
		{EventDirectoryServiceModify, 5136, "object_dn", nil},
		{EventDirectoryServiceModify, 5136, "attribute_name", nil},
		{EventDirectoryServiceModify, 5136, "attribute_value", nil},
		{EventDirectoryServiceModify, 5136, "op_correlation_id", nil},
		{EventNTLMAuth, 8001, "target_name", nil},
		{EventNTLMAuth, 8003, "workstation_name", nil},
		{EventNTLMAuth, 8004, "schannel_name", nil},
		{EventLogonSuccess, 4, "source_port", map[string]string{"auth_package": "OpenSSH"}},
		{EventLogonFailure, 4, "auth_method", map[string]string{"auth_package": "OpenSSH"}},
	}

	for _, tc := range cases {
		t.Run(tc.typ+"/"+tc.field, func(t *testing.T) {
			ea, eb, ec := map[string]string{}, map[string]string{}, map[string]string{}
			for k, v := range tc.base {
				ea[k], eb[k], ec[k] = v, v, v
			}
			ea[tc.field] = "val-one"
			eb[tc.field] = "val-two"
			ec[tc.field] = "val-one"

			a := mk(tc.typ, tc.id, ea)
			b := mk(tc.typ, tc.id, eb)
			c := mk(tc.typ, tc.id, ec)
			c.CaseID = "case-other"
			c.CollectionID = "col-other"
			c.SourceFileID = "sf-other"

			if a.ComputeDedupHash() == b.ComputeDedupHash() {
				t.Errorf("%s/%s: distinct observations collapsed into one hash", tc.typ, tc.field)
			}
			if a.ComputeDedupHash() != c.ComputeDedupHash() {
				t.Errorf("%s/%s: identical recollection produced a different hash", tc.typ, tc.field)
			}
		})
	}
}

func TestDedupHash_LegacyNTLM4776AndSecurityLogonScopeUnchanged(t *testing.T) {
	ts := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	// Legacy Security 4776 must not be affected by NTLM Operational 8001-8004 identity keys.
	a := Event{
		EventType: EventNTLMAuth, Timestamp: ts, Host: "DC01", User: "alice",
		ArtifactType: ArtifactWindowsEventLog, Provider: "Microsoft-Windows-Security-Auditing", EventID: 4776,
		Extra: map[string]string{"evtx_record_id": "10", "workstation_name": "WS01"},
	}
	b := a
	b.Extra = map[string]string{"evtx_record_id": "10", "workstation_name": "WS02"}
	if a.ComputeDedupHash() != b.ComputeDedupHash() {
		t.Error("Security 4776 identity unexpectedly read NTLM Operational extra keys")
	}

	// Legacy Security 4624 must not be affected by OpenSSH source_port key.
	s1 := Event{
		EventType: EventLogonSuccess, Timestamp: ts, Host: "DC01", User: "alice",
		ArtifactType: ArtifactWindowsEventLog, Provider: "Microsoft-Windows-Security-Auditing", EventID: 4624,
		Extra: map[string]string{"evtx_record_id": "11", "auth_package": "Kerberos", "source_port": "50001"},
	}
	s2 := s1
	s2.Extra = map[string]string{"evtx_record_id": "11", "auth_package": "Kerberos", "source_port": "50002"}
	if s1.ComputeDedupHash() != s2.ComputeDedupHash() {
		t.Error("Security 4624 identity unexpectedly read OpenSSH extra keys")
	}
}
