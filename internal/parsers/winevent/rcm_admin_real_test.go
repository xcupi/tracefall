package winevent_test

import "testing"

// Real RemoteConnectionManager/Admin logs from both hosts. Every record in
// these files is 20521 (BK additionally has 20498).
func TestRealRCMAdminLogs(t *testing.T) {
	for _, tc := range []struct{ name, pathEnv, shaEnv, expectEnv string }{
		{"nc", "TRACEFALL_REAL_RCMADMIN_NC_EVTX", "TRACEFALL_REAL_RCMADMIN_NC_EVTX_SHA256", "TRACEFALL_REAL_RCMADMIN_NC_EVTX_EXPECT"},
		{"bk", "TRACEFALL_REAL_RCMADMIN_BK_EVTX", "TRACEFALL_REAL_RCMADMIN_BK_EVTX_SHA256", "TRACEFALL_REAL_RCMADMIN_BK_EVTX_EXPECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertRealLogMapped(t, realLogSpec{
				pathEnv: tc.pathEnv, shaEnv: tc.shaEnv, expectEnv: tc.expectEnv,
				provider: rcmProvider, channel: rcmChannel, defaultType: "session_change",
			})
		})
	}
}
