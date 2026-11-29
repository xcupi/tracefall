package winevent_test

import "testing"

// Real PowerShell/Operational logs from both hosts. Expected mapped counts
// include the pre-existing 4100/4103/4104 mappings plus the lifecycle
// records added here; 8196/12039 and the runspace bookkeeping remain
// unmapped and are still counted in the same coverage census.
func TestRealPowerShellOperationalLogs(t *testing.T) {
	for _, tc := range []struct{ name, pathEnv, shaEnv, expectEnv string }{
		{"nc", "TRACEFALL_REAL_PSOP_NC_EVTX", "TRACEFALL_REAL_PSOP_NC_EVTX_SHA256", "TRACEFALL_REAL_PSOP_NC_EVTX_EXPECT"},
		{"bk", "TRACEFALL_REAL_PSOP_BK_EVTX", "TRACEFALL_REAL_PSOP_BK_EVTX_SHA256", "TRACEFALL_REAL_PSOP_BK_EVTX_EXPECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertRealLogMapped(t, realLogSpec{
				pathEnv: tc.pathEnv, shaEnv: tc.shaEnv, expectEnv: tc.expectEnv,
				provider: psOpProvider, channel: psOpChannel,
				defaultType: "powershell_engine_lifecycle",
				typeByID: map[int]string{
					4100: "powershell_pipeline_error",
					4103: "powershell_script_block",
					4104: "powershell_script_block",
				},
				allowUser: map[int]bool{4100: true},
			})
		})
	}
}
