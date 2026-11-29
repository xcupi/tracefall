package winevent_test

import "testing"

// Real NC RdpCoreTS/Operational log. The expected mapped ids/counts were
// measured from the file's physical records (see REPORT_ID.md, census table).
func TestRealRdpCoreTSOperationalLog(t *testing.T) {
	assertRealLogMapped(t, realLogSpec{
		pathEnv:     "TRACEFALL_REAL_RDPCORETS_EVTX",
		shaEnv:      "TRACEFALL_REAL_RDPCORETS_EVTX_SHA256",
		expectEnv:   "TRACEFALL_REAL_RDPCORETS_EVTX_EXPECT",
		provider:    rdpCoreTSProvider,
		channel:     rdpCoreTSChannel,
		defaultType: "session_change",
	})
}
