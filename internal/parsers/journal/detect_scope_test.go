package journal

import "testing"

// A real case (redacted): Edge GPUPersistentCache/DawnGraphiteCache/*/cache.journal
// (Chromium cache bookkeeping, not systemd) was catalogued as a systemd journal.
func TestDetect_SystemdJournalsOnly(t *testing.T) {
	yes := []string{
		"var/log/journal/0123456789abcdef/system.journal",
		"var/log/journal/0123456789abcdef/user-1000@0005f1-0001.journal",
		"system.journal",
		"user-1000.journal",
	}
	no := []string{
		"vol1/Users/u/AppData/Local/Microsoft/Edge/User Data/GPUPersistentCache/DawnGraphiteCache/MNKH2GB5/cache.journal",
		"vol1/ProgramData/app/cache.journal",
	}
	for _, p := range yes {
		if !(Parser{}).Detect(p) {
			t.Errorf("Detect(%q) = false, want true", p)
		}
	}
	for _, p := range no {
		if (Parser{}).Detect(p) {
			t.Errorf("Detect(%q) = true, want false", p)
		}
	}
}
