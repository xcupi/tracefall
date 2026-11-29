package detect

import (
	"testing"

	"tracefall/internal/model"
)

// A real case (redacted): SSMS
// Restart Manager RunOnce entries were rated HIGH because a *data-file
// argument* (/recoveryFile ...\AppData\...\AutoRecoverDat\N.dat) contains
// \AppData\. The program itself is under Program Files. User-writable code
// remains high, whether it is the program or a code file it is told to load.
func TestRunKeyTargetSuspicionIsAboutCodeNotDataArguments(t *testing.T) {
	cases := []struct {
		name, target, want string
	}{
		{"ssms restart manager recovery data", `C:\Program Files (x86)\Microsoft SQL Server Management Studio 19\Common7\IDE\Ssms.exe  /restartManager  /recoveryFile "C:\Users\user1\AppData\Roaming\Microsoft\SQL Server Management Studio\19.0_IsoShell\AutoRecoverDat\34356.dat;C:\Users\user1\AppData\Roaming\Microsoft\SQL Server Management Studio\19.0_IsoShell\AutoRecoverDat\34356.suodat"`, model.SeverityLow},
		{"quoted program files", `"C:\Program Files\Vendor\tray.exe" /min`, model.SeverityLow},
		{"user-writable program", `C:\Users\Public\svc.exe`, model.SeverityHigh},
		{"quoted user-writable program", `"C:\Users\bob\AppData\Local\Temp\a b\up.exe" -q`, model.SeverityHigh},
		{"rundll32 loading user-writable dll", `C:\Windows\System32\rundll32.exe C:\Users\bob\AppData\Local\Temp\a.dll,Start`, model.SeverityHigh},
		{"powershell running user-writable script", `powershell.exe -w hidden -File "C:\Users\bob\AppData\Roaming\x.ps1"`, model.SeverityHigh},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := model.Event{ID: "e1", EventType: model.EventRegistryRunKey, FilePath: tc.target,
				RegistryPath: `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce\x`, Extra: map[string]string{}}
			got := (newRegistryRunKey{}).Evaluate([]model.Event{e})
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %d", len(got))
			}
			if got[0].Severity != tc.want {
				t.Errorf("severity = %s, want %s: %s", got[0].Severity, tc.want, got[0].Description)
			}
		})
	}
}
