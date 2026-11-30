package regpersist_test

import (
	"testing"

	"tracefall/internal/parsers/regpersist"
)

func TestClassifyWave1PersistenceLocations(t *testing.T) {
	cases := []struct {
		name      string
		keyPath   string
		valueName string
		want      regpersist.Kind
	}{
		{
			name:      "LSA Security Packages",
			keyPath:   `HKLM\SYSTEM\ControlSet001\Control\Lsa`,
			valueName: "Security Packages",
			want:      regpersist.KindLSAPackage,
		},
		{
			name:      "LSA Authentication Packages",
			keyPath:   `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`,
			valueName: "Authentication Packages",
			want:      regpersist.KindLSAPackage,
		},
		{
			name:      "LSA Notification Packages",
			keyPath:   `HKLM\SYSTEM\ControlSet001\Control\Lsa`,
			valueName: "Notification Packages",
			want:      regpersist.KindLSAPackage,
		},
		{
			name:      "WDigest UseLogonCredential",
			keyPath:   `HKLM\SYSTEM\ControlSet001\Control\SecurityProviders\WDigest`,
			valueName: "UseLogonCredential",
			want:      regpersist.KindWDigest,
		},
		{
			name:      "Active Setup StubPath",
			keyPath:   `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{11111111-2222-3333-4444-555555555555}`,
			valueName: "StubPath",
			want:      regpersist.KindActiveSetup,
		},
		{
			name:      "Active Setup non-StubPath ignored",
			keyPath:   `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{11111111-2222-3333-4444-555555555555}`,
			valueName: "Version",
			want:      regpersist.KindNone,
		},
		{
			name:      "NetSh helper DLL",
			keyPath:   `HKLM\SOFTWARE\Microsoft\NetSh`,
			valueName: "evilhelper",
			want:      regpersist.KindNetshHelper,
		},
		{
			name:      "AppCertDlls value",
			keyPath:   `HKLM\SYSTEM\ControlSet001\Control\Session Manager\AppCertDlls`,
			valueName: "EvilCert",
			want:      regpersist.KindAppCertDLLs,
		},
		{
			name:      "Print Monitor Driver",
			keyPath:   `HKLM\SYSTEM\ControlSet001\Control\Print\Monitors\EvilMonitor`,
			valueName: "Driver",
			want:      regpersist.KindPrintMonitor,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := regpersist.Classify(tc.keyPath, tc.valueName)
			if got != tc.want {
				t.Errorf("Classify(%q, %q) = %q, want %q", tc.keyPath, tc.valueName, got, tc.want)
			}
		})
	}
}

func TestIsBaselinePersistenceValue(t *testing.T) {
	cases := []struct {
		name     string
		kind     regpersist.Kind
		valName  string
		valData  string
		baseline bool
	}{
		{"WDigest disabled 0", regpersist.KindWDigest, "UseLogonCredential", "0", true},
		{"WDigest disabled hex", regpersist.KindWDigest, "UseLogonCredential", "0x00000000", true},
		{"WDigest enabled 1", regpersist.KindWDigest, "UseLogonCredential", "1", false},
		{"Stock LSA packages", regpersist.KindLSAPackage, "Security Packages", "kerberos; msv1_0; schannel; wdigest; tspkg; pku2u; cloudap", true},
		{"Malicious LSA mimilib", regpersist.KindLSAPackage, "Security Packages", "kerberos; msv1_0; mimilib", false},
		{"Stock NetSh helper", regpersist.KindNetshHelper, "ifmon", "ifmon.dll", true},
		{"Malicious NetSh helper path", regpersist.KindNetshHelper, "evil", `C:\Users\Public\netsh_evil.dll`, false},
		{"Malicious NetSh unknown dll", regpersist.KindNetshHelper, "evil", "backdoor.dll", false},
		{"AppCertDlls always lead", regpersist.KindAppCertDLLs, "x", `C:\Windows\Temp\evil.dll`, false},
		{"Stock Print Monitor", regpersist.KindPrintMonitor, "Driver", "localspl.dll", true},
		{"Malicious Print Monitor", regpersist.KindPrintMonitor, "Driver", `C:\Temp\evilmon.dll`, false},
		{"Stock Active Setup", regpersist.KindActiveSetup, "StubPath", `%SystemRoot%\system32\ie4uinit.exe -UserIconConfig`, true},
		{"Malicious Active Setup PowerShell", regpersist.KindActiveSetup, "StubPath", `powershell.exe -w hidden -enc AAAA`, false},
		{"Malicious Active Setup Temp path", regpersist.KindActiveSetup, "StubPath", `C:\Users\Public\payload.exe`, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := regpersist.IsBaselinePersistenceValue(tc.kind, tc.valName, tc.valData)
			if got != tc.baseline {
				t.Errorf("IsBaselinePersistenceValue(%q, %q, %q) = %v, want %v",
					tc.kind, tc.valName, tc.valData, got, tc.baseline)
			}
		})
	}
}
