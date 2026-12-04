package regpersist

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name      string
		keyPath   string
		valueName string
		want      Kind
	}{
		{"run key", `Software\Microsoft\Windows\CurrentVersion\Run`, "Updater", KindRunKey},
		{"run once key", `Software\Microsoft\Windows\CurrentVersion\RunOnce`, "Updater", KindRunKey},
		{"HKLM run key", `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, "Updater", KindRunKey},
		{"winlogon shell", `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Shell", KindWinlogon},
		{"ifeo debugger", `Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe`, "Debugger", KindIFEO},
		{"appinit dlls", `Software\Microsoft\Windows NT\CurrentVersion\Windows`, "AppInit_DLLs", KindAppInitDLLs},
		{"appinit dlls wrong value name", `Software\Microsoft\Windows NT\CurrentVersion\Windows`, "LoadAppInit_DLLs", KindNone},
		{"service image path", `System\CurrentControlSet\Services\WeirdSvc`, "ImagePath", KindServiceImagePath},
		{"service other value", `System\CurrentControlSet\Services\WeirdSvc`, "Start", KindNone},
		{"unrelated key", `Software\Microsoft\Office\16.0\Word\Security`, "VBAWarnings", KindNone},
		{"case insensitive", `SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUN`, "x", KindRunKey},
		// UAC auto-elevation hijack locations
		{"uac fodhelper default", `HKCU\Software\Classes\ms-settings\Shell\Open\command`, "", KindUACBypass},
		{"uac fodhelper delegate execute", `HKCU\Software\Classes\ms-settings\Shell\Open\command`, "DelegateExecute", KindUACBypass},
		{"uac fodhelper sysmon 12 createkey", `HKU\S-1-5-21-1001\Software\Classes\ms-settings\Shell\Open`, "command", KindUACBypass},
		{"uac fodhelper usrclass classes suffix", `\Registry\User\S-1-5-21-1001_Classes\ms-settings\Shell\Open\command`, "(Default)", KindUACBypass},
		{"uac eventvwr mscfile", `Software\Classes\mscfile\Shell\Open\command`, "(Default)", KindUACBypass},
		{"uac sdclt exefile", `HKCU\Software\Classes\exefile\Shell\Open\command`, "", KindUACBypass},
		{"uac sdclt folder", `HKCU\Software\Classes\Folder\Shell\Open\command`, "DelegateExecute", KindUACBypass},
		{"uac wsreset appx", `HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command`, "", KindUACBypass},
		{"uac hklm exefile excluded", `HKLM\SOFTWARE\Classes\exefile\Shell\Open\command`, "", KindNone},
		{"uac hklm folder excluded", `HKEY_LOCAL_MACHINE\Software\Classes\Folder\Shell\Open\command`, "(Default)", KindNone},
		{"uac hklm mscfile excluded", `\Registry\Machine\Software\Classes\mscfile\Shell\Open\command`, "", KindNone},
		{"uac unrelated value excluded", `HKCU\Software\Classes\ms-settings\Shell\Open\command`, "FriendlyName", KindNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Classify(c.keyPath, c.valueName); got != c.want {
				t.Errorf("Classify(%q, %q) = %q, want %q", c.keyPath, c.valueName, got, c.want)
			}
		})
	}
}

func TestIsBaselinePrintMonitorFxsmon(t *testing.T) {
	cases := []struct {
		name     string
		valData  string
		baseline bool
	}{
		{"stock bare fxsmon.dll", "fxsmon.dll", true},
		{"stock bare FXSMON.DLL case-insensitive", "FXSMON.DLL", true},
		{"non-baseline full path fxsmon.dll in user-writable dir", `C:\Users\Public\fxsmon.dll`, false},
		{"non-baseline full path fxsmon.dll in Temp", `C:\Windows\Temp\fxsmon.dll`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsBaselinePersistenceValue(KindPrintMonitor, "Driver", tc.valData); got != tc.baseline {
				t.Errorf("IsBaselinePersistenceValue(KindPrintMonitor, Driver, %q) = %v, want %v", tc.valData, got, tc.baseline)
			}
		})
	}
}
