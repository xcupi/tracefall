package recmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestDetect(t *testing.T) {
	p := New()
	if !p.Detect("RECmd/20260115_RECmd_Batch_RunKeys_Output.csv") {
		t.Error("expected RECmd output file to be detected")
	}
	if p.Detect("PECmd/20260115_PECmd_Output.csv") {
		t.Error("expected PECmd output file not to be detected")
	}
}

func TestParse(t *testing.T) {
	csv := `HivePath,KeyPath,ValueName,ValueData,LastWriteTimestamp
C:\Users\jdoe\NTUSER.DAT,Software\Microsoft\Windows\CurrentVersion\Run,WindowsUpdateHelper,"C:\Users\jdoe\AppData\Local\Temp\update.exe",2026-01-15T09:16:02.0000000Z
C:\Users\jdoe\NTUSER.DAT,Software\Microsoft\Windows\CurrentVersion\Run,OneDriveSync,"""C:\Program Files\Microsoft OneDrive\OneDrive.exe"" /background",2025-11-02T08:00:00.0000000Z
`
	dir := t.TempDir()
	path := filepath.Join(dir, "20260115_RECmd_Batch_RunKeys_Output.csv")
	if err := os.WriteFile(path, []byte(csv), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}

	e1 := res.Events[0]
	if e1.EventType != model.EventRegistryRunKey {
		t.Errorf("event type = %q, want %q", e1.EventType, model.EventRegistryRunKey)
	}
	if e1.User != "jdoe" {
		t.Errorf("user = %q, want jdoe (parsed from HivePath)", e1.User)
	}
	if e1.ProcessName != "update.exe" {
		t.Errorf("process_name = %q, want update.exe", e1.ProcessName)
	}
	if e1.RegistryPath != `Software\Microsoft\Windows\CurrentVersion\Run\WindowsUpdateHelper` {
		t.Errorf("registry_path = %q", e1.RegistryPath)
	}

	e2 := res.Events[1]
	if e2.ProcessName != "onedrive.exe" {
		t.Errorf("process_name = %q, want onedrive.exe (quoted path with args must resolve correctly)", e2.ProcessName)
	}
}

// TestParse_Phase4RegistryPersistenceClassification confirms non-Run-key
// persistence locations (Winlogon, IFEO, AppInit_DLLs, service ImagePath)
// are classified as EventRegistryPersistence with the specific kind
// recorded, while an unrecognized key path falls back to the Phase 1
// behavior (EventRegistryRunKey) rather than being dropped -- this
// parser's input is already scoped by RECmd's own batch definition, so a
// row this classifier doesn't specifically recognize is still real
// evidence, not noise (see evtxcsv's broader, unscoped Sysmon registry
// stream for the contrasting case where unrecognized rows ARE dropped).
func TestParse_Phase4RegistryPersistenceClassification(t *testing.T) {
	csv := `HivePath,KeyPath,ValueName,ValueData,LastWriteTimestamp
C:\Windows\System32\config\SOFTWARE,Software\Microsoft\Windows NT\CurrentVersion\Winlogon,Shell,"explorer.exe, C:\Users\Public\bad.exe",2026-01-15T09:16:05.0000000Z
C:\Windows\System32\config\SOFTWARE,Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe,Debugger,"C:\Windows\System32\cmd.exe",2026-01-15T09:16:10.0000000Z
C:\Windows\System32\config\SYSTEM,System\CurrentControlSet\Services\WeirdSvc,ImagePath,"C:\Users\Public\weirdsvc.exe",2026-01-15T09:16:15.0000000Z
C:\Windows\System32\config\SOFTWARE,Software\SomeVendor\App\Config,LastRunVersion,"1.2.3",2026-01-15T09:16:20.0000000Z
`
	dir := t.TempDir()
	path := filepath.Join(dir, "20260115_RECmd_Batch_Output.csv")
	if err := os.WriteFile(path, []byte(csv), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4", len(res.Events))
	}

	winlogon := res.Events[0]
	if winlogon.EventType != model.EventRegistryPersistence || winlogon.Extra["registry_persistence_type"] != "winlogon" {
		t.Errorf("event 0: type=%q kind=%q, want %q/winlogon", winlogon.EventType, winlogon.Extra["registry_persistence_type"], model.EventRegistryPersistence)
	}

	ifeo := res.Events[1]
	if ifeo.EventType != model.EventRegistryPersistence || ifeo.Extra["registry_persistence_type"] != "ifeo" {
		t.Errorf("event 1: type=%q kind=%q, want %q/ifeo", ifeo.EventType, ifeo.Extra["registry_persistence_type"], model.EventRegistryPersistence)
	}

	svc := res.Events[2]
	if svc.EventType != model.EventRegistryPersistence || svc.Extra["registry_persistence_type"] != "service_image_path" {
		t.Errorf("event 2: type=%q kind=%q, want %q/service_image_path", svc.EventType, svc.Extra["registry_persistence_type"], model.EventRegistryPersistence)
	}

	unrecognized := res.Events[3]
	if unrecognized.EventType != model.EventRegistryRunKey {
		t.Errorf("event 3 (unrecognized key) type = %q, want fallback %q", unrecognized.EventType, model.EventRegistryRunKey)
	}
}

func TestUserFromHivePath(t *testing.T) {
	cases := map[string]string{
		`C:\Users\jdoe\NTUSER.DAT`:            "jdoe",
		`C:\Windows\System32\config\SOFTWARE`: "",
		``:                                    "",
	}
	for in, want := range cases {
		if got := userFromHivePath(in); got != want {
			t.Errorf("userFromHivePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParse_RegistryASEPsPrecisionAndScale(t *testing.T) {
	var b strings.Builder
	b.WriteString("HivePath,HiveType,Description,Category,KeyPath,ValueName,ValueType,ValueData,LastWriteTimestamp\n")

	// Genuine persistence/ASEP entries that MUST all be preserved.
	genuineRows := []string{
		`C:\Users\alice\NTUSER.DAT,NTUSER,Run keys,Autoruns,Software\Microsoft\Windows\CurrentVersion\Run,Updater,RegSz,C:\Users\Public\upd.exe,2026-01-15T09:00:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,RunOnce,Autoruns,Microsoft\Windows\CurrentVersion\RunOnce,Stage2,RegSz,C:\Temp\stage2.exe,2026-01-15T09:01:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Policies Run,Autoruns,Microsoft\Windows\CurrentVersion\Policies\Explorer\Run,PolPersist,RegSz,C:\Temp\pol.exe,2026-01-15T09:02:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Winlogon,Autoruns,Microsoft\Windows NT\CurrentVersion\Winlogon,Userinit,RegSz,"C:\Windows\system32\userinit.exe,C:\Temp\evil.exe",2026-01-15T09:03:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,IFEO,Autoruns,Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe,Debugger,RegSz,cmd.exe,2026-01-15T09:04:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,AppInit,Autoruns,Microsoft\Windows NT\CurrentVersion\Windows,AppInit_DLLs,RegSz,C:\Temp\inject.dll,2026-01-15T09:05:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Active Setup,Autoruns,Microsoft\Active Setup\Installed Components\{1111},StubPath,RegSz,C:\Temp\stub.exe,2026-01-15T09:06:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Services,Autoruns,ControlSet001\Services\EvilSvc,ImagePath,RegExpandSz,C:\Temp\svc.exe,2026-01-15T09:07:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Services,Autoruns,ControlSet001\Services\EvilSvc\Parameters,ServiceDll,RegExpandSz,C:\Temp\svc.dll,2026-01-15T09:07:30Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Shell Open,Autoruns,Classes\exefile\shell\open\command,(default),RegSz,"""%1"" %*",2026-01-15T09:08:00Z`,
		`C:\Users\alice\NTUSER.DAT,NTUSER,Cmd AutoRun,Autoruns,Software\Microsoft\Command Processor,AutoRun,RegSz,C:\Temp\auto.bat,2026-01-15T09:09:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Session Manager,Autoruns,ControlSet001\Control\Session Manager,BootExecute,RegMultiSz,autocheck autochk *,2026-01-15T09:10:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,KnownDLLs,Autoruns,ControlSet001\Control\Session Manager\KnownDLLs,evil,RegSz,evil.dll,2026-01-15T09:11:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,LSA,Autoruns,ControlSet001\Control\Lsa,Security Packages,RegMultiSz,kerberos evilssp,2026-01-15T09:12:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,SecurityProviders,Autoruns,ControlSet001\Control\SecurityProviders,SecurityProviders,RegSz,"credssp.dll, evil.dll",2026-01-15T09:13:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Print Monitors,Autoruns,ControlSet001\Control\Print\Monitors\EvilMon,Driver,RegSz,evilmon.dll,2026-01-15T09:14:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Terminal Server,Autoruns,ControlSet001\Control\Terminal Server,fDenyTSConnections,RegDword,0,2026-01-15T09:15:00Z`,
		`C:\Users\alice\NTUSER.DAT,NTUSER,User Shell Folders,Autoruns,Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders,Startup,RegExpandSz,C:\Temp\Startup,2026-01-15T09:16:00Z`,
		`C:\Users\alice\NTUSER.DAT,NTUSER,StartupApproved,Autoruns,Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run,Updater,RegBinary,0200000000000000,2026-01-15T09:17:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,UAC,Autoruns,Microsoft\Windows\CurrentVersion\Policies\System,EnableLUA,RegDword,0,2026-01-15T09:18:00Z`,
	}
	for _, row := range genuineRows {
		b.WriteString(row)
		b.WriteByte('\n')
	}

	// Generate 40,000 noisy COM/CLSID/Classes/Uninstall/Installer/MUI/TypeLib/Policy/Service-tag rows.
	noiseTemplates := []string{
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,COM,Classes,Classes\CLSID\{00000000-0000-0000-0000-%012d}\InprocServer32,(default),RegSz,C:\Windows\System32\combase.dll,2026-01-10T00:00:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,TypeLib,Classes,Classes\TypeLib\{11111111-0000-0000-0000-%012d}\1.0,Flags,RegSz,0,2026-01-10T00:00:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Uninstall,Inventory,Microsoft\Windows\CurrentVersion\Uninstall\App%d,DisplayName,RegSz,SomeApp,2026-01-10T00:00:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Installer,Inventory,Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Components\%08d,Prod,RegSz,C:\Program Files\App\a.dll,2026-01-10T00:00:00Z`,
		`C:\Users\alice\UsrClass.dat,USRCLASS,MUI,Inventory,Local Settings\Software\Microsoft\Windows\Shell\MuiCache,C:\App%d.exe.FriendlyAppName,RegSz,App,2026-01-10T00:00:00Z`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Policy,Policies,Policies\Microsoft\Windows\DataCollection\Item%d,AllowTelemetry,RegDword,1,2026-01-10T00:00:00Z`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Services,Autoruns,ControlSet001\Services\Svc%d,ErrorControl,RegDword,1,2026-01-10T00:00:00Z`,
	}
	for i := 0; i < 40_000; i++ {
		fmt.Fprintf(&b, noiseTemplates[i%len(noiseTemplates)], i)
		b.WriteByte('\n')
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "20240923143852_RECmd_Batch_RegistryASEPs_Output.csv")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	var streamed int
	batches := 0
	cov, err := New().ParseStream(context.Background(), path, parsers.ParseContext{
		EvidencePath: "RECmd/20240923143852_RECmd_Batch_RegistryASEPs_Output.csv",
	}, func(batch parsers.ParseResult) error {
		batches++
		streamed += len(batch.Events)
		return nil
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if streamed != len(genuineRows) {
		t.Fatalf("emitted %d events, want exactly %d genuine ASEP events (noise rows must be filtered)", streamed, len(genuineRows))
	}
	if batches < 1 {
		t.Fatalf("expected at least 1 emitted batch, got %d", batches)
	}
	if cov == nil || cov.RecordsRead != len(genuineRows)+40_000 || cov.Mapped != len(genuineRows) {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("ParseStream of 40,020-row ASEP CSV took %v, want < 2s", elapsed)
	}
}

func TestParseBulkASEP_SnapshotPersistenceLeadGating(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "20250101_RECmd_Batch_RegistryASEPs_Output.csv")
	content := strings.Join([]string{
		"HivePath,HiveType,Description,Category,KeyPath,ValueName,ValueType,ValueData,LastWriteTimestamp",
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Services,ASEP,ROOT\ControlSet001\Services\BthA2dp,ImagePath,RegExpandSz,\SystemRoot\System32\drivers\BthA2dp.sys,2025-01-01 00:00:00`,
		`C:\Windows\System32\config\SYSTEM,SYSTEM,Services,ASEP,ROOT\ControlSet001\Services\BadSvc,ImagePath,RegExpandSz,C:\Users\Public\implant.exe,2025-01-01 00:00:01`,
		`C:\Windows\System32\config\SOFTWARE,SOFTWARE,Winlogon,ASEP,ROOT\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{BA649533-0AAC-4E04-B9BC-4DBAE0325B12},DllName,RegSz,gptext.dll,2025-01-01 00:00:02`,
		`C:\Users\alice\NTUSER.DAT,NTUSER,Startup,ASEP,ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders,Startup,RegExpandSz,%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup,2025-01-01 00:00:03`,
	}, "\n") + "\n"
	if err := os.WriteFile(csvPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(csvPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3 (GPExtensions excluded): %+v", len(res.Events), res.Events)
	}
	byKey := map[string]string{}
	for _, ev := range res.Events {
		byKey[ev.RegistryPath] = ev.Extra["persistence_lead"]
	}
	if byKey[`ROOT\ControlSet001\Services\BthA2dp\ImagePath`] != "false" {
		t.Errorf("stock driver ImagePath should have persistence_lead=false, got %q", byKey[`ROOT\ControlSet001\Services\BthA2dp\ImagePath`])
	}
	if byKey[`ROOT\ControlSet001\Services\BadSvc\ImagePath`] == "false" {
		t.Errorf("suspicious user-path service ImagePath must remain a lead")
	}
	if byKey[`ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders\Startup`] != "false" {
		t.Errorf("default Startup User Shell Folder should have persistence_lead=false")
	}
}
