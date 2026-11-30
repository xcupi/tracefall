package sysvolgpo_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/sysvolgpo"
)

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

func buildRegPol(key, val string, regType uint32, data []byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{'P', 'R', 'e', 'g', 0x01, 0x00, 0x00, 0x00})
	buf.Write(utf16LE("["))
	buf.Write(utf16LE(key))
	buf.Write([]byte{0, 0})
	buf.Write(utf16LE(";"))
	buf.Write(utf16LE(val))
	buf.Write([]byte{0, 0})
	buf.Write(utf16LE(";"))
	_ = binary.Write(&buf, binary.LittleEndian, regType)
	buf.Write(utf16LE(";"))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(data)))
	buf.Write(utf16LE(";"))
	buf.Write(data)
	buf.Write(utf16LE("]"))
	return buf.Bytes()
}

func TestSYSVOLGPO_RegistryPol(t *testing.T) {
	dwordOne := make([]byte, 4)
	binary.LittleEndian.PutUint32(dwordOne, 1)
	raw := buildRegPol(`Software\Policies\Microsoft\Windows Defender`, "DisableAntiSpyware", 4, dwordOne)

	p := sysvolgpo.New()
	if !p.Detect(`SYSVOL\corp.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Registry.pol`) {
		t.Fatal("Detect failed for Registry.pol")
	}
	if !p.DetectContent(raw) || !p.ConfirmContent(raw) {
		t.Fatal("content sniff failed for PReg")
	}

	path := filepath.Join(t.TempDir(), "Registry.pol")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.ParseWithContext(path, parsers.ParseContext{
		EvidencePath: `SYSVOL/corp.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Registry.pol`,
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventGPOPolicyEntry || ev.ArtifactType != model.ArtifactWindowsSYSVOLGPO {
		t.Fatalf("unexpected types: %q / %q", ev.EventType, ev.ArtifactType)
	}
	if ev.Extra["gpo_guid"] != "{31B2F340-016D-11D2-945F-00C04FB984F9}" {
		t.Errorf("gpo_guid = %q", ev.Extra["gpo_guid"])
	}
	if ev.Extra["policy_value"] != "DisableAntiSpyware" || ev.Extra["policy_data"] != "1" {
		t.Errorf("unexpected policy: %+v", ev.Extra)
	}
}

func TestSYSVOLGPO_GptTmplInf_GPPXML_ScriptsIni(t *testing.T) {
	p := sysvolgpo.New()

	t.Run("GptTmpl.inf UTF-16LE", func(t *testing.T) {
		infText := "[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-100-200-300-1105\r\n[Group Membership]\r\n*S-1-5-32-544__Members = *S-1-5-21-100-200-300-1105\r\n"
		data := append([]byte{0xFF, 0xFE}, utf16LE(infText)...)
		if !p.ConfirmContent(data) {
			t.Fatal("ConfirmContent returned false for GptTmpl.inf")
		}
		path := filepath.Join(t.TempDir(), "GptTmpl.inf")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := p.ParseWithContext(path, parsers.ParseContext{
			EvidencePath: `SYSVOL/corp.local/Policies/{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`,
		})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if len(res.Events) != 2 {
			t.Fatalf("got %d events, want 2", len(res.Events))
		}
		if res.Events[0].Extra["policy_key"] != "SeDebugPrivilege" {
			t.Errorf("policy_key = %q", res.Events[0].Extra["policy_key"])
		}
	})

	t.Run("GPP ScheduledTasks.xml with cpassword never leaks secret", func(t *testing.T) {
		const fakeCPassword = "FAKE_CPASSWORD_SECRET_VALUE_DO_NOT_STORE"
		xmlBody := `<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
  <ImmediateTaskV2 name="DeployAgent">
    <Properties action="C" name="DeployAgent" runAs="CORP\svc_deploy" cpassword="` + fakeCPassword + `">
      <Task><Actions><Exec><Command>powershell.exe</Command><Arguments>-w hidden -enc AAAA</Arguments></Exec></Actions></Task>
    </Properties>
  </ImmediateTaskV2>
</ScheduledTasks>`
		if !p.Detect(`SYSVOL/corp.local/Policies/{11111111-2222-3333-4444-555555555555}/Machine/Preferences/ScheduledTasks/ScheduledTasks.xml`) {
			t.Fatal("Detect failed for GPP ScheduledTasks.xml")
		}
		if !p.ConfirmContent([]byte(xmlBody)) {
			t.Fatal("ConfirmContent returned false for GPP ScheduledTasks.xml")
		}
		path := filepath.Join(t.TempDir(), "ScheduledTasks.xml")
		if err := os.WriteFile(path, []byte(xmlBody), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := p.ParseWithContext(path, parsers.ParseContext{
			EvidencePath: `SYSVOL/corp.local/Policies/{11111111-2222-3333-4444-555555555555}/Machine/Preferences/ScheduledTasks/ScheduledTasks.xml`,
		})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if len(res.Events) != 1 {
			t.Fatalf("got %d events, want 1", len(res.Events))
		}
		ev := res.Events[0]
		if ev.Extra["gpp_has_cpassword"] != "true" {
			t.Errorf("gpp_has_cpassword = %q, want true", ev.Extra["gpp_has_cpassword"])
		}
		if !strings.Contains(ev.CommandLine, "powershell.exe") {
			t.Errorf("CommandLine = %q", ev.CommandLine)
		}
		// Security guarantee: cpassword value must NEVER appear in Raw or Extra.
		if strings.Contains(res.Raw[0].Raw, fakeCPassword) {
			t.Fatal("cpassword value leaked into Raw evidence!")
		}
	})

	t.Run("scripts.ini startup script", func(t *testing.T) {
		ini := "[Startup]\r\n0CmdLine=\\\\corp.local\\SYSVOL\\corp.local\\scripts\\deploy.bat\r\n0Parameters=/quiet\r\n"
		path := filepath.Join(t.TempDir(), "scripts.ini")
		if err := os.WriteFile(path, []byte(ini), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := p.ParseWithContext(path, parsers.ParseContext{
			EvidencePath: `SYSVOL/corp.local/Policies/{11111111-2222-3333-4444-555555555555}/Machine/Scripts/scripts.ini`,
		})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if len(res.Events) != 1 || res.Events[0].Extra["script_stage"] != "Startup" {
			t.Fatalf("unexpected scripts.ini result: %+v", res.Events)
		}
	})
}
