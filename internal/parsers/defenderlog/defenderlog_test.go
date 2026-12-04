package defenderlog

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"tracefall/internal/model"
)

func encodeUTF16LEWithBOM(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if p.Name() != ParserName || p.ArtifactType() != ArtifactTypeWindowsDefenderMPLog {
		t.Fatalf("unexpected parser identity: %s / %s", p.Name(), p.ArtifactType())
	}
	if !p.Detect("ProgramData/Microsoft/Windows Defender/Support/MPLog-20260601-120000.log") {
		t.Fatal("Detect returned false for MPLog-*.log")
	}
	if p.Detect("Windows/System32/debug.log") {
		t.Fatal("Detect returned true for unrelated log")
	}

	sample := "2026-06-01T12:00:01.123Z SDN:Issuing SDN query for C:\\Temp\\loader.dll (sha1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, sha2=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)\n"
	if !p.ConfirmContent([]byte(sample)) {
		t.Fatal("ConfirmContent returned false for UTF-8 MPLog")
	}
	if !p.ConfirmContent(encodeUTF16LEWithBOM(sample)) {
		t.Fatal("ConfirmContent returned false for UTF-16LE MPLog")
	}
	if p.ConfirmContent([]byte("random text without timestamp")) {
		t.Fatal("ConfirmContent returned true for unrelated text")
	}
}

func TestParseMPLogPatternsUTF8AndUTF16LE(t *testing.T) {
	logText := "" +
		"2026-06-01T12:00:00.000Z [Info] Routine engine heartbeat ignored\n" +
		"2026-06-01T12:00:01.123Z SDN:Issuing SDN query for \\\\?\\C:\\Users\\jdoe\\Downloads\\side.dll (sha1=0123456789abcdef0123456789abcdef01234567, sha2=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789)\n" +
		"2026-06-01T12:00:02.250Z BM_IsPotentialSideLoad image=C:\\ProgramData\\app\\helper.dll pid=4321 verdict=suspect\n" +
		"2026-06-01T12:00:03.500Z Infected file found: C:\\Temp\\dropper.exe ThreatName=Trojan:Win32/ExampleTest.A\n" +
		"2026-06-01T12:00:04.000Z DETECTIONEVENT MPSAMPLE Trojan:Win64/Loader.B file:_C:\\Users\\jdoe\\AppData\\Local\\Temp\\stage.exe\n" +
		"2026-06-01T12:00:05.000Z ProcessTaint pid=4321 image=C:\\ProgramData\\app\\app.exe tainted=true\n" +
		"2026-06-01T12:00:06.000Z AMSI scan detected suspicious script ThreatName=Trojan:PowerShell/Encoded.A\n" +
		"2026-06-01T12:00:07.000Z TrustCheck IsTrusted=false file=C:\\Users\\jdoe\\Downloads\\side.dll\n"

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"utf8", []byte(logText)},
		{"utf16le", encodeUTF16LEWithBOM(logText)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := filepath.Join(t.TempDir(), "MPLog-20260601-120000.log")
			if err := os.WriteFile(fp, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := New().Parse(fp)
			if err != nil {
				t.Fatalf("Parse %s: %v", tc.name, err)
			}
			if len(res.Events) != 7 {
				t.Fatalf("%s: got %d events, want 7", tc.name, len(res.Events))
			}

			// 1. SDN query
			sdn := res.Events[0]
			if sdn.EventType != EventDefenderSDNQuery || sdn.FilePath != `C:\Users\jdoe\Downloads\side.dll` ||
				sdn.Extra["sha1"] != "0123456789abcdef0123456789abcdef01234567" ||
				sdn.Extra["sha256"] != "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" {
				t.Fatalf("unexpected SDN event: %+v", sdn)
			}
			if sdn.Timestamp.IsZero() {
				t.Fatal("expected parsed UTC timestamp on SDN event")
			}

			// 2. BM_IsPotentialSideLoad
			bm := res.Events[1]
			if bm.EventType != model.EventAntimalwareDetection || bm.Extra["category"] != "bm_potential_sideload" || bm.FilePath != `C:\ProgramData\app\helper.dll` || bm.PID != 4321 {
				t.Fatalf("unexpected BM_IsPotentialSideLoad event: %+v", bm)
			}

			// 3. Infected file found
			inf := res.Events[2]
			if inf.EventType != model.EventAntimalwareDetection || inf.Extra["category"] != "infected_file" || inf.FilePath != `C:\Temp\dropper.exe` || inf.Extra["threat_name"] != "Trojan:Win32/ExampleTest.A" {
				t.Fatalf("unexpected Infected file event: %+v", inf)
			}

			// 4. DETECTIONEVENT
			det := res.Events[3]
			if det.EventType != model.EventAntimalwareDetection || det.Extra["threat_name"] != "Trojan:Win64/Loader.B" || det.FilePath != `C:\Users\jdoe\AppData\Local\Temp\stage.exe` {
				t.Fatalf("unexpected DETECTIONEVENT: %+v", det)
			}

			// 5. ProcessTaint
			if res.Events[4].Extra["category"] != "process_taint" || res.Events[4].PID != 4321 {
				t.Fatalf("unexpected process_taint event: %+v", res.Events[4])
			}

			// 6. AMSI
			if res.Events[5].Extra["category"] != "amsi" || res.Events[5].Extra["threat_name"] != "Trojan:PowerShell/Encoded.A" {
				t.Fatalf("unexpected amsi event: %+v", res.Events[5])
			}

			// 7. TrustCheck
			if res.Events[6].Extra["category"] != "trust_check" || res.Events[6].FilePath != `C:\Users\jdoe\Downloads\side.dll` {
				t.Fatalf("unexpected trust_check event: %+v", res.Events[6])
			}
		})
	}
}
