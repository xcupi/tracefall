package linuxbpf

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestLinuxBPF_BPFToolNetfilterAndLSOF(t *testing.T) {
	p := New()
	wantTrue := []string{
		"live_response/bpftool_prog.json",
		"live_response/bpftool_prog_show.txt",
		"live_response/iptables-save",
		"live_response/nftables.conf",
		"live_response/lsof_nP.txt",
	}
	for _, rel := range wantTrue {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	if p.Detect("var/log/messages") {
		t.Error("should not detect /var/log/messages")
	}

	dir := t.TempDir()

	// 1. bpftool prog show --json
	bpfPath := filepath.Join(dir, "bpftool_prog.json")
	bpfJSON := `[{"id":42,"type":"kprobe","name":"hide_getdents64","tag":"a1b2c3d4e5f60708","gpl_compatible":true,"loaded_at":1770715200,"uid":0,"btf_id":0,"pids":[{"pid":1337,"comm":"kworker_evil"}]}]`
	if !p.ConfirmContent([]byte(bpfJSON)) {
		t.Fatal("expected bpftool JSON confirmation")
	}
	if err := os.WriteFile(bpfPath, []byte(bpfJSON), 0600); err != nil {
		t.Fatal(err)
	}
	resBPF, err := p.ParseWithContext(bpfPath, parsers.ParseContext{EvidencePath: "live_response/bpftool_prog.json"})
	if err != nil || len(resBPF.Events) != 1 {
		t.Fatalf("Parse bpftool failed: len=%d err=%v", len(resBPF.Events), err)
	}
	if resBPF.Events[0].EventType != model.EventLinuxBPFProgram || resBPF.Events[0].Extra["bpf_type"] != "kprobe" || resBPF.Events[0].PID != 1337 {
		t.Fatalf("unexpected bpftool event: %+v", resBPF.Events[0])
	}

	// 2. iptables-save with covert PREROUTING REDIRECT backdoor
	iptPath := filepath.Join(dir, "iptables-save")
	iptData := "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp --dport 443 -s 198.51.100.20 -j REDIRECT --to-ports 42391\nCOMMIT\n"
	if !p.ConfirmContent([]byte(iptData)) {
		t.Fatal("expected iptables-save confirmation")
	}
	if err := os.WriteFile(iptPath, []byte(iptData), 0600); err != nil {
		t.Fatal(err)
	}
	resIPT, err := p.ParseWithContext(iptPath, parsers.ParseContext{EvidencePath: "live_response/iptables-save"})
	if err != nil || len(resIPT.Events) != 2 {
		t.Fatalf("Parse iptables-save failed: len=%d err=%v", len(resIPT.Events), err)
	}
	if resIPT.Events[1].EventType != model.EventLinuxNetfilterRule || resIPT.Events[1].Extra["rule_table"] != "nat" {
		t.Fatalf("unexpected netfilter event: %+v", resIPT.Events[1])
	}

	// 3. lsof -nP with (deleted) binary + outbound socket
	lsofPath := filepath.Join(dir, "lsof_nP.txt")
	lsofData := "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\nimplant  2211 root  txt    REG    8,1   123456 9999 /tmp/implant (deleted)\nimplant  2211 root    3u  IPv4  54321      0t0  TCP 192.0.2.15:54321->198.51.100.99:443 (ESTABLISHED)\n"
	if !p.ConfirmContent([]byte(lsofData)) {
		t.Fatal("expected lsof confirmation")
	}
	if err := os.WriteFile(lsofPath, []byte(lsofData), 0600); err != nil {
		t.Fatal(err)
	}
	resLSOF, err := p.ParseWithContext(lsofPath, parsers.ParseContext{EvidencePath: "live_response/lsof_nP.txt"})
	if err != nil || len(resLSOF.Events) != 2 {
		t.Fatalf("Parse lsof failed: len=%d err=%v", len(resLSOF.Events), err)
	}
	if resLSOF.Events[0].Extra["deleted"] != "true" || resLSOF.Events[1].NetworkDest != "198.51.100.99" || resLSOF.Events[1].NetworkDestPort != 443 {
		t.Fatalf("unexpected lsof events: %+v", resLSOF.Events)
	}
}
