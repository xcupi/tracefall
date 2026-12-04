package criu

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// Protobuf encoding helpers for synthetic CRIU binary test fixtures.
func pbAppendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func pbVarintField(fieldNum uint64, v uint64) []byte {
	b := pbAppendVarint(nil, fieldNum<<3)
	return pbAppendVarint(b, v)
}

func pbBytesField(fieldNum uint64, val []byte) []byte {
	b := pbAppendVarint(nil, (fieldNum<<3)|2)
	b = pbAppendVarint(b, uint64(len(val)))
	return append(b, val...)
}

func pbFixed32Field(fieldNum uint64, v uint32) []byte {
	b := pbAppendVarint(nil, (fieldNum<<3)|5)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	return append(b, tmp[:]...)
}

func buildCRIUImage(typeMagic uint32, frames ...[]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x54564319)) // IMG_COMMON_MAGIC
	_ = binary.Write(&buf, binary.LittleEndian, typeMagic)
	for _, fr := range frames {
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(fr)))
		buf.Write(fr)
	}
	return buf.Bytes()
}

func makeTestJWT(t *testing.T, hdr, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(cb) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("synthetic-signature-bytes-0123456789"))
}

func writeFixture(t *testing.T, dir, rel string, data []byte) string {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return full
}

func TestCRIUDetect(t *testing.T) {
	p := New()
	if p.Name() != ParserName {
		t.Fatalf("Name() = %q, want %q", p.Name(), ParserName)
	}
	if p.ArtifactType() != ArtifactTypeCRIUCheckpoint {
		t.Fatalf("ArtifactType() = %q, want %q", p.ArtifactType(), ArtifactTypeCRIUCheckpoint)
	}

	positives := []string{
		"checkpoint/pstree.img",
		"checkpoint/core-123.img",
		"checkpoint/files.img",
		"checkpoint/ghost-file-1.img",
		"checkpoint/tcp-stream-7.img",
		"checkpoint/pages-1.img",
		"checkpoint/custom-state.img",
		"dump.log",
		"checkpoint/dump.log",
		"container.log",
		"spec.dump",
		"config.dump",
	}
	for _, rel := range positives {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negatives := []string{
		"var/log/syslog",
		"home/alice/disk.img",
		"var/log/auth.log",
		"etc/config.json",
		"bodyfile/bodyfile.txt",
	}
	for _, rel := range negatives {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestCRIUParseBinaryImages(t *testing.T) {
	dir := t.TempDir()
	p := New()

	t.Run("pstree_img", func(t *testing.T) {
		fr1 := append(pbVarintField(1, 1), pbVarintField(2, 0)...)
		fr1 = append(fr1, pbVarintField(5, 1)...)
		fr2 := append(pbVarintField(1, 42), pbVarintField(2, 1)...)
		fr2 = append(fr2, pbVarintField(3, 42)...)
		fr2 = append(fr2, pbVarintField(5, 42)...)
		fr2 = append(fr2, pbVarintField(5, 43)...)
		img := buildCRIUImage(0x50272756, fr1, fr2)

		fp := writeFixture(t, dir, "checkpoint/pstree.img", img)
		res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "checkpoint/pstree.img"})
		if err != nil {
			t.Fatalf("Parse pstree.img: %v", err)
		}
		if len(res.Events) != 2 {
			t.Fatalf("got %d events, want 2: %+v", len(res.Events), res.Events)
		}
		if res.Events[1].EventType != EventCRIUProcess || res.Events[1].PID != 42 || res.Events[1].PPID != 1 {
			t.Errorf("unexpected pstree event[1]: %+v", res.Events[1])
		}
		if res.Events[1].Extra["threads"] != "42,43" {
			t.Errorf("threads = %q, want 42,43", res.Events[1].Extra["threads"])
		}
		if res.Coverage == nil || res.Coverage.Mapped != 2 || res.Coverage.Undated != 2 {
			t.Errorf("unexpected coverage: %+v", res.Coverage)
		}
	})

	t.Run("core_img", func(t *testing.T) {
		tc := append(pbVarintField(1, 1), pbBytesField(6, []byte("kworker-helper"))...)
		tc = append(tc, pbVarintField(14, 1000)...)
		coreFrame := pbBytesField(4, tc)
		img := buildCRIUImage(0x55053847, coreFrame)

		fp := writeFixture(t, dir, "checkpoint/core-42.img", img)
		res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "checkpoint/core-42.img"})
		if err != nil {
			t.Fatalf("Parse core-42.img: %v", err)
		}
		if len(res.Events) != 1 {
			t.Fatalf("got %d events, want 1", len(res.Events))
		}
		ev := res.Events[0]
		if ev.EventType != EventCRIUProcess || ev.PID != 42 || ev.ProcessName != "kworker-helper" {
			t.Errorf("unexpected core event: %+v", ev)
		}
		if ev.Extra["loginuid"] != "1000" {
			t.Errorf("loginuid = %q, want 1000", ev.Extra["loginuid"])
		}
	})

	t.Run("files_img_ghost_and_inet_socket", func(t *testing.T) {
		// Regular deleted file entry under /tmp/.stage/runner (deleted).
		regEntry := pbBytesField(4, []byte("/tmp/.stage/runner (deleted)"))
		fileFrame1 := pbBytesField(2, regEntry)

		// Inet socket entry: 10.244.0.15:48120 -> 198.51.100.42:3333 (TCP).
		srcIP := binary.LittleEndian.Uint32(net.ParseIP("10.244.0.15").To4())
		dstIP := binary.LittleEndian.Uint32(net.ParseIP("198.51.100.42").To4())
		var sk []byte
		sk = append(sk, pbVarintField(3, 2)...)     // AF_INET
		sk = append(sk, pbVarintField(5, 6)...)     // IPPROTO_TCP
		sk = append(sk, pbVarintField(6, 1)...)     // ESTABLISHED
		sk = append(sk, pbVarintField(7, 48120)...) // src_port
		sk = append(sk, pbVarintField(8, 3333)...)  // dst_port
		sk = append(sk, pbFixed32Field(11, srcIP)...)
		sk = append(sk, pbFixed32Field(12, dstIP)...)
		fileFrame2 := pbBytesField(5, sk)

		img := buildCRIUImage(0x50177565, fileFrame1, fileFrame2)
		fp := writeFixture(t, dir, "checkpoint/files.img", img)
		res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "checkpoint/files.img"})
		if err != nil {
			t.Fatalf("Parse files.img: %v", err)
		}

		var gotGhost, gotSock bool
		for _, ev := range res.Events {
			if ev.EventType == EventCRIUGhostFile && ev.FilePath == "/tmp/.stage/runner" && ev.Extra["deleted"] == "true" {
				gotGhost = true
			}
			if ev.EventType == EventCRIUNetworkEndpoint &&
				ev.NetworkSource == "10.244.0.15" && ev.Extra["src_port"] == "48120" &&
				ev.NetworkDest == "198.51.100.42" && ev.NetworkDestPort == 3333 {
				gotSock = true
			}
		}
		if !gotGhost || !gotSock {
			t.Fatalf("missing expected files.img events: gotGhost=%v gotSock=%v events=%+v", gotGhost, gotSock, res.Events)
		}
	})

	t.Run("ghost_file_img_elf_and_pool", func(t *testing.T) {
		hdrFrame := pbVarintField(1, 0)
		var buf bytes.Buffer
		buf.Write(buildCRIUImage(0x52172849, hdrFrame))
		buf.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
		buf.WriteString("\x00/dev/shm/.dropper\x00stratum+tcp://pool.example.invalid:3333\x00")

		fp := writeFixture(t, dir, "checkpoint/ghost-file-1.img", buf.Bytes())
		res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "checkpoint/ghost-file-1.img"})
		if err != nil {
			t.Fatalf("Parse ghost-file-1.img: %v", err)
		}

		var gotGhost, gotPool bool
		for _, ev := range res.Events {
			if ev.EventType == EventCRIUGhostFile && ev.FilePath == "/dev/shm/.dropper" && ev.Extra["is_elf"] == "true" && ev.Extra["ghost_id"] == "1" {
				gotGhost = true
			}
			if ev.EventType == EventCRIUNetworkEndpoint && ev.NetworkDest == "pool.example.invalid" && ev.NetworkDestPort == 3333 {
				gotPool = true
			}
		}
		if !gotGhost || !gotPool {
			t.Fatalf("ghost-file-1.img missing expected events: gotGhost=%v gotPool=%v events=%+v", gotGhost, gotPool, res.Events)
		}
	})

	t.Run("tcp_stream_img_stratum_and_jwt", func(t *testing.T) {
		jwt := makeTestJWT(t,
			map[string]any{"alg": "HS256", "typ": "JWT"},
			map[string]any{"sub": "svc-worker", "role": "cluster-admin", "iss": "auth.example.invalid", "exp": 1900000000},
		)
		payload := strings.Join([]string{
			`{"id":1,"jsonrpc":"2.0","method":"mining.authorize","params":["worker1","x"]}`,
			`Authorization: Bearer ` + jwt,
			`CONNECT 203.0.113.55:4444 HTTP/1.1`,
		}, "\n")
		fp := writeFixture(t, dir, "checkpoint/tcp-stream-3.img", []byte(payload))
		res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "checkpoint/tcp-stream-3.img"})
		if err != nil {
			t.Fatalf("Parse tcp-stream-3.img: %v", err)
		}

		var gotRPC, gotJWT, gotEP bool
		for _, ev := range res.Events {
			if ev.EventType == EventCRIUMemoryIndicator && ev.Extra["indicator_type"] == "stratum_jsonrpc" {
				gotRPC = true
			}
			if ev.EventType == EventCRIUMemoryIndicator && ev.Extra["indicator_type"] == "jwt_claims" &&
				ev.Extra["jwt_subject"] == "svc-worker" && ev.Extra["jwt_role"] == "cluster-admin" {
				gotJWT = true
			}
			if ev.EventType == EventCRIUNetworkEndpoint && ev.NetworkDest == "203.0.113.55" && ev.NetworkDestPort == 4444 {
				gotEP = true
			}
		}
		if !gotRPC || !gotJWT || !gotEP {
			t.Fatalf("tcp-stream-3.img missing indicators: rpc=%v jwt=%v ep=%v events=%+v", gotRPC, gotJWT, gotEP, res.Events)
		}
	})
}

func TestCRIUParsePagesStreamingAcrossChunkBoundary(t *testing.T) {
	dir := t.TempDir()
	p := New()

	// Build a synthetic >300 KiB pages-1.img where a JWT and synthetic 95-char Monero-format
	// wallet string straddle the 256 KiB chunk boundary.
	mem := make([]byte, pagesChunkSize+65536)
	jwt := makeTestJWT(t,
		map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"},
		map[string]any{
			"sub":                                    "system:serviceaccount:prod:api-runner",
			"iss":                                    "kubernetes/serviceaccount",
			"kubernetes.io/serviceaccount/namespace": "prod",
			"kubernetes.io/serviceaccount/service-account.name": "api-runner",
			"exp": 1900000000,
		},
	)
	syntheticXMRWallet := "4A" + strings.Repeat("1", 93)
	straddle := "Authorization: Bearer " + jwt + "\x00pool=stratum+tls://xmr.pool.example.invalid:443\x00wallet=" + syntheticXMRWallet + "\x00"
	copy(mem[pagesChunkSize-32:], []byte(straddle))

	fp := writeFixture(t, dir, "checkpoint/pages-1.img", mem)
	res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "checkpoint/pages-1.img"})
	if err != nil {
		t.Fatalf("Parse pages-1.img: %v", err)
	}

	var gotJWT, gotWallet, gotPool bool
	for _, ev := range res.Events {
		switch ev.EventType {
		case EventCRIUMemoryIndicator:
			if ev.Extra["indicator_type"] == "jwt_claims" &&
				ev.Extra["k8s_namespace"] == "prod" &&
				ev.Extra["k8s_service_account"] == "api-runner" {
				gotJWT = true
			}
			if ev.Extra["indicator_type"] == "crypto_wallet" &&
				ev.Extra["wallet_currency"] == "monero" &&
				ev.Extra["wallet_address"] == syntheticXMRWallet {
				gotWallet = true
			}
		case EventCRIUNetworkEndpoint:
			if ev.NetworkDest == "xmr.pool.example.invalid" && ev.NetworkDestPort == 443 {
				gotPool = true
			}
		}
	}
	if !gotJWT || !gotWallet || !gotPool {
		t.Fatalf("pages-1.img chunk boundary scan missed indicators: jwt=%v wallet=%v pool=%v events=%+v", gotJWT, gotWallet, gotPool, res.Events)
	}
	if len(res.Events) != len(res.Raw) {
		t.Fatalf("events/raw length mismatch: %d vs %d", len(res.Events), len(res.Raw))
	}
}

func TestCRIUParseLogsAndSpecConfigDump(t *testing.T) {
	dir := t.TempDir()
	p := New()

	t.Run("dump_log", func(t *testing.T) {
		body := strings.Join([]string{
			`(00.001200) Dumping pstree (pid: 101)`,
			`(00.002400) Process pid=101 comm=miner cmdline=/tmp/.m/miner -o stratum+tcp://pool.example.invalid:3333`,
			`(00.003100) Opening ghost file /tmp/.m/miner (deleted)`,
			`(00.004500) Dumping inet socket 10.244.0.22:51234 -> 198.51.100.88:3333`,
		}, "\n") + "\n"
		fp := writeFixture(t, dir, "checkpoint/dump.log", []byte(body))
		res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "checkpoint/dump.log"})
		if err != nil {
			t.Fatalf("Parse dump.log: %v", err)
		}

		types := map[string]int{}
		for _, ev := range res.Events {
			types[ev.EventType]++
		}
		if types[EventCRIUProcess] < 1 || types[EventCRIUGhostFile] < 1 || types[EventCRIUNetworkEndpoint] < 2 {
			t.Fatalf("dump.log unexpected event counts %+v, events=%+v", types, res.Events)
		}
	})

	t.Run("container_log", func(t *testing.T) {
		jwt := makeTestJWT(t,
			map[string]any{"alg": "HS256", "typ": "JWT"},
			map[string]any{"sub": "operator", "email": "operator@example.invalid", "role": "admin"},
		)
		body := strings.Join([]string{
			`2026-03-10T14:22:01.123456Z stdout F Starting worker session token=` + jwt,
			`{"log":"Connected to 198.51.100.77:8443\n","stream":"stderr","time":"2026-03-10T14:22:05.000000Z"}`,
		}, "\n") + "\n"
		fp := writeFixture(t, dir, "container.log", []byte(body))
		res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "container.log"})
		if err != nil {
			t.Fatalf("Parse container.log: %v", err)
		}

		var gotLog, gotJWT, gotEP bool
		for _, ev := range res.Events {
			switch ev.EventType {
			case EventCRIUContainerLog:
				if !ev.Timestamp.IsZero() && ev.Timestamp.Year() == 2026 {
					gotLog = true
				}
			case EventCRIUMemoryIndicator:
				if ev.Extra["indicator_type"] == "jwt_claims" && ev.User == "operator@example.invalid" && !ev.Timestamp.IsZero() {
					gotJWT = true
				}
			case EventCRIUNetworkEndpoint:
				if ev.NetworkDest == "198.51.100.77" && ev.NetworkDestPort == 8443 && !ev.Timestamp.IsZero() {
					gotEP = true
				}
			}
		}
		if !gotLog || !gotJWT || !gotEP {
			t.Fatalf("container.log missing events: log=%v jwt=%v ep=%v events=%+v", gotLog, gotJWT, gotEP, res.Events)
		}
	})

	t.Run("spec_and_config_dump", func(t *testing.T) {
		specJSON := `{
			"hostname": "web-pod-01",
			"process": {"cwd": "/app", "args": ["/usr/bin/python3", "/app/server.py"], "env": ["PATH=/usr/bin"]},
			"annotations": {"io.kubernetes.pod.name": "web-pod-01", "io.kubernetes.pod.namespace": "default"}
		}`
		configJSON := `{
			"name": "web-container",
			"rootfsImageName": "registry.example.invalid/app:1.0",
			"checkPointTime": "2026-03-10T14:30:00Z"
		}`
		fpSpec := writeFixture(t, dir, "spec.dump", []byte(specJSON))
		resSpec, err := p.ParseWithContext(fpSpec, parsers.ParseContext{EvidencePath: "spec.dump"})
		if err != nil {
			t.Fatalf("Parse spec.dump: %v", err)
		}
		if len(resSpec.Events) != 1 || resSpec.Events[0].ProcessName != "python3" || resSpec.Events[0].Host != "web-pod-01" {
			t.Fatalf("unexpected spec.dump events: %+v", resSpec.Events)
		}

		fpCfg := writeFixture(t, dir, "config.dump", []byte(configJSON))
		resCfg, err := p.ParseWithContext(fpCfg, parsers.ParseContext{EvidencePath: "config.dump"})
		if err != nil {
			t.Fatalf("Parse config.dump: %v", err)
		}
		if len(resCfg.Events) != 1 || resCfg.Events[0].Timestamp.IsZero() || resCfg.Events[0].Extra["container_image"] != "registry.example.invalid/app:1.0" {
			t.Fatalf("unexpected config.dump events: %+v", resCfg.Events)
		}
		// Verify dedup hash stability across all produced events.
		for _, ev := range append(resSpec.Events, resCfg.Events...) {
			if ev.ArtifactType != ArtifactTypeCRIUCheckpoint || ev.ComputeDedupHash() == "" {
				t.Errorf("invalid event metadata: %+v", ev)
			}
			var _ model.Event = ev
		}
	})
}
