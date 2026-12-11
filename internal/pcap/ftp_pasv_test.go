package pcap

import (
	"net/netip"
	"testing"
	"time"
)

func TestFTP_PASVDataChannelCorrelationAndMagic(t *testing.T) {
	a := &analyzer{
		lim:     Limits{MaxFlows: 64},
		an:      &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}},
		convs:   map[convKey]*Conversation{},
		flows:   map[pair]*flow{},
		pendDNS: map[dnsKey]*DNSRecord{},
		ntpReq:  map[ntpKey]time.Time{},
		notes:   map[string]bool{},
	}
	now := time.Date(2024, 6, 21, 12, 20, 0, 0, time.UTC)
	clientIP := netip.MustParseAddr("10.10.1.20")
	serverIP := netip.MustParseAddr("198.51.100.42")

	ctrl := &flow{
		client: endpoint{ip: clientIP, port: 52000},
		server: endpoint{ip: serverIP, port: 21},
		conv:   &Conversation{},
		first:  now,
		last:   now,
	}
	// Control channel: login, PWD/CWD, PASV -> encrypted ZIP STOR, then EPSV -> KDBX STOR.
	a.inspectFTP(ctrl, false, now, []byte("220 (vsFTPd 3.0.3)\r\n"))
	a.inspectFTP(ctrl, true, now, []byte("USER opsbackup\r\n"))
	a.inspectFTP(ctrl, false, now, []byte("230 Login successful.\r\n"))
	a.inspectFTP(ctrl, false, now, []byte("257 \"/srv/uploads\" is the current directory\r\n"))
	a.inspectFTP(ctrl, true, now, []byte("CWD archive_2024\r\n"))
	a.inspectFTP(ctrl, false, now, []byte("227 Entering Passive Mode (198,51,100,42,110,165).\r\n")) // 110*256+165 = 28325
	a.inspectFTP(ctrl, true, now, []byte("STOR staging.zip\r\n"))

	// Correlated PASV data flow to port 28325 carrying an encrypted ZIP local header.
	encZip := append([]byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x09, 0x00}, make([]byte, 200)...)
	a.tcp(now.Add(time.Second), Decoded{
		Proto: ProtoTCP, Src: clientIP, Dst: serverIP, SrcPort: 52001, DstPort: 28325,
		Flags: FlagSYN, Seq: 1,
	})
	a.tcp(now.Add(2*time.Second), Decoded{
		Proto: ProtoTCP, Src: clientIP, Dst: serverIP, SrcPort: 52001, DstPort: 28325,
		Flags: FlagACK, Seq: 2, Payload: encZip,
	})

	// Second transfer via EPSV (229) carrying a KeePass KDBX vault.
	a.inspectFTP(ctrl, false, now.Add(3*time.Second), []byte("229 Entering Extended Passive Mode (|||11417|)\r\n"))
	a.inspectFTP(ctrl, true, now.Add(3*time.Second), []byte("STOR vault.kdbx\r\n"))
	kdbx := append([]byte{0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5}, make([]byte, 120)...)
	a.tcp(now.Add(4*time.Second), Decoded{
		Proto: ProtoTCP, Src: clientIP, Dst: serverIP, SrcPort: 52002, DstPort: 11417,
		Flags: FlagSYN, Seq: 10,
	})
	a.tcp(now.Add(5*time.Second), Decoded{
		Proto: ProtoTCP, Src: clientIP, Dst: serverIP, SrcPort: 52002, DstPort: 11417,
		Flags: FlagACK, Seq: 11, Payload: kdbx,
	})

	a.finish()

	var storZip, storKdbx *FTPRecord
	for i := range a.an.FTP {
		r := &a.an.FTP[i]
		if r.Command == "STOR" && r.Arg == "staging.zip" {
			storZip = r
		}
		if r.Command == "STOR" && r.Arg == "vault.kdbx" {
			storKdbx = r
		}
	}
	if storZip == nil {
		t.Fatal("missing STOR staging.zip record")
	}
	if storZip.RemoteDir != "/srv/uploads/archive_2024" || storZip.DataPort != 28325 || storZip.DataBytes != uint64(len(encZip)) || storZip.DataMagic != "zip_encrypted" {
		t.Errorf("unexpected staging.zip FTP record: %+v", *storZip)
	}
	if storKdbx == nil {
		t.Fatal("missing STOR vault.kdbx record")
	}
	if storKdbx.RemoteDir != "/srv/uploads/archive_2024" || storKdbx.DataPort != 11417 || storKdbx.DataBytes != uint64(len(kdbx)) || storKdbx.DataMagic != "kdbx" {
		t.Errorf("unexpected vault.kdbx FTP record: %+v", *storKdbx)
	}
}
