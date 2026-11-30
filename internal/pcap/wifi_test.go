package pcap

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func wrapRadiotap(dot11 []byte) []byte {
	// Minimal 8-byte Radiotap header (version=0, pad=0, len=8, present=0)
	rt := []byte{0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}
	return append(rt, dot11...)
}

func buildBeaconFrame(bssid [6]byte, ssid string, channel byte, rsn bool) []byte {
	var f bytes.Buffer
	_ = binary.Write(&f, binary.LittleEndian, uint16(0x0080)) // Management Beacon
	_ = binary.Write(&f, binary.LittleEndian, uint16(0))      // Duration
	f.Write([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})       // Addr1 broadcast
	f.Write(bssid[:])                                         // Addr2 transmitter
	f.Write(bssid[:])                                         // Addr3 BSSID
	_ = binary.Write(&f, binary.LittleEndian, uint16(0))      // Seq
	f.Write(make([]byte, 8))                                  // Timestamp
	_ = binary.Write(&f, binary.LittleEndian, uint16(100))    // Beacon interval
	var capInfo uint16
	if rsn {
		capInfo = 0x0010
	}
	_ = binary.Write(&f, binary.LittleEndian, capInfo)
	// Tag 0: SSID
	f.WriteByte(0)
	f.WriteByte(byte(len(ssid)))
	f.WriteString(ssid)
	// Tag 3: Channel
	f.Write([]byte{3, 1, channel})
	if rsn {
		// Tag 48: RSN IE
		f.Write([]byte{48, 4, 1, 0, 0, 0})
	}
	return f.Bytes()
}

func buildDeauthFrame(bssid, target [6]byte, reason uint16) []byte {
	var f bytes.Buffer
	_ = binary.Write(&f, binary.LittleEndian, uint16(0x00c0)) // Management Deauth
	_ = binary.Write(&f, binary.LittleEndian, uint16(0))
	f.Write(target[:])
	f.Write(bssid[:])
	f.Write(bssid[:])
	_ = binary.Write(&f, binary.LittleEndian, uint16(0))
	_ = binary.Write(&f, binary.LittleEndian, reason)
	return f.Bytes()
}

func buildEAPOLFrame(bssid, client [6]byte, fromAP bool, keyInfo uint16) []byte {
	var f bytes.Buffer
	fc := uint16(0x0008) // Data
	if fromAP {
		fc |= 0x0200 // FromDS
		_ = binary.Write(&f, binary.LittleEndian, fc)
		_ = binary.Write(&f, binary.LittleEndian, uint16(0))
		f.Write(client[:]) // Addr1
		f.Write(bssid[:])  // Addr2
		f.Write(bssid[:])  // Addr3
	} else {
		fc |= 0x0100 // ToDS
		_ = binary.Write(&f, binary.LittleEndian, fc)
		_ = binary.Write(&f, binary.LittleEndian, uint16(0))
		f.Write(bssid[:])  // Addr1
		f.Write(client[:]) // Addr2
		f.Write(bssid[:])  // Addr3
	}
	_ = binary.Write(&f, binary.LittleEndian, uint16(0)) // Seq
	f.Write(llcSNAP8021X)
	// EAPOL header: ver=2, type=3 (Key), len=95, key_desc_type=2, key_info(2)
	f.Write([]byte{0x02, 0x03, 0x00, 0x5f, 0x02})
	_ = binary.Write(&f, binary.BigEndian, keyInfo)
	return f.Bytes()
}

func TestWiFiRadiotapBeaconsDeauthAndEAPOL(t *testing.T) {
	a := &analyzer{lim: DefaultLimits(), an: &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}}}
	now := time.Date(2026, 4, 15, 16, 0, 0, 0, time.UTC)

	legitAP := [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	rogueAP := [6]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	victim := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}

	// Legit WPA2 CorpWiFi + Rogue Open CorpWiFi -> Evil Twin conflict!
	a.inspectWiFi(now, LinkIEEE80211Radiotap, wrapRadiotap(buildBeaconFrame(legitAP, "CorpWiFi", 6, true)))
	a.inspectWiFi(now.Add(time.Second), LinkIEEE80211Radiotap, wrapRadiotap(buildBeaconFrame(rogueAP, "CorpWiFi", 6, false)))

	// 20 Deauth frames targeting victim
	for i := 0; i < 20; i++ {
		a.inspectWiFi(now.Add(2*time.Second), LinkIEEE80211Radiotap, wrapRadiotap(buildDeauthFrame(legitAP, victim, 7)))
	}

	// WPA 4-way handshake M1 + M2 + M3 + M4
	a.inspectWiFi(now.Add(3*time.Second), LinkIEEE80211, buildEAPOLFrame(legitAP, victim, true, 0x008a))  // M1 (ACK)
	a.inspectWiFi(now.Add(3*time.Second), LinkIEEE80211, buildEAPOLFrame(legitAP, victim, false, 0x010a)) // M2 (MIC)
	a.inspectWiFi(now.Add(3*time.Second), LinkIEEE80211, buildEAPOLFrame(legitAP, victim, true, 0x13ca))  // M3 (ACK+MIC+Install)
	a.inspectWiFi(now.Add(3*time.Second), LinkIEEE80211, buildEAPOLFrame(legitAP, victim, false, 0x030a)) // M4 (MIC+Secure)

	a.finalizeWiFi()

	var sawEvilTwin, sawDeauth, sawEAPOL bool
	for _, r := range a.an.WiFi {
		switch r.Kind {
		case "beacon_summary":
			if r.EvilTwinConflict && r.SSID == "CorpWiFi" {
				sawEvilTwin = true
			}
		case "deauth_flood":
			if r.Count == 20 && r.ReasonCode == 7 {
				sawDeauth = true
			}
		case "eapol_handshake":
			if r.EAPOLMessages == "M1,M2,M3,M4" {
				sawEAPOL = true
			}
		}
	}
	if !sawEvilTwin || !sawDeauth || !sawEAPOL {
		t.Fatalf("missing expected WiFi records: evilTwin=%v deauth=%v eapol=%v all=%+v", sawEvilTwin, sawDeauth, sawEAPOL, a.an.WiFi)
	}
}
