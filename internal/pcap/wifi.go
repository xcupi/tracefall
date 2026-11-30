package pcap

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strings"
	"time"
)

const (
	// Standard libpcap IEEE 802.11 link-layer header types.
	LinkIEEE80211         = 105
	LinkIEEE80211Radiotap = 127

	defaultMaxWiFi = 10_000
)

var llcSNAP8021X = []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e}

// WiFiRecord summarizes IEEE 802.11 wireless management and EAPOL security
// observations (Access Point beacons, Evil-Twin security conflicts,
// Deauthentication/Disassociation floods, Probe Requests, and WPA 4-way
// handshake captures).
type WiFiRecord struct {
	First            time.Time
	Last             time.Time
	Kind             string // "beacon_summary", "deauth_flood", "eapol_handshake", "probe_request"
	SSID             string
	BSSID            string
	ClientMAC        string
	Security         string // "WPA2/RSN", "WPA", "WEP/Privacy", "Open"
	Channel          int
	Count            uint64
	ReasonCode       uint16
	EAPOLMessages    string // e.g. "M1,M2,M3,M4"
	EvilTwinConflict bool
}

type wifiState struct {
	beacons map[string]*wifiBeaconAgg // key: bssid
	deauths map[string]*wifiDeauthAgg // key: bssid|target
	eapols  map[string]*wifiEAPOLAgg  // key: bssid|client
	probes  map[string]*wifiProbeAgg  // key: client|ssid
}

type wifiBeaconAgg struct {
	first    time.Time
	last     time.Time
	bssid    string
	ssid     string
	security string
	channel  int
	count    uint64
}

type wifiDeauthAgg struct {
	first      time.Time
	last       time.Time
	bssid      string
	target     string
	reasonCode uint16
	count      uint64
}

type wifiEAPOLAgg struct {
	first  time.Time
	last   time.Time
	bssid  string
	client string
	msgs   uint8 // bit 0=M1, 1=M2, 2=M3, 3=M4
	count  uint64
}

type wifiProbeAgg struct {
	first  time.Time
	last   time.Time
	client string
	ssid   string
	count  uint64
}

func (a *analyzer) ensureWiFi() *wifiState {
	if a.wifi == nil {
		a.wifi = &wifiState{
			beacons: make(map[string]*wifiBeaconAgg),
			deauths: make(map[string]*wifiDeauthAgg),
			eapols:  make(map[string]*wifiEAPOLAgg),
			probes:  make(map[string]*wifiProbeAgg),
		}
	}
	return a.wifi
}

// inspectWiFi parses IEEE 802.11 frames (raw LinkIEEE80211 or wrapped in a
// Radiotap header LinkIEEE80211Radiotap).
func (a *analyzer) inspectWiFi(t time.Time, linkType int, data []byte) bool {
	frame := data
	if linkType == LinkIEEE80211Radiotap {
		if len(data) < 8 || data[0] != 0 {
			return false
		}
		rtLen := int(binary.LittleEndian.Uint16(data[2:4]))
		if rtLen < 8 || rtLen >= len(data) {
			return false
		}
		frame = data[rtLen:]
	} else if linkType != LinkIEEE80211 {
		return false
	}

	if len(frame) < 24 {
		return false
	}
	fc := binary.LittleEndian.Uint16(frame[0:2])
	frameType := (fc >> 2) & 0x03
	subType := (fc >> 4) & 0x0f

	addr1 := formatMAC(frame[4:10])
	addr2 := formatMAC(frame[10:16])
	addr3 := formatMAC(frame[16:22])

	ws := a.ensureWiFi()

	switch frameType {
	case 0: // Management frames
		switch subType {
		case 8: // Beacon
			if len(frame) < 36 {
				return true
			}
			capInfo := binary.LittleEndian.Uint16(frame[34:36])
			ssid, ch, hasRSN, hasWPA := parse80211IEs(frame[36:])
			sec := "Open"
			switch {
			case hasRSN:
				sec = "WPA2/RSN"
			case hasWPA:
				sec = "WPA"
			case (capInfo & 0x0010) != 0:
				sec = "WEP/Privacy"
			}
			agg, ok := ws.beacons[addr3]
			if !ok {
				if len(ws.beacons) < defaultMaxWiFi {
					ws.beacons[addr3] = &wifiBeaconAgg{
						first: t, last: t, bssid: addr3, ssid: ssid, security: sec, channel: ch, count: 1,
					}
				}
			} else {
				agg.last = t
				agg.count++
				if agg.ssid == "" && ssid != "" {
					agg.ssid = ssid
				}
				if agg.channel == 0 && ch > 0 {
					agg.channel = ch
				}
			}
			return true

		case 4: // Probe Request
			if len(frame) < 24 {
				return true
			}
			ssid, _, _, _ := parse80211IEs(frame[24:])
			if ssid == "" {
				return true // broadcast wildcard probe
			}
			pk := addr2 + "|" + ssid
			agg, ok := ws.probes[pk]
			if !ok {
				if len(ws.probes) < defaultMaxWiFi {
					ws.probes[pk] = &wifiProbeAgg{first: t, last: t, client: addr2, ssid: ssid, count: 1}
				}
			} else {
				agg.last = t
				agg.count++
			}
			return true

		case 10, 12: // Disassociation (10) or Deauthentication (12)
			var reason uint16
			if len(frame) >= 26 {
				reason = binary.LittleEndian.Uint16(frame[24:26])
			}
			dk := addr3 + "|" + addr1
			agg, ok := ws.deauths[dk]
			if !ok {
				if len(ws.deauths) < defaultMaxWiFi {
					ws.deauths[dk] = &wifiDeauthAgg{first: t, last: t, bssid: addr3, target: addr1, reasonCode: reason, count: 1}
				}
			} else {
				agg.last = t
				agg.count++
			}
			return true
		}

	case 2: // Data frames (check for 802.1X EAPOL WPA 4-way handshake)
		hdrLen := 24
		toDS := (fc & 0x0100) != 0
		fromDS := (fc & 0x0200) != 0
		if toDS && fromDS {
			hdrLen += 6 // Addr4
		}
		if (subType & 0x08) != 0 {
			hdrLen += 2 // QoS Control
		}
		if hdrLen+len(llcSNAP8021X)+7 > len(frame) {
			return true
		}
		body := frame[hdrLen:]
		if !bytes.HasPrefix(body, llcSNAP8021X) {
			return true
		}
		eapol := body[len(llcSNAP8021X):]
		if len(eapol) < 7 || eapol[1] != 0x03 { // EAPOL-Key = type 3
			return true
		}
		keyInfo := binary.BigEndian.Uint16(eapol[5:7])
		msgBit := classifyEAPOLHandshake(keyInfo)
		if msgBit == 0 {
			return true
		}
		bssid, client := addr3, addr2
		if !toDS && fromDS {
			bssid, client = addr2, addr1
		} else if toDS && !fromDS {
			bssid, client = addr1, addr2
		}
		ek := bssid + "|" + client
		agg, ok := ws.eapols[ek]
		if !ok {
			if len(ws.eapols) < defaultMaxWiFi {
				ws.eapols[ek] = &wifiEAPOLAgg{first: t, last: t, bssid: bssid, client: client, msgs: msgBit, count: 1}
			}
		} else {
			agg.last = t
			agg.msgs |= msgBit
			agg.count++
		}
		return true
	}

	return true
}

func classifyEAPOLHandshake(keyInfo uint16) uint8 {
	hasACK := (keyInfo & 0x0080) != 0
	hasMIC := (keyInfo & 0x0100) != 0
	hasInstall := (keyInfo & 0x0040) != 0
	hasSecure := (keyInfo & 0x0200) != 0

	switch {
	case hasACK && !hasMIC:
		return 1 << 0 // M1
	case !hasACK && hasMIC && !hasSecure:
		return 1 << 1 // M2
	case hasACK && hasMIC && hasInstall:
		return 1 << 2 // M3
	case !hasACK && hasMIC && hasSecure:
		return 1 << 3 // M4
	default:
		return 0
	}
}

func formatEAPOLMask(mask uint8) string {
	var parts []string
	for i := 0; i < 4; i++ {
		if mask&(1<<uint(i)) != 0 {
			parts = append(parts, []string{"M1", "M2", "M3", "M4"}[i])
		}
	}
	return strings.Join(parts, ",")
}

func parse80211IEs(b []byte) (ssid string, channel int, hasRSN, hasWPA bool) {
	pos := 0
	for pos+2 <= len(b) {
		tag := b[pos]
		ln := int(b[pos+1])
		pos += 2
		if pos+ln > len(b) {
			break
		}
		val := b[pos : pos+ln]
		pos += ln

		switch tag {
		case 0: // SSID
			if ln > 0 && ln <= 32 {
				ssid = cleanASCIIString(val, 32)
			}
		case 3: // DS Parameter Set (Channel)
			if ln == 1 {
				channel = int(val[0])
			}
		case 48: // RSN (WPA2/WPA3)
			hasRSN = true
		case 221: // Vendor Specific (WPA1 OUI 00:50:f2:01)
			if ln >= 4 && val[0] == 0x00 && val[1] == 0x50 && val[2] == 0xf2 && val[3] == 0x01 {
				hasWPA = true
			}
		}
	}
	return ssid, channel, hasRSN, hasWPA
}

// finalizeWiFi flushes aggregated 802.11 security summaries into Analysis.WiFi,
// flagging Evil-Twin SSID security conflicts (same SSID advertised both Open
// and Encrypted across distinct BSSIDs).
func (a *analyzer) finalizeWiFi() {
	if a.wifi == nil {
		return
	}
	ws := a.wifi

	// Detect Evil-Twin conflict per SSID: same non-empty SSID seen as both Open and Encrypted.
	ssidSec := make(map[string]map[string]bool)
	for _, b := range ws.beacons {
		if b.ssid == "" {
			continue
		}
		if ssidSec[b.ssid] == nil {
			ssidSec[b.ssid] = make(map[string]bool)
		}
		if b.security == "Open" {
			ssidSec[b.ssid]["open"] = true
		} else {
			ssidSec[b.ssid]["enc"] = true
		}
	}

	for _, b := range ws.beacons {
		conflict := b.ssid != "" && ssidSec[b.ssid]["open"] && ssidSec[b.ssid]["enc"]
		a.an.WiFi = append(a.an.WiFi, WiFiRecord{
			First:            b.first,
			Last:             b.last,
			Kind:             "beacon_summary",
			SSID:             b.ssid,
			BSSID:            b.bssid,
			Security:         b.security,
			Channel:          b.channel,
			Count:            b.count,
			EvilTwinConflict: conflict,
		})
	}

	for _, d := range ws.deauths {
		a.an.WiFi = append(a.an.WiFi, WiFiRecord{
			First:      d.first,
			Last:       d.last,
			Kind:       "deauth_flood",
			BSSID:      d.bssid,
			ClientMAC:  d.target,
			ReasonCode: d.reasonCode,
			Count:      d.count,
		})
	}

	for _, e := range ws.eapols {
		a.an.WiFi = append(a.an.WiFi, WiFiRecord{
			First:         e.first,
			Last:          e.last,
			Kind:          "eapol_handshake",
			BSSID:         e.bssid,
			ClientMAC:     e.client,
			Count:         e.count,
			EAPOLMessages: formatEAPOLMask(e.msgs),
		})
	}

	for _, pr := range ws.probes {
		a.an.WiFi = append(a.an.WiFi, WiFiRecord{
			First:     pr.first,
			Last:      pr.last,
			Kind:      "probe_request",
			SSID:      pr.ssid,
			ClientMAC: pr.client,
			Count:     pr.count,
		})
	}

	sort.SliceStable(a.an.WiFi, func(i, j int) bool {
		if !a.an.WiFi[i].First.Equal(a.an.WiFi[j].First) {
			return a.an.WiFi[i].First.Before(a.an.WiFi[j].First)
		}
		if a.an.WiFi[i].Kind != a.an.WiFi[j].Kind {
			return a.an.WiFi[i].Kind < a.an.WiFi[j].Kind
		}
		return a.an.WiFi[i].BSSID < a.an.WiFi[j].BSSID
	})
}
