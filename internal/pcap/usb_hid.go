package pcap

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// USB capture link-layer header types (LINKTYPE_USB_*).
const (
	LinkUSBLinux        = 189 // Linux usbmon 48-byte header
	LinkUSBLinuxMMapped = 220 // Linux usbmon 64-byte mmapped header
	LinkUSBPcap         = 249 // Windows USBPcap variable-length header
)

const (
	maxUSBDevices      = 64
	maxUSBKeyboardText = 8192
	maxUSBSpecialKeys  = 64
)

// USBKeyboardSession captures reconstructed keystrokes from one USB HID boot
// protocol keyboard endpoint observed in a USBMon or USBPcap capture.
type USBKeyboardSession struct {
	DeviceID       string    // bus.device.ep (e.g., "1.3.81")
	First, Last    time.Time // first and last HID report timestamps
	ReportCount    uint64    // total 8-byte HID keyboard reports observed
	KeystrokeCount uint64    // distinct key-press transitions decoded
	Text           string    // bounded reconstructed text (<= 8192 bytes)
	SpecialKeys    []string  // bounded modifier shortcuts (e.g. "GUI+r", "CTRL+c")
	Indicators     []string  // high-signal BadUSB / scripted keystroke-injection traits
}

type usbHIDDeviceKey struct {
	bus      uint16
	device   uint16
	endpoint uint8
}

type usbHIDDeviceState struct {
	key            usbHIDDeviceKey
	first, last    time.Time
	reportCount    uint64
	keystrokeCount uint64
	capsLock       bool
	prevKeys       [6]byte
	text           []byte
	specialSeen    map[string]bool
	specials       []string
}

type usbHIDState struct {
	devices map[usbHIDDeviceKey]*usbHIDDeviceState
}

var (
	reUSBURL        = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]{4,200}`)
	reUSBPowerShell = regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|iex\b|invoke-expression|encodedcommand|\s-enc\b|\s-ec\b)`)
	reUSBCmd        = regexp.MustCompile(`(?i)\b(?:cmd(?:\.exe)?(?:\s+/[ck])?|whoami|net\s+user|reg\s+add|schtasks)\b`)
	reUSBDownload   = regexp.MustCompile(`(?i)\b(?:downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|curl\s+|wget\s+|certutil\s+|bitsadmin\s+|mshta\s+)`)
	reUSBShell      = regexp.MustCompile(`(?i)\b(?:/bin/(?:ba)?sh|bash\s+-c|sh\s+-c|chmod\s+\+x|python3?\s+-c|nc\s+-[el])`)
)

// USB HID Usage Page 0x07 (Keyboard/Keypad) US-QWERTY unshifted and shifted maps.
var usbHIDNormal = map[byte]byte{
	0x04: 'a', 0x05: 'b', 0x06: 'c', 0x07: 'd', 0x08: 'e', 0x09: 'f',
	0x0a: 'g', 0x0b: 'h', 0x0c: 'i', 0x0d: 'j', 0x0e: 'k', 0x0f: 'l',
	0x10: 'm', 0x11: 'n', 0x12: 'o', 0x13: 'p', 0x14: 'q', 0x15: 'r',
	0x16: 's', 0x17: 't', 0x18: 'u', 0x19: 'v', 0x1a: 'w', 0x1b: 'x',
	0x1c: 'y', 0x1d: 'z',
	0x1e: '1', 0x1f: '2', 0x20: '3', 0x21: '4', 0x22: '5', 0x23: '6',
	0x24: '7', 0x25: '8', 0x26: '9', 0x27: '0',
	0x28: '\n', 0x2b: '\t', 0x2c: ' ',
	0x2d: '-', 0x2e: '=', 0x2f: '[', 0x30: ']', 0x31: '\\', 0x32: '#',
	0x33: ';', 0x34: '\'', 0x35: '`', 0x36: ',', 0x37: '.', 0x38: '/',
	// Keypad digits & operators
	0x54: '/', 0x55: '*', 0x56: '-', 0x57: '+', 0x58: '\n',
	0x59: '1', 0x5a: '2', 0x5b: '3', 0x5c: '4', 0x5d: '5',
	0x5e: '6', 0x5f: '7', 0x60: '8', 0x61: '9', 0x62: '0', 0x63: '.',
}

var usbHIDShifted = map[byte]byte{
	0x04: 'A', 0x05: 'B', 0x06: 'C', 0x07: 'D', 0x08: 'E', 0x09: 'F',
	0x0a: 'G', 0x0b: 'H', 0x0c: 'I', 0x0d: 'J', 0x0e: 'K', 0x0f: 'L',
	0x10: 'M', 0x11: 'N', 0x12: 'O', 0x13: 'P', 0x14: 'Q', 0x15: 'R',
	0x16: 'S', 0x17: 'T', 0x18: 'U', 0x19: 'V', 0x1a: 'W', 0x1b: 'X',
	0x1c: 'Y', 0x1d: 'Z',
	0x1e: '!', 0x1f: '@', 0x20: '#', 0x21: '$', 0x22: '%', 0x23: '^',
	0x24: '&', 0x25: '*', 0x26: '(', 0x27: ')',
	0x28: '\n', 0x2b: '\t', 0x2c: ' ',
	0x2d: '_', 0x2e: '+', 0x2f: '{', 0x30: '}', 0x31: '|', 0x32: '~',
	0x33: ':', 0x34: '"', 0x35: '~', 0x36: '<', 0x37: '>', 0x38: '?',
}

func isUSBLinkType(lt int) bool {
	return lt == LinkUSBLinux || lt == LinkUSBLinuxMMapped || lt == LinkUSBPcap
}

// inspectUSB parses a single USB capture frame (USBMon or USBPcap) and feeds
// Interrupt-IN 8-byte HID boot keyboard reports into per-device sessions.
func (a *analyzer) inspectUSB(t time.Time, linkType int, data []byte) bool {
	var (
		bus      uint16
		dev      uint16
		ep       uint8
		isIntrIN bool
		payload  []byte
	)

	switch linkType {
	case LinkUSBPcap:
		if len(data) < 27 {
			return false
		}
		hdrLen := int(binary.LittleEndian.Uint16(data[0:2]))
		if hdrLen < 27 || hdrLen > len(data) {
			return false
		}
		info := data[16]
		bus = binary.LittleEndian.Uint16(data[17:19])
		dev = binary.LittleEndian.Uint16(data[19:21])
		ep = data[21]
		xfer := data[22]
		dataLen := int(binary.LittleEndian.Uint32(data[23:27]))
		// USBPcap: transfer==1 (Interrupt), ep&0x80!=0 (IN), info&0x01==1 (PDO->FDO).
		isIntrIN = xfer == 1 && (ep&0x80) != 0 && (info&0x01) != 0
		rem := data[hdrLen:]
		if dataLen > 0 && dataLen <= len(rem) {
			payload = rem[:dataLen]
		} else {
			payload = rem
		}
	case LinkUSBLinux, LinkUSBLinuxMMapped:
		hdrLen := 48
		if linkType == LinkUSBLinuxMMapped {
			hdrLen = 64
		}
		if len(data) < hdrLen {
			return false
		}
		eventType := data[8] // 'C' (0x43) = complete
		xfer := data[9]      // 1 = interrupt
		ep = data[10]
		dev = uint16(data[11])
		bus = binary.LittleEndian.Uint16(data[12:14])
		dataLen := int(binary.LittleEndian.Uint32(data[36:40]))
		isIntrIN = eventType == 'C' && xfer == 1 && (ep&0x80) != 0
		rem := data[hdrLen:]
		if dataLen > 0 && dataLen <= len(rem) {
			payload = rem[:dataLen]
		} else {
			payload = rem
		}
	default:
		return false
	}

	// Valid USB frame even if not an Interrupt-IN HID keyboard report.
	if !isIntrIN || len(payload) != 8 {
		return true
	}
	// Boot-protocol HID keyboard report: byte 1 is reserved (0x00).
	if payload[1] != 0x00 {
		return true
	}
	// Reject reports with invalid/corrupt keycodes (0x01 = RollOver error, >0x73 uncommon in boot keyboards).
	for _, kc := range payload[2:8] {
		if kc == 0x01 || kc == 0x02 || kc == 0x03 {
			return true
		}
	}

	if a.usbHID == nil {
		a.usbHID = &usbHIDState{devices: map[usbHIDDeviceKey]*usbHIDDeviceState{}}
	}
	k := usbHIDDeviceKey{bus: bus, device: dev, endpoint: ep}
	st := a.usbHID.devices[k]
	if st == nil {
		if len(a.usbHID.devices) >= maxUSBDevices {
			a.note("USB HID device limit reached: further devices are not recorded")
			return true
		}
		st = &usbHIDDeviceState{
			key:         k,
			first:       t,
			last:        t,
			specialSeen: map[string]bool{},
		}
		a.usbHID.devices[k] = st
	}
	if t.Before(st.first) {
		st.first = t
	}
	if t.After(st.last) {
		st.last = t
	}
	st.reportCount++

	mod := payload[0]
	shift := (mod & 0x22) != 0
	ctrl := (mod & 0x11) != 0
	alt := (mod & 0x44) != 0
	gui := (mod & 0x88) != 0

	var curKeys [6]byte
	copy(curKeys[:], payload[2:8])

	for _, kc := range curKeys {
		if kc == 0 {
			continue
		}
		// Only decode newly pressed keys (not held from the previous report).
		held := false
		for _, pk := range st.prevKeys {
			if pk == kc {
				held = true
				break
			}
		}
		if held {
			continue
		}
		st.keystrokeCount++

		if kc == 0x39 { // CapsLock
			st.capsLock = !st.capsLock
			continue
		}
		if kc == 0x2a { // Backspace
			if len(st.text) > 0 {
				st.text = st.text[:len(st.text)-1]
			}
			continue
		}

		// Record modifier shortcuts (GUI+r, CTRL+c, ALT+F4, etc.).
		if gui || ctrl || alt {
			if ch, ok := usbHIDNormal[kc]; ok && ch >= 0x21 && ch <= 0x7e {
				var parts []string
				if gui {
					parts = append(parts, "GUI")
				}
				if ctrl {
					parts = append(parts, "CTRL")
				}
				if alt {
					parts = append(parts, "ALT")
				}
				parts = append(parts, string(ch))
				combo := strings.Join(parts, "+")
				if !st.specialSeen[combo] && len(st.specials) < maxUSBSpecialKeys {
					st.specialSeen[combo] = true
					st.specials = append(st.specials, combo)
				}
			}
			continue
		}

		if len(st.text) >= maxUSBKeyboardText {
			continue
		}
		isAlpha := kc >= 0x04 && kc <= 0x1d
		useShift := shift
		if isAlpha && st.capsLock {
			useShift = !useShift
		}
		var ch byte
		var ok bool
		if useShift {
			ch, ok = usbHIDShifted[kc]
			if !ok {
				ch, ok = usbHIDNormal[kc]
			}
		} else {
			ch, ok = usbHIDNormal[kc]
		}
		if ok {
			st.text = append(st.text, ch)
		}
	}
	st.prevKeys = curKeys
	return true
}

func (a *analyzer) finalizeUSBHID() {
	if a.usbHID == nil || len(a.usbHID.devices) == 0 {
		return
	}
	keys := make([]usbHIDDeviceKey, 0, len(a.usbHID.devices))
	for k := range a.usbHID.devices {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].bus != keys[j].bus {
			return keys[i].bus < keys[j].bus
		}
		if keys[i].device != keys[j].device {
			return keys[i].device < keys[j].device
		}
		return keys[i].endpoint < keys[j].endpoint
	})
	for _, k := range keys {
		st := a.usbHID.devices[k]
		if st.keystrokeCount == 0 {
			continue
		}
		text := strings.TrimSpace(string(st.text))
		inds := classifyUSBKeyboardIndicators(text, st.specials)
		a.an.USBKeyboards = append(a.an.USBKeyboards, USBKeyboardSession{
			DeviceID:       fmt.Sprintf("%d.%d.%02x", k.bus, k.device, k.endpoint),
			First:          st.first,
			Last:           st.last,
			ReportCount:    st.reportCount,
			KeystrokeCount: st.keystrokeCount,
			Text:           text,
			SpecialKeys:    st.specials,
			Indicators:     inds,
		})
	}
}

func classifyUSBKeyboardIndicators(text string, specials []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, sp := range specials {
		if strings.EqualFold(sp, "GUI+r") {
			add("gui_run_shortcut")
		}
	}
	if reUSBPowerShell.MatchString(text) {
		add("powershell_command")
	}
	if reUSBCmd.MatchString(text) {
		add("cmd_command")
	}
	if reUSBURL.MatchString(text) {
		add("url_typed")
	}
	if reUSBDownload.MatchString(text) {
		add("download_cradle")
	}
	if reUSBShell.MatchString(text) {
		add("scripted_shell_command")
	}
	return out
}
