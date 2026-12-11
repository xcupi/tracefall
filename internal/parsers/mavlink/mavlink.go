// Package mavlink implements a pure-Go UAV telemetry forensics parser for
// MAVLink .tlog files (8-byte big-endian microsecond UTC timestamps followed
// by MAVLink v1 0xFE or v2 0xFD frames).
package mavlink

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName         = "mavlink@1"
	maxFileBytes       = 512 << 20 // 512 MiB
	maxFrames          = 2_000_000
	maxTrackWaypoints  = 500
	maxStatusEvents    = 500
	maxCommandEvents   = 500
	waypointMinSpacing = 5 * time.Second

	mavV1Magic = 0xFE
	mavV2Magic = 0xFD

	// MAVLink common message IDs.
	msgHeartbeat         = 0
	msgSysStatus         = 1
	msgGPSRawInt         = 24
	msgAttitude          = 30
	msgGlobalPositionInt = 33
	msgVFRHUD            = 74
	msgCommandLong       = 76
	msgHomePosition      = 242
	msgStatusText        = 253
)

// ErrNotMAVLink indicates the input does not begin with a valid .tlog header.
var ErrNotMAVLink = errors.New("mavlink: file is not a valid MAVLink .tlog telemetry log")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for MAVLink .tlog UAV telemetry logs.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMAVLinkTelemetry }

// Detect matches .tlog files case-insensitively.
func (Parser) Detect(relPath string) bool {
	ext := strings.ToLower(filepath.Ext(strings.ReplaceAll(relPath, `\`, "/")))
	return ext == ".tlog"
}

// ConfirmContent checks for a plausible Unix-epoch microsecond timestamp
// (2005..2045) at bytes [0:8] immediately followed by a MAVLink v1 (0xFE) or
// v2 (0xFD) start-of-frame marker at byte 8.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < 18 {
		return false
	}
	us := binary.BigEndian.Uint64(header[:8])
	// 2005-01-01 .. 2045-01-01 in microseconds since Unix epoch.
	if us < 1_104_537_600_000_000 || us > 2_366_841_600_000_000 {
		return false
	}
	magic := header[8]
	return magic == mavV1Magic || magic == mavV2Magic
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type mavFrame struct {
	ts      time.Time
	version uint8
	sysID   uint8
	compID  uint8
	msgID   uint32
	payload []byte
}

func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("mavlink: file exceeds %d bytes", maxFileBytes)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if !(Parser{}).ConfirmContent(data) {
		return parsers.ParseResult{}, ErrNotMAVLink
	}

	sourceName := filepath.Base(absPath)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	var (
		firstTS       time.Time
		lastTS        time.Time
		frameCount    int
		msgHist       = map[uint32]int{}
		sysTypes      = map[uint8]string{}
		autopilots    = map[uint8]string{}
		lastArmed     = map[uint8]bool{}
		seenArmed     = map[uint8]bool{}
		lastMode      = map[uint8]uint32{}
		seenMode      = map[uint8]bool{}
		modeSequence  []string
		modeSeen      = map[string]bool{}
		homeSeen      bool
		homeLat       float64
		homeLon       float64
		homeAltM      float64
		takeoffSeen   bool
		takeoffTS     time.Time
		takeoffLat    float64
		takeoffLon    float64
		landingTS     time.Time
		landingLat    float64
		landingLon    float64
		maxAltRelM    = -math.MaxFloat64
		maxAltMSLM    = -math.MaxFloat64
		maxAltTS      time.Time
		maxAltLat     float64
		maxAltLon     float64
		maxSpeedMS    float64
		minBatteryPct = 101
		minVoltageMV  = 0
		maxSats       int
		lastWPTS      time.Time
		wpCount       int
		statusCount   int
		cmdCount      int
	)

	addEvent := func(ts time.Time, kind, cmdLine string, extra map[string]string, ref string) {
		extra["uav_event_kind"] = kind
		extra["telemetry_source_file"] = sourceName
		ev := model.Event{
			Timestamp:       ts.UTC(),
			EventType:       model.EventUAVTelemetry,
			CommandLine:     cmdLine,
			FilePath:        sourceName,
			ArtifactType:    model.ArtifactMAVLinkTelemetry,
			Parser:          parserName,
			Confidence:      0.95,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(extra)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
		cov.Mapped++
	}

	pos := 0
	for pos+18 <= len(data) && frameCount < maxFrames {
		us := binary.BigEndian.Uint64(data[pos : pos+8])
		if us < 1_104_537_600_000_000 || us > 2_366_841_600_000_000 {
			pos++
			continue
		}
		magic := data[pos+8]
		var fr mavFrame
		var nextPos int
		switch magic {
		case mavV1Magic:
			if pos+8+8 > len(data) {
				pos = len(data)
				continue
			}
			plen := int(data[pos+9])
			total := 8 + 6 + plen + 2
			if pos+total > len(data) {
				pos = len(data)
				continue
			}
			fr = mavFrame{
				ts:      time.Unix(0, int64(us)*1000).UTC(),
				version: 1,
				sysID:   data[pos+11],
				compID:  data[pos+12],
				msgID:   uint32(data[pos+13]),
				payload: data[pos+14 : pos+14+plen],
			}
			nextPos = pos + total
		case mavV2Magic:
			if pos+8+12 > len(data) {
				pos = len(data)
				continue
			}
			plen := int(data[pos+9])
			incompat := data[pos+10]
			sigLen := 0
			if incompat&0x01 != 0 {
				sigLen = 13
			}
			total := 8 + 10 + plen + 2 + sigLen
			if pos+total > len(data) {
				pos = len(data)
				continue
			}
			msgID := uint32(data[pos+15]) | uint32(data[pos+16])<<8 | uint32(data[pos+17])<<16
			fr = mavFrame{
				ts:      time.Unix(0, int64(us)*1000).UTC(),
				version: 2,
				sysID:   data[pos+13],
				compID:  data[pos+14],
				msgID:   msgID,
				payload: data[pos+18 : pos+18+plen],
			}
			nextPos = pos + total
		default:
			pos++
			continue
		}

		pos = nextPos
		frameCount++
		cov.RecordsRead++
		msgHist[fr.msgID]++
		if firstTS.IsZero() || fr.ts.Before(firstTS) {
			firstTS = fr.ts
		}
		if fr.ts.After(lastTS) {
			lastTS = fr.ts
		}

		switch fr.msgID {
		case msgHeartbeat:
			// payload: custom_mode(u32), type(u8), autopilot(u8), base_mode(u8), system_status(u8), mavlink_version(u8)
			p := padPayload(fr.payload, 9)
			customMode := binary.LittleEndian.Uint32(p[0:4])
			mavType := p[4]
			autopilot := p[5]
			baseMode := p[6]
			sysStatus := p[7]
			// Ignore GCS heartbeats (type == 6) for vehicle mode tracking.
			if mavType == 6 {
				continue
			}
			sysTypes[fr.sysID] = mavTypeName(mavType)
			autopilots[fr.sysID] = mavAutopilotName(autopilot)
			armed := baseMode&0x80 != 0
			modeName := mavModeName(mavType, autopilot, customMode)
			if !modeSeen[modeName] {
				modeSeen[modeName] = true
				modeSequence = append(modeSequence, modeName)
			}
			if !seenArmed[fr.sysID] || lastArmed[fr.sysID] != armed || !seenMode[fr.sysID] || lastMode[fr.sysID] != customMode {
				state := "DISARMED"
				if armed {
					state = "ARMED"
				}
				summary := fmt.Sprintf("UAV sys=%d %s mode=%s status=%d", fr.sysID, state, modeName, sysStatus)
				addEvent(fr.ts, "mode_change", summary, map[string]string{
					"system_id":     strconv.Itoa(int(fr.sysID)),
					"vehicle_type":  mavTypeName(mavType),
					"autopilot":     mavAutopilotName(autopilot),
					"armed":         strconv.FormatBool(armed),
					"flight_mode":   modeName,
					"custom_mode":   strconv.FormatUint(uint64(customMode), 10),
					"system_status": strconv.Itoa(int(sysStatus)),
				}, fmt.Sprintf("mavlink:%s:frame:%d:hb", sourceName, frameCount))
				seenArmed[fr.sysID] = true
				lastArmed[fr.sysID] = armed
				seenMode[fr.sysID] = true
				lastMode[fr.sysID] = customMode
			}

		case msgSysStatus:
			// voltage_battery at offset 14 (u16 mV), battery_remaining at offset 30 (i8 %)
			p := padPayload(fr.payload, 31)
			mv := int(binary.LittleEndian.Uint16(p[14:16]))
			rem := int(int8(p[30]))
			if mv > 0 && (minVoltageMV == 0 || mv < minVoltageMV) {
				minVoltageMV = mv
			}
			if rem >= 0 && rem < minBatteryPct {
				minBatteryPct = rem
			}

		case msgGPSRawInt:
			// lat(i32 @8), lon(i32 @12), alt(i32 @16), fix_type(u8 @28), satellites_visible(u8 @29)
			p := padPayload(fr.payload, 30)
			sats := int(p[29])
			if sats > maxSats && sats < 255 {
				maxSats = sats
			}

		case msgGlobalPositionInt:
			// time_boot_ms(u32 @0), lat(i32 @4, 1e-7 deg), lon(i32 @8), alt(i32 @12, mm MSL),
			// relative_alt(i32 @16, mm), vx(i16 @20, cm/s), vy(i16 @22), vz(i16 @24), hdg(u16 @26, cdeg)
			p := padPayload(fr.payload, 28)
			lat := float64(int32(binary.LittleEndian.Uint32(p[4:8]))) / 1e7
			lon := float64(int32(binary.LittleEndian.Uint32(p[8:12]))) / 1e7
			altMSL := float64(int32(binary.LittleEndian.Uint32(p[12:16]))) / 1000.0
			altRel := float64(int32(binary.LittleEndian.Uint32(p[16:20]))) / 1000.0
			vx := float64(int16(binary.LittleEndian.Uint16(p[20:22]))) / 100.0
			vy := float64(int16(binary.LittleEndian.Uint16(p[22:24]))) / 100.0
			hdg := float64(binary.LittleEndian.Uint16(p[26:28])) / 100.0
			spd := math.Hypot(vx, vy)
			if lat == 0 && lon == 0 {
				continue
			}
			if !takeoffSeen {
				takeoffSeen = true
				takeoffTS = fr.ts
				takeoffLat = lat
				takeoffLon = lon
			}
			landingTS = fr.ts
			landingLat = lat
			landingLon = lon
			if altRel > maxAltRelM {
				maxAltRelM = altRel
				maxAltMSLM = altMSL
				maxAltTS = fr.ts
				maxAltLat = lat
				maxAltLon = lon
			}
			if spd > maxSpeedMS {
				maxSpeedMS = spd
			}
			if wpCount < maxTrackWaypoints && (lastWPTS.IsZero() || fr.ts.Sub(lastWPTS) >= waypointMinSpacing) {
				lastWPTS = fr.ts
				wpCount++
				summary := fmt.Sprintf("GPS lat=%.6f lon=%.6f alt_rel=%.2fm alt_msl=%.2fm spd=%.2fm/s hdg=%.1f", lat, lon, altRel, altMSL, spd, hdg)
				addEvent(fr.ts, "gps_waypoint", summary, map[string]string{
					"system_id":       strconv.Itoa(int(fr.sysID)),
					"latitude":        fmt.Sprintf("%.7f", lat),
					"longitude":       fmt.Sprintf("%.7f", lon),
					"altitude_rel_m":  fmt.Sprintf("%.2f", altRel),
					"altitude_msl_m":  fmt.Sprintf("%.2f", altMSL),
					"ground_speed_ms": fmt.Sprintf("%.2f", spd),
					"heading_deg":     fmt.Sprintf("%.1f", hdg),
				}, fmt.Sprintf("mavlink:%s:frame:%d:gps", sourceName, frameCount))
			}

		case msgVFRHUD:
			// airspeed(f32 @0), groundspeed(f32 @4)
			if len(fr.payload) >= 8 {
				gs := float64(math.Float32frombits(binary.LittleEndian.Uint32(fr.payload[4:8])))
				if !math.IsNaN(gs) && !math.IsInf(gs, 0) && gs > maxSpeedMS && gs < 500 {
					maxSpeedMS = gs
				}
			}

		case msgHomePosition:
			// latitude(i32 @0), longitude(i32 @4), altitude(i32 @8 mm)
			p := padPayload(fr.payload, 12)
			lat := float64(int32(binary.LittleEndian.Uint32(p[0:4]))) / 1e7
			lon := float64(int32(binary.LittleEndian.Uint32(p[4:8]))) / 1e7
			alt := float64(int32(binary.LittleEndian.Uint32(p[8:12]))) / 1000.0
			if lat != 0 || lon != 0 {
				if !homeSeen {
					homeSeen = true
					homeLat, homeLon, homeAltM = lat, lon, alt
					summary := fmt.Sprintf("HOME_POSITION lat=%.6f lon=%.6f alt=%.2fm", lat, lon, alt)
					addEvent(fr.ts, "home_position", summary, map[string]string{
						"system_id":      strconv.Itoa(int(fr.sysID)),
						"latitude":       fmt.Sprintf("%.7f", lat),
						"longitude":      fmt.Sprintf("%.7f", lon),
						"altitude_msl_m": fmt.Sprintf("%.2f", alt),
					}, fmt.Sprintf("mavlink:%s:frame:%d:home", sourceName, frameCount))
				}
			}

		case msgCommandLong:
			// param1..7 (7*f32 @0..27), command(u16 @28), target_sys(u8 @30), target_comp(u8 @31)
			if cmdCount < maxCommandEvents {
				p := padPayload(fr.payload, 33)
				cmdID := binary.LittleEndian.Uint16(p[28:30])
				p1 := math.Float32frombits(binary.LittleEndian.Uint32(p[0:4]))
				p2 := math.Float32frombits(binary.LittleEndian.Uint32(p[4:8]))
				cmdName := mavCommandName(cmdID)
				cmdCount++
				summary := fmt.Sprintf("COMMAND_LONG %s (%d) p1=%.2f p2=%.2f", cmdName, cmdID, p1, p2)
				addEvent(fr.ts, "command", summary, map[string]string{
					"system_id":    strconv.Itoa(int(fr.sysID)),
					"command_id":   strconv.Itoa(int(cmdID)),
					"command_name": cmdName,
					"param1":       fmt.Sprintf("%.4f", p1),
					"param2":       fmt.Sprintf("%.4f", p2),
				}, fmt.Sprintf("mavlink:%s:frame:%d:cmd", sourceName, frameCount))
			}

		case msgStatusText:
			// severity(u8 @0), text(char[50] @1..51)
			if statusCount < maxStatusEvents && len(fr.payload) >= 2 {
				sev := fr.payload[0]
				txtEnd := len(fr.payload)
				if txtEnd > 51 {
					txtEnd = 51
				}
				txt := strings.TrimSpace(strings.TrimRight(string(fr.payload[1:txtEnd]), "\x00"))
				if txt != "" {
					statusCount++
					sevName := mavSeverityName(sev)
					summary := fmt.Sprintf("STATUSTEXT [%s] %s", sevName, txt)
					addEvent(fr.ts, "status_text", summary, map[string]string{
						"system_id":       strconv.Itoa(int(fr.sysID)),
						"status_severity": sevName,
						"status_text":     txt,
					}, fmt.Sprintf("mavlink:%s:frame:%d:statustext", sourceName, frameCount))
				}
			}
		}
	}

	if frameCount == 0 {
		return parsers.ParseResult{}, ErrNotMAVLink
	}

	// Emit concise flight session summary event.
	summaryExtra := map[string]string{
		"frame_count":    strconv.Itoa(frameCount),
		"start_utc":      firstTS.UTC().Format(time.RFC3339),
		"end_utc":        lastTS.UTC().Format(time.RFC3339),
		"duration_sec":   fmt.Sprintf("%.1f", lastTS.Sub(firstTS).Seconds()),
		"flight_modes":   strings.Join(modeSequence, ", "),
		"max_satellites": strconv.Itoa(maxSats),
	}
	if len(sysTypes) > 0 {
		var vt []string
		for _, v := range sysTypes {
			vt = append(vt, v)
		}
		sort.Strings(vt)
		summaryExtra["vehicle_types"] = strings.Join(vt, ", ")
	}
	if len(autopilots) > 0 {
		var ap []string
		for _, v := range autopilots {
			ap = append(ap, v)
		}
		sort.Strings(ap)
		summaryExtra["autopilots"] = strings.Join(ap, ", ")
	}
	if homeSeen {
		summaryExtra["home_latitude"] = fmt.Sprintf("%.7f", homeLat)
		summaryExtra["home_longitude"] = fmt.Sprintf("%.7f", homeLon)
		summaryExtra["home_altitude_msl_m"] = fmt.Sprintf("%.2f", homeAltM)
	}
	if takeoffSeen {
		summaryExtra["first_gps_utc"] = takeoffTS.UTC().Format(time.RFC3339)
		summaryExtra["first_gps_lat"] = fmt.Sprintf("%.7f", takeoffLat)
		summaryExtra["first_gps_lon"] = fmt.Sprintf("%.7f", takeoffLon)
		summaryExtra["last_gps_utc"] = landingTS.UTC().Format(time.RFC3339)
		summaryExtra["last_gps_lat"] = fmt.Sprintf("%.7f", landingLat)
		summaryExtra["last_gps_lon"] = fmt.Sprintf("%.7f", landingLon)
	}
	if maxAltRelM > -math.MaxFloat64/2 {
		summaryExtra["max_altitude_rel_m"] = fmt.Sprintf("%.2f", maxAltRelM)
		summaryExtra["max_altitude_msl_m"] = fmt.Sprintf("%.2f", maxAltMSLM)
		summaryExtra["max_altitude_utc"] = maxAltTS.UTC().Format(time.RFC3339)
		summaryExtra["max_altitude_lat"] = fmt.Sprintf("%.7f", maxAltLat)
		summaryExtra["max_altitude_lon"] = fmt.Sprintf("%.7f", maxAltLon)
	}
	if maxSpeedMS > 0 {
		summaryExtra["max_ground_speed_ms"] = fmt.Sprintf("%.2f", maxSpeedMS)
	}
	if minBatteryPct <= 100 {
		summaryExtra["min_battery_pct"] = strconv.Itoa(minBatteryPct)
	}
	if minVoltageMV > 0 {
		summaryExtra["min_battery_mv"] = strconv.Itoa(minVoltageMV)
	}
	summaryLine := fmt.Sprintf("MAVLink flight summary: %d frames duration=%.1fs modes=[%s]", frameCount, lastTS.Sub(firstTS).Seconds(), strings.Join(modeSequence, ","))
	addEvent(firstTS, "flight_summary", summaryLine, summaryExtra, fmt.Sprintf("mavlink:%s:summary", sourceName))

	cov.Unmapped = cov.RecordsRead - cov.Mapped
	if cov.Unmapped < 0 {
		cov.Unmapped = 0
	}
	out.Coverage = cov
	_ = io.EOF
	return out, nil
}

func padPayload(b []byte, want int) []byte {
	if len(b) >= want {
		return b
	}
	out := make([]byte, want)
	copy(out, b)
	return out
}

func mavTypeName(t uint8) string {
	switch t {
	case 0:
		return "GENERIC"
	case 1:
		return "FIXED_WING"
	case 2:
		return "QUADROTOR"
	case 3:
		return "COAXIAL"
	case 4:
		return "HELICOPTER"
	case 6:
		return "GCS"
	case 10:
		return "GROUND_ROVER"
	case 13:
		return "HEXAROTOR"
	case 14:
		return "OCTOROTOR"
	case 15:
		return "TRICOPTER"
	default:
		return fmt.Sprintf("TYPE_%d", t)
	}
}

func mavAutopilotName(a uint8) string {
	switch a {
	case 0:
		return "GENERIC"
	case 3:
		return "ARDUPILOTMEGA"
	case 12:
		return "PX4"
	default:
		return fmt.Sprintf("AUTOPILOT_%d", a)
	}
}

func mavModeName(mavType, autopilot uint8, custom uint32) string {
	if autopilot == 3 { // ArduPilot
		if mavType == 1 { // ArduPlane
			switch custom {
			case 0:
				return "MANUAL"
			case 2:
				return "STABILIZE"
			case 5:
				return "FBWA"
			case 10:
				return "AUTO"
			case 11:
				return "RTL"
			case 12:
				return "LOITER"
			case 15:
				return "GUIDED"
			}
		} else { // ArduCopter
			switch custom {
			case 0:
				return "STABILIZE"
			case 1:
				return "ACRO"
			case 2:
				return "ALT_HOLD"
			case 3:
				return "AUTO"
			case 4:
				return "GUIDED"
			case 5:
				return "LOITER"
			case 6:
				return "RTL"
			case 7:
				return "CIRCLE"
			case 9:
				return "LAND"
			case 16:
				return "POSHOLD"
			case 17:
				return "BRAKE"
			case 21:
				return "SMART_RTL"
			}
		}
	}
	return fmt.Sprintf("MODE_%d", custom)
}

func mavCommandName(id uint16) string {
	switch id {
	case 16:
		return "NAV_WAYPOINT"
	case 20:
		return "NAV_RETURN_TO_LAUNCH"
	case 21:
		return "NAV_LAND"
	case 22:
		return "NAV_TAKEOFF"
	case 176:
		return "DO_SET_MODE"
	case 179:
		return "DO_SET_HOME"
	case 185:
		return "DO_FLIGHTTERMINATION"
	case 246:
		return "PREFLIGHT_REBOOT_SHUTDOWN"
	case 400:
		return "COMPONENT_ARM_DISARM"
	case 519:
		return "REQUEST_PROTOCOL_VERSION"
	case 520:
		return "REQUEST_AUTOPILOT_CAPABILITIES"
	default:
		return fmt.Sprintf("CMD_%d", id)
	}
}

func mavSeverityName(s uint8) string {
	switch s {
	case 0:
		return "EMERGENCY"
	case 1:
		return "ALERT"
	case 2:
		return "CRITICAL"
	case 3:
		return "ERROR"
	case 4:
		return "WARNING"
	case 5:
		return "NOTICE"
	case 6:
		return "INFO"
	case 7:
		return "DEBUG"
	default:
		return fmt.Sprintf("SEV_%d", s)
	}
}
