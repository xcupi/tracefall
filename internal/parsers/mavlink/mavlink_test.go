package mavlink

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildV1Frame(ts time.Time, sysID, compID, msgID uint8, payload []byte) []byte {
	buf := make([]byte, 8+6+len(payload)+2)
	binary.BigEndian.PutUint64(buf[0:8], uint64(ts.UnixMicro()))
	buf[8] = mavV1Magic
	buf[9] = uint8(len(payload))
	buf[10] = 0
	buf[11] = sysID
	buf[12] = compID
	buf[13] = msgID
	copy(buf[14:14+len(payload)], payload)
	return buf
}

func TestMAVLinkParser_TlogEndToEnd(t *testing.T) {
	base := time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)
	var raw []byte

	// 1. HEARTBEAT (disarmed STABILIZE)
	hb1 := make([]byte, 9)
	binary.LittleEndian.PutUint32(hb1[0:4], 0) // STABILIZE
	hb1[4] = 2                                 // QUADROTOR
	hb1[5] = 3                                 // ARDUPILOTMEGA
	hb1[6] = 0x01                              // disarmed
	raw = append(raw, buildV1Frame(base, 1, 1, msgHeartbeat, hb1)...)

	// 2. HEARTBEAT (armed AUTO)
	hb2 := make([]byte, 9)
	binary.LittleEndian.PutUint32(hb2[0:4], 3) // AUTO
	hb2[4] = 2
	hb2[5] = 3
	hb2[6] = 0x81 // armed
	raw = append(raw, buildV1Frame(base.Add(2*time.Second), 1, 1, msgHeartbeat, hb2)...)

	// 3. HOME_POSITION
	home := make([]byte, 12)
	homeLon := int32(-1224194000)
	binary.LittleEndian.PutUint32(home[0:4], uint32(int32(377749000)))
	binary.LittleEndian.PutUint32(home[4:8], uint32(homeLon))
	binary.LittleEndian.PutUint32(home[8:12], uint32(int32(15000)))
	raw = append(raw, buildV1Frame(base.Add(3*time.Second), 1, 1, msgHomePosition, home)...)

	// 4. GLOBAL_POSITION_INT
	gp := make([]byte, 28)
	gpLon := int32(-1224190000)
	binary.LittleEndian.PutUint32(gp[4:8], uint32(int32(377751000)))
	binary.LittleEndian.PutUint32(gp[8:12], uint32(gpLon))
	binary.LittleEndian.PutUint32(gp[12:16], uint32(int32(65000)))
	binary.LittleEndian.PutUint32(gp[16:20], uint32(int32(50000))) // 50m rel
	binary.LittleEndian.PutUint16(gp[20:22], uint16(int16(600)))   // 6 m/s
	binary.LittleEndian.PutUint16(gp[22:24], uint16(int16(800)))   // 8 m/s -> 10 m/s
	raw = append(raw, buildV1Frame(base.Add(10*time.Second), 1, 1, msgGlobalPositionInt, gp)...)

	// 5. SYS_STATUS (battery 42%, 14800 mV)
	ss := make([]byte, 31)
	binary.LittleEndian.PutUint16(ss[14:16], 14800)
	ss[30] = 42
	raw = append(raw, buildV1Frame(base.Add(12*time.Second), 1, 1, msgSysStatus, ss)...)

	// 6. COMMAND_LONG (NAV_TAKEOFF)
	cmd := make([]byte, 33)
	binary.LittleEndian.PutUint32(cmd[0:4], math.Float32bits(1.0))
	binary.LittleEndian.PutUint16(cmd[28:30], 22)
	raw = append(raw, buildV1Frame(base.Add(13*time.Second), 255, 190, msgCommandLong, cmd)...)

	// 7. STATUSTEXT
	st := make([]byte, 51)
	st[0] = 4 // WARNING
	copy(st[1:], "Battery failsafe triggered: RTL")
	raw = append(raw, buildV1Frame(base.Add(15*time.Second), 1, 1, msgStatusText, st)...)

	p := filepath.Join(t.TempDir(), "flight_20250615.tlog")
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}

	parser := New()
	if !parser.Detect(p) || !parser.ConfirmContent(raw[:32]) {
		t.Fatalf("expected Detect and ConfirmContent to accept valid .tlog")
	}

	res, err := parser.Parse(p)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != len(res.Raw) {
		t.Fatalf("event/raw mismatch: %d vs %d", len(res.Events), len(res.Raw))
	}

	kinds := map[string]int{}
	var summaryExtra map[string]string
	for _, ev := range res.Events {
		k := ev.Extra["uav_event_kind"]
		kinds[k]++
		if k == "flight_summary" {
			summaryExtra = ev.Extra
		}
	}
	for _, want := range []string{"mode_change", "home_position", "gps_waypoint", "command", "status_text", "flight_summary"} {
		if kinds[want] == 0 {
			t.Errorf("missing expected uav_event_kind %q (got %v)", want, kinds)
		}
	}
	if summaryExtra["max_altitude_rel_m"] != "50.00" {
		t.Errorf("max_altitude_rel_m = %q, want 50.00", summaryExtra["max_altitude_rel_m"])
	}
	if summaryExtra["max_ground_speed_ms"] != "10.00" {
		t.Errorf("max_ground_speed_ms = %q, want 10.00", summaryExtra["max_ground_speed_ms"])
	}
	if summaryExtra["min_battery_pct"] != "42" {
		t.Errorf("min_battery_pct = %q, want 42", summaryExtra["min_battery_pct"])
	}
}
